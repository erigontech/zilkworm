// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <map>
#include <thread>
#include <optional>
#include <string>
#include <vector>

#include <evmc/evmc.hpp>
#include <evmone/test/state/state_diff.hpp>
#include <evmone/test/state/state_view.hpp>
#include <evmone/test/state/transaction.hpp>
#include <zilk_core/core/types/receipt.hpp>

namespace silkworm {

//! A set of addresses, kept as a sorted vector: membership in O(log n), and no
//! hashing of keys that a transaction chooses (std::hash<evmc::address> is a
//! plain FNV fold, so addresses that all land in one bucket are easy to make).
class AddressSet {
  public:
    AddressSet() = default;
    //! From any list: sorted, repeats dropped.
    explicit AddressSet(std::vector<evmc::address> list) : list_{std::move(list)} {
        std::sort(list_.begin(), list_.end(), less);
        list_.erase(std::unique(list_.begin(), list_.end()), list_.end());
    }
    bool contains(const evmc::address& a) const noexcept {
        return std::binary_search(list_.begin(), list_.end(), a, less);
    }
    bool empty() const noexcept { return list_.empty(); }
    size_t size() const noexcept { return list_.size(); }
    auto begin() const noexcept { return list_.begin(); }
    auto end() const noexcept { return list_.end(); }
    void clear() noexcept { list_.clear(); }

  private:
    static bool less(const evmc::address& a, const evmc::address& b) noexcept {
        return std::memcmp(a.bytes, b.bytes, 20) < 0;
    }
    std::vector<evmc::address> list_;
};

//! What one speculative execution of a transaction observed and produced.
//!
//! evmone's result for a transaction is a function of the transaction, the
//! block, the ancestor hashes and the answers its StateView gave. So if every
//! answer recorded here is still the answer the current state gives, executing
//! the transaction again would produce exactly `diff` and `receipt`, and the
//! serial pass can apply them instead. One exception is made on purpose: the
//! block beneficiary's balance is read by every transaction (EIP-3651 warms
//! it, the fee credit loads it) but observed by almost none, so unless the
//! code read it (`coinbase_balance_read`) it is treated as a commutative
//! delta and rebased onto the current balance.
//!
//! The same argument covers what the execution reads, which is what the
//! witness holds: with every answer equal it asks the same questions, so
//! re-asking the recorded ones (accounts, slots, code) is a complete witness
//! for it. That fails only where an answer may differ, as a delta, without the
//! code noticing; so every way the code can look at a balance or a nonce is
//! recorded (`balance_reads`, `balance_thresholds`, `nonce_reads`) and compared
//! exactly, and a code read must not be hidden by a cache (evmone's analysis
//! cache fetches the code on a hit). Shadow mode checks the argument against a
//! real execution (ExecutionProcessor::compare_reads).
struct TxCapture {
    struct AccountRead {
        evmc::address addr;
        std::optional<evmone::state::StateView::Account> value;
    };
    struct SlotRead {
        evmc::address addr;
        evmc::bytes32 key;
        evmc::bytes32 value;
    };
    std::vector<AccountRead> accounts;
    std::vector<SlotRead> slots;
    std::vector<evmc::address> codes;  //!< code reads, replayed so the witness keeps the bytecode
    evmone::state::StateDiff diff;
    Receipt receipt;  //!< cumulative_gas_used is the serial pass's to set
    uint64_t gas_used{0};
    bool coinbase_balance_read{false};
    //! Addresses whose balance the code observed (evmone Host::take_balance_reads).
    AddressSet balance_reads;
    //! Addresses whose nonce the code read (evmone Host::take_nonce_reads): a
    //! creator. The diff shows a nonce that was read only if the bump stayed.
    AddressSet nonce_reads;
    //! Balances the code only compared against a threshold (value-carrying
    //! calls, CREATE endowments): re-checked, not required equal.
    std::vector<evmone::state::BalanceThreshold> balance_thresholds;

    void clear() {
        accounts.clear();
        slots.clear();
        codes.clear();
        diff = {};
        receipt = {};
        gas_used = 0;
        coinbase_balance_read = false;
        balance_reads.clear();
        nonce_reads.clear();
        balance_thresholds.clear();
    }
};

//! A StateView that answers from `inner` and records every question and
//! answer into a TxCapture.
class CapturingStateView final : public evmone::state::StateView {
  public:
    CapturingStateView(const evmone::state::StateView& inner, TxCapture& cap) noexcept
        : inner_{inner}, cap_{cap} {}

    std::optional<Account> get_account(const evmc::address& addr) const noexcept override {
        auto v = inner_.get_account(addr);
        cap_.accounts.push_back({addr, v});
        return v;
    }
    evmc::bytes get_account_code(const evmc::address& addr) const noexcept override {
        cap_.codes.push_back(addr);
        return inner_.get_account_code(addr);
    }
    evmc::bytes32 get_storage(const evmc::address& addr, const evmc::bytes32& key) const noexcept override {
        auto v = inner_.get_storage(addr, key);
        cap_.slots.push_back({addr, key, v});
        return v;
    }

  private:
    const evmone::state::StateView& inner_;
    TxCapture& cap_;
};

//! One block's captures, filled by the speculative workers (one writer per
//! transaction, published with release) and read by the serial pass.
class ReuseTable {
  public:
    enum class Mode : uint8_t {
        kShadow,  //!< validate and compare against a real execution; apply nothing
        kApply,   //!< apply a capture whose observations all hold
    };
    struct Stats {
        uint32_t ready{0};     //!< a capture existed when the serial pass got there
        uint32_t valid{0};     //!< ...and every observation held
        uint32_t conflict{0};  //!< ...and one did not
        uint32_t mismatch{0};  //!< shadow: valid, yet the real execution differed (a bug)
        //! shadow: valid, yet the real execution read other keys than the capture
        //! did (a witness gap); also counted in `mismatch`
        uint32_t read_mismatch{0};
        uint32_t applied{0};   //!< apply: executed by applying the capture
        std::string first_mismatch;
        //! Which observation failed, by "A:<addr>:<field>" or "S:<addr>" (diagnostics).
        std::map<std::string, uint32_t> conflict_keys;
    };

    ReuseTable(size_t n, Mode mode) : caps_(n), ready_(n), mode_{mode} {}

    Mode mode() const noexcept { return mode_; }
    size_t size() const noexcept { return caps_.size(); }

    //! Before the workers start: transaction i will be speculated, so the
    //! serial pass may wait for it (await).
    void queue(size_t i) noexcept { ready_[i].store(kQueued, std::memory_order_relaxed); }
    //! A worker that will not run i after all (it failed or stopped).
    void unqueue(size_t i) noexcept {
        uint8_t q = kQueued;
        ready_[i].compare_exchange_strong(q, kNone, std::memory_order_release);
    }

    //! Worker side: the capture to fill for transaction i, then publish(i).
    TxCapture& slot(size_t i) noexcept { return caps_[i]; }
    void publish(size_t i) noexcept { ready_[i].store(kPublished, std::memory_order_release); }

    //! Serial side: the capture for transaction i if a worker has published it.
    TxCapture* ready(size_t i) noexcept {
        return i < caps_.size() && ready_[i].load(std::memory_order_acquire) == kPublished ? &caps_[i] : nullptr;
    }
    //! Serial side, when it runs alongside the workers: the capture for i,
    //! waiting while i is still queued. nullptr if i is not speculated, or
    //! after `limit` (a stalled worker must not stall the block).
    TxCapture* await(size_t i, std::chrono::microseconds limit) noexcept {
        if (i >= caps_.size()) return nullptr;
        uint8_t s = ready_[i].load(std::memory_order_acquire);
        if (s == kQueued) {
            const auto t0 = std::chrono::steady_clock::now();
            unsigned spins = 0;
            while ((s = ready_[i].load(std::memory_order_acquire)) == kQueued) {
                if (++spins < 64) continue;
                spins = 0;
                std::this_thread::yield();
                if (std::chrono::steady_clock::now() - t0 > limit) break;
            }
            waited_us += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - t0).count());
        }
        return s == kPublished ? &caps_[i] : nullptr;
    }
    //! The serial pass waits on captures (await) instead of finding them all
    //! published before it starts.
    bool pipelined{false};
    //! Every account's balance and nonce are deltas unless observed (see
    //! ExecutionProcessor::capture_holds); off: only the beneficiary's.
    bool general_deltas{false};
    uint64_t waited_us{0};  //!< serial side: total time spent in await

    Stats stats;  //!< written by the serial pass only

  private:
    static constexpr uint8_t kNone = 0, kQueued = 1, kPublished = 2;
    std::vector<TxCapture> caps_;
    std::vector<std::atomic<uint8_t>> ready_;
    Mode mode_;
};

}  // namespace silkworm
