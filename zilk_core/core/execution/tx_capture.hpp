// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <atomic>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include <evmc/evmc.hpp>
#include <evmone/test/state/state_diff.hpp>
#include <evmone/test/state/state_view.hpp>
#include <zilk_core/core/types/receipt.hpp>

namespace silkworm {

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

    void clear() {
        accounts.clear();
        slots.clear();
        codes.clear();
        diff = {};
        receipt = {};
        gas_used = 0;
        coinbase_balance_read = false;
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
        uint32_t applied{0};   //!< apply: executed by applying the capture
        std::string first_mismatch;
        //! Which observation failed, by "A:<addr>:<field>" or "S:<addr>" (diagnostics).
        std::map<std::string, uint32_t> conflict_keys;
    };

    ReuseTable(size_t n, Mode mode) : caps_(n), ready_(n), mode_{mode} {}

    Mode mode() const noexcept { return mode_; }
    size_t size() const noexcept { return caps_.size(); }

    //! Worker side: the capture to fill for transaction i, then publish(i).
    TxCapture& slot(size_t i) noexcept { return caps_[i]; }
    void publish(size_t i) noexcept { ready_[i].store(1, std::memory_order_release); }

    //! Serial side: the capture for transaction i if a worker has published it.
    TxCapture* ready(size_t i) noexcept {
        return i < caps_.size() && ready_[i].load(std::memory_order_acquire) != 0 ? &caps_[i] : nullptr;
    }

    Stats stats;  //!< written by the serial pass only

  private:
    std::vector<TxCapture> caps_;
    std::vector<std::atomic<uint8_t>> ready_;
    Mode mode_;
};

}  // namespace silkworm
