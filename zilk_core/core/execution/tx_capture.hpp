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

//! What the host backend (the database, behind the flat cache if there is one) has been asked so far, as the serial pass's
//! meter samples it (SerialStats::probe). Cumulative over the block. A key reaches the backend once per block, on its first
//! touch by the executing state: an account (an absent one too), a slot or a code. The state answers every later read of it
//! itself.
struct BackendReads {
    enum Kind : unsigned { kAccount, kSlot, kCode, kKinds };
    uint64_t calls[kKinds]{};  //!< reads that reached the backend, whoever answered them
    uint64_t db[kKinds]{};     //!< of those, the ones the database answered (the flat cache missed, or there is none)
    uint64_t wait_ns{0};       //!< time spent inside them
};

//! Where the serial pass spends its time, for one block (ReuseTable::ser): nanosecond totals and counts. Written by the
//! serial pass alone and read by the pipeline after it; every figure is a sum over the block's transactions. Metering reads
//! clocks and counters and nothing else: no decision of the serial pass depends on it.
//!
//! The pass is cut into *laps*, intervals that follow one another within the transaction loop and are closed by one clock
//! read each (SerialLap::mark), so that the laps tile the loop: what they charge adds up to the loop's time, less what runs
//! between the last mark of one transaction and the first of the next (a few instructions). A transaction passes through
//!   validate -> wait -> acc -> slot -> code -> rebase -> receipt -> apply -> drop      a capture that held, applied
//!   validate -> wait -> acc [-> slot] -> reexec                                        a capture that failed its check
//!   validate -> wait -> nocap                                                          no capture
//! (a capture that held, in shadow mode: ... -> rebase -> shadow -> drop). The three read loops of the check (acc, slot,
//! code) are charged on every way out of them, so the part of a check that ran before it failed is charged to the loop it
//! failed in (the string that names the failed observation is built there too). `reexec` includes the tally of that name in
//! Stats::conflict_keys. `reexec`, `nocap` and `shadow` run a whole transaction, so they include its own apply: `apply` is
//! the reuse path's alone. `drop` is the rebased diff's destruction. `loop` and `block` are not laps but frames around them:
//! the transaction loop, and all of execute_block (the block-start and block-end system calls, the finalization and the
//! receipts' root as well).
//!
//! A phase also carries what the backend did meanwhile (the owner of the state installs `probe`, which the serial pass calls on
//! its own thread, once per lap; without one these stay 0): the reads that reached it, which are the keys the
//! executing state had not seen before, and the time they took.
//!
//! Aligned to a cache line, so that what the serial pass writes for every lap shares no line with the table's own members,
//! which the speculative workers read.
struct alignas(64) SerialStats {
    enum Id : unsigned {
        kValidate,  //!< protocol::validate_transaction: reads the sender
        kWait,      //!< finding the transaction's capture; in a pipelined pass, waiting for it
        kAcc,       //!< the check's account loop (with its set-up)
        kSlot,      //!< ... its slot loop
        kCode,      //!< ... and the code reads it replays for the witness
        kRebase,    //!< rebased_diff: the capture's diff, copied and moved onto the current balances and nonces
        kReceipt,   //!< the capture's receipt moved into the block's
        kApply,     //!< apply_state_diff of the rebased diff
        kDrop,      //!< the rebased diff's destruction
        kReexec,    //!< execute_transaction, the capture having failed its check
        kShadow,    //!< shadow mode: execute_transaction and the comparison with the capture that held
        kNocap,     //!< execute_transaction, no capture to try
        kLaps,      //!< how many laps there are; the ids from here on are frames
        kLoop = kLaps,
        kBlock,
        kIds
    };
    struct Phase {
        uint64_t ns{0};       //!< time in the phase
        uint64_t wait_ns{0};  //!< of it, inside the backend (BackendReads::wait_ns)
        uint32_t n{0};        //!< how often the phase ran
        uint32_t first[BackendReads::kKinds]{};  //!< reads that reached the backend during it
        uint32_t db[BackendReads::kKinds]{};     //!< of those, answered by the database
        uint32_t first_total() const noexcept { return first[0] + first[1] + first[2]; }
        uint32_t db_total() const noexcept { return db[0] + db[1] + db[2]; }
    };
    Phase phase[kIds];
    //! Keys the checks asked the state for, by kind: the loops' iterations, a failing check's up to the observation that
    //! failed. A key the state already held cost no backend read (`first` counts those that did).
    uint32_t keys[BackendReads::kKinds]{};
    //! The backend's counters, if the owner of the state can give them: sampled at the edge of every lap.
    BackendReads (*probe)(const void* ctx) noexcept = nullptr;
    const void* probe_ctx{nullptr};

    const Phase& operator[](Id i) const noexcept { return phase[i]; }
    //! What the laps charge in all.
    uint64_t laps_ns() const noexcept {
        uint64_t sum = 0;
        for (unsigned i = 0; i < kLaps; ++i) sum += phase[i].ns;
        return sum;
    }
    BackendReads sample() const noexcept { return probe != nullptr ? probe(probe_ctx) : BackendReads{}; }
};

//! The chain of laps through the transaction loop (see SerialStats). Inert, down to the clock reads, without stats.
class SerialLap {
  public:
    using Clock = std::chrono::steady_clock;

    explicit SerialLap(SerialStats* s) noexcept : s_{s} {
        if (s_ == nullptr) return;
        start_ = last_ = Clock::now();
        first_ = last_reads_ = s_->sample();
    }
    SerialLap(const SerialLap&) = delete;
    SerialLap& operator=(const SerialLap&) = delete;

    //! Closes the interval that began at the previous mark (or at the start) and charges it to `id`; `keys` more keys of
    //! `kind` were asked for in it (the read loops of a check).
    void mark(SerialStats::Id id, unsigned kind = BackendReads::kKinds, uint32_t keys = 0) noexcept {
        if (s_ == nullptr) return;
        const auto now = Clock::now();
        const BackendReads reads = s_->sample();
        charge(s_->phase[id], now - last_, last_reads_, reads);
        if (kind < BackendReads::kKinds) s_->keys[kind] += keys;
        last_ = now;
        last_reads_ = reads;
    }
    //! Charges everything since the start to a frame.
    void finish(SerialStats::Id frame) noexcept {
        if (s_ == nullptr) return;
        charge(s_->phase[frame], Clock::now() - start_, first_, s_->sample());
    }

  private:
    static void charge(SerialStats::Phase& p, Clock::duration d, const BackendReads& before, const BackendReads& after) noexcept {
        p.ns += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(d).count());
        ++p.n;
        p.wait_ns += after.wait_ns - before.wait_ns;
        for (unsigned k = 0; k < BackendReads::kKinds; ++k) {
            p.first[k] += static_cast<uint32_t>(after.calls[k] - before.calls[k]);
            p.db[k] += static_cast<uint32_t>(after.db[k] - before.db[k]);
        }
    }
    SerialStats* s_;
    Clock::time_point start_{}, last_{};
    BackendReads first_{}, last_reads_{};
};

//! A frame around a stretch of code (SerialStats::kBlock): charged when it ends, however it ends.
class SerialFrame {
  public:
    SerialFrame(SerialStats* s, SerialStats::Id id) noexcept : lap_{s}, id_{id} {}
    ~SerialFrame() { lap_.finish(id_); }
    SerialFrame(const SerialFrame&) = delete;
    SerialFrame& operator=(const SerialFrame&) = delete;

  private:
    SerialLap lap_;
    SerialStats::Id id_;
};

//! The read loops of one check, one after the other: enter() closes the loop that was running (a lap) and opens the next,
//! and so does the end of the object's life, so that a check that fails inside a loop still charges it.
class SerialLoops {
  public:
    explicit SerialLoops(SerialLap* lap) noexcept : lap_{lap} {}
    ~SerialLoops() { leave(); }
    SerialLoops(const SerialLoops&) = delete;
    SerialLoops& operator=(const SerialLoops&) = delete;

    void enter(SerialStats::Id id, unsigned kind) noexcept {
        leave();
        id_ = id;
        kind_ = kind;
        keys_ = 0;
        in_ = true;
    }
    //! One key asked for (before the state is asked).
    void key() noexcept { ++keys_; }
    void leave() noexcept {
        if (!in_) return;
        in_ = false;
        if (lap_ != nullptr) lap_->mark(id_, kind_, keys_);
    }

  private:
    SerialLap* lap_;
    SerialStats::Id id_{SerialStats::kAcc};
    unsigned kind_{BackendReads::kAccount};
    uint32_t keys_{0};
    bool in_{false};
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
    //! Meter the serial pass into `ser`. Off, execute_block reads no clock and no counter for it.
    bool serial_meter{true};
    SerialStats ser;  //!< written by the serial pass only, when `serial_meter` is on

  private:
    static constexpr uint8_t kNone = 0, kQueued = 1, kPublished = 2;
    std::vector<TxCapture> caps_;
    std::vector<std::atomic<uint8_t>> ready_;
    Mode mode_;
};

}  // namespace silkworm
