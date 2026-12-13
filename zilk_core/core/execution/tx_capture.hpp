// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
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

//! --ser-trace: where the serial pass writes one JSON line per transaction (null: off). Set once, before any block.
inline std::FILE*& ser_trace_file() noexcept {
    static std::FILE* f = nullptr;
    return f;
}
//! --ser-trace on: steady-clock ns; off: 0.
inline int64_t ser_trace_now() noexcept {
    return ser_trace_file() == nullptr ? 0 : std::chrono::steady_clock::now().time_since_epoch().count();
}

//! --ser-trace: a read that reached the database during a speculative run (kind 0 account, 1 slot, 2 code: key = hash).
struct ColdRead {
    uint8_t kind;
    evmc::address addr;
    evmc::bytes32 key;
    uint32_t ns;
};

//! Z6M_RACE_COVER (rig test hook): every key the serial backend answered from mdbx, by access index
//! (0 block start, i + 1 transaction i, n + 1 block end). Serial thread only; empty: nothing recorded.
struct ColdKeyLog {
    std::vector<std::vector<ColdRead>> keys;
    uint32_t cur{0};
    bool on() const noexcept { return !keys.empty(); }
    void note(uint8_t kind, const evmc::address& a, const evmc::bytes32& k) {
        if (cur < keys.size()) keys[cur].push_back(ColdRead{kind, a, k, 0});
    }
};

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
//! code read it (it is in `balance_reads` then) it is treated as a
//! commutative delta and rebased onto the current balance.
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
    //! Addresses whose balance the code observed (evmone Host::take_balance_reads).
    AddressSet balance_reads;
    //! Addresses whose nonce the code read (evmone Host::take_nonce_reads): a
    //! creator. The diff shows a nonce that was read only if the bump stayed.
    AddressSet nonce_reads;
    //! Balances the code only compared against a threshold (value-carrying
    //! calls, CREATE endowments): re-checked, not required equal.
    std::vector<evmone::state::BalanceThreshold> balance_thresholds;
    //! --log-detail (redesign-r2-io.md §1.7.2): what the worker's run of this
    //! transaction cost the thread and the database. The worker writes it after the
    //! run, before publish(i) makes it visible; the serial pass reads it at a race
    //! wait. Nothing fills or reads it with the flag off.
    struct Meas {
        uint64_t wall_ns{0};
        uint64_t cpu_ns{0};
        uint64_t t0_ns{0};   //!< the run's start (steady ns, the meter's entry sample); 0 without the meter
        uint32_t majflt{0};  //!< the run's thread's own
        uint32_t db_n{0};    //!< reads that reached mdbx (accounts + slots + codes)
        uint32_t db_us{0};   //!< what those reads waited, in microseconds
        uint32_t absent_acc{0};   //!< of them, the account reads that found no row
        uint32_t absent_slot{0};  //!< ... and the slot reads
    };
    Meas meas{};
    //! --log-detail (plan 6 idea 0): where the run's live read count goes, or null. One per capture slot
    //! (ReuseTable::reads), so the serial pass can say how far a worker was when it arrived.
    std::atomic<uint32_t>* reads_ptr{nullptr};
    std::vector<ColdRead> cold;  //!< --ser-trace only
    int64_t t0_ns{0}, t1_ns{0};  //!< --ser-trace: run start, publish (steady clock ns)
    //! --ser-trace: the run began at t0 (non-zero) and is about to be published.
    void stamp(int64_t t0) noexcept {
        if (t0 == 0) return;
        t0_ns = t0;
        t1_ns = ser_trace_now();
    }

    void clear() {
        accounts.clear();
        slots.clear();
        codes.clear();
        diff = {};
        receipt = {};
        gas_used = 0;
        balance_reads.clear();
        nonce_reads.clear();
        balance_thresholds.clear();
        meas = {};
        cold.clear();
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
        note_read_();
        return v;
    }
    evmc::bytes_view get_account_code(const evmc::address& addr) const noexcept override {
        // Once per address: a CALL frame asks twice (the EIP-7702 delegation
        // probe for the 23-byte prefix, then the code itself), and the same
        // address answers the same bytes within one transaction. The check
        // probes every distinct read either way -- the journal memoizes the
        // answer per address -- so a repeat only grew the capture and the
        // check's loop.
        auto it = std::lower_bound(code_seen_.begin(), code_seen_.end(), addr,
                                   [](const evmc::address& a, const evmc::address& b) noexcept {
                                       return std::memcmp(a.bytes, b.bytes, sizeof a.bytes) < 0;
                                   });
        if (it == code_seen_.end() || std::memcmp(it->bytes, addr.bytes, sizeof addr.bytes) != 0) {
            code_seen_.insert(it, addr);
            cap_.codes.push_back(addr);
            note_read_();
        }
        return inner_.get_account_code(addr);
    }
    evmc::bytes32 get_storage(const evmc::address& addr, const evmc::bytes32& key) const noexcept override {
        auto v = inner_.get_storage(addr, key);
        cap_.slots.push_back({addr, key, v});
        note_read_();
        return v;
    }

  private:
    //! --log-detail (plan 6 idea 0): one more read of the run, for the serial pass's top-nocap rows.
    void note_read_() const noexcept {
        if (cap_.reads_ptr != nullptr) cap_.reads_ptr->fetch_add(1, std::memory_order_relaxed);
    }
    const evmone::state::StateView& inner_;
    TxCapture& cap_;
    //! The addresses already in cap_.codes, sorted: get_account_code records
    //! each of them once (the view lives for one transaction's capture).
    mutable std::vector<evmc::address> code_seen_;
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

//! Plan 6 idea 0: one transaction the serial pass executed with no capture. SerialStats::note_nocap keeps a block's
//! three costliest (cost(), then the gas limit); the VALID line carries them as "ser_nocap_top". `evm_us` and
//! `worker_reads` are --log-detail's alone (0 without it).
struct NocapTx {
    uint32_t index{0};
    uint32_t chain_n{0}, chain_pos{0};  //!< its sender chain's transactions, and its place in it (0: no chain)
    uint8_t over_cap{0};                //!< 1: the chain was over a worker's cap and left out whole
    uint64_t gas_limit{0}, gas_used{0};
    uint32_t first{0};                  //!< first-touch reads it made (accounts, slots, code)
    uint32_t mdbx{0};                   //!< of them, the ones the database answered
    uint32_t db_us{0};                  //!< the time inside them
    uint32_t evm_us{0};                 //!< inside transition()
    uint32_t worker_reads{0};           //!< reads a worker had made of it when the pass arrived
    uint8_t pending{0};                 //!< 1 a worker had it queued, 2 was running it, 0 nobody
    uint32_t scout_keys{0};             //!< --spec-scout keys its scout run queued

    uint32_t cost() const noexcept { return db_us + evm_us; }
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
//! (a capture that held, in shadow mode: ... -> rebase -> shadow -> drop). In a block with a second round of captures
//! (ReuseTable::enable_round_two) a transaction passes through `respec_wait` after `wait` (the bounded wait for its second
//! capture), and the read loops of the check of a second capture are charged to `respec`, not to acc, slot and code; if that
//! capture fails its check the first one goes through the rest as above. In a block with a third round as well
//! (ReuseTable::enable_round_three) a transaction whose second capture failed passes through `respec3_wait` (the bounded
//! wait for its third capture) and the read loops of the check of a third capture are charged to `respec3`. The three read
//! loops of the check (acc, slot, code) are charged on every way out of them, so the part of a check that ran before it
//! failed is charged to the loop it failed in (the string that names the failed observation is built there too). `reexec`
//! includes the tally of that name in Stats::conflict_keys. `reexec`, `nocap` and `shadow` run a whole transaction, so they
//! include its own apply: `apply` is the reuse path's alone. `drop` is the rebased diff's destruction. `loop` and `block`
//! are not laps but frames around them: the transaction loop, and all of execute_block (the block-start and block-end
//! system calls, the finalization and the receipts' root as well).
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
        kWait,      //!< finding the transaction's capture (with the race, waiting for one being made)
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
        kRespecWait,  //!< round two only: finding the transaction's second capture, waiting for it if it is still being made
        kRespec,      //!< round two only: the read-set check of a second capture (its account, slot and code loops)
        kRespec3Wait, //!< round three only: finding the transaction's third capture, waiting for it if it is still being made
        kRespec3,     //!< round three only: the read-set check of a third capture (its account, slot and code loops)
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
    //! --log-detail: the rebase lap's split (DirectState's probe meter), ns of the recorder's slot notes and of
    //! the first-touched code bodies' two copies (the recorder's and the state's intern), and how many each covered.
    uint64_t slot_note_ns{0}, code_copy_ns{0};
    uint32_t slot_notes{0}, code_copies{0};
    //! Keys the checks asked the state for, by kind: the loops' iterations, a failing check's up to the observation that
    //! failed. A key the state already held cost no backend read (`first` counts those that did).
    uint32_t keys[BackendReads::kKinds]{};
    //! The backend's counters, if the owner of the state can give them: sampled at the edge of every lap.
    BackendReads (*probe)(const void* ctx) noexcept = nullptr;
    const void* probe_ctx{nullptr};

    //! Plan 6 idea 0: the block's three costliest no-capture executions, costliest first. Only the
    //! serial pass writes or reads it.
    static constexpr size_t kTopNocap = 3;
    NocapTx nocap_top[kTopNocap];
    uint32_t nocap_top_n{0};

    const Phase& operator[](Id i) const noexcept { return phase[i]; }
    //! Keeps `r` if it is among the three costliest (cost(), then the gas limit).
    void note_nocap(const NocapTx& r) noexcept {
        size_t at = 0;
        while (at < nocap_top_n && !costlier(r, nocap_top[at])) ++at;
        if (at >= kTopNocap) return;
        const size_t last = nocap_top_n < kTopNocap ? nocap_top_n : kTopNocap - 1;
        for (size_t i = last; i > at; --i) nocap_top[i] = nocap_top[i - 1];
        nocap_top[at] = r;
        if (nocap_top_n < kTopNocap) ++nocap_top_n;
    }
    static bool costlier(const NocapTx& a, const NocapTx& b) noexcept {
        return a.cost() != b.cost() ? a.cost() > b.cost() : a.gas_limit > b.gas_limit;
    }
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
//! and so does the end of the object's life, so that a check that fails inside a loop still charges it. `charge_as`, if it
//! names a lap, takes the time and the reads of every loop instead of the lap that enter() was given (the check of a second
//! capture, which has a lap of its own); the keys it asked for are counted by kind all the same.
class SerialLoops {
  public:
    explicit SerialLoops(SerialLap* lap, SerialStats::Id charge_as = SerialStats::kIds) noexcept
        : lap_{lap}, charge_as_{charge_as} {}
    ~SerialLoops() { leave(); }
    SerialLoops(const SerialLoops&) = delete;
    SerialLoops& operator=(const SerialLoops&) = delete;

    void enter(SerialStats::Id id, unsigned kind) noexcept {
        leave();
        id_ = charge_as_ < SerialStats::kLaps ? charge_as_ : id;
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
    SerialStats::Id charge_as_;
    SerialStats::Id id_{SerialStats::kAcc};
    unsigned kind_{BackendReads::kAccount};
    uint32_t keys_{0};
    bool in_{false};
};

class VersionMap;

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
        uint32_t first_conflict{UINT32_MAX};  //!< the first transaction whose first capture failed its check (diagnostics)
        uint32_t mismatch{0};  //!< shadow: valid, yet the real execution differed (a bug)
        //! shadow: valid, yet the real execution read other keys than the capture
        //! did (a witness gap); also counted in `mismatch`
        uint32_t read_mismatch{0};
        uint32_t applied{0};   //!< apply: executed by applying the capture
        uint32_t missing{0};   //!< executed for lack of a capture: none was in the table when the serial pass got there
                               //!< (a chain left out or lost, a worker that failed, or one no worker had begun)
        //! Round two (enable_round_two). A transaction with a second capture has it checked first; if it fails, the first
        //! capture goes through the check as it always did, so `ready`, `valid` and `conflict` keep their meaning
        //! (valid + conflict = ready: a transaction is valid if either of its captures held) and so does `applied`.
        uint32_t r2_tried{0};    //!< second captures the serial pass checked
        uint32_t r2_held{0};     //!< ...of which every observation held (also counted in `valid`)
        uint32_t r2_failed{0};   //!< ...and the ones that did not
        uint32_t r2_missed{0};   //!< first captures that failed their check although the prediction had not marked them
        uint32_t r2_false{0};    //!< first captures that held although the prediction had marked them and no second one did
        uint32_t r2_stolen{0};   //!< second captures nobody had started when the serial pass got there: executed by the pass
        uint32_t r2_late{0};     //!< second captures still under way after the serial pass had waited for them
        uint32_t r2_fed{0};      //!< executions of the serial pass that the transactions waiting for them were told of
        //! The grace (--respec-claim-grace-us), beside `stolen`: queued second captures the serial pass gave the threads
        //! a moment to claim, and of those the ones a thread took within it -- the pass then waits for the run and checks
        //! what it made, instead of executing the transaction itself. (A grace that expires changes nothing: the pass
        //! takes the job as it always did, and `stolen` counts it.)
        uint32_t r2_grace_n{0};
        uint32_t r2_grace_claimed{0};
        //! The third round (RespecRun with round3, respec.hpp), beside the second's figures: the serial pass checked a
        //! third capture only where the second one failed its check, so r3_tried is at most r2_failed.
        uint32_t r3_tried{0};    //!< third captures the serial pass checked
        uint32_t r3_held{0};     //!< ...of which every observation held (also counted in `valid`; shadow: that held, and were compared)
        uint32_t r3_applied{0};  //!< ...and were applied (0 in shadow mode, where nothing is)
        uint32_t r3_failed{0};   //!< ...and the ones that did not
        uint32_t r3_stolen{0};   //!< candidates nobody had begun when the serial pass got there: executed by the pass
        uint32_t r3_late{0};     //!< third captures still under way after the serial pass had waited for them
        uint32_t r3_missed{0};   //!< second captures that failed although the twice-updated map had said they would hold
        //! Why each serial re-execution happened (counters only; M2): L the pass had waited for
        //! the capture and it published late (awaited), gap1 the failed observation is the
        //! sender's nonce (a chain gap), R any other failed observation. "none" (no capture)
        //! is `missing` above.
        uint32_t reexec_l{0}, reexec_gap1{0}, reexec_r{0};
        //! Serial re-executions of a failed capture by round-two class; ns = the run's wall, evm_ns = inside transition().
        enum Rx : unsigned { kRxMissed, kRxFailed2, kRxNotQueued, kRxStolen, kRxClasses };
        struct RxFig {
            uint32_t n{0};
            uint64_t ns{0}, gas{0}, evm_ns{0};
        } rx[kRxClasses];
        //! --log-detail: kRxNotQueued split by its second capture's state at the re-execution -- never queued
        //! (predicted, no job), skipped (queued, then given up), late (running, not published in time).
        uint32_t rx_nq_never{0}, rx_nq_skipped{0}, rx_nq_late{0};
        //! --log-detail: one row per serial re-execution, in tx order.
        struct RxTx {
            uint32_t i{0}, cls{0};  //!< tx index, Rx class
            uint64_t gas{0};        //!< gas it used
            uint32_t arr_us{0};     //!< the loop's arrival, us after the barrier release
            uint32_t nq{0};         //!< kRxNotQueued only: 1 never / 2 skipped / 3 late; else 0
            uint8_t pa{0};          //!< --pass-ahead armed: the walker's verdict (ReuseTable::kPa*), 0 not reached
            //! --never-meter, never rows only: why the plan left it no job (this table's NeverWhy), the
            //! lead from the plan's decision to the loop's arrival (us, signed: the late sweep may decide
            //! after the arrival), and the run's wall (us).
            uint8_t why{0};
            int64_t lead_us{0};
            uint32_t run_us{0};
        };
        std::vector<RxTx> rx_tx;
        //! --log-detail race / no-capture meter (B2), one row per transaction: i index, cls 0 a run with no
        //! capture / 1 a capture the pass waited for, gas it used, us its own lap (no capture) or wait.
        //! cold and read_us are the mdbx reads of the run that executed the transaction, by class: cls 0 the
        //! serial run's, cls 1 the awaited worker capture's -- not the serial check's, whose reads the worker's
        //! fills mostly made hits. start_us the worker run's start us after the launch (-1: no run), reads_at
        //! the worker's reads when the pass arrived, pool 1 when the transaction pool had stamped it, waited
        //! 1 when the pass waited on it.
        struct RaceRow {
            uint32_t i{0};
            uint8_t cls{0};
            uint64_t gas{0};
            uint32_t cold{0}, read_us{0};
            int64_t start_us{-1};
            uint32_t reads_at{0};
            uint8_t pool{0}, waited{0};
            uint32_t us{0};
            uint8_t to{0};     //!< --spec-race-serial: 0 the pass's run was used, 1 the worker's capture
            uint8_t sel{0};    //!< 0 cancelled, 1 tie (the pass's run ended first), 2 published
            uint32_t after{0};  //!< --spec-race-serial: the loop's time after this row's lap, us
        };
        std::vector<RaceRow> race_rows;
        //! --spec-race-serial: one row per raced transaction (cls 2), in tx order.
        std::vector<RaceRow> raced_rows;
        //! --spec-race-serial meter: the steady ns each transaction loop lap began at. Only when meas.
        std::vector<int64_t> lap_start_ns;
        std::string first_mismatch;
        //! Which observation failed, by "A:<addr>:<field>" or "S:<addr>" (diagnostics).
        std::map<std::string, uint32_t> conflict_keys;
    };

    ReuseTable(size_t n, Mode mode)
        : caps_(n), ready_(n), chain_place_(n), scout_keys_(n), reads_(n), pub_us_(n), mode_{mode} {
        awaited_.resize(n);
        for (auto& k : scout_keys_) k.store(0, std::memory_order_relaxed);
        for (auto& r : reads_) r.store(0, std::memory_order_relaxed);
        for (auto& p : pub_us_) p.store(0, std::memory_order_relaxed);
    }

    //! --log-detail race meter: its per-transaction state, allocated once when the pipeline turns the meter on.
    //! Left empty (and never written) with the flag off. A fresh vector: std::atomic is not movable.
    void enable_race_meter() {
        waited_.resize(caps_.size());
        run_start_us_ = decltype(run_start_us_)(caps_.size());
        for (auto& s : run_start_us_) s.store(0, std::memory_order_relaxed);
    }

    Mode mode() const noexcept { return mode_; }
    size_t size() const noexcept { return caps_.size(); }

    //! --log-detail (plan 6 idea 0): transaction i's place in its sender chain (SpecPass::launch writes it, detail
    //! only, before any worker starts), and the --spec-scout keys its scout's worker wrote. The serial pass reads both
    //! into the no-capture rows.
    struct ChainPlace {
        uint32_t n{0}, pos{0};
        uint8_t over_cap{0};
    };
    void note_chain(size_t i, uint32_t n, uint32_t pos, bool over_cap) noexcept {
        if (i < chain_place_.size()) {
            chain_place_[i] = ChainPlace{n, pos, static_cast<uint8_t>(over_cap ? 1 : 0)};
        }
    }
    ChainPlace chain_place(size_t i) const noexcept {
        return i < chain_place_.size() ? chain_place_[i] : ChainPlace{};
    }
    void note_scout_keys(size_t i, uint32_t keys) noexcept {
        if (i < scout_keys_.size()) scout_keys_[i].store(keys, std::memory_order_relaxed);
    }
    uint32_t scout_keys(size_t i) const noexcept {
        return i < scout_keys_.size() ? scout_keys_[i].load(std::memory_order_relaxed) : 0;
    }
    //! The live read count of a capture's run (TxCapture::reads_ptr), or null.
    std::atomic<uint32_t>* reads(size_t i) noexcept { return i < reads_.size() ? &reads_[i] : nullptr; }
    uint32_t reads_done(size_t i) const noexcept {
        return i < reads_.size() ? reads_[i].load(std::memory_order_relaxed) : 0;
    }
    //! --log-detail: when a worker published i's first capture, us after the launch; nullopt: never.
    void note_pub(size_t i, uint64_t us) noexcept {
        if (i < pub_us_.size()) pub_us_[i].store(static_cast<uint32_t>(std::min<uint64_t>(us, UINT32_MAX - 1)) + 1, std::memory_order_relaxed);
    }
    std::optional<uint32_t> pub_us(size_t i) const noexcept {
        const uint32_t v = i < pub_us_.size() ? pub_us_[i].load(std::memory_order_relaxed) : 0;
        return v == 0 ? std::nullopt : std::optional<uint32_t>{v - 1};
    }
    //! --log-detail race meter: when a worker's run of transaction i began, us after the launch; -1: no run.
    void note_run_start(size_t i, uint64_t us) noexcept {
        if (i < run_start_us_.size()) run_start_us_[i].store(static_cast<uint32_t>(std::min<uint64_t>(us, UINT32_MAX - 1)) + 1, std::memory_order_relaxed);
    }
    int64_t run_start_us(size_t i) const noexcept {
        const uint32_t v = i < run_start_us_.size() ? run_start_us_[i].load(std::memory_order_relaxed) : 0;
        return v == 0 ? -1 : static_cast<int64_t>(v - 1);
    }
    //! --log-detail race meter: the pass waited for transaction i's capture, whatever the wait ended with.
    void note_wait(size_t i) noexcept {
        if (i < waited_.size()) waited_[i] = 1;
    }
    bool waited(size_t i) const noexcept { return i < waited_.size() && waited_[i] != 0; }
    //! A worker is on transaction i's capture now (its mark is kRunning).
    bool capture_running(size_t i) const noexcept {
        return i < ready_.size() && ready_[i].load(std::memory_order_acquire) == kRunning;
    }

    //! Before the workers start: transaction i will be speculated.
    void queue(size_t i) noexcept { ready_[i].store(kQueued, std::memory_order_relaxed); }
    //! A worker that will not run i after all (it failed or stopped). One it had begun (start) is cleared too, so that
    //! the mark it leaves behind cannot be waited for.
    void unqueue(size_t i) noexcept {
        uint8_t q = kQueued;
        if (!ready_[i].compare_exchange_strong(q, kNone, std::memory_order_release)) {
            q = kRunning;
            ready_[i].compare_exchange_strong(q, kNone, std::memory_order_release);
        }
    }

    //! Worker side: the capture to fill for transaction i, then publish(i).
    TxCapture& slot(size_t i) noexcept { return caps_[i]; }
    //! Worker side, with the race: transaction i is in flight, so the serial pass may wait for its capture
    //! (capture_for_serial) where one that no worker has begun it executes itself. Only the worker that runs i calls
    //! it (a chain is one worker's: its transactions never split); false would mean it was given back under it, which no
    //! worker does while it runs. Without the race nothing is marked: the pass finds the captures published.
    bool start(size_t i) noexcept {
        if (!race) return false;
        uint8_t q = kQueued;
        return ready_[i].compare_exchange_strong(q, kRunning, std::memory_order_acq_rel);
    }
    //! False: the serial pass ran i first (serial_won) and the capture is dropped.
    bool publish(size_t i) noexcept {
        uint8_t s = ready_[i].load(std::memory_order_relaxed);
        do {
            if (s == kCancelled) return false;
        } while (!ready_[i].compare_exchange_weak(s, kPublished, std::memory_order_release, std::memory_order_relaxed));
        return true;
    }

    // ---- --spec-race-serial: the pass runs a transaction a worker is making instead of waiting for it ----------------
    //! The mark a raced run watches: the pass's run aborts when it reads kPublished, the worker's when kCancelled.
    const std::atomic<uint8_t>* mark(size_t i) const noexcept { return &ready_[i]; }
    static constexpr uint8_t kMarkPublished = 2, kMarkCancelled = 4;
    //! Serial side: the pass's own run of i finished first. True: the worker's run is cancelled (it publishes nothing);
    //! false: it had published (or given up) after the pass's run ended (a tie: the pass's run is used).
    bool serial_won(size_t i, uint64_t us) noexcept {
        srace.ser_us += us;
        uint8_t r = kRunning;
        const bool cancelled = ready_[i].compare_exchange_strong(r, kCancelled, std::memory_order_acq_rel);
        ++(cancelled ? srace.ser : srace.tie);
        return cancelled;
    }
    //! Serial side: the worker published first; the pass's run was aborted after `us`.
    TxCapture* worker_won(size_t i, uint64_t us, uint64_t gas_limit) noexcept {
        ++srace.wkr;
        srace.wkr_us += us;
        TxCapture* c = ready(i);
        if (c != nullptr) note_race_tx(i, *c, gas_limit, 0, meas ? reads_done(i) : 0);
        return c;
    }
    //! On for the block (the arm): a capture being made is raced, not waited for (capture_for_serial's `race`).
    bool serial_race{false};
    struct SerialRace {
        uint32_t n{0};        //!< races begun by the pass
        uint32_t ser{0};      //!< won by the pass's run, the worker cancelled
        uint32_t tie{0};      //!< the pass's run ended first, the worker published (or gave up) before the cancel
        uint32_t wkr{0};      //!< won by the worker's publish
        uint64_t ser_us{0};   //!< pass run time in races it won
        uint64_t wkr_us{0};   //!< pass run time in races it lost (aborted)
        std::atomic<uint32_t> dropped{0};  //!< worker side: runs that saw the cancel
    };
    SerialRace srace;  //!< n, ser, wkr, *_us: serial pass only

    //! Serial side: the capture for transaction i if a worker has published it.
    TxCapture* ready(size_t i) noexcept {
        return i < caps_.size() && ready_[i].load(std::memory_order_acquire) == kPublished ? &caps_[i] : nullptr;
    }
    //! One load, three answers: transaction i's capture is there (kPublished), is still to come (kPending: a worker
    //! was given it and will publish it or give it up), or will never come (kNone: no worker was given it -- a chain
    //! left out -- or the one that was gave it up). The states only move one way, and only kPending can still
    //! become kPublished (--respec-late-sweep: the late sweep waits for kPending and gives kNone up at once).
    enum class CaptureState : uint8_t { kPublished, kPending, kNone };
    CaptureState capture_state(size_t i) const noexcept {
        if (i >= caps_.size()) return CaptureState::kNone;
        switch (ready_[i].load(std::memory_order_acquire)) {
            case kPublished: return CaptureState::kPublished;
            case kQueued:
            case kRunning: return CaptureState::kPending;
            default: return CaptureState::kNone;
        }
    }
    //! Serial side, with the race: the capture for transaction i, waited for while a worker is still making it.
    //! Published: the capture.
    //!
    //! With no cap (race_reexec_max_gas 0, today): a capture a worker has in hand (kRunning) is waited for -- at
    //! most `limit`, and at most `race_budget_us` in all for the block, so that a worker that is behind cannot
    //! stall it; what is left of a run that has begun is never more than the execution it saves. One that no
    //! worker has begun (kQueued) is not: the pass would only wait for a thread to begin what it can do itself, so
    //! it executes the transaction, and the worker goes on to the transactions after it -- a capture published
    //! after the pass has passed i is never read.
    //!
    //! With a cap: a capture being made is waited for with no limit but the safety cap (race_run_cap_us, whose
    //! firings are counted -- a worker's every exit clears the mark, so only a bug outlasts it), and none of the
    //! wait is charged to the block's budget: the execution it waits for is one the pass would otherwise repeat.
    //! A queued one is waited for only when it is heavy (`gas_limit >= race_reexec_max_gas`) -- a light one is
    //! still cheaper done at once (mean reexec 284 us) -- and then within today's bounds, for a worker to take it;
    //! taken, it is waited for as one being made. What the worker publishes behind the pass is never read, so a
    //! wait can only save work.
    //! nullptr: none, now or ever.
    //! `race_it` (--spec-race-serial): where a capture being made would be waited for with no limit, *race_it is set and
    //! nullptr returned: the pass runs the transaction itself beside the worker.
    TxCapture* capture_for_serial(size_t i, std::chrono::microseconds limit, uint64_t gas_limit,
                                  bool* race_it = nullptr) noexcept {
        if (i >= caps_.size()) return nullptr;
        uint8_t s = ready_[i].load(std::memory_order_acquire);
        if (s == kPublished) return &caps_[i];
        const auto raced = [&] {
            ++srace.n;
            *race_it = true;
            return nullptr;
        };
        if (race_reexec_max_gas != 0 && s == kRunning) {
            if (race_it != nullptr) return raced();
            uint32_t arrival = 0;
            if (meas) {
                note_wait(i);
                arrival = reads_done(i);
            }
            const auto t0 = std::chrono::steady_clock::now();
            s = wait_running_counted(i);
            if (s == kPublished) {
                note_race_tx(i, caps_[i], gas_limit,
                             meas ? static_cast<uint32_t>(std::min<int64_t>(
                                        std::chrono::duration_cast<std::chrono::microseconds>(
                                            std::chrono::steady_clock::now() - t0).count(),
                                        INT64_MAX))
                                  : 0,
                             arrival);
                return &caps_[i];
            }
            ++race_fallbacks;
            return nullptr;
        }
        if (race_reexec_max_gas != 0 && s == kQueued && gas_limit >= race_reexec_max_gas) {
            const auto t0 = std::chrono::steady_clock::now();
            const auto left = std::chrono::microseconds{race_budget_us > race_waited_us ? race_budget_us - race_waited_us : 0};
            const auto bound = std::min(limit, left);
            if (bound.count() == 0) return nullptr;  // no budget left: done at once, as a light one
            uint32_t arrival = 0;
            if (meas) {
                note_wait(i);
                arrival = reads_done(i);
            }
            ++race_queued_waits;
            unsigned spins = 0;
            while ((s = ready_[i].load(std::memory_order_acquire)) == kQueued) {
                if (++spins < 64) continue;
                spins = 0;
                std::this_thread::yield();
                if (std::chrono::steady_clock::now() - t0 > bound) break;
            }
            race_waited_us += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - t0).count());
            if (s == kRunning && race_it != nullptr) return raced();
            if (s == kRunning) s = wait_running_counted(i);  // a worker took it under the wait: it is being made now
            if (s == kPublished) {
                note_race_tx(i, caps_[i], gas_limit,
                             meas ? static_cast<uint32_t>(std::min<int64_t>(
                                        std::chrono::duration_cast<std::chrono::microseconds>(
                                            std::chrono::steady_clock::now() - t0).count(),
                                        INT64_MAX))
                                  : 0,
                             arrival);
                return &caps_[i];
            }
            ++race_fallbacks;
            return nullptr;
        }
        if (s != kRunning) return nullptr;
        const auto t0 = std::chrono::steady_clock::now();
        uint32_t arrival = 0;
        const auto left = std::chrono::microseconds{race_budget_us > race_waited_us ? race_budget_us - race_waited_us : 0};
        const auto bound = std::min(limit, left);
        if (bound.count() > 0) {
            if (meas) {
                note_wait(i);
                arrival = reads_done(i);
            }
            unsigned spins = 0;
            while ((s = ready_[i].load(std::memory_order_acquire)) == kRunning) {
                if (++spins < 64) continue;
                spins = 0;
                std::this_thread::yield();
                if (std::chrono::steady_clock::now() - t0 > bound) break;
            }
            race_waited_us += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - t0).count());
        }
        if (s == kPublished) {
            note_race_tx(i, caps_[i], gas_limit,
                         meas ? static_cast<uint32_t>(std::min<int64_t>(
                                    std::chrono::duration_cast<std::chrono::microseconds>(
                                        std::chrono::steady_clock::now() - t0).count(),
                                    INT64_MAX))
                              : 0,
                         arrival);
        }
        return s == kPublished ? &caps_[i] : nullptr;
    }

  private:
    //! Waits for transaction i's mark to leave kRunning, until the safety cap `cap`. The mark is cleared on every
    //! way a worker leaves (unqueue), so without the cap the wait is finite; the cap is for a bug, and the state
    //! it returns says which way it ended. Spins and yields for the first millisecond -- a publish wakes it at
    //! once -- then sleeps a tenth of a millisecond between loads: the wait can now be as long as the transaction
    //! itself, and a hot loop that long burns the core it sits on for nothing.
    uint8_t wait_running(size_t i, std::chrono::steady_clock::time_point t0, std::chrono::microseconds cap) noexcept {
        uint8_t s = kRunning;
        unsigned spins = 0;
        while ((s = ready_[i].load(std::memory_order_acquire)) == kRunning) {
            if (++spins < 64) continue;
            spins = 0;
            std::this_thread::yield();
            const auto now = std::chrono::steady_clock::now();
            if (now - t0 > cap) break;  // still kRunning: the cap ends it
            if (now - t0 > std::chrono::milliseconds(1)) std::this_thread::sleep_for(std::chrono::microseconds(100));
        }
        return s;
    }
    //! wait_running, counted: the waits, their time (not in the race budget -- the time is the worker's
    //! execution, which the pass would otherwise repeat) and how often the cap ended one.
    uint8_t wait_running_counted(size_t i) noexcept {
        ++race_run_waits;
        const auto t0 = std::chrono::steady_clock::now();
        const uint8_t s = wait_running(i, t0, std::chrono::microseconds(race_run_cap_us));
        race_run_waited_us += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
            std::chrono::steady_clock::now() - t0).count());
        if (s == kRunning) ++race_run_caps;
        return s;
    }

  public:
    // ---- round two ------------------------------------------------------------------------------------------------
    //
    // A transaction whose first capture is predicted to fail its check (respec.hpp) can be run again, on other threads,
    // against the state its predecessors are expected to leave, before the serial pass gets to it. That second capture is
    // checked by the serial pass first, exactly as a first capture is (ExecutionProcessor::capture_holds): nothing about
    // what is applied depends on how the second one was made. One second capture per transaction at most.
    //
    // A transaction's second capture is in one of these states, in the low bits of a byte of its own (`r2_`):
    //   None -> Queued -> Running -> Published         the thread that ran it published it (release)
    //                  -> Skipped                      nobody will: it could not be run, or it was cancelled
    //   Queued -> Stolen -> Fed                        the serial pass got to it first and executes it itself (await2): the
    //                                                  transactions that read from it wait for what the pass did (fed()), which
    //                                                  the version map takes in place of what the first capture said it would do
    //   Queued -> Skipped                              as above, where nothing waits for the result (no feed)
    // and the flag bit says that the prediction marked the transaction, whether it was queued or not. A thread that runs a
    // transaction claims it first (Queued -> Running, one thread only, and never after the serial pass has taken it), so
    // the capture slot has one writer, and the serial pass reads it only once it is Published.
    enum Round2 : uint8_t {
        kR2None = 0,
        kR2Queued = 1,
        kR2Running = 2,
        kR2Published = 3,
        kR2Skipped = 4,
        kR2Stolen = 5,
        kR2Fed = 6,
        kR2State = 0x0f,
        kR2Predicted = 0x80,
    };

    //! Allocates the second captures. Before any thread uses them; once.
    void enable_round_two() {
        caps2_ = std::vector<TxCapture>(caps_.size());
        r2_ = std::vector<std::atomic<uint8_t>>(caps_.size());
    }
    bool round_two() const noexcept { return !r2_.empty(); }
    //! The prediction marks transaction i as one whose first capture will fail; `queue`: a thread will run it again.
    void predict(size_t i, bool queue) noexcept {
        r2_[i].store(static_cast<uint8_t>(kR2Predicted | (queue ? kR2Queued : kR2None)), std::memory_order_release);
    }
    bool predicted(size_t i) const noexcept {
        return i < r2_.size() && (r2_[i].load(std::memory_order_acquire) & kR2Predicted) != 0;
    }
    uint8_t state2(size_t i) const noexcept {
        return i < r2_.size() ? static_cast<uint8_t>(r2_[i].load(std::memory_order_acquire) & kR2State) : uint8_t{kR2None};
    }
    //! --never-meter (step 0 of the predicted-no-job walker): why the plan left a predicted conflict
    //! without a job, recorded by the sweep that decided it. 0: queued, or not predicted.
    enum NeverWhy : uint8_t {
        kWhyNone = 0,
        kWhyGas = 1,         //!< modelled conflict, the job's gas over kMaxJobGas
        kWhyUnmodelled = 2,  //!< its writes cannot be modelled
        kWhyDep = 3,         //!< a writer it waits for has no job, or too many
        kWhyLatePast = 4,    //!< the late sweep found it after the serial pass had passed it
    };
    //! Its room, once, before any thread of the run starts. The late sweep writes it beside the serial
    //! pass's read: atomics.
    void enable_never_meter() {
        never_why_ = decltype(never_why_)(caps_.size());
        never_ns_ = decltype(never_ns_)(caps_.size());
        for (auto& w : never_why_) w.store(kWhyNone, std::memory_order_relaxed);
        for (auto& t : never_ns_) t.store(0, std::memory_order_relaxed);
    }
    //! Planner side: predicted conflict i got no job, for `why`, decided now (steady ns).
    void never_note(size_t i, uint8_t why) noexcept {
        if (!never_meter || i >= never_why_.size()) return;
        never_ns_[i].store(std::chrono::steady_clock::now().time_since_epoch().count(), std::memory_order_relaxed);
        never_why_[i].store(why, std::memory_order_release);  // after the stamp: a reader of why sees the stamp
    }
    uint8_t never_why(size_t i) const noexcept {
        return i < never_why_.size() ? never_why_[i].load(std::memory_order_acquire) : uint8_t{kWhyNone};
    }
    int64_t never_ns(size_t i) const noexcept {
        return i < never_ns_.size() ? never_ns_[i].load(std::memory_order_relaxed) : int64_t{0};
    }
    //! Thread side: takes transaction i to run it. False if the serial pass took it (or it was never queued).
    bool claim2(size_t i) noexcept {
        uint8_t q = kR2Predicted | kR2Queued;
        return r2_[i].compare_exchange_strong(q, static_cast<uint8_t>(kR2Predicted | kR2Running), std::memory_order_acq_rel);
    }
    //! Thread side, after claim2: the slot to fill, then publish2(i), or drop2(i) if nothing was made.
    TxCapture& slot2(size_t i) noexcept { return caps2_[i]; }
    const TxCapture& slot2(size_t i) const noexcept { return caps2_[i]; }
    void publish2(size_t i) noexcept {
        r2_[i].store(static_cast<uint8_t>(kR2Predicted | kR2Published), std::memory_order_release);
    }
    void drop2(size_t i) noexcept {
        r2_[i].store(static_cast<uint8_t>(kR2Predicted | kR2Skipped), std::memory_order_release);
    }
    //! Whoever stops a run: a transaction nobody has started will not be.
    bool skip2(size_t i) noexcept {
        uint8_t q = kR2Predicted | kR2Queued;
        return r2_[i].compare_exchange_strong(q, static_cast<uint8_t>(kR2Predicted | kR2Skipped), std::memory_order_acq_rel);
    }
    //! The serial pass is at transaction i: the threads leave alone what is behind it.
    //! (release: the late sweep reads it to leave a transaction the pass has passed to the map as it stands).
    void serial_reached(size_t i) noexcept { serial_at_.store(i, std::memory_order_release); }
    size_t serial_cursor() const noexcept { return serial_at_.load(std::memory_order_acquire); }
    //! Serial side: transaction i's second capture, if there is one. A run that is under way is waited for -- at most `limit`,
    //! and at most `round_two_budget` in all for the block, so that a run that is behind (or that never comes) cannot stall
    //! the block. One that no thread has started is not: the serial pass would only wait for a thread to begin what it can
    //! do itself, so it takes the transaction off the queue (Stolen if it will say what it did, else Skipped) -- unless
    //! `claim_grace_us` gives the threads a moment to claim it first, a claim turning the pass's execution of the
    //! transaction into a wait for the run and the check of what it made (the wait spends the same budget). nullptr:
    //! none, now or ever (the serial pass goes on with the first capture, or executes the transaction).
    TxCapture* await2(size_t i, std::chrono::microseconds limit) noexcept {
        if (i >= r2_.size()) return nullptr;
        uint8_t s = static_cast<uint8_t>(r2_[i].load(std::memory_order_acquire) & kR2State);
        if (s == kR2Published) return &caps2_[i];
        if (s == kR2Queued) {
            if (claim_grace_us != 0) {
                const auto t0 = std::chrono::steady_clock::now();
                const auto left =
                    std::chrono::microseconds{round_two_budget > round_two_waited_us ? round_two_budget - round_two_waited_us : 0};
                const auto bound = std::min(std::chrono::microseconds{claim_grace_us}, left);
                if (bound.count() > 0) {
                    ++stats.r2_grace_n;
                    unsigned spins = 0;
                    while ((s = static_cast<uint8_t>(r2_[i].load(std::memory_order_acquire) & kR2State)) == kR2Queued) {
                        if (++spins < 64) continue;
                        spins = 0;
                        std::this_thread::yield();
                        if (std::chrono::steady_clock::now() - t0 > bound) break;
                    }
                    const auto waited = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                        std::chrono::steady_clock::now() - t0).count());
                    round_two_waited_us += waited;  // the budget the waits of both rounds spend
                    r2_grace_waited_us += waited;
                    if (s == kR2Published) {  // claimed and made within the grace
                        ++stats.r2_grace_claimed;
                        return &caps2_[i];
                    }
                    if (s == kR2Running) ++stats.r2_grace_claimed;  // claimed: the wait for the run follows
                }
            }
            if (s == kR2Queued) {
                uint8_t q = kR2Predicted | kR2Queued;
                const uint8_t to = static_cast<uint8_t>(kR2Predicted | (on_executed ? kR2Stolen : kR2Skipped));
                if (r2_[i].compare_exchange_strong(q, to, std::memory_order_acq_rel)) ++stats.r2_stolen;
                return nullptr;
            }
            // claimed within the grace (kR2Running), or a thread left it (kR2Skipped): what follows tells them apart
        }
        if (s != kR2Running) return nullptr;
        const auto t0 = std::chrono::steady_clock::now();
        const auto left = std::chrono::microseconds{round_two_budget > round_two_waited_us ? round_two_budget - round_two_waited_us : 0};
        const auto bound = std::min(limit, left);
        if (bound.count() > 0) {
            unsigned spins = 0;
            while (static_cast<uint8_t>(r2_[i].load(std::memory_order_acquire) & kR2State) == kR2Running) {
                if (++spins < 64) continue;
                spins = 0;
                std::this_thread::yield();
                if (std::chrono::steady_clock::now() - t0 > bound) break;
            }
            round_two_waited_us += static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - t0).count());
        }
        s = static_cast<uint8_t>(r2_[i].load(std::memory_order_acquire) & kR2State);
        if (s == kR2Published) return &caps2_[i];
        ++stats.r2_late;  // still being made: the serial pass goes on without it
        return nullptr;
    }
    //! Serial side: does the serial pass owe the transactions that read from i a report of what it does when it executes
    //! it? (A run of i that was stolen, is under way, or was made and did not hold.)
    bool wants_fed(size_t i) const noexcept {
        if (!on_executed || i >= r2_.size()) return false;
        const uint8_t s = static_cast<uint8_t>(r2_[i].load(std::memory_order_acquire) & kR2State);
        return s == kR2Stolen || s == kR2Running || s == kR2Published;
    }
    //! Serial side: transaction i is done. If it was executed (`real` is what it did) the version map takes that for what the
    //! first capture predicted; either way, whatever waits for a transaction that was taken from the queue, or whose run is
    //! under way, may go on. (A second capture that was made stays where it is: the state says it is there.) With the third
    //! round every execution is said (the twice-updated map takes what the pass did, whoever was waiting), but `r2_fed`
    //! counts only the ones someone waited for -- the ones `wants_fed` names -- so that the figure keeps its meaning.
    void fed(size_t i, TxCapture* real) noexcept {
        if (i >= r2_.size()) return;
        if (real != nullptr && on_executed) {
            const bool owed = wants_fed(i);  // before the state moves below: Fed is not one of its answers
            try {
                on_executed(i, *real);
            } catch (...) {
            }
            if (owed) ++stats.r2_fed;
        }
        uint8_t cur = r2_[i].load(std::memory_order_acquire);
        while ((cur & kR2State) == kR2Stolen || (cur & kR2State) == kR2Running) {
            if (r2_[i].compare_exchange_weak(cur, static_cast<uint8_t>(kR2Predicted | kR2Fed), std::memory_order_acq_rel)) return;
        }
    }
    // ---- round three ----------------------------------------------------------------------------------------------
    //
    // The third round (RespecRun with round3, --respec-rounds 3): the transactions whose SECOND capture the serial pass
    // will find stale are run again, on the same threads once the second round has drained them, against the state the
    // second captures leave -- the twice-updated overlay (respec.hpp) -- and the serial pass tries that third capture
    // where the second one failed, before it falls back to the first capture and to executing the transaction. Nothing
    // about what is applied depends on how the third capture was made: it is checked like any other. One third capture
    // per transaction at most, and only for one that has a second (a third is the second's failure run again).
    //
    // A candidate -- a transaction whose second capture was published -- is in one of these states, in the low bits of
    // a byte of its own (`r3_`):
    //   None -> Queued -> Running -> Published          the thread that ran it published it (release)
    //                  -> Skipped                       nobody will: it could not be run, or it was cancelled
    //   Queued -> Skipped                               the serial pass took it (await3) or the prediction would not
    //                                                   admit it (unmodelled, too much gas)
    //   Queued -> Clean                                 the twice-updated map says the second capture will hold: no
    //                                                   third capture is needed -- until something the map takes for
    //                                                   the state moves under it (supersede3), which queues it again
    // The serial pass reads a candidate's state only through await3, and the threads change it only through the
    // operations below, so a slot has one writer and the serial pass reads it only once it is Published.
    enum Round3 : uint8_t {
        kR3None = 0,
        kR3Queued = 1,
        kR3Running = 2,
        kR3Published = 3,
        kR3Skipped = 4,
        kR3Clean = 5,
        kR3State = 0x0f,
    };

    //! Allocates the third captures. Before any thread uses them; once, by the plan of a run that will make them.
    void enable_round_three() {
        caps3_ = std::vector<TxCapture>(caps_.size());
        r3_ = std::vector<std::atomic<uint8_t>>(caps_.size());
    }
    //! --respec-plan-begin-early: the set-up a plan made while the spec barrier waited is taken back
    //! when the plan turns out not to run (a worker never stopped claiming). Before the serial pass
    //! starts and before any run's thread: nobody reads what this clears.
    void disable_rounds() {
        r2_.clear();
        caps2_.clear();
        r3_.clear();
        caps3_.clear();
        on_executed = nullptr;
        on_applied3 = nullptr;
    }
    bool round_three() const noexcept { return !r3_.empty(); }
    //! Round-two side, after publish2(i): transaction i's second capture is there, so a third one may be made for it.
    void offer3(size_t i) noexcept {
        if (i < r3_.size()) r3_[i].store(kR3Queued, std::memory_order_release);
    }
    uint8_t state3(size_t i) const noexcept {
        return i < r3_.size() ? static_cast<uint8_t>(r3_[i].load(std::memory_order_acquire) & kR3State) : uint8_t{kR3None};
    }
    //! Thread side, before running it: takes candidate i. False if the serial pass took it or another thread did.
    bool claim3(size_t i) noexcept {
        uint8_t q = kR3Queued;
        return i < r3_.size() && r3_[i].compare_exchange_strong(q, kR3Running, std::memory_order_acq_rel);
    }
    //! Thread side, after claim3: the slot to fill, then publish3(i), or drop3(i) if nothing was made.
    TxCapture& slot3(size_t i) noexcept { return caps3_[i]; }
    const TxCapture& slot3(size_t i) const noexcept { return caps3_[i]; }
    void publish3(size_t i) noexcept {
        if (i < r3_.size()) r3_[i].store(kR3Published, std::memory_order_release);
    }
    void drop3(size_t i) noexcept {
        if (i < r3_.size()) r3_[i].store(kR3Skipped, std::memory_order_release);
    }
    //! Whoever stops a candidate: nobody will run it (the prediction would not admit it, or the block is over).
    bool skip3(size_t i) noexcept {
        uint8_t q = kR3Queued;
        return i < r3_.size() && r3_[i].compare_exchange_strong(q, kR3Skipped, std::memory_order_acq_rel);
    }
    //! Thread side: the prediction says the second capture will hold, so no third one is made -- until supersede3
    //! wakes the candidate again (wake3). False if another thread was quicker with its own verdict.
    bool clean3(size_t i) noexcept {
        uint8_t q = kR3Queued;
        return i < r3_.size() && r3_[i].compare_exchange_strong(q, kR3Clean, std::memory_order_acq_rel);
    }
    bool wake3(size_t i) noexcept {
        uint8_t c = kR3Clean;
        return i < r3_.size() && r3_[i].compare_exchange_strong(c, kR3Queued, std::memory_order_acq_rel);
    }
    //! Serial side: transaction i's third capture, if there is one. Called where its second capture failed its check.
    //! A candidate that nobody has begun is not waited for: the serial pass takes it off the queue and executes the
    //! transaction, as it would have without the third round. One a thread is making is waited for -- at most `limit`,
    //! and at most `round_two_budget` in all for the block, the budget the second captures' waits share, so that all
    //! the re-speculation's waits together can never stretch the payload beyond it. nullptr: none, now or ever.
    TxCapture* await3(size_t i, std::chrono::microseconds limit) noexcept {
        if (i >= r3_.size()) return nullptr;
        uint8_t s = static_cast<uint8_t>(r3_[i].load(std::memory_order_acquire) & kR3State);
        if (s == kR3Published) return &caps3_[i];
        if (s == kR3Queued) {
            uint8_t q = kR3Queued;
            if (r3_[i].compare_exchange_strong(q, kR3Skipped, std::memory_order_acq_rel)) ++stats.r3_stolen;
            return nullptr;
        }
        if (s != kR3Running) return nullptr;  // Clean, Skipped, or never offered
        const auto t0 = std::chrono::steady_clock::now();
        const auto left = std::chrono::microseconds{round_two_budget > round_two_waited_us ? round_two_budget - round_two_waited_us : 0};
        const auto bound = std::min(limit, left);
        if (bound.count() > 0) {
            unsigned spins = 0;
            while (static_cast<uint8_t>(r3_[i].load(std::memory_order_acquire) & kR3State) == kR3Running) {
                if (++spins < 64) continue;
                spins = 0;
                std::this_thread::yield();
                if (std::chrono::steady_clock::now() - t0 > bound) break;
            }
            const auto waited = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - t0).count());
            round_two_waited_us += waited;    // the budget the waits of both rounds spend
            round_three_waited_us += waited;  // ...and the third round's own figure
        }
        s = static_cast<uint8_t>(r3_[i].load(std::memory_order_acquire) & kR3State);
        if (s == kR3Published) return &caps3_[i];
        ++stats.r3_late;  // still being made: the serial pass goes on without it
        return nullptr;
    }
    // ---- --pass-ahead: while the pass races tx i, one walker runs i+1.. in order on the version map -----------------
    //! Allocates the ahead captures. Before the walker starts; once per block.
    void enable_ahead() {
        capsA_ = std::vector<TxCapture>(caps_.size());
        rA_ = std::vector<std::atomic<uint8_t>>(caps_.size());
        vA_ = std::vector<std::atomic<uint8_t>>(caps_.size());
    }
    //! --log-detail: what the walker did with a tx (the re-exec rows' `pa`).
    //! kPaNever*: --walker-never made it (held or not checked yet / the pass's check failed / the pass took it first).
    enum : uint8_t {
        kPaKept = 1, kPaGas = 2, kPaRan = 3, kPaFailed = 4, kPaRefused = 5, kPaLate = 6, kPaNever = 7, kPaNeverFailed = 8,
        kPaNeverLate = 9
    };
    void note_ahead(size_t i, uint8_t v) noexcept {
        if (i < vA_.size()) vA_[i].store(v, std::memory_order_relaxed);
    }
    uint8_t ahead_verdict(size_t i) const noexcept {
        return i < vA_.size() ? vA_[i].load(std::memory_order_relaxed) : uint8_t{0};
    }
    bool ahead_on() const noexcept { return !rA_.empty(); }
    bool pa_armed{false}, wn_armed{false};  //!< the block's --pass-ahead / --walker-never (each set with enable_ahead)
    //! Walker side: takes transaction i. False: the pass is at or past it.
    bool claim_ahead(size_t i) noexcept {
        uint8_t s = kANone;
        return i < rA_.size() && rA_[i].compare_exchange_strong(s, kARunning, std::memory_order_acq_rel);
    }
    //! Walker side: the pass has taken i (not just an earlier walker that published it).
    bool ahead_passed(size_t i) const noexcept {
        return i < rA_.size() && rA_[i].load(std::memory_order_acquire) == kAPassed;
    }
    TxCapture& slot_ahead(size_t i) noexcept { return capsA_[i]; }
    const TxCapture& slot_ahead_c(size_t i) const noexcept { return capsA_[i]; }
    //! --walker-never: takes back its published i to run it again. False: the pass took it.
    bool reclaim_ahead(size_t i) noexcept {
        uint8_t s = kAPublished;
        return rA_[i].compare_exchange_strong(s, kARunning, std::memory_order_acq_rel);
    }
    //! Walker side, after claim_ahead: `made` publishes slot_ahead(i), else gives i back. False: the pass got there first.
    bool publish_ahead(size_t i, bool made) noexcept {
        uint8_t s = kARunning;
        return rA_[i].compare_exchange_strong(s, made ? kAPublished : kANone, std::memory_order_acq_rel);
    }
    //! Serial side, every lap: the pass is at i (the walker leaves it); i's ahead capture if one was published.
    TxCapture* take_ahead(size_t i) noexcept {
        if (i >= rA_.size()) return nullptr;
        return rA_[i].exchange(kAPassed, std::memory_order_acq_rel) == kAPublished ? &capsA_[i] : nullptr;
    }
    //! --walker-never: what its run of i watches (aborts at kAheadPassed: the pass took i, or pass_all_ahead).
    const std::atomic<uint8_t>* ahead_mark(size_t i) const noexcept { return &rA_[i]; }
    static constexpr uint8_t kAheadPassed = 3;
    //! Stop: every slot passed, so no walker claims again and a watched run aborts.
    void pass_all_ahead() noexcept {
        for (auto& r : rA_) r.store(kAPassed, std::memory_order_release);
    }
    //! --walker-never's own: predicted to fail, and no job (the plan's or the late sweep's decision).
    bool never_queued(size_t i) const noexcept {
        return i < r2_.size() && r2_[i].load(std::memory_order_acquire) == kR2Predicted;
    }
    //! A round-two job not yet published (queued or running): what reads from it is stale meanwhile.
    bool r2_pending(size_t i) const noexcept {
        const uint8_t s = state2(i);
        return s == kR2Queued || s == kR2Running;
    }
    //! The best capture of i another thread may read: third, second, first (published ones only).
    const TxCapture* best_capture(size_t i) const noexcept {
        if (state3(i) == kR3Published) return &caps3_[i];
        if (state2(i) == kR2Published) return &caps2_[i];
        return i < caps_.size() && ready_[i].load(std::memory_order_acquire) == kPublished ? &caps_[i] : nullptr;
    }
    //! Serial side, before racing tx i: starts the walker at i + 1 (set by the pipeline when the block's arm is on).
    std::function<void(size_t)> on_race;
    //! Serial side: true while the pass executes a transaction itself (a race or no capture); --warm-stream's ring reads it.
    bool own_run{false};
    //! --nocap-ahead. Serial side: the pass runs tx i itself with no capture -- about to (true), has (false).
    std::function<void(size_t, bool)> on_nocap;
    //! --nocap-ahead (on_nocap set): the transaction the pass is at; a walk of an earlier one is moot.
    void pass_at(size_t i) noexcept { pass_at_.store(i, std::memory_order_relaxed); }
    size_t pass_cursor() const noexcept { return pass_at_.load(std::memory_order_relaxed); }
    struct NocapScope {
        NocapScope(ReuseTable* t, size_t i) noexcept : t_{t != nullptr && t->on_nocap ? t : nullptr}, i_{i} {
            if (t_ != nullptr) t_->on_nocap(i_, true);
        }
        ~NocapScope() {
            if (t_ != nullptr) t_->on_nocap(i_, false);
        }
        NocapScope(const NocapScope&) = delete;
        NocapScope& operator=(const NocapScope&) = delete;

      private:
        ReuseTable* t_;
        size_t i_;
    };
    struct PassAhead {
        std::atomic<uint32_t> walks{0};  //!< walkers started
        std::atomic<uint32_t> ran{0};    //!< ahead captures made
        std::atomic<uint32_t> kept{0};   //!< best capture held on the map: not run
        std::atomic<uint32_t> gas{0};    //!< over the job gas: not run
        std::atomic<uint32_t> late{0};   //!< runs the pass overtook
        std::atomic<uint32_t> behind{0}; //!< times the pass overtook the walker (it skips ahead)
        std::atomic<uint64_t> busy_us{0};
        uint32_t held{0}, failed{0};     //!< serial side: the pass's check of an ahead capture
    };
    PassAhead ahead;
    //! --walker-never (respec.hpp walk_never): the never-queued txs run in order from the plan on, no gas cap.
    struct WalkerNever {
        std::atomic<uint32_t> ran{0};   //!< captures made and published
        std::atomic<uint32_t> late{0};  //!< runs the pass took first (aborted or finished after it)
        std::atomic<uint32_t> redo{0};  //!< published captures taken back and run again (the map moved)
        std::atomic<uint64_t> gas{0};   //!< gas the published captures used
        std::atomic<uint64_t> busy_us{0};
        uint32_t held{0}, failed{0};    //!< serial side: the pass's check of a walker-never capture
    };
    WalkerNever never_walk;

    //! Set by the re-speculation of a third round: the serial pass applied the third capture of transaction i, so the
    //! twice-updated map takes it for what the transaction leaves (its second capture's versions, which the map held,
    //! say what a run that failed its check would have left).
    std::function<void(size_t, const TxCapture&)> on_applied3;
    //! Set by the re-speculation when the transactions that read from a predicted conflict wait for its second capture: the
    //! serial pass reports, through fed(), what it does when it executes one of them itself. Non-const: --fed-defer
    //! moves the capture into the twice-updated map's queue.
    std::function<void(size_t, TxCapture&)> on_executed;
    //! The longest the serial pass waits for one second capture, and for all of them in a block (microseconds). The
    //! third round's waits (await3) spend the same budget and are held to the same per-transaction limit.
    uint64_t round_two_limit{1000};
    uint64_t round_two_budget{6000};
    uint64_t round_two_waited_us{0};   //!< serial side: total time spent in await2 and await3 (the budget they share)
    uint64_t round_three_waited_us{0}; //!< serial side: of that, the time spent in await3
    //! --respec-claim-grace-us: when the serial pass finds a queued second capture -- the race reached the transaction
    //! before a thread claimed the job -- it gives the threads this long (microseconds; 0: never) to claim it before it
    //! takes the job off the queue and executes the transaction itself. The wait spends the round-two budget, and a
    //! claim within it saves the pass its execution; a grace that expires costs its time and changes nothing. (Running
    //! the job on the pass's own thread instead was weighed and rejected: it executes the transaction against the
    //! predicted state, which the capture's check can still fail -- a second execution -- and it tells the map what the
    //! prediction said, where what the pass does itself is the truth.)
    uint64_t claim_grace_us{0};
    uint64_t r2_grace_waited_us{0};    //!< serial side: of round_two_waited_us, the time spent in the grace waits
    //! The race (--spec-race): the serial pass starts at the barrier's cap and runs beside the workers still going,
    //! taking each transaction's capture while it is published (capture_for_serial) and executing what no worker has
    //! begun. The longest it waits for one capture that a worker is making, and for all of them in a block
    //! (microseconds), like the second captures' bounds above.
    uint64_t race_limit_us{2000};
    uint64_t race_budget_us{6000};
    uint64_t race_waited_us{0};  //!< serial side: total time spent in capture_for_serial
    //! The gas limit from which the serial pass waits for a queued transaction instead of executing it at once
    //! (--spec-race-reexec-max-gas); 0: it never does, and a capture being made is waited for within
    //! race_limit_us and the block's budget, as before this existed. With it, a capture a worker is making is
    //! waited for without a limit of its own (the safety cap below is all that bounds it) and none of it is
    //! charged to the budget: the pass's re-execution of a transaction a worker is running is what made the race
    //! cost more than it saved -- it redid work the worker was doing and read cold what the worker was reading.
    uint64_t race_reexec_max_gas{0};
    //! The safety cap on a wait for a capture being made (microseconds): a worker's every exit clears the mark it
    //! left (unqueue), so the wait is finite without it -- the cap is for a bug, not a bound on the execution, and
    //! how often it fires is counted (race_run_caps).
    uint64_t race_run_cap_us{200'000};
    uint64_t race_run_waits{0};      //!< serial side: waits on a capture a worker was making (a mark in kRunning)
    uint64_t race_run_waited_us{0};  //!< ...and the time they took (beside race_waited_us, never in it)
    uint64_t race_queued_waits{0};   //!< ...waiting for a worker to take a queued one too heavy to execute at once
    uint64_t race_fallbacks{0};      //!< waits that ended with no capture: the pass executed the transaction
    uint64_t race_run_caps{0};       //!< waits the safety cap ended: a mark that outlived its worker (a bug)
    //! --log-detail (redesign-r2-io.md §1.7.2): what each waited-for capture's own run cost,
    //! summed (and the wall and the database wait maxed) over the block's race waits. The
    //! pass writes it, transaction by transaction, out of the capture's Meas; plain members:
    //! one thread (the serial pass) writes and reads them. Zero with the flag off.
    struct RaceTx {
        uint32_t n{0};        //!< waits that ended with a capture (and so with figures to read)
        uint32_t stamped{0};  //!< of them, the ones the transaction pool had stamped
        uint64_t wall_us{0}, wall_max_us{0};
        uint64_t cpu_us{0};
        uint64_t majflt{0};  //!< sum of the runs' own faults
        uint64_t db_n{0};    //!< sum of the runs' reads that reached mdbx
        uint64_t db_us{0}, db_us_max{0};
        uint64_t absent_acc{0}, absent_slot{0};  //!< of those, the ones that found no row
        uint64_t last_t0_ns{0};  //!< the last awaited run's start (steady ns; 0 none) -- the awaited tx's start offset
        uint64_t last_gas{0};       //!< the last awaited tx's gas limit (0 none)
        uint64_t last_gas_used{0};  //!< ... and what its capture's run used
    };
    RaceTx race_tx;
    //! --log-detail: on when the block's pipeline runs with the flag; the only gate on
    //! note_race_tx's work.
    bool meas{false};
    //! --never-meter: the plan's per-transaction no-job decision (enable_never_meter, never_note). Needs meas.
    bool never_meter{false};
    //! --log-detail: the barrier release (steady ns); 0 unset. Origin of RxTx::arr_us.
    int64_t arr_t0_ns{0};
    //! --rebase-acct: the block's arm; the DirectState the pass runs on carries the same one.
    bool rebase_acct{false};
    //! The pool-stamped marks of this block's transactions (index by transaction), or null:
    //! whether the pool had recovered the sender the pass waits for. Set by the pipeline.
    const std::vector<uint8_t>* pool_stamped{nullptr};

    //! Serial side, at a race wait that got its capture: read what the worker's run of it
    //! cost (TxCapture::Meas) into race_tx, mark the transaction awaited, and add its race row. `gas_limit`
    //! is the awaited transaction's own, `waited_us` the wait's time and `arrival_reads` the worker's reads
    //! when the pass arrived there. Nothing with --log-detail off.
    void note_race_tx(size_t i, const TxCapture& cap, uint64_t gas_limit, uint32_t waited_us,
                      uint32_t arrival_reads) noexcept {
        if (!meas) return;
        ++race_tx.n;
        if (i < awaited_.size()) awaited_[i] = 1;
        const bool stamped = pool_stamped != nullptr && i < pool_stamped->size() && (*pool_stamped)[i] != 0;
        if (stamped) ++race_tx.stamped;
        const auto& m = cap.meas;
        race_tx.wall_us += m.wall_ns / 1000;
        race_tx.wall_max_us = std::max(race_tx.wall_max_us, m.wall_ns / 1000);
        race_tx.cpu_us += m.cpu_ns / 1000;
        race_tx.majflt += m.majflt;
        race_tx.db_n += m.db_n;
        race_tx.db_us += m.db_us;
        race_tx.db_us_max = std::max(race_tx.db_us_max, static_cast<uint64_t>(m.db_us));
        race_tx.absent_acc += m.absent_acc;
        race_tx.absent_slot += m.absent_slot;
        race_tx.last_t0_ns = m.t0_ns;
        race_tx.last_gas = gas_limit;
        race_tx.last_gas_used = cap.gas_used;
        try {
            stats.race_rows.push_back(Stats::RaceRow{static_cast<uint32_t>(i), 1, cap.gas_used, m.db_n, m.db_us,
                                                     run_start_us(i), arrival_reads, static_cast<uint8_t>(stamped ? 1 : 0), 1,
                                                     waited_us});
        } catch (...) {
        }
    }

    //! Serial side, --spec-race-serial: one row for a raced transaction. to 0: the pass's run was used (sel 0 the
    //! worker was cancelled, 1 a tie); to 1: the worker's capture won (sel 2). gas: what the used run spent.
    void note_raced(size_t i, uint8_t to, uint8_t sel, uint64_t gas, uint32_t us) noexcept {
        if (!meas) return;
        try {
            stats.raced_rows.push_back(Stats::RaceRow{static_cast<uint32_t>(i), 2, gas, 0, 0, run_start_us(i),
                                                     reads_done(i), 0, 0, us, to, sel});
        } catch (...) {
        }
    }

    //! Serial side: the pass waited for transaction i's capture and got it (a late publish,
    //! worker_won's included). The re-exec class L.
    bool awaited(size_t i) const noexcept { return i < awaited_.size() && awaited_[i] != 0; }

    //! With the race (--spec-race): the barrier releases at its cap and the serial side finds its captures
    //! with capture_for_serial, which waits for one a worker is making and takes none nobody has begun. The worker
    //! side marks what it has begun (start).
    bool race{false};
    //! A field is compared only where the transaction observed it: with EIP-7702
    //! authorizations the balances are no longer all exact (their nonces are -- whether
    //! an authorization applies turns on the authority's nonce), and the sender's
    //! balance is the validation threshold (AccountCheck, capture_check.hpp).
    bool per_field{false};

    Stats stats;  //!< written by the serial pass only
    //! Z6M_RACE_COVER (rig test hook): the serial backend's mdbx answers by access index. Serial thread only.
    ColdKeyLog cover;
    //! Meter the serial pass into `ser`. Off, execute_block reads no clock and no counter for it.
    bool serial_meter{true};
    SerialStats ser;  //!< written by the serial pass only, when `serial_meter` is on

  private:
    static constexpr uint8_t kNone = 0, kQueued = 1, kPublished = 2, kRunning = 3, kCancelled = 4;
    static_assert(kMarkPublished == kPublished && kMarkCancelled == kCancelled);
    std::vector<TxCapture> caps_;
    std::vector<std::atomic<uint8_t>> ready_;
    std::vector<uint8_t> awaited_;  //!< serial side only: the pass waited for i's capture and got it
    std::vector<uint8_t> waited_;   //!< serial side only: the pass waited for i's capture, whatever it ended with
    std::vector<ChainPlace> chain_place_;   //!< --log-detail: written before the workers start
    std::vector<std::atomic<uint32_t>> scout_keys_;  //!< ... the scout's keys, worker-written
    std::vector<std::atomic<uint32_t>> reads_;       //!< ... a run's live read count, worker-written
    std::vector<std::atomic<uint32_t>> pub_us_;      //!< ... publish time + 1 (0: none), worker-written
    std::vector<std::atomic<uint32_t>> run_start_us_;  //!< ... run start time + 1 (0: none), worker-written
    std::vector<TxCapture> caps2_;           //!< round two; empty unless enable_round_two() was called
    std::vector<std::atomic<uint8_t>> r2_;   //!< ... their states
    std::vector<TxCapture> caps3_;           //!< round three; empty unless enable_round_three() was called
    std::vector<std::atomic<uint8_t>> r3_;   //!< ... their states
    static constexpr uint8_t kANone = 0, kARunning = 1, kAPublished = 2, kAPassed = kAheadPassed;
    std::vector<TxCapture> capsA_;           //!< --pass-ahead; empty unless enable_ahead() was called
    std::vector<std::atomic<uint8_t>> rA_;   //!< ... their states
    std::vector<std::atomic<uint8_t>> vA_;   //!< ... the walker's verdicts (kPa*)
    std::vector<std::atomic<uint8_t>> never_why_;  //!< --never-meter: NeverWhy by transaction
    std::vector<std::atomic<int64_t>> never_ns_;   //!< ... the decision's steady ns
    std::atomic<size_t> serial_at_{0};
    std::atomic<size_t> pass_at_{0};
    Mode mode_;
};

}  // namespace silkworm
