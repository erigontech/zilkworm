// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Re-speculation ("round two"): running again, before the serial pass gets to them, the transactions whose first capture
// the serial pass will find stale.
//
// The speculative pass runs every transaction against the parent state, so a transaction that reads what an earlier
// transaction of another sender wrote (a token balance everyone pays into, the pool a swap goes through, the fee
// recipient) has a capture that cannot hold, and the serial pass executes it again: ~45 of a mainnet block's ~260
// transactions, 343 us each, 64 % of the serial pass's time, of which 21 us go to the database (docs/host-exec/speed-loop.md,
// row 39). That work is EVM execution, and nothing in it needs the serial pass to be the one that does it: what the earlier
// transactions leave behind can be known, with a few exceptions, from their captures.
//
//   1. VersionMap: one sweep over the first captures in transaction order does what applying them would do (the diffs
//      rebased as ExecutionProcessor::rebased_diff rebases them, applied as DirectState::apply_state_diff applies them)
//      and keeps, for every account and slot a transaction wrote, the list of what each writer left. lookup(key, i) is the
//      value after the last writer before i, and "no version" -- the parent's -- if there is none.
//   2. Prediction: the account and slot reads of transaction i's capture are compared with what the map says the state is
//      before i, by the very check the serial pass makes (AccountCheck). A transaction that disagrees is a predicted
//      conflict.
//   3. Round two: a predicted conflict is run again, on a thread of a small set, by a worker whose backend answers the first
//      touch of every account, slot and code from the map as of that transaction (RespecOverlay) and from the database
//      otherwise. Its capture goes into the transaction's second slot of the ReuseTable.
//   4. The serial pass tries a second capture before the first one, with the same check (capture_holds). If it holds it is
//      applied; if not, the first capture is tried, and then the transaction is executed, as before. It waits for a run
//      that a thread has begun (never for long: ReuseTable::await2) and not for one that no thread has: that it takes off the
//      queue and executes, since a thread starting it now would do no better. Where a transaction that others wait for is
//      executed by the serial pass, the pass says what it did (ReuseTable::fed), and they go on from that.
//
// The third round (--respec-rounds 3) is the same again, one layer up. A second capture fails its check where the state the
// serial pass has is not the state the version map predicted for it -- because a first capture it was built from turned out
// not to hold, or because the pass executed the transaction itself and said so. What the second captures leave is known the
// way what the first ones leave was known: from the captures themselves.
//
//   5. The twice-updated map (map3): built by the very sweep that builds the first map -- the same bases from the first
//      reads, the same marking of the predicted conflicts -- and then, as each second capture is published, its versions
//      take their transaction's first capture's place in it (VersionMap::supersede); and where the serial pass executes a
//      transaction itself, what it did takes the place of both (supersede with real, which no capture replaces). So the
//      map before transaction i is the state that applying the second captures -- and, where the pass has said what it
//      did, their outcomes -- leaves on the state the first captures predicted. The version chain is
//          parent --(first captures, predicted conflicts contributing what their capture says)--> map   [round two]
//          map   --(each published second capture supersedes its transaction's first-capture versions)----> map3  [round three]
//          map3  --(what the serial pass executes, reported through fed(), supersedes with real)----------> what a
//                  third-round worker's overlay answers as of at(index)
//      and a third-round worker reads it through the very same RespecOverlay, whose discipline of never showing an account
//      whose code it cannot give (the review's F6) is one piece of code for both rounds: an account whose code hash the
//      twice-updated map holds and whose bytes neither the map nor the parent has is shown absent, so its capture fails
//      its check and nothing runs "no code" under that hash.
//   6. Prediction, again: each candidate -- a transaction whose second capture was published -- is asked, by the check
//      the serial pass makes (AccountCheck), whether its second capture holds on the twice-updated map. One that does is
//      left alone (Clean); one that does not is run again on a third-round worker, which records its capture into the
//      transaction's third slot. A candidate the map has moved under since it was cleaned -- what a later second capture,
//      or the pass itself, wrote is something its second capture read otherwise -- is queued again and asked once more.
//   7. The serial pass, where the second capture failed its check, tries the third one (ReuseTable::await3): a candidate
//      nobody has begun is not waited for, and one a thread is making at most `round_two_limit`, within the block's
//      budget -- the budget the second captures' waits share, so that all the re-speculation's waits together stay
//      inside it. If it holds it is applied; if not, the first capture is tried, and then the transaction is executed,
//      as before, and counted as it always was (SerialStats::kReexec, ReuseTable::Stats::conflict).
//
// Soundness. A capture holds only if every answer it recorded is what the serial pass's state gives now; the result of a
// transaction is a function of its answers (tx_capture.hpp). That is independent of how the capture was made, so nothing in
// the map has to be right for the block to be right: a wrong prediction costs a run that is thrown away. There are two things
// that the EVM takes from its surroundings and that no capture records: the ancestors BLOCKHASH answers from (a worker is given
// the window the serial pass's state has), and the bytes of a code, which are taken to be those of the code hash that the
// capture records (RespecOverlay never gives an account whose code it cannot give). What the map must be is *useful*, and the
// ways it can be wrong are listed here, each ending in a failed check and nothing worse:
//   - a transaction without a first capture contributes nothing; a transaction whose capture will fail contributes what the
//     capture says, which is what applying it would do, not what executing it will do;
//   - the block-start system calls (EIP-4788, EIP-2935) run before the first transaction and are not in the map;
//   - an account the map cannot give the parent's value of (no first read) is "unmodelled": a transaction that reads it is
//     not run again;
//   - a key whose last writer is a predicted conflict is "uncertain": its value is that writer's first capture's, which
//     the serial pass will not apply. A transaction that reads an uncertain key would run on a value that is stale in the
//     same way as its own first capture, so it waits for those writers' second captures, which replace their first
//     captures' versions in the map (VersionMap::supersede) before it starts, so that it runs on what executing them
//     leaves. A chain of transfers to one hot balance, or of swaps through one pool, is then run again link by link, on
//     the threads, while the serial pass goes through the transactions in between.
//
// Nothing here is part of the zkVM guest.

#pragma once

#ifdef HOST_EXEC

#include <algorithm>
#include <atomic>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>
#include <evmone/test/state/account.hpp>
#include <evmone/test/state/state_diff.hpp>
#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/execution/capture_check.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/execution/task_meter.hpp>  // ClassMeter, TaskMeter (--log-detail §1.7.1)
#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/state_zz/host_backend.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/core/types/transaction.hpp>

namespace silkworm {

namespace respec_detail {

inline uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ull;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebull;
    x ^= x >> 31;
    return x;
}

//! The keys of the map are chosen by the block's transactions, so the hash of a key is made with a seed that is drawn once
//! per process: a block cannot be built to put thousands of keys in one bucket.
inline uint64_t seed() noexcept {
    static const uint64_t s = [] {
        uint64_t v = static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
        try {
            std::random_device rd;
            v ^= (static_cast<uint64_t>(rd()) << 32) ^ rd();
        } catch (...) {
        }
        return mix64(v) | 1;
    }();
    return s;
}

inline uint64_t load64(const uint8_t* p) noexcept {
    uint64_t v;
    std::memcpy(&v, p, sizeof v);
    return v;
}

struct Hash {
    size_t operator()(const evmc::address& a) const noexcept {
        uint32_t tail;
        std::memcpy(&tail, a.bytes + 16, sizeof tail);
        uint64_t h = seed();
        h = mix64(h ^ load64(a.bytes));
        h = mix64(h ^ load64(a.bytes + 8));
        h = mix64(h ^ tail);
        return static_cast<size_t>(h);
    }
    size_t operator()(const evmc::bytes32& b) const noexcept {
        uint64_t h = seed();
        for (size_t i = 0; i < 32; i += 8) h = mix64(h ^ load64(b.bytes + i));
        return static_cast<size_t>(h);
    }
};

struct SlotKey {
    evmc::address addr;
    evmc::bytes32 key;
    friend bool operator==(const SlotKey&, const SlotKey&) = default;
};

struct SlotHash {
    size_t operator()(const SlotKey& k) const noexcept {
        return static_cast<size_t>(mix64(Hash{}(k.addr) + 0x9e3779b97f4a7c15ull * (Hash{}(k.key) | 1)));
    }
};

//! --sweep-meter: a clock read when the meter is on; the default mark (meter_since gives 0) reads none.
inline std::chrono::steady_clock::time_point meter_mark(bool on) noexcept {
    return on ? std::chrono::steady_clock::now() : std::chrono::steady_clock::time_point{};
}

//! --sweep-meter: ns from a meter_mark to now; 0 for an off mark, without a clock read.
inline uint64_t meter_since(std::chrono::steady_clock::time_point mark) noexcept {
    if (mark == std::chrono::steady_clock::time_point{}) return 0;
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now() - mark).count());
}

//! --sweep-meter: ns between two marks taken with meter_mark(true).
inline uint64_t meter_between(std::chrono::steady_clock::time_point from,
                                std::chrono::steady_clock::time_point to) noexcept {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(to - from).count());
}

}  // namespace respec_detail

//! What the state is expected to hold, transaction by transaction: the versions of every account and slot that the first
//! captures of a block write (see the head of this file).
class VersionMap {
  public:
    static constexpr uint32_t kNone = UINT32_MAX;

    //! --sweep-in-wait: one capture's writes as `add_versions` will put them in, made ahead of the sweep's visit of the
    //! transaction (defined below the map's own types).
    struct Prepared;

    //! An account as the map follows it.
    struct AcctState {
        bool exists{false};
        uint64_t nonce{0};
        intx::uint256 balance{0};
        evmc::bytes32 code_hash{evmone::state::Account::EMPTY_CODE_HASH};
    };

    //! What one transaction does to one account: DirectState::apply_state_diff of its rebased diff entry
    //! (ExecutionProcessor::rebased_diff), or its deletion.
    struct AcctVersion {
        enum Kind : uint8_t { kModify, kDelete };
        uint32_t tx{0};
        Kind kind{kModify};
        bool rebase{false};     //!< the capture saw the account exist: its nonce and balance move by (d_nonce, d_balance)
        bool code_set{false};   //!< the diff carries code (empty: cleared)
        bool delegated{false};  //!< ...and it is an EIP-7702 designation
        bool wipes{false};      //!< ...and applying it wipes the account's storage (DirectState::apply_code_diff)
        uint64_t nonce{0};      //!< the diff's own values: what an account that is not there yet becomes
        intx::uint256 balance{0};
        uint64_t d_nonce{0};    //!< what the transaction added to the nonce and the balance it saw (modular, like rebased_diff)
        intx::uint256 d_balance{0};
        evmc::bytes32 code_hash{evmone::state::Account::EMPTY_CODE_HASH};
    };

    struct SlotVersion {
        uint32_t tx;
        evmc::bytes32 value;
    };

    //! What the prediction says of one transaction.
    struct Prediction {
        bool conflict{false};    //!< a read of the capture disagrees with what the map says the state is
        bool unmodelled{false};  //!< a read of an account whose parent value the map could not take from a capture
        bool uncertain{false};   //!< a read of a key that a predicted conflict wrote last (and whose value is therefore not known)
        std::vector<uint32_t> deps;  //!< those writers, ascending and without repeats
    };

    //! Starts over, for a block of `txs` transactions. `dynamic`: the map will be changed while it is read
    //! (supersede), so every reader takes its lock; off, nothing is written after the sweep and no reader takes one.
    void reset(size_t txs, bool dynamic = false) {
        accts_.clear();
        slots_.clear();
        codes_.clear();
        in_c_.assign(txs, 0);
        dynamic_ = dynamic;
        refs_.assign(dynamic ? txs : 0, {});
        source_.assign(dynamic ? txs : 0, Source::kFirst);
        accts_.reserve(txs * 3 + 16);
        slots_.reserve(txs * 8 + 16);
    }

    //! Predicts whether the capture of transaction `tx` holds on the state the earlier ones leave. Transactions must be
//! predicted and then added in order, one after the other. `per_field`: the check the serial pass will make
    //! (AccountCheck) under --reuse-per-field, which predicts the same way.
    Prediction predict(uint32_t tx, const TxCapture& cap, const Transaction& txn, bool per_field = false) const {
        return predict_body(tx, cap, txn, per_field);
    }

    //! --sweep-meter: the split of one predict_add's time (ns): the read checks, and the map's insert.
    struct Spans {
        uint64_t pred_ns{0}, add_ns{0};
    };

    //! The sweep's step for one transaction, under the lock, as one thing: what `predict` says, and then what `add` would
    //! put in the map for it with that prediction's conflict flag -- unless the serial pass has already said what the
    //! transaction did (fed, Source::kReal), which stays: the late sweep can reach a transaction the pass has executed,
    //! and what it did is better than what its first capture said it would. For a map that is filled while it is read
    //! (--respec-late-sweep's sweep, whose maps the rounds' threads read): the rounds' threads read
    //! it through the same lock, so their answers are ones the sweep had finished making room for or not at all -- never
    //! half a transaction's. `spans` (--sweep-meter): its time added up there, three clock reads.
    Prediction predict_add(uint32_t tx, const TxCapture& cap, const Transaction& txn, bool per_field = false,
                             Spans* spans = nullptr, Prepared* prep = nullptr) {
        const std::lock_guard lk{mu_};
        gen_.fetch_add(1, std::memory_order_relaxed);
        const auto t_pred = respec_detail::meter_mark(spans != nullptr);
        Prediction p = predict_body(tx, cap, txn, per_field);
        const auto t_add = respec_detail::meter_mark(spans != nullptr);
        if (tx >= source_.size() || !said(tx)) {  // a map that is not dynamic tracks no sources
            if (p.conflict) in_c_[tx] = 1;
            if (prep != nullptr) {
                apply_prepared(tx, *prep, p.conflict);
            } else {
                add_versions(tx, cap, p.conflict, nullptr);
            }
        }
        if (spans != nullptr) {
            const auto t_end = std::chrono::steady_clock::now();
            spans->pred_ns += respec_detail::meter_between(t_pred, t_add);
            spans->add_ns += respec_detail::meter_between(t_add, t_end);
        }
        return p;
    }

    //! `add`, under the lock (same reason as predict_add). No caller holds a map's lock already: the maps' locks are
    //! leaf locks, and nothing here may be taken under another map's.
    void add_lk(uint32_t tx, const TxCapture& cap, bool in_c) {
        const std::lock_guard lk{mu_};
        gen_.fetch_add(1, std::memory_order_relaxed);
        if (tx < source_.size() && said(tx)) return;  // the serial pass (or the walker) has said what it did: that stays
        if (in_c) in_c_[tx] = 1;
        add_versions(tx, cap, in_c, nullptr);
    }

  private:
    //! The body of predict, without a lock (the sweep's own use, and predict_add under one).
    Prediction predict_body(uint32_t tx, const TxCapture& cap, const Transaction& txn, bool per_field = false) const {
        (void)tx;
        Prediction p;
        const AccountCheck check{cap, txn, per_field};
        auto note = [&p](uint32_t writer) {
            if (writer == kNone) return;
            p.uncertain = true;
            if (p.deps.empty() || p.deps.back() != writer) p.deps.push_back(writer);
        };
        for (const auto& r : cap.accounts) {
            const AcctHist* h = find(r.addr);
            if (h == nullptr || h->v.empty()) continue;  // nobody has written it yet: the parent's, which the capture saw
            if (!h->base_known) {
                p.unmodelled = true;
                continue;
            }
            std::optional<evmone::state::StateView::Account> now;
            if (h->cur.exists) {
                now = evmone::state::StateView::Account{
                    .nonce = h->cur.nonce,
                    .balance = h->cur.balance,
                    .code_hash = h->cur.code_hash,
                    // DirectState's answer is the record's storage root (a create-collision question,
                    // EIP-7610), and the check compares it only for a codeless account at nonce 0: not
                    // something the map can say.
                    .has_storage = r.value ? r.value->has_storage : false};
            }
            if (check.mismatch(r, now) != nullptr) p.conflict = true;
            // The fields it compared exactly (or by a threshold) must not be moved by a writer that is itself stale.
            note(h->c_struct);
            if (check.balance_exact(r.addr) || check.has_threshold(r.addr)) note(h->c_balance);
            if (check.nonce_exact(r.addr)) note(h->c_nonce);
        }
        for (const auto& s : cap.slots) {
            evmc::bytes32 now;
            uint32_t writer = kNone;
            if (!slot_now(s.addr, s.key, now, writer)) continue;  // not written, not wiped: the parent's
            if (now != s.value) p.conflict = true;
            if (writer != kNone && in_c_[writer] != 0) note(writer);
        }
        std::sort(p.deps.begin(), p.deps.end());
        p.deps.erase(std::unique(p.deps.begin(), p.deps.end()), p.deps.end());
        return p;
    }

  public:
    //! Adds what transaction `tx` does if its capture is applied (rebased, as the serial pass applies one that holds).
    //! `in_c`: it was predicted to conflict, so what it writes is not to be relied on. In order, one transaction after the
    //! other, and before any thread reads the map. `prep` (--sweep-in-wait): what `prepare` made of the capture.
    void add(uint32_t tx, const TxCapture& cap, bool in_c, Prepared* prep = nullptr) {
        if (in_c) in_c_[tx] = 1;
        if (prep != nullptr) {
            apply_prepared(tx, *prep, in_c);
        } else {
            add_versions(tx, cap, in_c, nullptr);
        }
    }

    //! The prediction of the third round: whether `cap` -- the transaction's SECOND capture -- holds on the state the map
    //! holds before transaction `tx`, by the very check the serial pass makes (AccountCheck). For a map that holds every
    //! transaction's versions already -- the twice-updated one, whose candidates are asked after the sweep, and while
    //! second captures land in it --, where `predict` is for the sweep, which asks before it adds each transaction and so
    //! reads a map that stops at the one before. Taken under the map's lock, and cannot throw: the check can be out of
    //! memory (AccountCheck holds its thresholds in a vector, and a nonce it must re-ask holds the diff's entries in
    //! another), and `work3`, which asks it, is noexcept -- so a prediction that could not be made says `unmodelled`, and
    //! the candidate is left to the serial pass, which checks the second capture against the real state as it always did.
    Prediction predict_sync(uint32_t tx, const TxCapture& cap, const Transaction& txn, bool per_field = false) const {
        const Guard lk{*this};
        try {
            return predict_at(tx, cap, txn, per_field);
        } catch (...) {
            Prediction p;  // empty: no writer named, nothing to wait for
            p.unmodelled = true;
            return p;
        }
    }

    //! Replaces what transaction `tx` was to write (by its first capture, or by an earlier call) with what `cap` says it
    //! writes: its second capture, which ran on the state the map predicted for it and, if the serial pass applies it, leaves
    //! that; or, if `real`, what the serial pass itself did when it executed it, which is the state. A second capture's
    //! versions do not replace a real one's (a run that was overtaken and finishes later). Only on a map made `dynamic`;
    //! safe against concurrent readers.
    //! `unless_real`: not over what the serial pass said (a walker's capture, kept as real). False: nothing changed.
    bool supersede(uint32_t tx, const TxCapture& cap, bool real = false, bool unless_real = false) {
        std::lock_guard lk{mu_};
        if (!dynamic_ || tx >= refs_.size()) return false;
        if ((!real || unless_real) && source_[tx] == Source::kReal) return false;
        gen_.fetch_add(1, std::memory_order_relaxed);
        std::vector<AcctHist*> dirty;
        // What was written before is gone...
        for (const KeyRef& r : refs_[tx]) {
            if (r.is_slot) {
                const auto it = slots_.find(respec_detail::SlotKey{r.addr, r.key});
                if (it != slots_.end()) erase_tx(it->second.v, tx);
            } else if (const auto it = accts_.find(r.addr); it != accts_.end()) {
                if (erase_tx(it->second.v, tx)) dirty.push_back(&it->second);
            }
        }
        refs_[tx].clear();
        source_[tx] = real ? Source::kReal : Source::kSecond;
        // ...and what `cap` writes is there, in its place in each list; an account's state is then followed again from its
        // parent value.
        add_versions(tx, cap, false, &dirty);
        std::sort(dirty.begin(), dirty.end());
        dirty.erase(std::unique(dirty.begin(), dirty.end()), dirty.end());
        for (AcctHist* h : dirty) refold(*h);
        return true;
    }

    //! --walker-never: `cap` replaces tx's versions as kAhead, never over what the pass said (kReal). False: unchanged.
    bool supersede_ahead(uint32_t tx, const TxCapture& cap) {
        std::lock_guard lk{mu_};
        if (!dynamic_ || tx >= refs_.size() || source_[tx] == Source::kReal) return false;
        gen_.fetch_add(1, std::memory_order_relaxed);
        std::vector<AcctHist*> dirty;
        for (const KeyRef& r : refs_[tx]) {
            if (r.is_slot) {
                const auto it = slots_.find(respec_detail::SlotKey{r.addr, r.key});
                if (it != slots_.end()) erase_tx(it->second.v, tx);
            } else if (const auto it = accts_.find(r.addr); it != accts_.end()) {
                if (erase_tx(it->second.v, tx)) dirty.push_back(&it->second);
            }
        }
        refs_[tx].clear();
        source_[tx] = Source::kAhead;
        add_versions(tx, cap, false, &dirty);
        std::sort(dirty.begin(), dirty.end());
        dirty.erase(std::unique(dirty.begin(), dirty.end()), dirty.end());
        for (AcctHist* h : dirty) refold(*h);
        return true;
    }

    //! The late sweep's step for one transaction (--respec-late-sweep): the first capture that the plan's sweep had
    //! found unpublished, now that it is there. The prediction is asked of the state BEFORE the transaction --
    //! predict_at, under the lock: the map already holds versions of transactions after it, which the plan's sweep put
    //! there, and `cur` is theirs. What the transaction writes goes in where its place is, and the accounts it touched
    //! are refolded -- supersede's machinery, without the taking-away (nothing of its own was in the lists yet). What
    //! landed in the meantime -- a second capture, or what the serial pass said it did (kSecond, kReal) -- stands: a
    //! first capture never replaces either, and the empty Prediction comes back. The Prediction names no writers
    //! (predict_at reads the version lists, not the followed state that the c_ fields belong to), so a job queued on it
    //! runs on the map as it stands, and its check judges what it made, as any wrong prediction's is.
    Prediction predict_insert(uint32_t tx, const TxCapture& cap, const Transaction& txn, bool per_field = false) {
        const std::lock_guard lk{mu_};
        if (!dynamic_ || tx >= source_.size() || source_[tx] != Source::kFirst) return Prediction{};
        gen_.fetch_add(1, std::memory_order_relaxed);
        const Prediction p = predict_at(tx, cap, txn, per_field);
        if (p.conflict) in_c_[tx] = 1;
        std::vector<AcctHist*> dirty;
        add_versions(tx, cap, p.conflict, &dirty);
        std::sort(dirty.begin(), dirty.end());
        dirty.erase(std::unique(dirty.begin(), dirty.end()), dirty.end());
        for (AcctHist* h : dirty) refold(*h);
        return p;
    }

    //! The account as the state is expected to hold it before transaction `i`. False: no transaction before `i` wrote it
    //! (or its parent value is not known), so it is the parent's.
    bool account_before(const evmc::address& a, uint32_t i, AcctState& out) const {
        const Guard lk{*this};
        return account_before_u(a, i, out);
    }

    //! The slot as the state is expected to hold it before transaction `i`: what the last writer before `i` left, or zero
    //! if the account's storage was wiped after that (or there was no writer). False: the parent's.
    bool slot_before(const evmc::address& a, const evmc::bytes32& key, uint32_t i, evmc::bytes32& out) const {
        const Guard lk{*this};
        return slot_before_u(a, key, i, out);
    }

    //! The code created or set by the block's transactions, by its hash. The bytes stay where they are for as long as
    //! the map lives (the table is a node-based one that is only added to).
    const Bytes* code(const evmc::bytes32& hash) const {
        const Guard lk{*this};
        const auto it = codes_.find(hash);
        return it == codes_.end() ? nullptr : &it->second;
    }

    //! Bumped by every change made while the map is read (not the plan's own sweep without the late flag).
    uint64_t generation() const noexcept { return gen_.load(std::memory_order_relaxed); }

    //! Whether any versions of tx are in the map (swept, superseded or fed). Dynamic maps only.
    bool added(uint32_t tx) const {
        const Guard lk{*this};
        return tx < refs_.size() && !refs_[tx].empty();
    }

    size_t accounts() const noexcept { return accts_.size(); }
    size_t slots() const noexcept { return slots_.size(); }
    size_t versions() const noexcept {
        size_t n = 0;
        for (const auto& [a, h] : accts_) n += h.v.size();
        for (const auto& [k, h] : slots_) n += h.v.size();
        return n;
    }
    //! The writers of an account, ascending (for tests).
    std::vector<uint32_t> writers_of(const evmc::address& a) const {
        const Guard lk{*this};
        std::vector<uint32_t> out;
        if (const AcctHist* h = find(a)) {
            for (const auto& v : h->v) out.push_back(v.tx);
        }
        return out;
    }
    //! The versions of an account, (tx, kind), ascending (for tests).
    std::vector<std::pair<uint32_t, uint8_t>> versions_of(const evmc::address& a) const {
        const Guard lk{*this};
        std::vector<std::pair<uint32_t, uint8_t>> out;
        if (const AcctHist* h = find(a)) {
            for (const auto& v : h->v) out.emplace_back(v.tx, static_cast<uint8_t>(v.kind));
        }
        return out;
    }

  private:
    struct AcctHist {
        bool base_known{false};
        AcctState base;  //!< the parent's, as the first transaction that wrote the account saw it first
        AcctState cur;   //!< after the last version
        std::vector<AcctVersion> v;       //!< ascending by tx; a transaction writes an account once
        std::vector<uint32_t> barriers;   //!< transactions after which the account's earlier slots read as zero
        bool delegation_target{false};    //!< some version set an EIP-7702 designation (DirectState::delegated_designations_)
        //! The last predicted conflict that changed (an exact field of) the account, by what it changed.
        uint32_t c_struct{kNone}, c_balance{kNone}, c_nonce{kNone};
    };
    struct SlotHist {
        std::vector<SlotVersion> v;  //!< ascending by tx
    };
    //! A key a transaction wrote, so that supersede can take its versions away again.
    struct KeyRef {
        bool is_slot;
        evmc::address addr;
        evmc::bytes32 key;
    };

  public:
    //! --sweep-in-wait: what `add_versions` would put in the map for one capture -- the diff's index, the first read of
    //! each account it writes, the rebase deltas, the code's hash and its bytes, the accounts' and slots' places -- made
    //! before the sweep reaches the transaction (`prepare`), and put in by its step (`apply_prepared`). The map itself is
    //! unchanged by `prepare`: only empty histories are made for the places, which every reader sees as absent. So the
    //! sweep's predictions and the map it builds are the ones without the flag, whatever order the captures published in.
    struct Prepared {
        struct Acct {
            AcctHist* h;                          //!< the account's place (an empty history, unless an earlier version is in)
            AcctVersion v;                        //!< what the transaction writes; `wipes` is settled at the apply
            const TxCapture::AccountRead* seen;   //!< its first read of the account, or null: the parent is not known
            Bytes code;                           //!< the code it sets, when it sets a non-empty one
        };
        struct Slot {
            SlotHist* h;
            SlotVersion v;
        };
        std::vector<Acct> accts;                 //!< in the capture's order, modified then deleted, as add_versions adds them
        std::vector<Slot> slots;
        std::vector<KeyRef> refs;                //!< what the transaction wrote, for supersede (a dynamic map)
    };

    //! One capture's `Prepared` (--sweep-in-wait). Touches the map only by making empty places: call it before any thread
    //! reads the map (the plan's set-up is made, no worker has the map). The lock pins that discipline against every
    //! Guard-taking reader; the plan's own unlocked predict is the engine thread's, before the sweep.
    Prepared prepare(uint32_t tx, const TxCapture& cap) {
        const std::lock_guard<std::mutex> lk{mu_};
        Prepared p;
        const auto& diff = cap.diff;
        // What the capture saw first of each account it modifies or deletes: the same scan add_versions makes.
        const DiffIndex modified{diff.modified_accounts};
        std::vector<const TxCapture::AccountRead*> first(diff.modified_accounts.size(), nullptr);
        std::vector<const TxCapture::AccountRead*> first_deleted(diff.deleted_accounts.size(), nullptr);
        for (const auto& r : cap.accounts) {
            if (const auto* m = modified.find(r.addr)) {
                const TxCapture::AccountRead*& f = first[modified.position(m)];
                if (f == nullptr) f = &r;
            }
            for (size_t k = 0; k < first_deleted.size(); ++k) {  // deleted accounts are few: a pass each
                if (first_deleted[k] == nullptr && diff.deleted_accounts[k] == r.addr) first_deleted[k] = &r;
            }
        }
        const bool record = dynamic_;
        p.accts.reserve(diff.modified_accounts.size() + diff.deleted_accounts.size());
        p.refs.reserve(cap.accounts.size());
        for (size_t k = 0; k < diff.modified_accounts.size(); ++k) {
            const auto& m = diff.modified_accounts[k];
            Prepared::Acct a{&accts_[m.addr], AcctVersion{}, first[k], Bytes{}};
            a.v.tx = tx;
            a.v.nonce = m.nonce;
            a.v.balance = m.balance;
            if (a.seen != nullptr && a.seen->value) {
                a.v.rebase = true;
                a.v.d_nonce = m.nonce - a.seen->value->nonce;
                a.v.d_balance = m.balance - a.seen->value->balance;
            }
            if (m.code) {
                a.v.code_set = true;
                const ByteView view{(*m.code).data(), (*m.code).size()};
                a.v.code_hash = code_hash(view);
                a.v.delegated = eip7702::is_code_delegated(view);
                if (!view.empty()) a.code = Bytes{view};
            }
            p.accts.push_back(std::move(a));
            if (record) p.refs.push_back(KeyRef{false, m.addr, {}});
            for (const auto& [key, value] : m.modified_storage) {
                p.slots.push_back(Prepared::Slot{&slots_[respec_detail::SlotKey{m.addr, key}], SlotVersion{tx, value}});
                if (record) p.refs.push_back(KeyRef{true, m.addr, key});
            }
        }
        for (size_t k = 0; k < diff.deleted_accounts.size(); ++k) {
            Prepared::Acct a{&accts_[diff.deleted_accounts[k]], AcctVersion{}, first_deleted[k], Bytes{}};
            a.v.tx = tx;
            a.v.kind = AcctVersion::kDelete;
            p.accts.push_back(std::move(a));
            if (record) p.refs.push_back(KeyRef{false, diff.deleted_accounts[k], {}});
        }
        return p;
    }

    //! `p` into the map, for transaction `tx`, as `add_versions(tx, cap, in_c, nullptr)` would: the sweep's step calls it
    //! in the transactions' order, as it always adds them.
    void apply_prepared(uint32_t tx, Prepared& p, bool in_c) {
        if (in_c) in_c_[tx] = 1;
        const bool record = dynamic_;
        for (Prepared::Acct& a : p.accts) {
            if (a.h->v.empty() && !a.h->base_known) set_base(*a.h, a.seen);
            if (a.v.code_set) {
                a.v.wipes = !a.v.delegated && !a.h->delegation_target;
                if (!a.code.empty()) codes_.try_emplace(a.v.code_hash, std::move(a.code));
            }
            push(*a.h, a.v, in_c, nullptr);
        }
        for (Prepared::Slot& s : p.slots) insert_tx(s.h->v, s.v);
        if (record) refs_[tx] = std::move(p.refs);
    }

  private:
    //! Whose versions a transaction's are: its first capture's, its second's, what the serial pass did, or a
    //! --walker-never capture (stays like kReal against first captures; the pass's real and a newer one replace it).
    enum class Source : uint8_t { kFirst, kSecond, kReal, kAhead };
    //! What the pass or the walker said tx did: no first capture goes over it. Under the lock.
    bool said(uint32_t tx) const noexcept { return source_[tx] == Source::kReal || source_[tx] == Source::kAhead; }
    //! The lock of a map that is changed while it is read; none otherwise.
    struct Guard {
        explicit Guard(const VersionMap& m) {
            if (m.dynamic_) lk = std::unique_lock<std::mutex>{m.mu_};
        }
        std::unique_lock<std::mutex> lk;
    };

    const AcctHist* find(const evmc::address& a) const {
        const auto it = accts_.find(a);
        return it == accts_.end() ? nullptr : &it->second;
    }

    //! The body of predict_sync, for a caller that holds the map's lock. The writers before `tx` are the ones its answers
    //! come from; the prediction does not name them (the third round waits for no writer: a capture made on a map that is
    //! still moving fails its check, and the run it cost is thrown away, as any wrong prediction's is).
    Prediction predict_at(uint32_t tx, const TxCapture& cap, const Transaction& txn, bool per_field = false) const {
        Prediction p;
        const AccountCheck check{cap, txn, per_field};
        for (const auto& r : cap.accounts) {
            AcctState s;
            if (!account_before_u(r.addr, tx, s)) {
                // Not written before `tx`: the parent's, which the capture saw -- unless the map does not know the
                // parent's value of the account at all (no capture recorded a read of it that wrote it).
                const AcctHist* h = find(r.addr);
                if (h != nullptr && !h->base_known) p.unmodelled = true;
                continue;
            }
            std::optional<evmone::state::StateView::Account> now;
            if (s.exists) {
                now = evmone::state::StateView::Account{
                    .nonce = s.nonce,
                    .balance = s.balance,
                    .code_hash = s.code_hash,
                    // DirectState's answer is the record's storage root (a create-collision question,
                    // EIP-7610), and the check compares it only for a codeless account at nonce 0: not
                    // something the map can say.
                    .has_storage = r.value ? r.value->has_storage : false};
            }
            if (check.mismatch(r, now) != nullptr) p.conflict = true;
        }
        for (const auto& s : cap.slots) {
            evmc::bytes32 now;
            if (!slot_before_u(s.addr, s.key, tx, now)) continue;  // not written, not wiped before `tx`: the parent's
            if (now != s.value) p.conflict = true;
        }
        return p;
    }

    //! The bodies of account_before and slot_before, for a caller that already holds the map's lock (predict_at).
    bool account_before_u(const evmc::address& a, uint32_t i, AcctState& out) const {
        const AcctHist* h = find(a);
        if (h == nullptr || !h->base_known || h->v.empty() || h->v.front().tx >= i) return false;
        AcctState s = h->base;
        for (const auto& v : h->v) {
            if (v.tx >= i) break;
            apply(s, v);
        }
        out = s;
        return true;
    }

    bool slot_before_u(const evmc::address& a, const evmc::bytes32& key, uint32_t i, evmc::bytes32& out) const {
        const AcctHist* ah = find(a);
        uint32_t barrier = kNone;
        if (ah != nullptr && ah->base_known) {
            for (const uint32_t b : ah->barriers) {
                if (b >= i) break;
                barrier = b;
            }
        }
        const auto it = slots_.find(respec_detail::SlotKey{a, key});
        if (it != slots_.end()) {
            const auto& v = it->second.v;
            const auto last = std::lower_bound(v.begin(), v.end(), i, [](const SlotVersion& e, uint32_t t) { return e.tx < t; });
            if (last != v.begin()) {
                const SlotVersion& e = *(last - 1);
                if (barrier == kNone || e.tx >= barrier) {
                    out = e.value;
                    return true;
                }
            }
        }
        if (barrier != kNone) {
            out = evmc::bytes32{};
            return true;
        }
        return false;
    }

    //! The slot's current value (after every transaction added so far), and the transaction that left it: false if
    //! the parent's.
    bool slot_now(const evmc::address& a, const evmc::bytes32& key, evmc::bytes32& out, uint32_t& writer) const {
        const AcctHist* ah = find(a);
        const uint32_t barrier = ah != nullptr && ah->base_known && !ah->barriers.empty() ? ah->barriers.back() : kNone;
        const auto it = slots_.find(respec_detail::SlotKey{a, key});
        if (it != slots_.end() && !it->second.v.empty()) {
            const SlotVersion& e = it->second.v.back();
            if (barrier == kNone || e.tx >= barrier) {
                out = e.value;
                writer = e.tx;
                return true;
            }
        }
        if (barrier != kNone) {
            out = evmc::bytes32{};
            writer = barrier;
            return true;
        }
        return false;
    }

    static void set_base(AcctHist& h, const TxCapture::AccountRead* seen) {
        if (seen == nullptr) {
            h.base_known = false;
            return;
        }
        h.base_known = true;
        h.base = AcctState{};
        if (seen->value) {
            h.base = AcctState{true, seen->value->nonce, seen->value->balance, seen->value->code_hash};
        }
        h.cur = h.base;
    }

    //! What applying the version does to the account, as DirectState::apply_state_diff does it to the record that
    //! find_or_create_account hands back.
    static void apply(AcctState& s, const AcctVersion& v) noexcept {
        if (v.kind == AcctVersion::kDelete) {
            s = AcctState{};
            return;
        }
        const bool existed = s.exists;
        uint64_t nonce = v.nonce;
        intx::uint256 balance = v.balance;
        if (v.rebase && existed) {  // rebased_diff: now + (left - seen), and the diff's own value if there is no now
            nonce = s.nonce + v.d_nonce;
            balance = s.balance + v.d_balance;
        }
        if (!existed) s.code_hash = evmone::state::Account::EMPTY_CODE_HASH;  // revive_if_deleted: a fresh account
        if (v.code_set) s.code_hash = v.code_hash;
        s.exists = true;
        s.nonce = nonce;
        s.balance = balance;
    }

    //! Takes the version of `tx` out of an account's list; true if it was one that changes more than a balance and a nonce
    //! (so that what is derived from the list -- see refold -- must be made again).
    static bool erase_tx(std::vector<AcctVersion>& v, uint32_t tx) {
        const auto it = std::lower_bound(v.begin(), v.end(), tx, [](const AcctVersion& e, uint32_t t) { return e.tx < t; });
        if (it == v.end() || it->tx != tx) return false;
        const bool structural = is_structural(*it);
        v.erase(it);
        return structural;
    }
    template <class V>
    static void erase_tx(std::vector<V>& v, uint32_t tx) {
        const auto it = std::lower_bound(v.begin(), v.end(), tx, [](const V& e, uint32_t t) { return e.tx < t; });
        if (it != v.end() && it->tx == tx) v.erase(it);
    }
    //! A version that decides something beyond what a fold of the deltas gives: a deletion, code, or an account made from
    //! nothing. (The state of an account is followed from its parent value whenever it is asked for; the list of
    //! storage barriers and the flag of the designation are what a refold keeps.)
    static bool is_structural(const AcctVersion& v) noexcept {
        return v.kind == AcctVersion::kDelete || v.code_set || !v.rebase;
    }
    template <class V>
    static void insert_tx(std::vector<V>& v, const V& e) {
        v.insert(std::upper_bound(v.begin(), v.end(), e.tx, [](uint32_t t, const V& x) { return t < x.tx; }), e);
    }

    //! The account's state, barriers and designation flag again, from its parent value and every version.
    static void refold(AcctHist& h) {
        h.cur = h.base;
        h.barriers.clear();
        h.delegation_target = false;
        if (!h.base_known) return;
        for (AcctVersion& v : h.v) {
            const bool revive = v.kind == AcctVersion::kModify && !h.cur.exists;
            if (v.code_set) v.wipes = !v.delegated && !h.delegation_target;
            apply(h.cur, v);
            if (v.kind == AcctVersion::kDelete || revive || (v.code_set && v.wipes)) h.barriers.push_back(v.tx);
            if (v.code_set && v.delegated) h.delegation_target = true;
        }
    }

    //! The versions one capture makes, put in their place in each list. `dirty` null: the sweep, which adds the
    //! transactions in order, so each version is the last of its account and the account's state follows it; else
    //! the accounts that were touched are left in `dirty`, for refold.
    void add_versions(uint32_t tx, const TxCapture& cap, bool in_c, std::vector<AcctHist*>* dirty) {
        const auto& diff = cap.diff;
        // What the capture saw first of each account it modified, which rebased_diff takes as the value to move from.
        const DiffIndex modified{diff.modified_accounts};
        std::vector<const TxCapture::AccountRead*> first(diff.modified_accounts.size(), nullptr);
        std::vector<const TxCapture::AccountRead*> first_deleted(diff.deleted_accounts.size(), nullptr);
        for (const auto& r : cap.accounts) {
            if (const auto* m = modified.find(r.addr)) {
                const TxCapture::AccountRead*& f = first[modified.position(m)];
                if (f == nullptr) f = &r;
            }
            for (size_t k = 0; k < first_deleted.size(); ++k) {  // deleted accounts are few: a pass each
                if (first_deleted[k] == nullptr && diff.deleted_accounts[k] == r.addr) first_deleted[k] = &r;
            }
        }
        const bool record = dynamic_;
        for (size_t k = 0; k < diff.modified_accounts.size(); ++k) {
            const auto& m = diff.modified_accounts[k];
            const TxCapture::AccountRead* seen = first[k];
            AcctHist& h = accts_[m.addr];
            if (h.v.empty() && !h.base_known) set_base(h, seen);
            AcctVersion v;
            v.tx = tx;
            v.nonce = m.nonce;
            v.balance = m.balance;
            if (seen != nullptr && seen->value) {
                v.rebase = true;
                v.d_nonce = m.nonce - seen->value->nonce;
                v.d_balance = m.balance - seen->value->balance;
            }
            if (m.code) {
                v.code_set = true;
                v.code_hash = intern(*m.code);
                v.delegated = eip7702::is_code_delegated(ByteView{m.code->data(), m.code->size()});
                v.wipes = !v.delegated && !h.delegation_target;
            }
            push(h, v, in_c, dirty);
            if (record) refs_[tx].push_back(KeyRef{false, m.addr, {}});
            for (const auto& [key, value] : m.modified_storage) {
                insert_tx(slots_[respec_detail::SlotKey{m.addr, key}].v, SlotVersion{tx, value});
                if (record) refs_[tx].push_back(KeyRef{true, m.addr, key});
            }
        }
        for (size_t k = 0; k < diff.deleted_accounts.size(); ++k) {
            AcctHist& h = accts_[diff.deleted_accounts[k]];
            if (h.v.empty() && !h.base_known) set_base(h, first_deleted[k]);
            AcctVersion v;
            v.tx = tx;
            v.kind = AcctVersion::kDelete;
            push(h, v, in_c, dirty);
            if (record) refs_[tx].push_back(KeyRef{false, diff.deleted_accounts[k], {}});
        }
    }

    void push(AcctHist& h, const AcctVersion& v, bool in_c, std::vector<AcctHist*>* dirty) {
        insert_tx(h.v, v);
        if (dirty != nullptr) {
            if (is_structural(v)) dirty->push_back(&h);
            return;
        }
        if (!h.v.empty() && h.v.back().tx > v.tx) {
            // Out of order -- the version's place in the list is not its end, so `cur` is a later transaction's
            // state and must not be moved by this one: what is derived from the list is made again from the parent
            // value and the whole of it (the sweep, which adds the transactions in order, never lands here), and
            // the fields a predicted conflict moves keep the later writer.
            refold(h);
            if (in_c) {
                if ((h.c_struct == kNone || v.tx > h.c_struct) &&
                    (v.kind == AcctVersion::kDelete || v.code_set || !v.rebase)) h.c_struct = v.tx;
                if ((h.c_balance == kNone || v.tx > h.c_balance) && (!v.rebase || v.d_balance != 0)) h.c_balance = v.tx;
                if ((h.c_nonce == kNone || v.tx > h.c_nonce) && (!v.rebase || v.d_nonce != 0)) h.c_nonce = v.tx;
            }
            return;
        }
        const bool revive = v.kind == AcctVersion::kModify && h.base_known && !h.cur.exists;
        if (h.base_known) apply(h.cur, v);
        if (v.kind == AcctVersion::kDelete || revive || (v.code_set && v.wipes)) h.barriers.push_back(v.tx);
        if (v.code_set && v.delegated) h.delegation_target = true;
        if (in_c) {
            if (v.kind == AcctVersion::kDelete || revive || v.code_set || !v.rebase) h.c_struct = v.tx;
            if (!v.rebase || v.d_balance != 0) h.c_balance = v.tx;
            if (!v.rebase || v.d_nonce != 0) h.c_nonce = v.tx;
        }
    }

    static evmc::bytes32 code_hash(const ByteView& code) noexcept {
        return code.empty() ? evmone::state::Account::EMPTY_CODE_HASH
                             : std::bit_cast<evmc::bytes32>(silkworm::keccak256(code));
    }

    evmc::bytes32 intern(const evmc::bytes& code) {
        if (code.empty()) return evmone::state::Account::EMPTY_CODE_HASH;
        const ByteView view{code.data(), code.size()};
        const auto hash = code_hash(view);
        codes_.try_emplace(hash, Bytes{view});
        return hash;
    }

    std::unordered_map<evmc::address, AcctHist, respec_detail::Hash> accts_;
    std::unordered_map<respec_detail::SlotKey, SlotHist, respec_detail::SlotHash> slots_;
    std::unordered_map<evmc::bytes32, Bytes, respec_detail::Hash> codes_;
    std::vector<uint8_t> in_c_;  //!< by transaction: predicted to conflict
    bool dynamic_{false};
    mutable std::mutex mu_;
    std::atomic<uint64_t> gen_{0};  //!< changes made while it is read (a reader's cue to ask again)
    std::vector<std::vector<KeyRef>> refs_;  //!< dynamic: by transaction, the keys it wrote
    std::vector<Source> source_;             //!< dynamic: by transaction, whose versions are in the map
};

//! The backend a round-two worker reads from: the version map's answer for the first touch of an account, a slot or a
//! code as of transaction `at()`, and the inner backend's (the parent's) where the map has none. It holds nothing of its
//! own and writes nowhere: what a worker's state caches is the worker's, and is reset for every transaction.
//!
//! One thing about its answers is not the capture's to check. A capture records the hash of the code an account has, and
//! the serial pass compares that hash with the real one; the bytes the EVM ran under it are not recorded, and are taken to be
//! the code of that hash. This overlay is the one place where that is not a given: a code hash that the map holds as the
//! parent's (the first read of a capture) is only as good as the map's idea of the parent, and the inner backend may not have
//! the bytes. A worker that ran "no code" under such a hash would record a capture that holds against the real state, and
//! applying it would be wrong (a run's gas, its writes, its logs), and the EVM would keep the analysis of the empty code under
//! that hash in its code cache -- the worker's own, where the next run of that code finds it, and the process-wide one if
//! --shared-code-cache is on and this was the first run of that code. So an account whose code the overlay cannot give is
//! shown as absent (the capture then fails its check against a real state that has it, or was made on a state that has
//! not), and `unserved()` says it happened, whichever way the code was asked for.
class RespecOverlay final : public zilkworm::HostBackend {
  public:
    RespecOverlay(const zilkworm::HostBackend& inner, const VersionMap& map) noexcept : inner_{inner}, map_{map} {}

    //! The transaction the worker is running: every answer is the state before it.
    void at(uint32_t tx) noexcept {
        index_ = tx;
        unserved_ = false;
    }
    //! Since at(): the overlay was asked for the account or the code of a code hash that it could not give.
    bool unserved() const noexcept { return unserved_; }

    bool get_account(const evmc::address& addr, zilkworm::Account& out) const noexcept override {
        VersionMap::AcctState s;
        if (!map_.account_before(addr, index_, s)) {
            if (!inner_.get_account(addr, out)) return false;
            if (!servable(out.code_hash)) {
                unserved_ = true;
                return false;
            }
            return true;
        }
        if (!s.exists) return false;
        if (!servable(s.code_hash.bytes)) {
            unserved_ = true;
            return false;
        }
        out = zilkworm::Account{};
        std::memcpy(out.addr, addr.bytes, sizeof out.addr);
        out.nonce = s.nonce;
        std::memcpy(out.balance, &s.balance, sizeof out.balance);  // native-endian, as AccountRow::to_pod stores it
        std::memcpy(out.code_hash, s.code_hash.bytes, sizeof out.code_hash);
        std::memcpy(out.storage_root, kEmptyRoot.bytes, sizeof out.storage_root);
        return true;
    }
    bool get_storage(const evmc::address& addr, const evmc::bytes32& key, evmc::bytes32& out) const noexcept override {
        evmc::bytes32 v;
        if (!map_.slot_before(addr, key, index_, v)) return inner_.get_storage(addr, key, out);
        out = v;
        return !evmc::is_zero(v);
    }
    ByteView get_code(const evmc::bytes32& code_hash,
                               std::shared_ptr<const Bytes>* held = nullptr) const noexcept override {
        const ByteView c = code_of(code_hash, held);
        if (c.empty() && code_hash != evmone::state::Account::EMPTY_CODE_HASH) unserved_ = true;
        return c;
    }
    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override { return inner_.get_node(h); }
    std::optional<std::pair<evmc::bytes32, ByteView>> get_node_at(const evmc::bytes32& owner,
                                                                  std::span<const uint8_t> path) const noexcept override {
        return inner_.get_node_at(owner, path);
    }

  private:
    //! The bytes of a code hash: what the map holds of the code the block creates, else the inner backend's. What the inner
    //! backend answers is kept (a view of it stays valid as long as the backend does, which the port promises), so that the
    //! question "can this account's code be given?" costs the one read that running it costs.
    ByteView code_of(const evmc::bytes32& h, std::shared_ptr<const Bytes>* held) const noexcept {
        if (const Bytes* c = map_.code(h)) return ByteView{c->data(), c->size()};
        if (const auto it = served_.find(h); it != served_.end()) return it->second;
        const ByteView v = inner_.get_code(h, held);
        try {
            served_.emplace(h, v);
        } catch (...) {
        }
        return v;
    }
    bool servable(const uint8_t (&hash)[32]) const noexcept {
        evmc::bytes32 h;
        std::memcpy(h.bytes, hash, sizeof h.bytes);
        return servable(h);
    }
    bool servable(const evmc::bytes32& h) const noexcept {
        return h == evmone::state::Account::EMPTY_CODE_HASH || !code_of(h, nullptr).empty();
    }

    const zilkworm::HostBackend& inner_;
    const VersionMap& map_;
    uint32_t index_{0};
    mutable bool unserved_{false};
    mutable std::unordered_map<evmc::bytes32, ByteView, respec_detail::Hash> served_;
};

//! One thread's environment for round two: a state over the overlay, its own EVM, and what it takes to run a transaction in
//! it. The state is reset for every transaction (it holds what the previous one read and wrote); the EVM keeps its code
//! analyses, which depend on code alone.
class RespecWorker {
  public:
    //! `inner`: the parent state, which must stay readable (and, for a database, on the snapshot the block executes on)
    //! as long as the worker lives. `block_hashes`: the BLOCKHASH window. `klass` (--log-detail §1.7.1): the class the
    //! runs' own faults and off-CPU time are summed into, one sample pair per run; null costs nothing.
    RespecWorker(const Block& block, const ChainConfig& chain, const zilkworm::HostBackend& inner, const VersionMap& map,
                 std::span<const zilkworm::BlockHashEntry> block_hashes, zilkworm::host::ClassMeter* klass = nullptr)
        : overlay_{inner, map},
          blob_{zilkworm::DirectState::build_blob_from_accounts({}, {}, {})},
          state_{std::span<uint8_t>{blob_.data(), blob_.size()}},
          rules_{protocol::rule_set_factory(chain)},
          block_{block},
          chain_{chain},
          klass_{klass},
          gas_limit_{block.header.gas_limit} {
        if (rules_ != nullptr && state_.sanitize()) {
            state_.attach_host(overlay_, sink_);
            state_.insert_block_hashes(block_hashes);
            proc_.emplace(block, *rules_, state_, chain);
        }
    }
    RespecWorker(const RespecWorker&) = delete;
    RespecWorker& operator=(const RespecWorker&) = delete;

    bool ok() const noexcept { return proc_.has_value(); }

    //! Runs `txn`, which is transaction `index` of the block, on the state the map says precedes it, recording into `cap`.
    //! False if that state does not admit it (the nonce, the balance, the sender's code: protocol::validate_transaction,
    //! which the serial pass applies to every transaction before executing it) -- then nothing was run -- or if the overlay
    //! could not give the code of an account that the run showed or asked for (RespecOverlay): then `cap` is not to be used,
    //! and the EVM, which keeps an analysis for every code it has run, by its hash, is made anew.
    //! `mark`: the run aborts (false) once `*mark == on` (no EIP-7702 authorizations then).
    bool run(uint32_t index, const Transaction& txn, TxCapture& cap, const std::atomic<uint8_t>* mark = nullptr,
             uint8_t on = 0) {
        if (!proc_) return false;  // an EVM that could not be made anew (below) leaves the worker with nothing to run on
        overlay_.at(index);
        state_.reset_for_block();
        if (protocol::validate_transaction(txn, state_, gas_limit_) != ValidationResult::kOk) return false;
        if (overlay_.unserved()) return false;  // the sender, or what validation read, could not be shown
        // --log-detail (§1.7.1): the capture run is the re-speculation's task; one sample pair per run.
        const zilkworm::host::TaskMeter tm{klass_};
        proc_->set_capture(&cap);
        Receipt receipt;
        if (mark != nullptr) {
            if (!proc_->execute_transaction_watched(txn, receipt, mark, on)) return false;
        } else {
            proc_->execute_transaction(txn, receipt);
        }
        if (overlay_.unserved()) {
            proc_.reset();
            proc_.emplace(block_, *rules_, state_, chain_);
            return false;
        }
        return true;
    }

  private:
    struct NullSink final : zilkworm::WitnessSink {
        void note_account(const evmc::address&, const zilkworm::Account&) noexcept override {}
        void note_absent_account(const evmc::address&) noexcept override {}
        void note_storage(const evmc::address&, const evmc::bytes32&, const evmc::bytes32&) noexcept override {}
        void note_code(const evmc::bytes32&, ByteView) noexcept override {}
        void note_node(const evmc::bytes32&, ByteView) noexcept override {}
    };

    NullSink sink_;
    RespecOverlay overlay_;
    std::vector<uint8_t> blob_;
    zilkworm::DirectState state_;
    protocol::RuleSetPtr rules_;
    const Block& block_;
    const ChainConfig& chain_;
    zilkworm::host::ClassMeter* klass_{nullptr};  //!< the runs' meter (--log-detail §1.7.1), null with the flag off
    const uint64_t gas_limit_;
    std::optional<ExecutionProcessor> proc_;
};

//! One block's round two -- and, when `round3`, its third: the plan, and the work the threads do.
class RespecRun {
  public:
    using Clock = std::chrono::steady_clock;

    //! The most writers a transaction waits for; one that depends on more is left to the serial pass.
    static constexpr size_t kMaxDeps = 32;
    //! The most gas a transaction may declare to be run again. A thread cannot be stopped inside an execution, and the
    //! engine thread joins the threads before the fold: a transaction that could run for tens of milliseconds is left to the
    //! serial pass, which has to execute it anyway if its first capture fails.
    static constexpr uint64_t kMaxJobGas = 3'000'000;

    //! `table`: the block's captures, every first capture published. `block`: its transactions. A transaction that reads
    //! what a predicted conflict wrote is run again too, after that writer's second capture has taken the place of its
    //! first one in the map. `round3`: the second captures that
    //! fail their check are run again too, against the twice-updated map (see the head of this file), and the serial pass
    //! tries those third captures where the second ones failed. `late` (--respec-late-sweep, for the
    //! race): the plan's sweep is kept going after the serial pass has started (sweep_late), so that first captures
    //! that publish while it runs are still predicted and queued -- the sweep then fills the maps while the rounds'
    //! threads read them, which the maps answer under their locks, and the queue is published job by job
    //! for `pick` to see. `map3_async` (--map3-async): the second map's fill is a job of the rounds' pool
    //! (map3_fill), not the plan's sweep's own; the third round and the fed hook wait for it (fill_ready_).
    //! `fed_defer` (--fed-defer): the fed hook's twice-updated supersede is applied by the third round's readers
    //! (flush_fed3), after the map's own supersede has run on the fed thread.
    RespecRun(ReuseTable& table, const Block& block, bool round3 = false, bool late = false, bool map3_async = false,
              bool fed_defer = false)
        : table_{table}, block_{block}, round3_{round3}, late_sweep_{late}, map3_async_{map3_async && round3},
          fed_defer_{fed_defer && round3} {}

    //! The prediction: one sweep over the first captures, in transaction order, that builds the version map, marks the
    //! transactions that are predicted to conflict (ReuseTable::predict) and queues those that can be run again. Before
    //! any thread starts, and before the serial pass reaches the first transaction -- under --respec-late-sweep the
    //! sweep still stands before the pass; what keeps going beside the pass is only the
    //! part of it the plan could not make yet (sweep_late).
    //!
    //! The map takes the first read of an account by its first writer for the parent's value of it. That holds as long as
    //! every transaction that a speculative worker ran has its capture in the table: a worker publishes after each
    //! execution and runs nothing it does not publish (and the chains left out of the pass have no captures either). It is
    //! a matter of usefulness: when it fails (a transaction
    //! that ran and left no capture) the predictions are wrong and the runs are wasted. A wrong balance, nonce or slot is
    //! caught by the check of the capture; a code hash that nobody has the bytes of is what RespecOverlay keeps out.
    //!
    //! It is made in pieces so that the plan's sweep can keep going after the
    //! serial pass has started (--respec-late-sweep). `plan_begin` is the set-up: the table's second (and third)
    //! capture slots, the two empty maps, the callbacks through which the serial pass says what it did, and the
    //! queue's room. `sweep_from` is the pass over the first captures to the end, as the
    //! plan always swept -- late too (the late flag never covers less than the base
    //! plan's), with the first captures that were not published yet left to `sweep_late` on a thread of the rounds'
    //! pool. `plan` is the whole of it on the calling thread, as it always ran: everything swept to
    //! the end before any thread of the rounds is started. The queue is published as it grows (`jobs_end_` over a reserved `jobs_`, so that a job's place in it is
    //! good for ever), and `pick` waits for the sweep's remainder while it may still queue.
    void plan_begin() {
        const auto t0 = Clock::now();
        table_.enable_round_two();
        const size_t n = std::min(table_.size(), block_.transactions.size());
        n_ = static_cast<uint32_t>(n);
        map_.reset(n, true);  // the second captures supersede their first ones' versions while it is read
        if (round3_) {
            // The twice-updated map: the same sweep builds it, and it is changed while it is read -- every second
            // capture lands in it as it is published, and what the serial pass executes lands in it as it is said.
            table_.enable_round_three();
            map3_.reset(n, true);
            if (map3_async_) {
                fill_.clear();
                fill_.reserve(n);
            }
        }
        // The serial pass reports what it does when it executes a transaction that the others wait for -- and, with
        // the third round, what it executes at all: the third captures are made against what the pass has learned.
        table_.on_executed = [this](size_t tx, TxCapture& real) {
            map_.supersede(static_cast<uint32_t>(tx), real, true);
            if (round3_) {
                if (fed_defer_) {
                    defer_fed3(static_cast<uint32_t>(tx), std::move(real));
                } else {
                    supersede3(static_cast<uint32_t>(tx), real, true);
                }
            }
        };
        if (round3_) {
            // The serial pass applied a third capture: the twice-updated map takes it for what the transaction leaves.
            table_.on_applied3 = [this](size_t tx, const TxCapture& third) { supersede3(static_cast<uint32_t>(tx), third, true); };
        }
        queued_.assign(n, 0);
        jobs_.clear();
        jobs_.reserve(n);  // a job's place is stable for ever: pick reads the queue as the sweep appends to it
        jobs_end_.store(0, std::memory_order_release);
        if (sweep_in_wait_) {
            prep_.resize(n);
            prepared_.assign(n, 0);
            prep_pos_ = 0;
            prepared_n_ = 0;
        }
        dep_off_.clear();
        dep_off_.reserve(n + 1);
        dep_off_.push_back(0);
        deps_.clear();
        deps_.reserve(n * kMaxDeps);  // a job has at most kMaxDeps, and there are at most n jobs
        cm_on_ = table_.meas;
        if (cm_on_) {
            try {
                cm_tx_.reserve(n);
                cm_unc_.reserve(n);
                cm_off_.reserve(n + 1);
                cm_off_.push_back(0);
            } catch (...) {
                cm_ok_ = false;
            }
        }
        begin_ns_ = static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - t0).count());
    }

    //! plan_begin and then the sweep to the end, both on the calling thread, before any other thread of the run starts:
    //! the plan as it always was -- late too, which never covers less than the base plan's -- with a first capture
    //! that was not published yet left where it stands, for sweep_late to revisit when it comes (the serial pass runs
    //! behind the base plan's, and --spec-race's cap releases it with workers still making theirs).
    void plan() {
        const auto t0 = Clock::now();
        plan_begin();
        plan_sweep();
        map_ns_ = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - t0).count());
    }

    //! The sweep alone, after a plan_begin that ran earlier (--respec-plan-begin-early: in
    //! the spec barrier's wait). What plan does after its plan_begin. map_ns is the
    //! plan's whole wall either way (the set-up wherever it ran, and the sweep).
    void plan_sweep() {
        const auto t0 = Clock::now();
        sweep_from();
        late_ns_ = static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - t0).count());
        map_ns_ = begin_ns_ + late_ns_;
        if (!late_sweep_) sweep_done_.store(true, std::memory_order_release);
        plan_predicted_ = predicted_.load(std::memory_order_relaxed);
        plan_queued_ = static_cast<uint32_t>(jobs_end_.load(std::memory_order_acquire));
        prep_.clear();  // --sweep-in-wait: what was prepared is in the map now (outside the sweep's own wall)
        prepared_.clear();
    }

    //! --sweep-in-wait: prepares one published first capture the sweep has not prepared yet (VersionMap::prepare);
    //! its step at the release applies it instead of inserting. Called on the engine thread in the spec barrier's wait,
    //! after plan_begin and before any thread reads the map or the captures. One capture at most, so the barrier's
    //! release is seen at the next look; the scan resumes where the last call left it, and wraps. False: nothing to
    //! prepare now -- every capture prepared, or the ones left not published.
    bool sweep_wait() noexcept {
        // The tables are plan_begin's: a set_sweep_in_wait after it leaves them empty, and the sweep adds every capture itself.
        if (!sweep_in_wait_ || n_ == 0 || prep_.size() != n_ || prepared_.size() != n_ || prepared_n_ >= n_) return false;
        for (uint32_t k = 0; k < n_; ++k) {
            const uint32_t i = prep_pos_;
            prep_pos_ = prep_pos_ + 1 == n_ ? 0 : prep_pos_ + 1;
            if (prepared_[i] != 0) continue;
            const TxCapture* cap = table_.ready(i);
            if (cap == nullptr) continue;
            const auto t0 = respec_detail::meter_mark(sw_meter_);
            try {
                prep_[i] = map_.prepare(i, *cap);
                prepared_[i] = 1;
                ++sw_wait_txs_;
            } catch (...) {
                prepared_[i] = 2;  // the sweep's own step makes it, as without the flag
            }
            ++prepared_n_;
            sw_wait_ns_ += respec_detail::meter_since(t0);
            return true;
        }
        return false;
    }

    //! The late sweep (--respec-late-sweep, spec_pass.cpp): on a thread of the rounds' pool, beside its workers and the
    //! serial pass, the plan's sweep is completed over the first captures it had found unpublished -- the plan swept to
    //! the end, as it always did, and left these aside. Each is revisited here, in ascending order, as its capture
    //! publishes: the prediction against the state before the transaction, what it writes into the maps, and the job.
    //! One the serial pass has passed is not queued (no thread's run of it would be used), but what its capture writes
    //! still goes in the maps, for the predictions that follow -- a capture the pass applied is the truth; one it
    //! executed it has said to the maps as it happened (fed, supersede), and predict_insert leaves that standing. One
    //! whose capture will never come -- a chain left out of the pass, or a worker that gave its transactions up
    //! (ReuseTable::capture_state's kNone) -- is given up at once: the sweep waits only for captures that are still
    //! being made, and their worker publishes or gives them up. It ends when every revisit is consumed, or `cancel`
    //! (the block is over); whatever it could not be sure of, a step that could not be made (out of memory) included,
    //! is left as it stands -- a prediction is only a help, and every capture it queues is checked like any other.
    void sweep_late(const std::atomic<bool>& cancel) {
        if (!late_sweep_) return;
        while (late_pos_ < late_revisit_.size() && !cancel.load(std::memory_order_relaxed)) {
            const uint32_t tx = late_revisit_[late_pos_];
            const ReuseTable::CaptureState s = table_.capture_state(tx);
            if (s == ReuseTable::CaptureState::kPending) {
                // Still being made: its worker publishes it, or gives it up -- never anything of the serial pass's,
                // which the sweep does not wait for (a transaction it has passed is not queued at late_step).
                std::this_thread::sleep_for(std::chrono::microseconds(50));
                continue;
            }
            if (s == ReuseTable::CaptureState::kPublished) {
                const TxCapture* cap = table_.ready(tx);  // the same state the accessor saw
                if (cap != nullptr) {
                    const auto t0 = Clock::now();
                    try {
                        late_step(tx, *cap);
                    } catch (...) {
                        break;  // what the sweep made stands; the checks judge what is used
                    }
                    late_sweep_ns_ += static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - t0).count());
                }
            }
            // kNone: never coming -- given up at once, where the pass's own cursor would have kept the sweep (and
            // the workers waiting for it, and the third round behind them) until it passed the transaction.
            ++late_pos_;
        }
        // The workers must not wait for a job that will not come, whatever stopped the sweep.
        sweep_done_.store(true, std::memory_order_release);
    }

  public:
    //! --map3-async: the second map, filled here on a thread of the rounds' pool, in the order the sweep met the
    //! transactions -- the order, base and marking it gets when the sweep fills it. The map is a help: whatever a
    //! capture says, the third round's checks judge it. A fill that could not be made leaves the map as it stands and
    //! still says it is ready (nothing may wait for a fill that will not come). `cancel` (the block is over):
    //! stop at the next 8-entry mark -- the checks judge what the half-filled map says.
    void map3_fill(const std::atomic<bool>* cancel = nullptr) noexcept {
        if (!map3_async_) return;
        try {
            for (size_t k = 0; k < fill_.size(); ++k) {
                if (cancel != nullptr && (k & 7u) == 0 && cancel->load(std::memory_order_relaxed)) break;
                const FillEntry& e = fill_[k];
                if (fill_probe_for_test) fill_probe_for_test(e.tx);
                if (late_sweep_) {
                    map3_.add_lk(e.tx, *e.cap, e.conflict);
                } else {
                    map3_.add(e.tx, *e.cap, e.conflict);
                }
            }
        } catch (...) {
        }
        fill_ready_.store(true, std::memory_order_release);
    }

    //! Test only: called per entry map3_fill adds (after the cancel's mark), to count what it filled.
    std::function<void(uint32_t)> fill_probe_for_test;
    bool map3_async() const noexcept { return map3_async_; }  //!< --map3-async: the fill is the pool's job
    bool late_sweep() const noexcept { return late_sweep_; }  //!< --respec-late-sweep: the sweep kept going beside the pass
    //! The late sweep's own figures (--respec-late-sweep): first captures it predicted and queued after the plan, and
    //! the time the sweeping took beside the pass. None of it without the flag. The plan's own sweep is what
    //! these are the difference from: what the plan had predicted and queued by the end of plan().
    uint32_t late_txs() const noexcept {
        return late_sweep_ ? predicted_.load(std::memory_order_relaxed) - plan_predicted_ : 0;
    }
    uint32_t late_queued() const noexcept {
        return late_sweep_ ? static_cast<uint32_t>(jobs_end_.load(std::memory_order_acquire)) - plan_queued_ : 0;
    }
    uint64_t late_sweep_ns() const noexcept { return late_sweep_ns_; }

    //! --respec-job-gas used. Call before plan(); read-only afterwards.
    void set_job_gas_by_used(bool v) noexcept { by_used_ = v; }

    //! --sweep-in-wait: the sweep's captures are prepared in the spec barrier's wait (sweep_wait) and applied by the
    //! sweep's steps. Call before plan().
    void set_sweep_in_wait(bool v) noexcept { sweep_in_wait_ = v; }
    bool sweep_in_wait() const noexcept { return sweep_in_wait_; }
    uint32_t sw_wait_txs() const noexcept { return sw_wait_txs_; }  //!< first captures prepared in the wait
    uint64_t sw_wait_ns() const noexcept { return sw_wait_ns_; }    //!< the preparing's wall there (--sweep-meter)

    //! --sweep-meter: the plan sweep's split (us.parts respec_sw_*), ns, the plan's own sweep only (not the late one).
    //! Call before plan(). Off: the sweep reads no clock. On: ~4 clock reads per transaction (~0.03 ms a block).
    void set_sweep_meter(bool v) noexcept { sw_meter_ = v; }
    bool sweep_meter() const noexcept { return sw_meter_; }
    uint64_t sw_pred_ns() const noexcept { return sw_pred_ns_; }    //!< the read checks (predict_body)
    uint64_t sw_add_ns() const noexcept { return sw_add_ns_; }      //!< the map's inserts (add_versions, predict_add's or add's)
    uint64_t sw_deps_ns() const noexcept { return sw_deps_ns_; }    //!< the queued transactions' dependency scan
    uint64_t sw_jobs_ns() const noexcept { return sw_jobs_ns_; }    //!< queueing them (jobs_, deps_, dep_off_)

  private:
    //! One gas rule for the plan, the late sweep and round three, so they cannot disagree.
    bool job_gas_ok(const Transaction& txn, const TxCapture& cap) const noexcept {
        return (by_used_ ? cap.gas_used : txn.gas_limit) <= kMaxJobGas;
    }

    //! The sweep: predicts each transaction whose first capture is there, queues those
    //! that can be run again, and puts what each writes in the version map -- or, with the third round, in both maps.
    //! To the end. The maps are written under their locks when the sweep
    //! is the late plan's, whose maps the late sweep and the rounds'
    //! threads go on reading after it: predict_add answers and fills as one, add_lk for the second map. One
    //! transaction at a time, in order, as the plan always swept; a capture that never came is passed by,
    //! as it always was -- the late sweep's to revisit when it comes.
    void sweep_from() {
        for (; cursor_ < n_; ++cursor_) {
            const TxCapture* cap = table_.ready(cursor_);
            if (cap == nullptr) {
                if (late_sweep_) late_revisit_.push_back(static_cast<uint32_t>(cursor_));
                if (cm_on_) ++cm_unpub_;
                continue;  // nothing to predict, and nothing it will write that the map knows
            }
            const auto tx = static_cast<uint32_t>(cursor_);
            VersionMap::Prepared* prep =
                sweep_in_wait_ && prep_.size() > cursor_ && prepared_[cursor_] == 1
                    ? &prep_[cursor_]
                    : nullptr;  // --sweep-in-wait
            VersionMap::Prediction p;
            if (late_sweep_) {
                // The serial pass and the rounds' threads change the map while this sweeps: predict_add takes
                // the state before the transaction and leaves what the pass already said standing.
                VersionMap::Spans spans;
                p = map_.predict_add(tx, *cap, block_.transactions[cursor_], table_.per_field,
                                     sw_meter_ ? &spans : nullptr, prep);  // --sweep-meter: checks and inserts apart
                sw_pred_ns_ += spans.pred_ns;
                sw_add_ns_ += spans.add_ns;
            } else {
                const auto t_pred = respec_detail::meter_mark(sw_meter_);
                p = map_.predict(tx, *cap, block_.transactions[cursor_], table_.per_field);
                sw_pred_ns_ += respec_detail::meter_since(t_pred);
            }
            bool queue = false;
            if (p.conflict && !p.unmodelled && job_gas_ok(block_.transactions[cursor_], *cap)) {
                // It runs after every writer it read from that is itself predicted to conflict, and only if each of them
                // will be run (else what it reads from them is the stale value).
                const auto t_deps = respec_detail::meter_mark(sw_meter_);
                queue = p.deps.size() <= kMaxDeps &&
                        std::all_of(p.deps.begin(), p.deps.end(), [&](uint32_t d) { return queued_[d] != 0; });
                sw_deps_ns_ += respec_detail::meter_since(t_deps);
            }
            if (p.conflict) {
                predicted_.fetch_add(1, std::memory_order_relaxed);
                if (p.unmodelled) unmodelled_.fetch_add(1, std::memory_order_relaxed);
                else if (!job_gas_ok(block_.transactions[cursor_], *cap)) gas_out_.fetch_add(1, std::memory_order_relaxed);
                if (p.uncertain) uncertain_.fetch_add(1, std::memory_order_relaxed);
                table_.predict(cursor_, queue);
                // --never-meter: why the plan left a predicted conflict no job (the same order as gas_out above).
                if (!queue && table_.never_meter) {
                    table_.never_note(cursor_, p.unmodelled ? ReuseTable::kWhyUnmodelled
                                                           : !job_gas_ok(block_.transactions[cursor_], *cap)
                                                           ? ReuseTable::kWhyGas
                                                           : ReuseTable::kWhyDep);
                }
            }
            if (cm_on_ && (p.conflict || !p.deps.empty())) chain_note(tx, p);
            if (queue) {
                if (by_used_ && block_.transactions[cursor_].gas_limit > kMaxJobGas) gas_in_.fetch_add(1, std::memory_order_relaxed);
                const auto t_jobs = respec_detail::meter_mark(sw_meter_);
                queued_[cursor_] = 1;
                jobs_.push_back(tx);
                deps_.insert(deps_.end(), p.deps.begin(), p.deps.end());
                dep_off_.push_back(static_cast<uint32_t>(deps_.size()));
                sw_jobs_ns_ += respec_detail::meter_since(t_jobs);
            }
            if (!late_sweep_) {
                const auto t_add = respec_detail::meter_mark(sw_meter_);
                map_.add(tx, *cap, p.conflict, prep);  // predict_add did this one already
                sw_add_ns_ += respec_detail::meter_since(t_add);
            }
            if (round3_) {
                if (map3_async_) {
                    fill_.push_back(FillEntry{tx, cap, p.conflict});  // map3_fill, in this order
                } else if (late_sweep_) {
                    map3_.add_lk(tx, *cap, p.conflict);  // the same base and the same marking, for the third round
                } else {
                    map3_.add(tx, *cap, p.conflict);
                }
            }
            if (queue) {
                // The queue grows while the rounds' threads read it: they see a job with everything its running needs
                // (its deps' places, and both maps' versions for it -- a second capture's supersede, which the run can
                // make, follows the store) or not at all -- the store is what orders those.
                jobs_end_.store(jobs_.size(), std::memory_order_release);
            }
        }
    }

    //! One revisit's work (sweep_late): the prediction against the state before the transaction, what it writes into
    //! both maps, and the job -- a conflict the serial pass has not passed, as much gas as a run may take (the plan's
    //! own rules; the writers predict_at does not name, the job runs on the map as it stands, and its check judges
    //! what it made).
    void late_step(uint32_t tx, const TxCapture& cap) {
        const Transaction& txn = block_.transactions[tx];
        const VersionMap::Prediction p = map_.predict_insert(tx, cap, txn, table_.per_field);
        // One the serial pass has passed is not queued: no thread's run of it would be used -- but what its capture
        // writes still goes in the maps above, for the predictions that follow (a capture the pass applied is the
        // truth; one it executed it has said to the maps as it happened, and predict_insert leaves that standing).
        const bool queue =
            p.conflict && !p.unmodelled && job_gas_ok(txn, cap) && table_.serial_cursor() <= tx;
        if (p.conflict) {
            predicted_.fetch_add(1, std::memory_order_relaxed);
            if (p.unmodelled) unmodelled_.fetch_add(1, std::memory_order_relaxed);
            else if (!job_gas_ok(txn, cap)) gas_out_.fetch_add(1, std::memory_order_relaxed);
            table_.predict(tx, queue);
            // --never-meter: no job -- unmodelled, over gas, or the pass had passed it (the late sweep's).
            if (!queue && table_.never_meter) {
                table_.never_note(tx, p.unmodelled ? ReuseTable::kWhyUnmodelled
                                           : !job_gas_ok(txn, cap) ? ReuseTable::kWhyGas : ReuseTable::kWhyLatePast);
            }
        }
        if (round3_) {  // the same base and the same marking, for the third round
            await_map3_fill();  // the plan's fill is in before a late one (the sweep's order without the flag)
            map3_.add_lk(tx, cap, p.conflict);
        }
        if (queue) {
            if (by_used_ && txn.gas_limit > kMaxJobGas) gas_in_.fetch_add(1, std::memory_order_relaxed);
            queued_[tx] = 1;
            jobs_.push_back(tx);
            dep_off_.push_back(static_cast<uint32_t>(deps_.size()));  // no writers named: an empty span
            // The queue grows while the rounds' threads read it: they see a job with everything its running needs
            // (both maps' versions for it -- a second capture's supersede, which the run can make, follows the
            // store) or not at all -- the store is what orders those.
            jobs_end_.store(jobs_.size(), std::memory_order_release);
        }
    }

  public:
    //! A thread's side: takes a queued transaction whose writers have all published their second captures (the lowest
    //! first), runs it on `worker`, puts what it wrote in the map and publishes the capture; until none is left or `cancel`
    //! is set. A transaction the serial pass has passed or taken is left alone, and so is one that depends on a writer that
    //! was left alone or made nothing: it would run on a value that is stale. `probe` (tests) is called with a transaction's
    //! index before it is run.
    void work(RespecWorker& worker, const std::atomic<bool>& cancel,
              const std::function<void(uint32_t)>* probe = nullptr) noexcept {
        r2_started_.fetch_add(1, std::memory_order_release);
        if (!worker.ok()) {
            r2_done_.fetch_add(1, std::memory_order_release);
            return;
        }
        for (;;) {
            const size_t k = pick(cancel);
            if (k == kNoJob) break;
            const uint32_t tx = jobs_[k];
            bool made = false;
            try {
                if (probe != nullptr && *probe) (*probe)(tx);
                const int64_t trace_t0 = ser_trace_now();
                made = worker.run(tx, block_.transactions[tx], table_.slot2(tx));
                if (made) table_.slot2(tx).stamp(trace_t0);
                // What this run leaves is what the transactions that read from it must be run on: before it is published.
                // While the late sweep is still going, which fills the maps beside these very threads, this supersede is
                // what can make the predictions made after it differ from a plan that had the map to itself: they read
                // the map this leaves, which the synchronous sweep never saw. That is the design's own concurrency, not
                // a fault -- a capture's check judges what it is used on.
                if (made) {
                    map_.supersede(tx, table_.slot2(tx));
                }
            } catch (...) {
                made = false;
            }
            if (made) {
                if (table_.slot2(tx).gas_used > kMaxJobGas) heavy_.fetch_add(1, std::memory_order_relaxed);
                table_.publish2(tx);
                // The third round takes what the second leaves: the capture takes its transaction's first capture's
                // place in the twice-updated map, and the transaction becomes a candidate -- the map is asked whether
                // its second capture will hold where the serial pass will check it. Only a help: a map that could not
                // be updated leaves the candidates the map's old answers, which their checks judge.
                if (round3_) {
                    try {
                        supersede3(tx, table_.slot2(tx), false);
                    } catch (...) {
                    }
                    table_.offer3(tx);
                }
                run_.fetch_add(1, std::memory_order_relaxed);
            } else {
                table_.drop2(tx);
                invalid_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        r2_done_.fetch_add(1, std::memory_order_release);
    }

    //! A thread's side, once the second round has drained it: takes a candidate -- a transaction whose second capture
    //! was published --, asks the twice-updated map whether that capture will hold where the serial pass will check it,
    //! and only for one the map says will not, runs it again on `worker`, a worker over that map, and publishes what it
    //! made into the transaction's third slot. Until none is left or `cancel` is set. One the map says will hold is
    //! marked Clean and left alone -- until what the map takes for the state moves under it (supersede3), which queues
    //! it again. `probe` (tests) is called with a transaction's index before it is run.
    void work3(RespecWorker& worker, const std::atomic<bool>& cancel,
               const std::function<void(uint32_t)>* probe = nullptr) noexcept {
        if (!round3_ || !worker.ok()) return;
        for (;;) {
            const uint32_t tx = pick3(cancel);
            if (tx == kNoTx) return;
            await_map3_fill();  // --map3-async: the same map the sweep would have left in place
            flush_fed3();       // --fed-defer: what the serial pass executed is in before the map is asked
            const VersionMap::Prediction p = map3_.predict_sync(tx, table_.slot2(tx), block_.transactions[tx], table_.per_field);
            if (!p.conflict) {
                if (table_.clean3(tx)) r3_clean_.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            if (p.unmodelled || !job_gas_ok(block_.transactions[tx], table_.slot2(tx))) {
                // Not to be run again, for the same reasons a first capture's is not (the plan): the parent's value of
                // an account it read is nobody's to give, the run could outlast the serial pass, or the prediction could
                // not be made at all (out of memory: predict_sync says unmodelled, and the serial pass judges the second
                // capture against the real state, as it does without the third round).
                if (table_.skip3(tx)) {
                    r3_predicted_.fetch_add(1, std::memory_order_relaxed);
                    r3_gated_.fetch_add(1, std::memory_order_relaxed);
                }
                continue;
            }
            if (!table_.claim3(tx)) continue;  // the serial pass took it, or another thread was quicker
            r3_predicted_.fetch_add(1, std::memory_order_relaxed);
            r3_queued_.fetch_add(1, std::memory_order_relaxed);
            bool made = false;
            try {
                if (probe != nullptr && *probe) (*probe)(tx);
                const int64_t trace_t0 = ser_trace_now();
                made = worker.run(tx, block_.transactions[tx], table_.slot3(tx));
                if (made) table_.slot3(tx).stamp(trace_t0);
            } catch (...) {
                made = false;
            }
            if (made) {
                table_.publish3(tx);
                r3_run_.fetch_add(1, std::memory_order_relaxed);
            } else {
                table_.drop3(tx);
                r3_invalid_.fetch_add(1, std::memory_order_relaxed);
            }
        }
    }

    //! After the threads are done (or never started): whatever nobody ran will not be, and the serial pass must not wait
    //! for it. The queue is read up to the jobs the sweep had published: the late sweep may still have been appending
    //! while the threads ran, and what it queued after the last of them is taken off here too -- `finish` runs once the
    //! sweep is done (sweep_late has said so, or there never was one).
    void finish() noexcept {
        const size_t end = jobs_end_.load(std::memory_order_acquire);
        for (size_t k = 0; k < end; ++k) {
            if (table_.skip2(jobs_[k])) left_.fetch_add(1, std::memory_order_relaxed);
        }
        if (round3_) {
            for (uint32_t tx = 0; tx < n_; ++tx) {
                if (table_.skip3(tx)) r3_left_.fetch_add(1, std::memory_order_relaxed);
            }
        }
        if (map3_async_) fill_ready_.store(true, std::memory_order_release);  // the fill job will not run: nothing may wait
        flush_fed3();  // --fed-defer: what nobody read is applied anyway (the map stands as without the flag)
    }

    //! Jobs queued only by --respec-job-gas used.
    uint32_t gas_in() const noexcept { return gas_in_.load(std::memory_order_relaxed); }
    //! Second captures that used more than kMaxJobGas: what the join at stop_respec waits for.
    uint32_t heavy() const noexcept { return heavy_.load(std::memory_order_relaxed); }
    const VersionMap& map() const noexcept { return map_; }
    //! The twice-updated map (round three): the first captures' predictions with every published second capture -- and
    //! whatever the serial pass has said it did -- in their places.
    const VersionMap& map3() const noexcept { return map3_; }
    bool round3() const noexcept { return round3_; }
    uint32_t predicted() const noexcept { return predicted_.load(std::memory_order_relaxed); }   //!< transactions predicted to conflict
    uint32_t queued() const noexcept { return static_cast<uint32_t>(jobs_end_.load(std::memory_order_acquire)); }
    uint32_t unmodelled() const noexcept { return unmodelled_.load(std::memory_order_relaxed); }
    uint32_t uncertain() const noexcept { return uncertain_.load(std::memory_order_relaxed); }
    //! Modelled conflicts the gas rule kept out of the queue.
    uint32_t gas_out() const noexcept { return gas_out_.load(std::memory_order_relaxed); }
    uint32_t run() const noexcept { return run_.load(std::memory_order_relaxed); }          //!< captures published
    uint32_t invalid() const noexcept { return invalid_.load(std::memory_order_relaxed); }  //!< the state did not admit them
    uint32_t late() const noexcept { return late_.load(std::memory_order_relaxed); }        //!< the serial pass was past them
    uint32_t stale() const noexcept { return stale_.load(std::memory_order_relaxed); }      //!< a writer they read from made nothing
    uint32_t left() const noexcept { return left_.load(std::memory_order_relaxed); }        //!< nobody ran them
    //! The third round: predictions that said the second capture will fail; predictions that said it will hold;
    //! candidates run again; third captures made; and the candidates not run for another reason -- the prediction
    //! would not admit them (unmodelled, too much gas), the state refused the run, the serial pass was past them, or
    //! nobody ran them before the block ended.
    uint32_t r3_predicted() const noexcept { return r3_predicted_.load(std::memory_order_relaxed); }
    uint32_t r3_clean() const noexcept { return r3_clean_.load(std::memory_order_relaxed); }
    uint32_t r3_queued() const noexcept { return r3_queued_.load(std::memory_order_relaxed); }
    uint32_t r3_run() const noexcept { return r3_run_.load(std::memory_order_relaxed); }
    uint32_t r3_skipped() const noexcept {
        return r3_gated_.load(std::memory_order_relaxed) + r3_invalid_.load(std::memory_order_relaxed) +
               r3_late_.load(std::memory_order_relaxed) + r3_left_.load(std::memory_order_relaxed);
    }
    uint64_t map_ns() const noexcept { return map_ns_; }
    //! plan_begin's own wall: the set-up, wherever it ran (--respec-plan-begin-early: the barrier's wait).
    uint64_t begin_ns() const noexcept { return begin_ns_; }
    const std::vector<uint32_t>& jobs() const noexcept { return jobs_; }

    //! --log-detail chain meter: the plan's sweep's predicted-conflict graph. Edge w -> i: w in i's Prediction::deps
    //! (a predicted conflict that last moved a field i's first capture compared). comp[tx] = 1 + component id, 0 =
    //! not in a component of >= 2. `ucomp`: the same with the uncertain-only readers' edges too (no conflict, deps named).
    struct ChainGraph {
        bool ok{false};
        uint32_t pred{0}, unpub{0};  //!< predicted conflicts swept; first captures the sweep did not have
        uint32_t comps{0}, ucomps{0};
        std::vector<uint32_t> comp, ucomp;
    };
    //! After stop_respec (the sweep is joined). Not ok without --log-detail or after an allocation failure.
    ChainGraph chain_graph() const noexcept {
        ChainGraph g;
        if (!cm_on_ || !cm_ok_) return g;
        try {
            for (const uint8_t u : cm_unc_) g.pred += u == 0 ? 1u : 0u;
            g.unpub = cm_unpub_;
            g.comps = components(false, g.comp);
            g.ucomps = components(true, g.ucomp);
            g.ok = true;
        } catch (...) {
            g = ChainGraph{};
        }
        return g;
    }

    //! Test only: the sweep is complete -- the late sweep's thread said so, or there never was a late one (the
    //! plan's own sets it at its end). With the late sweep held on a capture that is still being made it is unset:
    //! what a worker that leaves on late_useful() proves it left before.
    bool sweep_done() const noexcept { return sweep_done_.load(std::memory_order_acquire); }

    //! --pass-ahead: the map the walker runs on (the twice-updated one with the third round), made current. Null while
    //! --map3-async's fill is not in (the caller waits, watching its own cancel).
    const VersionMap* ahead_map() noexcept {
        if (!round3_) return &map_;
        if (map3_async_ && !fill_ready_.load(std::memory_order_acquire)) return nullptr;
        flush_fed3();
        return &map3_;
    }

    //! --pass-ahead, the walker's thread while the serial pass races `from - 1`: from.. in order. A tx whose best
    //! capture holds on the map, or is over the job gas, is left (its capture put in the map if the late sweep has not);
    //! else it runs on `worker` (over ahead_map()) and what it made is published; then, if the pass has not taken it,
    //! it goes in the map as real, never over what the pass fed. Overtaken by the pass, it skips kAheadLead txs. Ends at the
    //! block's end or `cancel`. Only a help: the pass checks what it takes.
    void walk_ahead(RespecWorker& worker, uint32_t from, const std::atomic<bool>& cancel) noexcept {
        if (!worker.ok()) return;
        auto& pa = table_.ahead;
        uint32_t skip = 0;
        const auto behind = [&] {
            pa.behind.fetch_add(1, std::memory_order_relaxed);
            skip = kAheadLead;
        };
        for (uint32_t tx = from; tx < n_ && !cancel.load(std::memory_order_relaxed); ++tx) {
            if (skip != 0) {
                --skip;
                continue;
            }
            if (!table_.claim_ahead(tx)) {
                if (table_.ahead_passed(tx)) behind();  // else an earlier walker published it
                continue;
            }
            const Transaction& txn = block_.transactions[tx];
            bool made = false;
            const TxCapture* keep = nullptr;  // a kept capture the map lacks (the late sweep has not put it in)
            try {
                flush_fed3();
                const TxCapture* best = table_.best_capture(tx);
                const bool heavy = (best != nullptr ? best->gas_used : txn.gas_limit) > kMaxJobGas;
                if (heavy || (best != nullptr && !ahead_conflict(tx, *best, txn))) {
                    (heavy ? pa.gas : pa.kept).fetch_add(1, std::memory_order_relaxed);
                    table_.note_ahead(tx, heavy ? ReuseTable::kPaGas : ReuseTable::kPaKept);
                    if (best != nullptr && !(round3_ ? map3_ : map_).added(tx)) keep = best;
                } else {
                    TxCapture& cap = table_.slot_ahead(tx);
                    cap = TxCapture{};  // a run given back by an earlier walker may have left part of one
                    made = worker.run(tx, txn, cap);
                    table_.note_ahead(tx, made ? ReuseTable::kPaRan : ReuseTable::kPaRefused);
                }
            } catch (...) {
                made = false;
                keep = nullptr;
            }
            if (!table_.publish_ahead(tx, made)) {
                if (made) {
                    pa.late.fetch_add(1, std::memory_order_relaxed);
                    table_.note_ahead(tx, ReuseTable::kPaLate);
                }
                behind();
                continue;
            }
            if (made) pa.ran.fetch_add(1, std::memory_order_relaxed);
            // into the map only once published (the pass had not taken tx); what the pass fed stays (unless_real)
            if (const TxCapture* put = made ? &table_.slot_ahead(tx) : keep; put != nullptr) {
                try {
                    if (round3_) {
                        supersede3(tx, *put, true, true);
                    } else {
                        map_.supersede(tx, *put, true, true);
                    }
                } catch (...) {
                }
            }
        }
    }

    //! --walker-never, its own thread from the plan on: the never-queued txs (ReuseTable::never_queued) in order, any
    //! gas, on `worker` over ahead_map(). One the map now says holds is left; one with a round-two writer still to
    //! publish waits for it. A run aborts when the pass takes its tx (watched slot); a published capture goes in the
    //! map as kAhead, never over what the pass fed. Each time the map moves, a published capture it now says
    //! fails is taken back and run again. Rescans while the late sweep may still decide. Ends at `cancel`
    //! (pass_all_ahead first), when nothing is left to the pass, or kNeverGasBudget spent. Only a help: the pass checks
    //! what it takes.
    void walk_never(RespecWorker& worker, const std::atomic<bool>& cancel) noexcept {
        if (!worker.ok()) return;
        auto& wn = table_.never_walk;
        std::vector<uint8_t> seen;
        std::vector<uint32_t> mine;   // published by this walker and not given back since (a retried tx comes late)
        std::vector<uint8_t> owned;  // ... by tx
        try {
            seen.assign(n_, 0);
            owned.assign(n_, 0);
            mine.reserve(n_);
        } catch (...) {
            return;
        }
        const auto stop = [&] { return cancel.load(std::memory_order_relaxed) || spent_wn_ >= kNeverGasBudget; };
        uint64_t gen_seen = UINT64_MAX;
        for (unsigned it = 0; !stop(); ++it) {
            if (never_loop_probe_for_test) never_loop_probe_for_test(it);
            const bool last = sweep_done();  // a scan that starts after the sweep's end sees every decision
            bool again = false;              // a tx another walker held: once more
            const size_t cur = table_.serial_cursor();
            for (auto tx = static_cast<uint32_t>(std::min<size_t>(cur, n_)); tx < n_ && !stop(); ++tx) {
                if (seen[tx] != 0 || !table_.never_queued(tx)) continue;
                seen[tx] = 1;
                if (!block_.transactions[tx].authorizations.empty()) continue;  // a watched run's precondition
                if (!table_.claim_ahead(tx)) {
                    if (!table_.ahead_passed(tx)) seen[tx] = 0, again = true;
                    continue;
                }
                if (never_one(worker, tx, false)) owned[tx] = 1, mine.push_back(tx);
            }
            // the map moved (the pass's feed, a late first capture, a second one): a published capture may be stale
            bool pending = false, gone = false;
            flush_fed3();  // --fed-defer: the pass's feed is in the map before it is asked
            if (const uint64_t g = (round3_ ? map3_ : map_).generation(); g != gen_seen) {
                gen_seen = g;
                for (const uint32_t tx : mine) {
                    if (stop()) break;
                    if (table_.ahead_passed(tx)) continue;
                    pending = true;
                    if (!table_.reclaim_ahead(tx)) continue;  // the slot is the walker's while it looks
                    if (!(never_stale_for_test ? never_stale_for_test(tx) : never_stale(tx))) {
                        if (!table_.publish_ahead(tx, true)) wn.late.fetch_add(1, std::memory_order_relaxed);
                        continue;
                    }
                    wn.redo.fetch_add(1, std::memory_order_relaxed);
                    if (!never_one(worker, tx, true)) owned[tx] = 0, gone = true;  // the slot is not the walker's any more
                }
                if (gone) {
                    mine.erase(std::remove_if(mine.begin(), mine.end(), [&](uint32_t t) { return owned[t] == 0; }),
                               mine.end());
                }
            } else {
                pending = std::any_of(mine.begin(), mine.end(), [&](uint32_t tx) { return !table_.ahead_passed(tx); });
            }
            if (last && !again && !pending) break;
            std::this_thread::sleep_for(std::chrono::microseconds(50));
        }
    }

    //! Tests only: the walker's loop start (its count); a refresh's staleness answer; a run refused (tx, redo).
    std::function<void(unsigned)> never_loop_probe_for_test;
    std::function<bool(uint32_t)> never_stale_for_test;
    std::function<bool(uint32_t, bool)> never_fail_for_test;

    //! --walker-never: the gas its published runs may use per block.
    static constexpr uint64_t kNeverGasBudget = 30'000'000;

  private:
    static constexpr size_t kNoJob = static_cast<size_t>(-1);

    //! --walker-never: one run of claimed tx (`redo`: its published capture taken back). True: published.
    bool never_one(RespecWorker& worker, uint32_t tx, bool redo) noexcept {
        auto& wn = table_.never_walk;
        const Transaction& txn = block_.transactions[tx];
        const std::atomic<uint8_t>* mark = table_.ahead_mark(tx);
        const auto passed = [&] { return mark->load(std::memory_order_acquire) == ReuseTable::kAheadPassed; };
        const auto stop = [&] { return passed() || spent_wn_ >= kNeverGasBudget; };
        bool tried = false, made = false;
        try {
            flush_fed3();
            const TxCapture* best = redo ? nullptr : table_.best_capture(tx);
            VersionMap::Prediction p;
            if (best != nullptr) p = (round3_ ? map3_ : map_).predict_sync(tx, *best, txn, table_.per_field);
            if (best == nullptr || p.conflict) {  // else the map says its capture holds now: left
                // a round-two writer it reads still to publish: wait, else the run is stale
                while (!stop() &&
                       std::any_of(p.deps.begin(), p.deps.end(), [&](uint32_t d) { return table_.r2_pending(d); })) {
                    std::this_thread::sleep_for(std::chrono::microseconds(20));
                }
                if (!stop()) {
                    flush_fed3();
                    TxCapture& cap = table_.slot_ahead(tx);
                    cap = TxCapture{};
                    tried = true;
                    table_.note_ahead(tx, ReuseTable::kPaNever);  // before the publish the pass may take
                    made = never_fail_for_test && never_fail_for_test(tx, redo)
                               ? false
                               : worker.run(tx, txn, cap, mark, ReuseTable::kAheadPassed);
                }
            }
        } catch (...) {
            made = false;
        }
        // given back: no kPaNever left behind for another walker's capture of tx (set before the slot is free)
        if (!made && (tried || redo)) table_.note_ahead(tx, ReuseTable::kPaRefused);
        if (!table_.publish_ahead(tx, made)) {
            if (tried) {
                wn.late.fetch_add(1, std::memory_order_relaxed);
                table_.note_ahead(tx, ReuseTable::kPaNeverLate);
            }
            return false;
        }
        if (!made) return false;
        const TxCapture& cap = table_.slot_ahead(tx);
        spent_wn_ += cap.gas_used;
        if (!redo) wn.ran.fetch_add(1, std::memory_order_relaxed);
        wn.gas.fetch_add(cap.gas_used, std::memory_order_relaxed);
        try {  // into the map only once published (the pass had not taken tx); what the pass fed stays
            if (round3_) {
                if (fed_defer_) flush_fed3();
                await_map3_fill();
                if (map3_.supersede_ahead(tx, cap)) wake_stale(tx, cap);
            } else {
                map_.supersede_ahead(tx, cap);
            }
        } catch (...) {
        }
        return true;
    }

    //! --walker-never: the map now says tx's capture fails (what came before it moved). The slot is held (reclaimed).
    bool never_stale(uint32_t tx) const {
        try {
            const VersionMap::Prediction p = (round3_ ? map3_ : map_).predict_sync(
                tx, table_.slot_ahead_c(tx), block_.transactions[tx], table_.per_field);
            return p.conflict && !p.unmodelled;
        } catch (...) {
            return false;
        }
    }
    uint64_t spent_wn_{0};  //!< --walker-never: gas of its published runs (its thread only)

    //! --pass-ahead: txs the walker skips when the pass overtakes it, so that it is ahead again.
    static constexpr uint32_t kAheadLead = 8;

    //! --pass-ahead: the map says `cap` fails before tx (a parent value it cannot give counts as no).
    bool ahead_conflict(uint32_t tx, const TxCapture& cap, const Transaction& txn) const {
        const VersionMap::Prediction p = (round3_ ? map3_ : map_).predict_sync(tx, cap, txn, table_.per_field);
        return p.conflict && !p.unmodelled;
    }
    static constexpr uint32_t kNoTx = UINT32_MAX;

    void chain_note(uint32_t tx, const VersionMap::Prediction& p) noexcept {
        if (!cm_ok_) return;
        try {
            cm_tx_.push_back(tx);
            cm_unc_.push_back(p.conflict ? 0 : 1);
            cm_deps_.insert(cm_deps_.end(), p.deps.begin(), p.deps.end());
            cm_off_.push_back(static_cast<uint32_t>(cm_deps_.size()));
        } catch (...) {
            cm_ok_ = false;
        }
    }

    //! Union-find over the noted edges; labels components of >= 2 in order of their lowest tx. Returns their count.
    uint32_t components(bool with_unc, std::vector<uint32_t>& label) const {
        std::vector<uint32_t> par(n_), size(n_, 1);
        for (uint32_t t = 0; t < n_; ++t) par[t] = t;
        auto root = [&par](uint32_t x) {
            while (par[x] != x) x = par[x] = par[par[x]];
            return x;
        };
        for (size_t k = 0; k < cm_tx_.size(); ++k) {
            if (cm_unc_[k] != 0 && !with_unc) continue;
            for (uint32_t e = cm_off_[k]; e < cm_off_[k + 1]; ++e) {
                const uint32_t w = cm_deps_[e];
                if (w >= n_) continue;
                uint32_t a = root(cm_tx_[k]), b = root(w);
                if (a == b) continue;
                if (size[a] < size[b]) std::swap(a, b);
                par[b] = a;
                size[a] += size[b];
            }
        }
        label.assign(n_, 0);
        std::vector<uint32_t> id(n_, 0);
        uint32_t next = 0;
        for (uint32_t t = 0; t < n_; ++t) {
            const uint32_t r = root(t);
            if (size[r] < 2) continue;
            if (id[r] == 0) id[r] = ++next;
            label[t] = id[r];
        }
        return next;
    }

    //! One transaction's share of the second map's fill (--map3-async): what its first capture writes, and whether the
    //! sweep predicted it to conflict (the map's marking).
    struct FillEntry {
        uint32_t tx;
        const TxCapture* cap;
        bool conflict;
    };

    //! --fed-defer: one fed transaction's twice-updated supersede, waiting for a reader of map3_ (flush_fed3).
    struct FedEntry {
        uint32_t tx;
        TxCapture cap;
    };

    //! --map3-async: the fill is in before the map is read or changed (without the flag it is in before any thread
    //! starts, and this is nothing).
    void await_map3_fill() const noexcept {
        if (!map3_async_) return;
        unsigned spins = 0;
        while (!fill_ready_.load(std::memory_order_acquire)) {
            if (++spins < 64) continue;
            spins = 0;
            std::this_thread::yield();
        }
    }

    enum class Ready { kYes, kWait, kStale };

    //! Whether the writers job `k` reads from have all published (and are therefore in the map).
    Ready deps_ready(size_t k) const noexcept {
        Ready r = Ready::kYes;
        for (uint32_t d = dep_off_[k]; d < dep_off_[k + 1]; ++d) {
            switch (table_.state2(deps_[d])) {
                case ReuseTable::kR2Published:
                case ReuseTable::kR2Fed: break;  // its second capture is in the map, or the serial pass said what it did
                case ReuseTable::kR2Queued:
                case ReuseTable::kR2Running:
                case ReuseTable::kR2Stolen: r = Ready::kWait; break;
                default: return Ready::kStale;  // skipped, dropped, or never queued: its first capture's versions stand
            }
        }
        return r;
    }

    //! The job to run next, claimed: the lowest index among the queued ones that are ready. Waits while there are queued
    //! jobs and none is ready, and while the sweep may still be queueing more (the plan made during the speculation,
    //! spec_pass.cpp: the sweep is on the engine thread, which wakes as the first captures publish; --respec-late-sweep:
    //! it runs on a thread of this pool, beside the workers, feeding the queue as the revisited captures publish).
    //! kNoJob: nothing is left to run -- the queue is complete and nothing in it is ready -- or `cancel`.
    size_t pick(const std::atomic<bool>& cancel) noexcept {
        unsigned idle = 0;
        for (;;) {
            if (cancel.load(std::memory_order_relaxed)) return kNoJob;
            // The sweep's end before the queue's end: it sets `sweep_done_` after its last job is out, so a queue read
            // that follows a load that saw it set sees the whole queue -- the other order could read the end of the
            // queue, then its completion, and leave the job it had just published behind.
            const bool done = sweep_done_.load(std::memory_order_acquire);
            bool waiting = false;
            const size_t end = jobs_end_.load(std::memory_order_acquire);
            for (size_t k = 0; k < end; ++k) {
                const uint32_t tx = jobs_[k];
                if (table_.state2(tx) != ReuseTable::kR2Queued) continue;
                if (table_.serial_cursor() > tx) {
                    // The serial pass is past it: it would only be thrown away. Strictly past -- cursor == tx is the
                    // pass AT the transaction (serial_reached is said before await2 asks, processor.cpp): its queued
                    // job can still be claimed within the grace, and the pass waits for the run then.
                    if (table_.skip2(tx)) late_.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                const Ready r = deps_ready(k);
                if (r == Ready::kStale) {
                    if (table_.skip2(tx)) stale_.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                if (r == Ready::kWait) {
                    waiting = true;
                    continue;
                }
                if (table_.claim2(tx)) return k;
                waiting = true;  // another thread was quicker: look again
            }
            if (!waiting) {
                if (!done) {
                    // The queue is empty so far, but the sweep stands somewhere short of the block's end: a job may
                    // come with the next captures. The sweep makes no progress while nobody publishes, so the wait is
                    // slow -- the engine thread is the one that moves it (or the late sweep's, --respec-late-sweep),
                    // and it will say when it is done. The late sweep's revisits the serial pass has already passed,
                    // and the ones whose capture will never come, can queue nothing a run would be used on: the
                    // workers leave it to them, and the third round is not held by it -- whatever it queued after
                    // that is for a transaction the pass executes itself.
                    if (late_sweep_ && !late_useful()) return kNoJob;
                    std::this_thread::sleep_for(std::chrono::microseconds(100));
                    continue;
                }
                return kNoJob;
            }
            if (++idle < 64) {
                std::this_thread::yield();
            } else {
                std::this_thread::sleep_for(std::chrono::microseconds(20));
            }
        }
    }

    //! Whether the late sweep can still queue a job a run would be used on (--respec-late-sweep): one of its revisits
    //! that the serial pass has not passed and whose capture is not given up. The answers only move one way -- a given
    //! up capture stays given up, the serial cursor only grows -- so a `false` here stays false, whatever the sweep and
    //! the pass do after: the workers may leave on it.
    bool late_useful() const noexcept {
        const size_t pos = late_pos_.load(std::memory_order_relaxed);
        for (size_t j = pos; j < late_revisit_.size(); ++j) {
            const uint32_t tx = late_revisit_[j];
            if (table_.serial_cursor() <= tx && table_.capture_state(tx) != ReuseTable::CaptureState::kNone) return true;
        }
        return false;
    }

    //! The candidate to predict next: the lowest one there is, that the serial pass has not passed. It is not claimed
    //! here -- the prediction decides whether it is run at all, and two threads may ask the map about the same
    //! candidate; the claim settles which of their verdicts stands. Waits while second captures can still be published
    //! (a thread of the second round is still at work), for one of them may make a candidate. kNoTx: none is left and
    //! none can come, or `cancel`.
    uint32_t pick3(const std::atomic<bool>& cancel) noexcept {
        for (;;) {
            if (cancel.load(std::memory_order_relaxed)) return kNoTx;
            flush_fed3();  // --fed-defer: a fed said while the queue was empty can wake a candidate; ask again
            for (uint32_t tx = 0; tx < n_; ++tx) {
                if (table_.state3(tx) != ReuseTable::kR3Queued) continue;
                if (table_.serial_cursor() > tx) {
                    // The serial pass is past it: it would only be thrown away. Strictly past -- cursor == tx is the
                    // pass AT the transaction (serial_reached is said before await3 asks, processor.cpp).
                    if (table_.skip3(tx)) r3_late_.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                return tx;
            }
            if (r2_done_.load(std::memory_order_acquire) == r2_started_.load(std::memory_order_acquire)) return kNoTx;
            std::this_thread::sleep_for(std::chrono::microseconds(50));
        }
    }

    //! Puts `cap` in the twice-updated map for `tx` -- its second capture, or what the serial pass did -- and wakes the
    //! candidates behind it that it can have made stale. `real`: what the serial pass did, which no capture replaces.
    void supersede3(uint32_t tx, const TxCapture& cap, bool real, bool unless_real = false) {
        if (fed_defer_) flush_fed3();  // the deferred supersedes stand where they would without the flag
        await_map3_fill();             // --map3-async: a second capture takes its place after the first ones are in
        if (map3_.supersede(tx, cap, real, unless_real) || !unless_real) wake_stale(tx, cap);
    }

    //! --fed-defer: `cap` (what the serial pass did) takes `tx`'s place in the twice-updated map, and the candidates
    //! behind it are woken, once a reader of the map asks for it (flush_fed3) -- the map's own supersede has already
    //! run on the fed thread. The capture is moved, not copied.
    void defer_fed3(uint32_t tx, TxCapture&& cap) {
        const std::lock_guard lk{fed_mu_};
        fed_pending_.push_back(FedEntry{tx, std::move(cap)});
        fed_pending_n_.store(fed_pending_.size(), std::memory_order_release);
    }

    //! --fed-defer: applies what the fed hook deferred, in the order it was said. A reader of the twice-updated map
    //! calls this before it asks; no-op with the flag off or nothing pending.
    void flush_fed3() noexcept {
        if (!fed_defer_ || fed_pending_n_.load(std::memory_order_acquire) == 0) return;
        std::vector<FedEntry> take;
        {
            const std::lock_guard lk{fed_mu_};
            take.swap(fed_pending_);
            fed_pending_n_.store(0, std::memory_order_release);
        }
        if (take.empty()) return;
        await_map3_fill();
        for (FedEntry& e : take) {
            try {
                map3_.supersede(e.tx, e.cap, true);
                wake_stale(e.tx, e.cap);
            } catch (...) {
                // a help only: a map that could not take it leaves the candidates their old answers
            }
        }
    }

    //! What the map's new versions for `tx` mean to the candidates behind it: one whose second capture the map now
    //! disagrees with -- because what `cap` writes is not what that capture read -- is predicted to fail its check after
    //! all, and is queued again to be asked once more. Every caller holds a catch (work's, fed's), so a prediction that
    //! could not be made leaves the candidate as it was.
    void wake_stale(uint32_t tx, const TxCapture& cap) {
        for (uint32_t j = tx + 1; j < n_; ++j) {
            if (table_.state3(j) != ReuseTable::kR3Clean) continue;
            if (!touches(table_.slot2(j), block_.transactions[j], cap, table_.per_field)) continue;
            (void)table_.wake3(j);
        }
    }

    //! Whether what `made` writes can make the second capture `cand` stale: the check of a capture compares what it
    //! recorded with the state, and what the state gains here is `made`'s diff. A balance or a nonce the transaction did
    //! not observe is a delta to the check (rebased_diff moves it onto today's), so only what it observed exactly -- a
    //! slot it read, the existence or the code of an account, a balance or a nonce it read, a threshold it checked --
    //! can make it stale. Not noexcept: it can be out of memory (AccountCheck), and every caller holds a catch.
    bool touches(const TxCapture& cand, const Transaction& cand_txn, const TxCapture& made, bool per_field) const {
        const AccountCheck check{cand, cand_txn, per_field};
        for (const auto& d : made.diff.deleted_accounts) {
            for (const auto& r : cand.accounts) {
                if (r.addr == d) return true;  // existence is always compared
            }
            for (const auto& s : cand.slots) {
                if (s.addr == d) return true;  // its storage went with it
            }
        }
        for (const auto& e : made.diff.modified_accounts) {
            for (const auto& [key, value] : e.modified_storage) {
                for (const auto& s : cand.slots) {
                    if (s.addr == e.addr && s.key == key) return true;  // the slot is compared exactly
                }
            }
            const TxCapture::AccountRead* r = nullptr;
            for (const auto& x : cand.accounts) {
                if (x.addr == e.addr) {
                    r = &x;
                    break;
                }
            }
            if (r == nullptr) continue;
            if (!r->value.has_value()) return true;             // it saw the account absent
            if (e.code) return true;                            // the code hash is always compared; it may wipe storage
            if (check.balance_exact(e.addr) || check.has_threshold(e.addr)) return true;
            if (check.nonce_exact(e.addr)) return true;
            if ((e.nonce == 0) != (r->value->nonce == 0)) return true;  // nonce0 is compared when a field is a delta
            if (r->value->code_hash == evmone::state::Account::EMPTY_CODE_HASH &&
                ((e.nonce == 0 && e.balance == 0) != (r->value->nonce == 0 && r->value->balance == 0))) {
                return true;  // ...and so is the emptiness of a codeless account
            }
        }
        return false;
    }

    ReuseTable& table_;
    const Block& block_;
    const bool round3_;
    const bool late_sweep_;          //!< --respec-late-sweep: the sweep kept going while the pass runs (sweep_late)
    const bool map3_async_;          //!< --map3-async: the second map's fill is the rounds' pool's job (map3_fill)
    const bool fed_defer_;           //!< --fed-defer: the fed hook's twice-updated supersede waits for map3_'s readers
    VersionMap map_;
    VersionMap map3_;                //!< round three: the twice-updated map; empty sweep unless round3_
    std::mutex fed_mu_;              //!< --fed-defer: the fed thread appends, a pool thread swaps (flush_fed3)
    std::vector<FedEntry> fed_pending_;
    std::atomic<size_t> fed_pending_n_{0};  //!< --fed-defer: the entries in fed_pending_, for the flush's fast skip
    std::vector<FillEntry> fill_;    //!< --map3-async: what map3_fill adds, in the sweep's order
    std::atomic<bool> fill_ready_{false};  //!< --map3-async: the fill is complete (or will not come)
    std::vector<uint32_t> jobs_;     //!< the queued transactions, ascending; reserved to n_, so a job's place stands
    std::atomic<size_t> jobs_end_{0};  //!< the jobs published so far: the sweep appends while the rounds pick
    std::vector<uint32_t> deps_;     //!< for job k, the writers deps_[dep_off_[k]..dep_off_[k + 1])
    std::vector<uint32_t> dep_off_;
    std::vector<uint8_t> queued_;    //!< by transaction, queued (the sweep's own bookkeeping)
    uint32_t cursor_{0};             //!< the sweep's place over the transactions
    // --sweep-in-wait: the captures prepared in the barrier's wait (by transaction: 1 prepared, 2 could not be),
    // the sweep's place over them, and its figures for the meter.
    bool sweep_in_wait_{false};
    std::vector<VersionMap::Prepared> prep_;
    std::vector<uint8_t> prepared_;
    uint32_t prep_pos_{0}, prepared_n_{0}, sw_wait_txs_{0};
    uint64_t sw_wait_ns_{0};
    std::vector<uint32_t> late_revisit_;  //!< the first captures the plan's sweep found unpublished
                                          //!< (--respec-late-sweep): sweep_late revisits them, ascending, as
                                          //!  they publish; made once, by plan(), before any thread of the run
    std::atomic<size_t> late_pos_{0};     //!< the revisit the late sweep stands on (its own progress, which
                                          //!< pick's wait reads to know when the sweep is out of work)
    std::atomic<bool> sweep_done_{false};  //!< the sweep is complete: no more jobs will be queued
    uint32_t n_{0};                  //!< the transactions the plan covers: table_.size() against the block's
    std::atomic<uint32_t> run_{0}, invalid_{0}, late_{0}, stale_{0}, left_{0};
    std::atomic<uint32_t> r3_run_{0}, r3_invalid_{0}, r3_late_{0}, r3_left_{0}, r3_gated_{0};
    std::atomic<uint32_t> r3_predicted_{0}, r3_clean_{0}, r3_queued_{0};
    std::atomic<uint32_t> r2_started_{0}, r2_done_{0};  //!< the second round's threads, for pick3's wait
    std::atomic<uint32_t> predicted_{0}, unmodelled_{0}, uncertain_{0};  //!< the plan's and the late sweep's
    std::atomic<uint32_t> gas_out_{0};  //!< modelled conflicts the gas rule kept out of the queue (plan, late sweep)
    std::atomic<uint32_t> gas_in_{0};   //!< jobs queued only because by_used_ (declared over kMaxJobGas)
    std::atomic<uint32_t> heavy_{0};    //!< second captures that used more than kMaxJobGas
    bool by_used_{false};               //!< --respec-job-gas used; read by the plan, the late sweep and round three
    uint32_t plan_predicted_{0};     //!< what the plan's sweep had predicted (the late sweep's own is the difference)
    uint32_t plan_queued_{0};        //!< ...and queued
    uint64_t map_ns_{0};
    uint64_t begin_ns_{0};   //!< plan_begin's own wall (--respec-plan-begin-early runs it in the barrier)
    uint64_t late_ns_{0};    //!< the time the sweep took (plan's sweep alone in the early mode)
    uint64_t late_sweep_ns_{0};      //!< the time the late sweep spent beside the pass (0 without the flag)
    // --sweep-meter: the plan sweep's split (written by sweep_from alone, one thread).
    bool sw_meter_{false};
    uint64_t sw_pred_ns_{0}, sw_add_ns_{0}, sw_deps_ns_{0}, sw_jobs_ns_{0};
    // --log-detail chain meter, written by the plan's sweep only: noted txs, 1 = uncertain-only, their deps (CSR).
    bool cm_on_{false}, cm_ok_{true};
    uint32_t cm_unpub_{0};
    std::vector<uint32_t> cm_tx_, cm_off_, cm_deps_;
    std::vector<uint8_t> cm_unc_;
};

}  // namespace silkworm

#endif  // HOST_EXEC
