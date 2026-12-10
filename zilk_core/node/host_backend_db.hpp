// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Adapter: HostDb -> the HostBackend port that DirectState reads through.
// The port lives in core/ (state_zz/host_backend.hpp); this is its only
// production implementation.

#pragma once

#include <chrono>

#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/node/block_read_memo.hpp>
#include <zilk_core/node/crit_read_gate.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/prefetch.hpp>
#include <zilk_core/node/slot_track.hpp>
#include <zilk_core/node/fill_warm.hpp>
#include <zilk_core/node/warm_recorder.hpp>

#include <bit>
#include <memory>
#include <string>
#include <cstring>
#include <optional>
#include <utility>
#include <vector>
#include <zilk_core/core/state_zz/host_backend.hpp>
#include <zilk_core/core/trie_zz/acct_meter.hpp>
#include <zilk_core/core/execution/task_meter.hpp>  // steady_wall_ns, thread_major_faults (--log-detail §1.7.3)
#include <zilk_core/print.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/trie_reader.hpp>

namespace zilkworm::host {

//! Test only: stands in for a slow flat-cache probe, in the seat the probe's cost takes --
//! before the hit/miss switch, so outside the misses' window (and inside it on the old
//! code). Null in production; a failing test must clear it.
inline void (*probe_slow_hook_for_test)() = nullptr;

//! --log-detail (redesign-r2-io.md §1.7.3): one backend's cold reads that reached
//! mdbx, by table: how many, what they waited, and the histogram of the major
//! faults one read took (0 = the pages were there after all, 1, 2, 3 or more).
//! One fault sample per read, on the reading thread; plain members, one backend
//! belongs to one thread.
struct MissHist {
    uint64_t n{0};
    uint64_t ns{0};      //!< the reads' wall: the brackets around the database calls, the meter's own cost outside them
    uint64_t fns{0};     //!< of ns, the reads that took a major fault
    uint64_t own_ns{0};  //!< the meter's own measured cost: the wall around each read's fault sample
    uint64_t absent{0};  //!< of the reads, the ones whose lookup found no row (flat_miss_absent's total)
    uint64_t stat{0};    //!< of the reads, a block tx's sender/`to` (acc) or such an account's code (code)
    uint32_t h[4]{0, 0, 0, 0};
    void add(uint64_t a_wall, uint64_t b_wall, uint64_t own, uint64_t mf) noexcept {
        ++n;
        const uint64_t wall = b_wall >= a_wall ? b_wall - a_wall : 0;
        ns += wall;
        if (mf != 0) fns += wall;
        own_ns += own;
        ++h[mf > 3 ? 3 : static_cast<size_t>(mf)];
    }
};

//! One block's sums of its backends' MissHist, by table: relaxed atomics, only
//! sums are read, and only after every thread that held a backend has been joined.
struct MissHistTotals {
    struct Table {
        std::atomic<uint64_t> n{0}, ns{0}, fns{0}, h0{0}, h1{0}, h2{0}, h3{0}, absent{0}, stat{0};
        void add(const MissHist& m) noexcept {
            n.fetch_add(m.n, std::memory_order_relaxed);
            stat.fetch_add(m.stat, std::memory_order_relaxed);
            ns.fetch_add(m.ns, std::memory_order_relaxed);
            fns.fetch_add(m.fns, std::memory_order_relaxed);
            h0.fetch_add(m.h[0], std::memory_order_relaxed);
            h1.fetch_add(m.h[1], std::memory_order_relaxed);
            h2.fetch_add(m.h[2], std::memory_order_relaxed);
            h3.fetch_add(m.h[3], std::memory_order_relaxed);
            absent.fetch_add(m.absent, std::memory_order_relaxed);
        }
    };
    Table acc, slot, code, node;
};

//! The block's tx senders and `to`s as a 2-hash bloom (8192 bits): ~2% false positives at 600 addresses.
struct StaticBloom {
    static constexpr uint32_t kBits = 8192;
    uint64_t w[kBits / 64]{};
    static std::pair<uint32_t, uint32_t> idx(const evmc::address& a) noexcept {
        uint64_t x, y;
        uint32_t z;
        std::memcpy(&x, a.bytes, 8);
        std::memcpy(&y, a.bytes + 8, 8);
        std::memcpy(&z, a.bytes + 16, 4);
        uint64_t h = x ^ std::rotl(y, 21) ^ (uint64_t{z} * 0x9E3779B97F4A7C15ull);
        h ^= h >> 33;  // murmur3 fmix64
        h *= 0xff51afd7ed558ccdull;
        h ^= h >> 33;
        h *= 0xc4ceb9fe1a85ec53ull;
        h ^= h >> 33;
        return {static_cast<uint32_t>(h % kBits), static_cast<uint32_t>((h >> 32) % kBits)};
    }
    void clear() noexcept { std::memset(w, 0, sizeof w); }
    void add(const evmc::address& a) noexcept {
        const auto [i, j] = idx(a);
        w[i / 64] |= uint64_t{1} << (i % 64);
        w[j / 64] |= uint64_t{1} << (j % 64);
    }
    bool has(const evmc::address& a) const noexcept {
        const auto [i, j] = idx(a);
        return ((w[i / 64] >> (i % 64)) & 1) != 0 && ((w[j / 64] >> (j % 64)) & 1) != 0;
    }
};

//! --p4-double-read (TEMP): flat-cache hits, the first read's wall and an immediate second lookup's (ns).
struct DoubleRead {
    uint64_t n{0}, first_ns{0}, second_ns{0};
};

//! Binds a HostDb and one read transaction for the duration of a block.
//!
//! The transaction is the block's MVCC snapshot: every read is as of the parent
//! block, which is what makes the recorded values pre-block values (unit 06
//! I-11) and therefore what makes the witness and the undo journal correct.
class DbHostBackend final : public ::zilkworm::HostBackend {
  public:
    //! `verify_trie`: unit 17 stage 3a's cross-check -- read every account
    //! out of the trie as well and compare. Diagnostic only, and expensive: a
    //! trie descent is ~7 random page reads plus a keccak per account read,
    //! where the flat row is one. It ran for days with zero disagreements
    //! and is off by default; the per-block log carries the read counts and
    //! the time they cost instead.
    DbHostBackend(const HostDb& db, const HostDb::Txn& txn, bool verify_trie = false) noexcept
        : db_{db}, txn_{txn}, verify_trie_{verify_trie} {}
    ~DbHostBackend() {
        if (memo_put_ != nullptr) memo_put_->add_puts(memo_ticket_, memo_puts_);
    }

    //! --crit-read-gate: the role this backend's database calls take in the gate (null: none).
    void set_crit_gate(CritReadGate* g, CritReadGate::Role role) noexcept {
        crit_gate_ = g;
        crit_role_ = role;
    }

    //! What execution asked the database for, and how long it waited. With a
    //! flat cache, `accounts`, `slots` and `codes` count the reads that reached
    //! mdbx (the cache's misses) and the `*_hits` the ones it answered; without
    //! one, every read is a database read, as before.
    //!
    //! The nanoseconds are split along the same line as the counts: `*_ns` is the
    //! time in the reads that reached mdbx and pairs with the counts above it,
    //! `*_hit_ns` the time in the ones the cache answered. It has to be this way
    //! round: a block whose every read the cache served has zero database reads,
    //! and its wait for them is not time spent in the database. backend_reads()
    //! still reports the time in all of them, since its counts do.
    struct ReadStats {
        size_t accounts{0}, slots{0}, codes{0};
        size_t account_hits{0}, slot_hits{0}, code_hits{0};
        //! Of the misses, the ones whose lookup found no row (flat_miss_absent's engine share;
        //! the engine thread's backend, the check's reads included).
        size_t absent_accounts{0}, absent_slots{0};
        size_t memo_hits{0};  //!< --read-memo: of the *_hits, the ones the block memo answered
        uint64_t account_ns{0}, slot_ns{0}, code_ns{0};
        uint64_t account_hit_ns{0}, slot_hit_ns{0}, code_hit_ns{0};
    };
    const ReadStats& read_stats() const noexcept { return reads_; }

    //! The same counters as the serial pass's meter takes them (silkworm::SerialStats::probe), per kind: the reads that
    //! reached this backend (the flat cache's hits and misses; all of them without a cache), the ones the database answered
    //! (its misses), and their time: the hit half is the whole window, the miss half the mdbx call alone (the probe, the
    //! fill and the trie cross-check are the lap's, not the db half's).
    ::silkworm::BackendReads backend_reads() const noexcept {
        using Reads = ::silkworm::BackendReads;
        Reads r;
        r.calls[Reads::kAccount] = reads_.accounts + reads_.account_hits;
        r.calls[Reads::kSlot] = reads_.slots + reads_.slot_hits;
        r.calls[Reads::kCode] = reads_.codes + reads_.code_hits;
        r.db[Reads::kAccount] = reads_.accounts;
        r.db[Reads::kSlot] = reads_.slots;
        r.db[Reads::kCode] = reads_.codes;
        r.wait_ns = reads_.account_ns + reads_.slot_ns + reads_.code_ns +
                    reads_.account_hit_ns + reads_.slot_hit_ns + reads_.code_hit_ns;
        return r;
    }

    //! Rows execution reads are asked of this cache first, and what mdbx answers
    //! for the ones it lacks is offered to it. A hit is the answer mdbx would give
    //! for the same row at this transaction's snapshot -- which is why the reader
    //! must have been taken before the transaction was begun (FlatCache). Inert by
    //! default.
    void set_flat_cache(FlatCache::Reader r) noexcept { flat_ = r; }
    //! --read-memo, the engine's backend: `m` is asked before the flat cache (null: off).
    void set_memo_reader(const BlockReadMemo* m) noexcept { memo_read_ = m; }
    //! --read-memo, a worker's backend: every answer is offered to `m` when its snapshot is the engine's
    //! (BlockReadMemo::ticket). False: not taken.
    bool set_memo_putter(BlockReadMemo* m) noexcept {
        memo_ticket_ = m != nullptr && txn_.overlay() == nullptr ? m->ticket(txn_.id()) : 0;
        memo_put_ = memo_ticket_ != 0 ? m : nullptr;
        return memo_put_ != nullptr;
    }
    //! --ser-trace: the database reads from now on are appended to `v` (null: stop).
    void set_cold_log(std::vector<::silkworm::ColdRead>* v) noexcept { cold_log_ = v; }
    //! Z6M_RACE_COVER (rig test hook): every key that reaches mdbx goes to `l` (null: nothing).
    void set_cold_keys(::silkworm::ColdKeyLog* l) noexcept { cold_keys_ = l; }

    bool get_account(const evmc::address& addr, ::zilkworm::Account& out) const noexcept override {
        const auto t0 = std::chrono::steady_clock::now();
        std::optional<AccountRow> row;
        AccountRow held;
        bool from_db = false;
        uint64_t miss_ns = 0;
        if (probe_slow_hook_for_test != nullptr) probe_slow_hook_for_test();  // the probe's seat
        warm_note_account(addr);
        const auto memo = memo_read_ != nullptr ? memo_read_->get_account(addr, held) : BlockReadMemo::Hit::kMiss;
        if (memo != BlockReadMemo::Hit::kMiss) {
            if (memo == BlockReadMemo::Hit::kPresent) row = held;
            ++reads_.account_hits;
            ++reads_.memo_hits;
        } else switch (flat_.account(addr, held)) {
            case FlatCache::Hit::kPresent:
                row = held;
                ++reads_.account_hits;
                break;
            case FlatCache::Hit::kAbsent:
                ++reads_.account_hits;
                break;
            case FlatCache::Hit::kMiss: {
                // --log-detail (§1.7.3): the cold read, timed and fault-counted; the cache's
                // fill after it is not the drive's wait.
                MissHist* mh = miss_meter_(miss_acc_);
                MissMeter m{mh, &mf_last_};
                const auto tm0 = std::chrono::steady_clock::now();  // the window opens past the cache's probe
                {
                    const CritReadGate::ReadScope gate_scope{crit_gate_, crit_role_};
                    row = db_.get_account(txn_, addr);
                }
                m.end();
                if (warm_on()) warm_miss(WarmKey::account(addr));
                miss_ns = static_cast<uint64_t>((std::chrono::steady_clock::now() - tm0).count());
                if (mh != nullptr && !row) ++mh->absent;  // flat_miss_absent's total (the meter's gate)
                if (mh != nullptr && static_ != nullptr && static_->has(addr)) {
                    ++mh->stat;
                    if (row && row->code_hash != ::silkworm::kEmptyHash) note_static_code_(row->code_hash);
                }
                if (cold_log_ != nullptr) log_cold_(0, addr, {}, t0);
                if (cold_keys_ != nullptr) cold_keys_->note(0, addr, {});
                flat_.fill_account(addr, row);
                ++reads_.accounts;
                if (!row) ++reads_.absent_accounts;  // flat_miss_absent's engine share
                from_db = true;
                break;
            }
        }
        if (memo_put_ != nullptr) memo_puts_ += memo_put_->put_account(memo_ticket_, addr, row);
        if (verify_trie_) verify_against_trie_(addr, row);
        // The halves pair with the counts: account_hit_ns is the whole window (the cache's probe is the
        // hits' work, the trie cross-check included), account_ns the miss case's -- the mdbx call, the
        // meter's own cost inside it (miss_own_ns() leaves it at the db_* subtraction).
        const auto ns = static_cast<uint64_t>((std::chrono::steady_clock::now() - t0).count());
        if (from_db) reads_.account_ns += miss_ns; else reads_.account_hit_ns += ns;
        if (dbl_ != nullptr && !from_db) {
            const auto t2 = std::chrono::steady_clock::now();
            AccountRow again;
            (void)flat_.account(addr, again);
            dbl_note_(ns, t2);
        }
        if (!row) return false;
        out = row->to_pod(addr);  // stamps the pre-block leaf RLP (seam A)
        return true;
    }

    //! Unit 17 stage 3a. Reads the same account out of the trie and compares.
    //!
    //! The flat row is still the answer; this only observes. The point is to
    //! establish, against real chain data rather than a fixture of my own, that
    //! the trie descent agrees with the table it is meant to replace -- and
    //! comparing two independent sources is the only check that can catch a
    //! systematic error in either.
    struct TrieAgreement {
        size_t agree{0};
        size_t absent_agree{0};
        size_t value_disagree{0};
        size_t presence_disagree{0};
        size_t missing_node{0};
        size_t malformed{0};
        size_t reads{0};
    };
    const TrieAgreement& trie_agreement() const noexcept { return agree_; }

    bool get_storage(const evmc::address& addr, const evmc::bytes32& key,
                     evmc::bytes32& out) const noexcept override {
        const auto t0 = std::chrono::steady_clock::now();
        std::optional<evmc::bytes32> v;
        evmc::bytes32 held{};
        bool from_db = false;
        uint64_t miss_ns = 0;
        if (probe_slow_hook_for_test != nullptr) probe_slow_hook_for_test();  // the probe's seat
        warm_note_slot(addr, key);
        const auto memo = memo_read_ != nullptr ? memo_read_->get_storage(addr, key, held) : BlockReadMemo::Hit::kMiss;
        if (memo != BlockReadMemo::Hit::kMiss) {
            if (memo == BlockReadMemo::Hit::kPresent) v = held;
            ++reads_.slot_hits;
            ++reads_.memo_hits;
            slot_touch(addr, key);
        } else switch (flat_.storage(addr, key, held)) {
            case FlatCache::Hit::kPresent:
                v = held;
                ++reads_.slot_hits;
                slot_touch(addr, key);  // --hot-warm: the cache hides the hottest slots from HostDb
                break;
            case FlatCache::Hit::kAbsent:
                ++reads_.slot_hits;
                slot_touch(addr, key);
                break;
            case FlatCache::Hit::kMiss: {
                MissHist* mh = miss_meter_(miss_slot_);
                MissMeter m{mh, &mf_last_};
                const auto tm0 = std::chrono::steady_clock::now();  // the window opens past the cache's probe
                {
                    const CritReadGate::ReadScope gate_scope{crit_gate_, crit_role_};
                    v = db_.get_storage(txn_, addr, key);  // touches the slot itself
                }
                m.end();
                if (warm_on()) warm_miss(WarmKey::slot(addr, key));
                miss_ns = static_cast<uint64_t>((std::chrono::steady_clock::now() - tm0).count());
                if (mh != nullptr && !v) ++mh->absent;  // flat_miss_absent's total (the meter's gate)
                if (cold_log_ != nullptr) log_cold_(1, addr, key, t0);
                if (cold_keys_ != nullptr) cold_keys_->note(1, addr, key);
                flat_.fill_storage(addr, key, v);
                ++reads_.slots;
                if (!v) ++reads_.absent_slots;  // flat_miss_absent's engine share
                from_db = true;
                break;
            }
        }
        if (memo_put_ != nullptr) memo_puts_ += memo_put_->put_storage(memo_ticket_, addr, key, v);
        const auto ns = static_cast<uint64_t>((std::chrono::steady_clock::now() - t0).count());
        if (from_db) reads_.slot_ns += miss_ns; else reads_.slot_hit_ns += ns;
        if (dbl_ != nullptr && !from_db) {
            const auto t2 = std::chrono::steady_clock::now();
            evmc::bytes32 again{};
            (void)flat_.storage(addr, key, again);
            dbl_note_(ns, t2);
        }
        if (!v) {
            out = evmc::bytes32{};
            return false;
        }
        out = *v;
        return true;
    }

    ByteView get_code(const evmc::bytes32& code_hash,
                        std::shared_ptr<const Bytes>* keep = nullptr) const noexcept override {
        const auto t0 = std::chrono::steady_clock::now();
        ByteView out{};
        bool from_db = false;
        uint64_t miss_ns = 0;
        if (probe_slow_hook_for_test != nullptr) probe_slow_hook_for_test();  // the probe's seat
        // A body the cache holds is kept alive by this backend, not by the cache,
        // which may evict it at once: the port promises a view that stays valid for
        // the block, and the mdbx view it replaces did so for the transaction.
        if (auto held = flat_.code(code_hash)) {
            try {
                held_codes_.push_back(held);
                out = ByteView{held->data(), held->size()};
                ++reads_.code_hits;
                if (keep != nullptr) *keep = held;
            } catch (...) {
                // No memory to keep it alive: it is read from mdbx below.
            }
        }
        if (out.empty()) {
            MissHist* mh = miss_meter_(miss_code_);
            MissMeter m{mh, &mf_last_};
            const auto tm0 = std::chrono::steady_clock::now();  // the window opens past the cache's probe
            const auto c = [&] {
                const CritReadGate::ReadScope gate_scope{crit_gate_, crit_role_};
                return db_.get_code(txn_, code_hash);
            }();
            m.end();
            if (mh != nullptr && is_static_code_(code_hash)) ++mh->stat;
            if (warm_on()) warm_miss(WarmKey::code(code_hash));
            miss_ns = static_cast<uint64_t>((std::chrono::steady_clock::now() - tm0).count());
            if (cold_log_ != nullptr) log_cold_(2, {}, code_hash, t0);
            if (cold_keys_ != nullptr) cold_keys_->note(2, {}, code_hash);
            ++reads_.codes;
            from_db = true;
            if (c) {
                // The block's own body, whether the fill copied it or the cache already held one.
                const auto filled = flat_.fill_code(code_hash, *c);
                if (keep != nullptr) *keep = filled;
                out = *c;
            }
        }
        const auto ns = static_cast<uint64_t>((std::chrono::steady_clock::now() - t0).count());
        if (from_db) reads_.code_ns += miss_ns; else reads_.code_hit_ns += ns;
        if (dbl_ != nullptr && !from_db) {
            const auto t2 = std::chrono::steady_clock::now();
            (void)flat_.code(code_hash);
            dbl_note_(ns, t2);
        }
        warm_note_code(code_hash, out.size());
        fill_note_code(code_hash);  // --fill-warm's executed-by-count rank
        return out;
    }

    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override {
        // --catchup-commit-batch: the catch-up overlay answers before mdbx (HostDb::get_node),
        // and what it answers is not a cold read. One extra lookup per node read on a batch
        // block, none otherwise (the transaction holds no overlay).
        if (const auto* o = txn_.overlay(); o != nullptr && o->node(h) != nullptr) {
            const CritReadGate::ReadScope gate_scope{crit_gate_, crit_role_};
            return db_.get_node(txn_, h);
        }
        MissMeter m{miss_meter_(miss_node_), &mf_last_};
        const CritReadGate::ReadScope gate_scope{crit_gate_, crit_role_};
        return db_.get_node(txn_, h);
    }

    std::optional<std::pair<evmc::bytes32, ByteView>>
    get_node_at(const evmc::bytes32& owner, std::span<const uint8_t> path) const noexcept override {
        return node_read_<std::optional<std::pair<evmc::bytes32, ByteView>>>(
            owner, path, [&] { return db_.get_node_at(txn_, owner, path); });
    }

    //! get_node_at with the reason of a miss (HostDb::node_at), behind the same cache and meter.
    std::expected<std::pair<evmc::bytes32, ByteView>, TrieFault>
    node_at(const evmc::bytes32& owner, std::span<const uint8_t> path) const noexcept override {
        return node_read_<std::expected<std::pair<evmc::bytes32, ByteView>, TrieFault>>(
            owner, path, [&] { return db_.node_at(txn_, owner, path); });
    }

    //! Per-block cache of trie nodes the prefetch read, served before mdbx.
    //! `locked`: the cache is still being filled by other threads (its reads take the shard's lock).
    void set_node_cache(const prefetch::NodeCache* c, bool locked = false) noexcept {
        node_cache_ = c;
        cache_locked_ = locked;
    }
    size_t node_cache_hits() const noexcept { return cache_hits_; }
    size_t node_cache_misses() const noexcept { return cache_misses_; }

    //! --log-detail (§1.7.3): on, every read that reaches mdbx is timed and
    //! fault-counted on the reading thread (miss_hist); off, nothing is sampled.
    void set_detail(bool on) noexcept { detail_ = on; }
    bool detail() const noexcept { return detail_; }
    //! coldmiss_static's classifier (read-only for the block; null: none).
    void set_static(const StaticBloom* b) noexcept { static_ = b; }
    //! --p4-double-read: hits are read twice into `d` (null: off).
    void set_double_read(DoubleRead* d) noexcept { dbl_ = d; }
    //! The block's totals take this backend's four histograms, each into its table
    //! (relaxed adds). The owner calls it once, when its threads are done with the backend.
    void join_miss_hist(MissHistTotals& t) const noexcept {
        t.acc.add(miss_acc_);
        t.slot.add(miss_slot_);
        t.code.add(miss_code_);
        t.node.add(miss_node_);
    }

    //! --log-detail (§1.7.3): the meter's own measured cost, per table -- the wall around
    //! each read's fault sample, which the ReadStats miss windows of this backend contain
    //! (the meter only runs on the reads that reached mdbx, and so does this cost).
    //! Whoever reports those windows' waits subtracts it, so no reported wait carries the
    //! meter. Zero with the flag off (nothing was sampled); plain members, the owner's
    //! thread only.
    struct MissOwn {
        uint64_t acc{0}, slot{0}, code{0}, node{0};
    };
    MissOwn miss_own_ns() const noexcept {
        return {miss_acc_.own_ns, miss_slot_.own_ns, miss_code_.own_ns, miss_node_.own_ns};
    }

    //! --log-detail (§1.7.2): the cold-read sums as the meter's own brackets hold them
    //! (accounts, slots, codes), for the awaited capture: `n` and `ns` are exactly what
    //! the run's reads counted and waited, with no meter inside -- the ReadStats miss
    //! windows cover the meter too -- and `own_ns` (all four tables) is the meter's own
    //! measured cost inside the run, for whoever reports the run's wall and CPU. The
    //! worker's backend is one thread's, so the deltas taken around a run are that run's.
    struct MissRun {
        uint64_t ns{0};
        uint64_t own_ns{0};
        size_t n{0};
        size_t absent_acc{0}, absent_slot{0};  //!< the run's misses that found no row, by table
    };
    MissRun miss_run() const noexcept {
        return {miss_acc_.ns + miss_slot_.ns + miss_code_.ns,
                miss_acc_.own_ns + miss_slot_.own_ns + miss_code_.own_ns + miss_node_.own_ns,
                miss_acc_.n + miss_slot_.n + miss_code_.n,
                miss_acc_.absent, miss_slot_.absent};
    }

  private:
    //! A node read behind the prefetch cache, then the overlay (not a cold read), then the metered store read.
    template <class R, class Read>
    R node_read_(const evmc::bytes32& owner, std::span<const uint8_t> path, Read&& read) const noexcept {
        if (node_cache_ != nullptr) {
            if (auto hit = cache_locked_ ? node_cache_->get_locked(owner, path) : node_cache_->get(owner, path)) {
                ++cache_hits_;
                return R{*hit};
            }
            ++cache_misses_;
        }
        AcctMeter::db_read();  // a node read that reached the store: a cache miss, or no cache
        StorMeter::db_read();
        if (const auto* o = txn_.overlay(); o != nullptr && o->node_at(owner, path).rlp != nullptr) {
            const CritReadGate::ReadScope gate_scope{crit_gate_, crit_role_};
            return read();
        }
        HostDb::set_read_site(HostDb::kSiteBackend);
        MissMeter m{miss_meter_(miss_node_), &mf_last_};
        R r = [&] {
            const CritReadGate::ReadScope gate_scope{crit_gate_, crit_role_};
            return read();
        }();
        m.end();
        HostDb::set_read_site(HostDb::kSiteOther);
        return r;
    }

    //! The reading thread's majflt as of the last metered sample on it: one backend is
    //! one thread's, and all of the thread's database reads are metered, so the faults
    //! between two samples are the read in between. Shared by all four tables (a fault
    //! is counted once, wherever the read went); faults between two metered reads -- a
    //! fill, say -- are the following read's. No swap on the rigs: nothing else faults.
    struct MfCache {
        uint64_t last{0};
        bool seeded{false};
    };
    mutable MfCache mf_last_;
    //! --log-detail: one cold read that reached mdbx, timed and fault-counted on this
    //! thread into its table's histogram. A null hist (the flag off) samples nothing.
    //!
    //! The meter's own cost is one fault sample per read, not one pair: the reading
    //! thread's majflt is cached between reads (the backend's MfCache, above -- the
    //! backend is one thread's), so the sample is taken once, after the read, and the
    //! faults since the previous sample are this read's. The bracket around the read
    //! is two clock reads (cheap, vDSO), and it closes before the fault sample is
    //! taken, so `ns` carries no meter; the wall around the sample itself is measured
    //! too (own, above), so whoever reports a run's wall can leave the meter out.
    struct MissMeter {
        MissHist* h;
        MfCache* mf;
        uint64_t a_wall;
        explicit MissMeter(MissHist* h_, MfCache* mf_) noexcept : h(h_), mf(mf_), a_wall(0) {
            if (h == nullptr) return;
            if (!mf->seeded) {  // this read's fault window opens here, before the read
                mf->last = thread_major_faults();
                mf->seeded = true;
            }
            a_wall = steady_wall_ns();
        }
        //! Ends the meter before the callee's own follow-up (the flat cache's fill), which
        //! is not the drive's wait. The destructor is for the throw paths.
        void end() noexcept {
            if (h == nullptr) return;
            const uint64_t b_wall = steady_wall_ns();       // the read's bracket closes here: ns is the call alone
            const uint64_t mf_now = thread_major_faults();  // the meter's one expensive read, after the bracket
            if (meter_slow_hook_for_test != nullptr) meter_slow_hook_for_test();
            const uint64_t c_wall = steady_wall_ns();       // the wall from b to c is the meter's own cost
            h->add(a_wall, b_wall, c_wall >= b_wall ? c_wall - b_wall : 0,
                   mf_now >= mf->last ? mf_now - mf->last : 0);
            mf->last = mf_now;
            h = nullptr;
        }
        ~MissMeter() { end(); }
        MissMeter(const MissMeter&) = delete;
        MissMeter& operator=(const MissMeter&) = delete;
    };
    MissHist* miss_meter_(MissHist& m) const noexcept { return detail_ ? &m : nullptr; }

    void verify_against_trie_(const evmc::address& addr,
                              const std::optional<AccountRow>& row) const noexcept {
        if (!root_loaded_) {
            root_ = db_.get_meta(txn_).state_root;
            root_loaded_ = true;
        }
        const auto key = std::bit_cast<evmc::bytes32>(::silkworm::keccak256(
            ByteView{addr.bytes, sizeof addr.bytes}));
        const auto r = lookup_trie(db_, txn_, evmc::bytes32{}, root_, key);
        agree_.reads += r.reads;

        switch (r.status) {
            case TrieLookup::Status::kMissingNode:
                ++agree_.missing_node;
                log_unresolved_("missing_node", addr, row.has_value(), r);
                return;
            case TrieLookup::Status::kMalformed:
                ++agree_.malformed;
                log_unresolved_("malformed", addr, row.has_value(), r);
                return;
            case TrieLookup::Status::kAbsent:
                if (row) ++agree_.presence_disagree; else ++agree_.absent_agree;
                return;
            case TrieLookup::Status::kFound: break;
        }
        if (!row) {
            ++agree_.presence_disagree;
            return;
        }
        ::zilkworm::Account acc{};
        if (!::zilkworm::decode_trie_account(r.value, acc)) {
            ++agree_.malformed;
            return;
        }
        const auto pod = row->to_pod(addr);
        const bool same = acc.nonce == pod.nonce &&
                          std::memcmp(acc.balance, pod.balance, 32) == 0 &&
                          std::memcmp(acc.code_hash, pod.code_hash, 32) == 0 &&
                          std::memcmp(acc.storage_root, pod.storage_root, 32) == 0;
        if (same) ++agree_.agree; else ++agree_.value_disagree;
    }

    void log_unresolved_(const char* what, const evmc::address& addr, bool had_row,
                         const TrieLookup& r) const noexcept {
        if (agree_.missing_node + agree_.malformed > 8) return;
        sys_println(
            std::string{"{\"acc_trie_unresolved\":{\"why\":\""} + what + "\",\"addr\":\"" +
            silkworm::to_hex(ByteView{addr.bytes, sizeof addr.bytes}) + "\",\"flat_row\":" +
            (had_row ? "true" : "false") + ",\"row_depth\":" + std::to_string(r.row_depth) +
            ",\"reads\":" + std::to_string(r.reads) + ",\"ref\":\"" +
            silkworm::to_hex(r.missing_ref) + "\",\"in_hash_table\":" +
            (db_.get_node(txn_, r.missing_ref) ? "true" : "false") + "}}");
    }

    const HostDb& db_;
    const HostDb::Txn& txn_;
    bool verify_trie_{false};
    CritReadGate* crit_gate_{nullptr};  // --crit-read-gate: null, or the pipeline's gate
    CritReadGate::Role crit_role_{CritReadGate::Role::kNone};
    const prefetch::NodeCache* node_cache_{nullptr};
    bool cache_locked_{false};
    mutable size_t cache_hits_{0}, cache_misses_{0};
    FlatCache::Reader flat_;
    const BlockReadMemo* memo_read_{nullptr};
    BlockReadMemo* memo_put_{nullptr};
    uint64_t memo_ticket_{0};
    mutable uint64_t memo_puts_{0};
    mutable std::vector<std::shared_ptr<const Bytes>> held_codes_;
    mutable ReadStats reads_{};
    mutable evmc::bytes32 root_{};
    mutable bool root_loaded_{false};
    mutable TrieAgreement agree_{};
    //! --log-detail (§1.7.3): the cold reads this backend made, by table; all zero
    //! (and never written) with the flag off.
    bool detail_{false};
    void log_cold_(uint8_t kind, const evmc::address& a, const evmc::bytes32& k,
                   std::chrono::steady_clock::time_point t0) const noexcept {
        const auto ns = static_cast<uint64_t>((std::chrono::steady_clock::now() - t0).count());
        try {
            cold_log_->push_back({kind, a, k, static_cast<uint32_t>(std::min<uint64_t>(ns, UINT32_MAX))});
        } catch (...) {
        }
    }
    std::vector<::silkworm::ColdRead>* cold_log_{nullptr};
    ::silkworm::ColdKeyLog* cold_keys_{nullptr};  //!< Z6M_RACE_COVER: the serial pass's mdbx keys, by access index
    mutable MissHist miss_acc_, miss_slot_, miss_code_, miss_node_;
    const StaticBloom* static_{nullptr};
    mutable std::vector<evmc::bytes32> static_codes_;  //!< codes of static accounts this backend read cold
    void note_static_code_(const evmc::bytes32& h) const noexcept {
        try {
            if (static_codes_.size() < 256) static_codes_.push_back(h);
        } catch (...) {
        }
    }
    bool is_static_code_(const evmc::bytes32& h) const noexcept {
        for (const auto& c : static_codes_) {
            if (c == h) return true;
        }
        return false;
    }
    DoubleRead* dbl_{nullptr};
    //! first = the first read's wall (ns); second = the lookup timed from t2.
    void dbl_note_(uint64_t first_ns, std::chrono::steady_clock::time_point t2) const noexcept {
        dbl_->second_ns += static_cast<uint64_t>((std::chrono::steady_clock::now() - t2).count());
        dbl_->first_ns += first_ns;
        ++dbl_->n;
    }
};

}  // namespace zilkworm::host
