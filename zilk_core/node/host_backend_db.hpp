// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Adapter: HostDb -> the HostBackend port that DirectState reads through.
// The port lives in core/ (state_zz/host_backend.hpp); this is its only
// production implementation.

#pragma once

#include <chrono>

#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/prefetch.hpp>

#include <bit>
#include <memory>
#include <string>
#include <cstring>
#include <optional>
#include <vector>
#include <zilk_core/core/state_zz/host_backend.hpp>
#include <zilk_core/core/execution/task_meter.hpp>  // TaskSample (--log-detail §1.7.3)
#include <zilk_core/print.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/trie_reader.hpp>

namespace zilkworm::host {

//! --log-detail (redesign-r2-io.md §1.7.3): one backend's cold reads that reached
//! mdbx, by table: how many, what they waited, and the histogram of the major
//! faults one read took (0 = the pages were there after all, 1, 2, 3 or more).
//! One sample pair per read, on the reading thread; plain members, one backend
//! belongs to one thread.
struct MissHist {
    uint64_t n{0};
    uint64_t ns{0};
    uint32_t h[4]{0, 0, 0, 0};
    void add(const TaskSample& a, const TaskSample& b) noexcept {
        ++n;
        ns += b.wall >= a.wall ? b.wall - a.wall : 0;
        const uint64_t mf = b.mf >= a.mf ? b.mf - a.mf : 0;
        ++h[mf > 3 ? 3 : static_cast<size_t>(mf)];
    }
};

//! One block's sums of its backends' MissHist, by table: relaxed atomics, only
//! sums are read, and only after every thread that held a backend has been joined.
struct MissHistTotals {
    struct Table {
        std::atomic<uint64_t> n{0}, ns{0}, h0{0}, h1{0}, h2{0}, h3{0};
        void add(const MissHist& m) noexcept {
            n.fetch_add(m.n, std::memory_order_relaxed);
            ns.fetch_add(m.ns, std::memory_order_relaxed);
            h0.fetch_add(m.h[0], std::memory_order_relaxed);
            h1.fetch_add(m.h[1], std::memory_order_relaxed);
            h2.fetch_add(m.h[2], std::memory_order_relaxed);
            h3.fetch_add(m.h[3], std::memory_order_relaxed);
        }
    };
    Table acc, slot, code, node;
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

    //! What execution asked the database for, and how long it waited. With a
    //! flat cache, `accounts`, `slots` and `codes` count the reads that reached
    //! mdbx (the cache's misses) and the `*_hits` the ones it answered; without
    //! one, every read is a database read, as before. The nanoseconds cover
    //! both: the time execution waited for the row, wherever it came from.
    struct ReadStats {
        size_t accounts{0}, slots{0}, codes{0};
        size_t account_hits{0}, slot_hits{0}, code_hits{0};
        uint64_t account_ns{0}, slot_ns{0}, code_ns{0};
    };
    const ReadStats& read_stats() const noexcept { return reads_; }

    //! The same counters as the serial pass's meter takes them (silkworm::SerialStats::probe), per kind: the reads that
    //! reached this backend (the flat cache's hits and misses; all of them without a cache), the ones the database answered
    //! (its misses), and the time spent in all of them.
    ::silkworm::BackendReads backend_reads() const noexcept {
        using Reads = ::silkworm::BackendReads;
        Reads r;
        r.calls[Reads::kAccount] = reads_.accounts + reads_.account_hits;
        r.calls[Reads::kSlot] = reads_.slots + reads_.slot_hits;
        r.calls[Reads::kCode] = reads_.codes + reads_.code_hits;
        r.db[Reads::kAccount] = reads_.accounts;
        r.db[Reads::kSlot] = reads_.slots;
        r.db[Reads::kCode] = reads_.codes;
        r.wait_ns = reads_.account_ns + reads_.slot_ns + reads_.code_ns;
        return r;
    }

    //! Rows execution reads are asked of this cache first, and what mdbx answers
    //! for the ones it lacks is offered to it. A hit is the answer mdbx would give
    //! for the same row at this transaction's snapshot -- which is why the reader
    //! must have been taken before the transaction was begun (FlatCache). Inert by
    //! default.
    void set_flat_cache(FlatCache::Reader r) noexcept { flat_ = r; }

    bool get_account(const evmc::address& addr, ::zilkworm::Account& out) const noexcept override {
        const auto t0 = std::chrono::steady_clock::now();
        std::optional<AccountRow> row;
        AccountRow held;
        switch (flat_.account(addr, held)) {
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
                MissMeter m{miss_meter_(miss_acc_)};
                row = db_.get_account(txn_, addr);
                m.end();
                flat_.fill_account(addr, row);
                ++reads_.accounts;
                break;
            }
        }
        if (verify_trie_) verify_against_trie_(addr, row);
        reads_.account_ns += static_cast<uint64_t>((std::chrono::steady_clock::now() - t0).count());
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
        switch (flat_.storage(addr, key, held)) {
            case FlatCache::Hit::kPresent:
                v = held;
                ++reads_.slot_hits;
                break;
            case FlatCache::Hit::kAbsent:
                ++reads_.slot_hits;
                break;
            case FlatCache::Hit::kMiss: {
                MissMeter m{miss_meter_(miss_slot_)};
                v = db_.get_storage(txn_, addr, key);
                m.end();
                flat_.fill_storage(addr, key, v);
                ++reads_.slots;
                break;
            }
        }
        reads_.slot_ns += static_cast<uint64_t>((std::chrono::steady_clock::now() - t0).count());
        if (!v) {
            out = evmc::bytes32{};
            return false;
        }
        out = *v;
        return true;
    }

    ByteView get_code(const evmc::bytes32& code_hash) const noexcept override {
        const auto t0 = std::chrono::steady_clock::now();
        ByteView out{};
        // A body the cache holds is kept alive by this backend, not by the cache,
        // which may evict it at once: the port promises a view that stays valid for
        // the block, and the mdbx view it replaces did so for the transaction.
        if (auto held = flat_.code(code_hash)) {
            try {
                held_codes_.push_back(held);
                out = ByteView{held->data(), held->size()};
                ++reads_.code_hits;
            } catch (...) {
                // No memory to keep it alive: it is read from mdbx below.
            }
        }
        if (out.empty()) {
            MissMeter m{miss_meter_(miss_code_)};
            const auto c = db_.get_code(txn_, code_hash);
            m.end();
            ++reads_.codes;
            if (c) {
                flat_.fill_code(code_hash, *c);
                out = *c;
            }
        }
        reads_.code_ns += static_cast<uint64_t>((std::chrono::steady_clock::now() - t0).count());
        return out;
    }

    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override {
        MissMeter m{miss_meter_(miss_node_)};
        return db_.get_node(txn_, h);
    }

    std::optional<std::pair<evmc::bytes32, ByteView>>
    get_node_at(const evmc::bytes32& owner, std::span<const uint8_t> path) const noexcept override {
        if (node_cache_ != nullptr) {
            if (auto hit = node_cache_->get(owner, path)) {
                ++cache_hits_;
                return hit;
            }
            ++cache_misses_;
        }
        HostDb::set_read_site(HostDb::kSiteBackend);
        MissMeter m{miss_meter_(miss_node_)};
        auto r = db_.get_node_at(txn_, owner, path);
        m.end();
        HostDb::set_read_site(HostDb::kSiteOther);
        return r;
    }

    //! Per-block cache of trie nodes the prefetch read, served before mdbx.
    void set_node_cache(const prefetch::NodeCache* c) noexcept { node_cache_ = c; }
    size_t node_cache_hits() const noexcept { return cache_hits_; }
    size_t node_cache_misses() const noexcept { return cache_misses_; }

    //! --log-detail (§1.7.3): on, every read that reaches mdbx is timed and
    //! fault-counted on the reading thread (miss_hist); off, nothing is sampled.
    void set_detail(bool on) noexcept { detail_ = on; }
    bool detail() const noexcept { return detail_; }
    //! The block's totals take this backend's four histograms, each into its table
    //! (relaxed adds). The owner calls it once, when its threads are done with the backend.
    void join_miss_hist(MissHistTotals& t) const noexcept {
        t.acc.add(miss_acc_);
        t.slot.add(miss_slot_);
        t.code.add(miss_code_);
        t.node.add(miss_node_);
    }

  private:
    //! --log-detail: one cold read that reached mdbx, timed and fault-counted on this
    //! thread into its table's histogram. A null hist (the flag off) samples nothing.
    struct MissMeter {
        MissHist* h;
        const TaskSample a;
        explicit MissMeter(MissHist* h_) noexcept : h(h_), a(h_ != nullptr ? TaskSample::take() : TaskSample{}) {}
        //! Ends the meter before the callee's own follow-up (the flat cache's fill), which
        //! is not the drive's wait. The destructor is for the throw paths.
        void end() noexcept {
            if (h == nullptr) return;
            h->add(a, TaskSample::take());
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
    const prefetch::NodeCache* node_cache_{nullptr};
    mutable size_t cache_hits_{0}, cache_misses_{0};
    FlatCache::Reader flat_;
    mutable std::vector<std::shared_ptr<const Bytes>> held_codes_;
    mutable ReadStats reads_{};
    mutable evmc::bytes32 root_{};
    mutable bool root_loaded_{false};
    mutable TrieAgreement agree_{};
    //! --log-detail (§1.7.3): the cold reads this backend made, by table; all zero
    //! (and never written) with the flag off.
    bool detail_{false};
    mutable MissHist miss_acc_, miss_slot_, miss_code_, miss_node_;
};

}  // namespace zilkworm::host
