// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The batched catch-up commit: catchup_batch.hpp is the design; this file is
// the threads and the maps.

#include "catchup_batch.hpp"

#ifdef HOST_EXEC

#include <unistd.h>
#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <utility>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/node/pipeline_util.hpp>
#include <zilk_core/node/witness_store.hpp>
#include <zilk_core/print.hpp>  // sys_debug_on

namespace zilkworm::host {

namespace {

//! What one write set will cost in memory while it is uncommitted: the rows
//! themselves, its undo record, and the overlay's copies of the node rows and
//! code (the undo is never copied -- it rides the write set into the flush).
//! Rough by design: the bound is a trigger, not a meter.
size_t ws_cost(const BlockWriteSet& ws) noexcept {
    size_t n = 512;  // header, hash, root and the block's own scaffolding
    n += ws.accounts.size() * (32 + kAccountRowMaxEncoded);
    n += ws.storage.size() * (96 + 16);
    for (const auto& [h, body] : ws.code) {
        (void)h;
        n += 80 + body.size();
    }
    for (const auto& np : ws.nodes_put) n += 96 + np.rlp.size();
    n += ws.nodes_unlink.size() * 40;
    n += ws.undo.accounts.size() * (24 + kAccountRowMaxEncoded);
    n += ws.undo.storage.size() * (120 + 16);
    for (const auto& nu : ws.undo.nodes) n += 104 + 24 + nu.raw.size();
    n += ws.body_rlp.size() + ws.bal.size() + ws.witness.size();
    return n;
}

std::string num(uint64_t v) { return std::to_string(v); }

//! Z6M_BATCH_TRACE=1: one line per flush-thread step (wake, chunk, drain end),
//! so a run's flush cadence can be read off the log. Off by default.
bool batch_trace() {
    static const bool on = [] {
        const char* v = std::getenv("Z6M_BATCH_TRACE");
        return v != nullptr && *v != '\0' && !(v[0] == '0' && v[1] == '\0');
    }();
    return on;
}

//! Hands the allocator's retained pages back to the kernel: glibc keeps the maps' freed memory, RssAnon does not fall, and the memory
//! budget SUBTRACTS RssAnon, so without this the bound ratchets down across drain cycles and pins at the floor. Runs on the husk thread after
//! the maps' memory went back to the allocator. glibc only.
void trim_free_pages() noexcept {
#if defined(__GLIBC__)
    (void)malloc_trim(0);
#endif
}

}  // namespace

CatchupBatch::~CatchupBatch() {
    stop();
    // What is pending is dropped, deliberately: the destructor never commits.
    // In no-commit mode that is the whole contract; in batched catch-up it is
    // the crash contract -- the database holds the chunks that landed, and
    // the consensus client re-sends the rest.
}

void CatchupBatch::stop() {
    {
        std::lock_guard lk{mu_};
        stop_.store(true, std::memory_order_relaxed);
    }
    cv_.notify_all();
    if (flush_.joinable()) flush_.join();
    // The flush is done: a chunk in flight committed (committed_to_ carries
    // it) or is back in pending_ (fail_). The witness thread's stop pass,
    // which may still be running, waits for this flag before it reads the
    // watermark, so its persist covers exactly the landed prefix.
    {
        std::lock_guard lk{mu_};
        flush_stopped_.store(true, std::memory_order_relaxed);
    }
    cv_.notify_all();
    if (witness_.joinable()) witness_.join();
}

void CatchupBatch::start(Deps deps, const Limits& limits) {
    d_ = std::move(deps);  // before any thread: the flush thread reads d_
    lim_ = limits;
    never_.store(lim_.max_blocks == 0, std::memory_order_relaxed);
    if (lim_.max_blocks == 1) return;  // the per-block path; nothing to run
    started_.store(true, std::memory_order_release);
    if (lim_.max_blocks > 1) {
        try {
            flush_ = std::thread([this] { flush_run_(); });
        } catch (...) {
            // No flush thread: the batch could never land, which is worse
            // than the per-block path. The pipeline checks active() again
            // before it routes a block here.
            started_.store(false, std::memory_order_release);
            return;
        }
    }
    if (d_.witness_store != nullptr && !never_commit()) {
        try {
            witness_ = std::thread([this] { witness_run_(); });
        } catch (...) {
            // No witness thread: staged witnesses stay resident and servable;
            // only their log lags (a store holding `keep` in memory would
            // evict a deep batch's witnesses before a flush could persist
            // them, which is why the persist does not wait for the flush).
        }
    }
    if (d_.log) {
        if (never_commit()) {
            d_.log("cl-catchup-commit: NO-COMMIT MODE -- every block joins the overlay; nothing is ever written to the "
                   "database; killing the node loses only what it executed");
        } else {
            std::string line = "cl-catchup-commit: batching every " + num(lim_.max_blocks) + " blocks";
            if (lim_.max_bytes != 0) line += " or " + num(lim_.max_bytes) + " bytes of overlay";
            if (lim_.auto_mem) {
                line += " (auto: the bound follows the machine's memory, re-derived as the catch-up runs)";
            }
            d_.log(line);
        }
    }
}

void CatchupBatch::append_overlay(const BlockWriteSet& ws) {
    assert(never_commit());
    const size_t add = ws_cost(ws);
    apply_(ws);  // the maps are the only copy: over_mem_bound is real
    {
        std::lock_guard lk{mu_};
        bytes_ += add;
        gas_ += ws.header.gas_used;
        if (window_start_ == std::chrono::steady_clock::time_point{}) {
            window_start_ = std::chrono::steady_clock::now();
        }
    }
    // What a per-block landing does: the last-commit stamp the pool's prewarm window opens on, the after-commit hooks.
    if (d_.on_append) {
        try {
            d_.on_append(ws.number, ws.header);
        } catch (...) {
        }
    }
    if (d_.after_commit) {
        try {
            d_.after_commit(ws.number);
        } catch (...) {
        }
    }
}

void CatchupBatch::append(BlockWriteSet&& ws, bool witness_staged) {
    if (!active()) return;
    assert(!never_commit());
    const uint64_t gas = ws.header.gas_used;
    const size_t add = ws_cost(ws);
    apply_(ws);  // the maps hold what the next block reads, whatever happens below
    bool wake = false;
    {
        std::lock_guard lk{mu_};
        if (witness_staged && d_.witness_store != nullptr) {
            witness_q_.push_back(ws.number);
            wake = true;  // the witness thread persists it now, not at the next flush trigger
        }
        pending_.push_back(std::move(ws));
        ++blocks_appended_;
        bytes_ += add;
        gas_ += gas;
        if (window_start_ == std::chrono::steady_clock::time_point{}) {
            window_start_ = std::chrono::steady_clock::now();
        }
        if (pending_.size() >= lim_.max_blocks || (lim_.max_bytes != 0 && bytes_ >= lim_.max_bytes)) {
            flush_due_ = true;
            wake = true;
            if (batch_trace() && d_.log && sys_debug_wanted()) {
                d_.log("cl-catchup-commit trace: trigger at block " + num(ws.number) + " pending " +
                       num(pending_.size()) + " bytes " + num(bytes_));
            }
        }
    }
    if (wake) cv_.notify_all();
}

void CatchupBatch::abandon_uncommitted() {
    // The flush thread must not commit the chunks this is dropping, nor start
    // one beside it: halt it (it sleeps the moment it sees the halt), let a
    // chunk already in flight finish at its transaction boundary, then drop
    // what is uncommitted, then let the flush thread go.
    {
        std::lock_guard lk{mu_};
        halted_.store(true, std::memory_order_relaxed);
        flush_due_ = false;
        cv_.notify_all();
    }
    while (flushing_.load(std::memory_order_acquire)) {
        std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    {
        std::lock_guard lk{mu_};
        // Whatever error was set is being surfaced by the caller of this drop
        // (take_error moved it out; flush_batch returned it) -- and the drop
        // is the end of the batch's story, so a stale err_ must not greet the
        // re-execution's next take_error as a failure of ITS flush.
        err_.reset();
        fail_flush_with_.reset();
    }
    abandon();
    halted_.store(false, std::memory_order_release);
    cv_.notify_all();
}

void CatchupBatch::abandon() {
    // The uncommitted range is gone: the catch-up re-executes it from the head
    // the database has. The staged witnesses of that range are erased too --
    // including any the witness thread already persisted (the store tombstones
    // the log). Runs on the engine thread, at execute()'s start: no block is
    // executing on the overlay, and the flush thread is waiting.
    std::vector<uint64_t> staged;
    {
        std::lock_guard lk{mu_};
        staged.reserve(pending_.size() + witness_q_.size() + inflight_.size());
        for (const BlockWriteSet& ws : pending_) staged.push_back(ws.number);
        for (const uint64_t n : inflight_) staged.push_back(n);
        while (!witness_q_.empty()) {
            staged.push_back(witness_q_.front());
            witness_q_.pop_front();
        }
        inflight_.clear();
        pending_.clear();
        blocks_appended_ = blocks_landed_;
        old_mark_ = 0;
        bytes_ = 0;
        gas_ = 0;
        window_start_ = std::chrono::steady_clock::time_point{};
        flush_due_ = false;
    }
    if (d_.witness_store != nullptr) {
        for (const uint64_t n : staged) {
            try {
                d_.witness_store->erase(n);
            } catch (...) {
            }
        }
    }
    clear_maps_();
    if (d_.on_reset) {
        try {
            d_.on_reset();
        } catch (...) {
        }
    }
}

void CatchupBatch::apply_(const BlockWriteSet& ws) {
    bool any = false;
    for (const auto& [addr, row] : ws.accounts) {
        Shard& sh = shard_w_(addr.bytes, sizeof addr.bytes);
        std::lock_guard lk{sh.mu};
        AccountState& st = sh.cur.accounts[addr];
        if (row) {
            st.row = *row;
            st.deleted = false;
        } else {
            st.row.reset();
            st.deleted = true;
            st.wiped = true;
            st.slots.clear();
        }
        any = true;
    }
    for (const auto& [addr, slot, value] : ws.storage) {
        Shard& sh = shard_w_(addr.bytes, sizeof addr.bytes);
        std::lock_guard lk{sh.mu};
        AccountState& st = sh.cur.accounts[addr];
        if (st.deleted) continue;  // its slots are gone from the database too
        if (evmc::is_zero(value)) {
            st.slots.insert_or_assign(slot, std::optional<evmc::bytes32>{});
        } else {
            st.slots.insert_or_assign(slot, std::optional<evmc::bytes32>{value});
        }
        any = true;
    }
    for (const auto& [h, body] : ws.code) {
        if (body.empty()) continue;
        auto held = std::make_shared<const Bytes>(body.begin(), body.end());
        Shard& sh = shard_w_(h.bytes, sizeof h.bytes);
        std::lock_guard lk{sh.mu};
        sh.cur.codes.insert_or_assign(h, std::move(held));
        any = true;
    }
    const bool hash_nodes = d_.db == nullptr || d_.db->options().write_hash_nodes;
    for (const auto& np : ws.nodes_put) {
        auto held = std::make_shared<const Bytes>(np.rlp.begin(), np.rlp.end());
        uint8_t kb[kMemKeyMax];
        const size_t klen = encode_mem_key(np.owner, std::span<const uint8_t>{np.path.data(), np.path_len}, kb);
        {
            Shard& sh = shard_w_(kb, klen);
            std::lock_guard lk{sh.mu};
            sh.cur.nodes_path.insert_or_assign(std::string{reinterpret_cast<const char*>(kb), klen},
                                           PathNode{np.hash, held});
        }
        if (hash_nodes) {
            // --no-hash-nodes: the flush will not write these rows, so the
            // overlay does not hold them (see node() above).
            Shard& sh = shard_w_(np.hash.bytes, sizeof np.hash.bytes);
            std::lock_guard lk{sh.mu};
            sh.cur.nodes_hash.insert_or_assign(np.hash, held);
        }
        any = true;
    }
    if (!ws.body_rlp.empty()) {
        auto held = std::make_shared<const Bytes>(ws.body_rlp.begin(), ws.body_rlp.end());
        Shard& sh = shard_w_(ws.block_hash.bytes, sizeof ws.block_hash.bytes);
        std::lock_guard lk{sh.mu};
        sh.cur.bodies.insert_or_assign(ws.block_hash, std::move(held));
        any = true;
    }
    {
        Shard& sh = shard_w_(ws.block_hash.bytes, sizeof ws.block_hash.bytes);
        std::lock_guard lk{sh.mu};
        sh.cur.hash2num.insert_or_assign(ws.block_hash, ws.number);
        any = true;
    }
    if (any) {
        cur_any_.store(true, std::memory_order_relaxed);
        nonempty_.store(true, std::memory_order_relaxed);
    }
}

size_t CatchupBatch::overlay_blocks_for_test() const {
    size_t n = 0;
    for (const Shard& sh : shards_) {
        std::lock_guard lk{sh.mu};
        n += sh.cur.hash2num.size() + sh.old.hash2num.size();
    }
    return n;
}

void CatchupBatch::clear_maps_() {
    // Swapped out one by one (a shard's mutex cannot move); a reader that took the lock before the swap reads the husk's maps and
    // has already copied what it found.
    std::unique_ptr<std::array<Maps, 2 * kShards>> husks;
    size_t held = 0;
    try {
        husks = std::make_unique<std::array<Maps, 2 * kShards>>();
    } catch (...) {
    }
    for (size_t i = 0; i < kShards; ++i) {
        Shard& sh = shards_[i];
        std::lock_guard lk{sh.mu};
        held += sh.cur.rows() + sh.old.rows();
        if (husks) {
            (*husks)[2 * i].swap(sh.cur);
            (*husks)[2 * i + 1].swap(sh.old);
        } else {
            sh.cur = Maps{};
            sh.old = Maps{};
        }
    }
    cur_any_.store(false, std::memory_order_relaxed);
    old_any_.store(false, std::memory_order_relaxed);
    nonempty_.store(false, std::memory_order_relaxed);
    release_(std::move(husks), held);
}

void CatchupBatch::retire_old_() {
    std::unique_ptr<std::array<Maps, 2 * kShards>> husks;
    size_t held = 0;
    try {
        husks = std::make_unique<std::array<Maps, 2 * kShards>>();
    } catch (...) {
    }
    for (size_t i = 0; i < kShards; ++i) {
        Shard& sh = shards_[i];
        std::lock_guard lk{sh.mu};
        held += sh.old.rows();
        if (husks) (*husks)[i].swap(sh.old);
        else sh.old = Maps{};
    }
    old_any_.store(false, std::memory_order_relaxed);
    nonempty_.store(cur_any_.load(std::memory_order_relaxed), std::memory_order_relaxed);
    release_(std::move(husks), held);
}

void CatchupBatch::rotate_() {
    for (Shard& sh : shards_) {
        std::lock_guard lk{sh.mu};
        sh.old.swap(sh.cur);  // old was empty
    }
    old_any_.store(true, std::memory_order_relaxed);
    cur_any_.store(false, std::memory_order_relaxed);
}

void CatchupBatch::release_(std::unique_ptr<std::array<Maps, 2 * kShards>> husks, size_t held) {
    if (!husks || held < 4096) return;  // the husk (or nothing) frees here
    try {
        // Free then trim on one thread: the pages must be the allocator's before the trim can return them.
        std::thread{[h = std::move(husks)]() mutable {
            h.reset();
            trim_free_pages();
        }}.detach();
    } catch (...) {
        // No thread: the husk frees here, as the caches do.
    }
}

// ---- the read side (HostDb::Overlay) ---------------------------------------
// Each one: the fast path, the shard lock, the answer from the current generation, else the old one. A reader either finds the row
// or misses and reads the database, which holds the same bytes for anything already landed (the old generation goes only once its
// blocks have), and is a step older only for the pool's between-blocks round, whose speculation is discarded.

CatchupBatch::Hit CatchupBatch::account(const evmc::address& a, AccountRow& out) const noexcept {
    if (!nonempty_.load(std::memory_order_relaxed)) return Hit::kNone;
    const Shard& sh = shard_(a.bytes, sizeof a.bytes);
    std::lock_guard lk{sh.mu};
    for (const Maps* m : {&sh.cur, &sh.old}) {
        const auto it = m->accounts.find(a);
        if (it == m->accounts.end()) continue;
        if (it->second.row) {
            out = *it->second.row;
            return Hit::kPresent;
        }
        if (it->second.deleted) return Hit::kAbsent;
    }
    return Hit::kNone;
}

CatchupBatch::Hit CatchupBatch::storage(const evmc::address& a, const evmc::bytes32& slot,
                                        evmc::bytes32& out) const noexcept {
    if (!nonempty_.load(std::memory_order_relaxed)) return Hit::kNone;
    const Shard& sh = shard_(a.bytes, sizeof a.bytes);
    std::lock_guard lk{sh.mu};
    for (const Maps* m : {&sh.cur, &sh.old}) {
        const auto it = m->accounts.find(a);
        if (it == m->accounts.end()) continue;
        if (it->second.deleted) return Hit::kAbsent;
        const auto s = it->second.slots.find(slot);
        if (s != it->second.slots.end()) {
            if (!s->second) return Hit::kAbsent;
            out = *s->second;
            return Hit::kPresent;
        }
        if (it->second.wiped) return Hit::kAbsent;
    }
    return Hit::kNone;
}

std::shared_ptr<const Bytes> CatchupBatch::code(const evmc::bytes32& h) const noexcept {
    if (!nonempty_.load(std::memory_order_relaxed)) return nullptr;
    const Shard& sh = shard_(h.bytes, sizeof h.bytes);
    std::lock_guard lk{sh.mu};
    for (const Maps* m : {&sh.cur, &sh.old}) {
        const auto it = m->codes.find(h);
        if (it != m->codes.end()) return it->second;
    }
    return nullptr;
}

std::shared_ptr<const Bytes> CatchupBatch::node(const evmc::bytes32& h) const noexcept {
    if (!nonempty_.load(std::memory_order_relaxed)) return nullptr;
    // --no-hash-nodes: the database will not hold these rows once the batch lands (commit_block skips the hash-keyed table), so
    // the overlay must not serve them either: a reader whose snapshot predates the landing would be answered from rows that vanish
    // at the reclaim, which is the mode's contract turned inside out.
    if (d_.db != nullptr && !d_.db->options().write_hash_nodes) return nullptr;
    const Shard& sh = shard_(h.bytes, sizeof h.bytes);
    std::lock_guard lk{sh.mu};
    for (const Maps* m : {&sh.cur, &sh.old}) {
        const auto it = m->nodes_hash.find(h);
        if (it != m->nodes_hash.end()) return it->second;
    }
    return nullptr;
}

CatchupBatch::NodeAt CatchupBatch::node_at(const evmc::bytes32& owner,
                                           std::span<const uint8_t> path) const noexcept {
    if (!nonempty_.load(std::memory_order_relaxed)) return {};
    uint8_t kb[kMemKeyMax];
    const size_t klen = encode_mem_key(owner, path, kb);
    const Shard& sh = shard_(kb, klen);
    std::lock_guard lk{sh.mu};
    const std::string_view key{reinterpret_cast<const char*>(kb), klen};
    for (const Maps* m : {&sh.cur, &sh.old}) {
        const auto it = m->nodes_path.find(key);
        if (it != m->nodes_path.end()) return NodeAt{it->second.hash, it->second.rlp};
    }
    return {};
}

std::shared_ptr<const Bytes> CatchupBatch::body(const evmc::bytes32& h) const noexcept {
    if (!nonempty_.load(std::memory_order_relaxed)) return nullptr;
    const Shard& sh = shard_(h.bytes, sizeof h.bytes);
    std::lock_guard lk{sh.mu};
    for (const Maps* m : {&sh.cur, &sh.old}) {
        const auto it = m->bodies.find(h);
        if (it != m->bodies.end()) return it->second;
    }
    return nullptr;
}

std::optional<uint64_t> CatchupBatch::number_by_hash(const evmc::bytes32& h) const noexcept {
    if (!nonempty_.load(std::memory_order_relaxed)) return std::nullopt;
    const Shard& sh = shard_(h.bytes, sizeof h.bytes);
    std::lock_guard lk{sh.mu};
    for (const Maps* m : {&sh.cur, &sh.old}) {
        const auto it = m->hash2num.find(h);
        if (it != m->hash2num.end()) return it->second;
    }
    return std::nullopt;
}

// ---- the flush ------------------------------------------------------------

size_t CatchupBatch::pending_blocks() const {
    std::lock_guard lk{mu_};
    return pending_.size();
}

size_t CatchupBatch::pending_bytes() const {
    std::lock_guard lk{mu_};
    return bytes_;
}

Result<void> CatchupBatch::flush_pending() {
    if (!active() || never_commit()) return {};
    {
        std::lock_guard lk{mu_};
        flush_due_ = true;
    }
    cv_.notify_all();
    std::unique_lock lk{mu_};
    // The halt (take_error -> abandon, catchup_batch.hpp) holds this off too:
    // the chunks it drops must be gone before anything reads the queue again.
    cv_.wait(lk, [&] {
        return stop_.load(std::memory_order_relaxed) || halted_.load(std::memory_order_relaxed) ||
               err_.has_value() || (pending_.empty() && !flushing_.load(std::memory_order_relaxed));
    });
    if (err_) return std::unexpected(*err_);
    return {};
}

Result<void> CatchupBatch::flush_pending_until(std::chrono::steady_clock::time_point deadline, size_t& dropped) {
    dropped = 0;
    if (!active() || never_commit()) return {};
    {
        std::lock_guard lk{mu_};
        flush_due_ = true;
    }
    cv_.notify_all();
    std::unique_lock lk{mu_};
    const bool drained = cv_.wait_until(lk, deadline, [&] {
        return stop_.load(std::memory_order_relaxed) || halted_.load(std::memory_order_relaxed) ||
               err_.has_value() || (pending_.empty() && !flushing_.load(std::memory_order_relaxed));
    });
    if (err_) return std::unexpected(*err_);
    if (!drained) dropped = pending_.size();  // a chunk in flight is not dropped: the caller's abandon lets it commit
    return {};
}

Result<void> CatchupBatch::flush_to_bound() {
    if (!active() || never_commit()) return {};
    {
        std::lock_guard lk{mu_};
        flush_due_ = true;
    }
    cv_.notify_all();
    std::unique_lock lk{mu_};
    // The predicate is the bound, not the queue: the flush thread notifies on
    // every chunk it lands (commit_pending_), and bytes_ drops when a chunk
    // leaves pending (the pop), so this returns after at most one chunk --
    // whatever is still pending keeps draining beside the next block. The
    // pause (test only) releases the wait: a held flush cannot answer a
    // backpressure wait, and production never sets it.
    cv_.wait(lk, [&] {
        return stop_.load(std::memory_order_relaxed) || halted_.load(std::memory_order_relaxed) ||
               paused_.load(std::memory_order_relaxed) || err_.has_value() ||
               lim_.max_bytes == 0 || bytes_ < lim_.max_bytes;
    });
    if (err_) return std::unexpected(*err_);
    return {};
}

Result<void> CatchupBatch::flush_to_cap() {
    if (!active() || never_commit()) return {};
    {
        std::lock_guard lk{mu_};
        flush_due_ = true;
    }
    cv_.notify_all();
    std::unique_lock lk{mu_};
    // The predicate is the cap, not the queue: a chunk's pop moves its blocks
    // out of pending but not into the database -- the count that a crash
    // would lose drops only when the transaction commits, which is the
    // notify this wait wakes on. The pause (test only) releases the wait:
    // a held flush cannot answer a backpressure wait, and production never
    // sets it.
    cv_.wait(lk, [&] {
        return stop_.load(std::memory_order_relaxed) || halted_.load(std::memory_order_relaxed) ||
               paused_.load(std::memory_order_relaxed) || err_.has_value() ||
               pending_.size() + inflight_.size() < lim_.max_blocks;
    });
    if (err_) return std::unexpected(*err_);
    return {};
}

void CatchupBatch::arm_flush() {
    // The parked loop's landing: the same trigger append() pulls, and nothing
    // more. The wait belongs to the backpressure calls (flush_to_bound,
    // flush_to_cap) and to the paths that act on the database (flush_pending);
    // a loop that has nothing to execute has no reason to stand here for the
    // drain, and even less reason to hold the engine's lock while it does.
    if (!active() || never_commit()) return;
    {
        std::lock_guard lk{mu_};
        if (pending_.empty()) return;  // nothing to land: do not wake the flush thread for it
        flush_due_ = true;
        if (batch_trace() && d_.log && sys_debug_wanted()) {
            d_.log("cl-catchup-commit trace: a parked loop arms the drain, pending " + num(pending_.size()) +
                   " bytes " + num(bytes_));
        }
    }
    cv_.notify_all();
}

void CatchupBatch::flush_run_() {
    lower_io_priority();
    using clock = std::chrono::steady_clock;
    while (!stop_.load(std::memory_order_relaxed)) {
        {
            std::unique_lock lk{mu_};
            // A failed flush sleeps until execute() has taken the error and
            // abandoned the batch: retrying under it would spin, and the
            // overlay is still serving blocks that the next execute() will
            // throw away. The halt (take_error -> abandon) sleeps it a step
            // longer: the chunks the abandon drops must not be committed out
            // from under it.
            cv_.wait(lk, [&] {
                return stop_.load(std::memory_order_relaxed) ||
                       (!paused_.load(std::memory_order_relaxed) && !halted_.load(std::memory_order_relaxed) &&
                        flush_due_ && !err_.has_value());
            });
            if (stop_.load(std::memory_order_relaxed)) return;
            if (err_ || halted_.load(std::memory_order_relaxed)) {
                flush_due_ = false;
                continue;
            }
            flush_due_ = false;
        }
        if (batch_trace() && d_.log && sys_debug_wanted()) {
            std::lock_guard lk{mu_};
            d_.log("cl-catchup-commit trace: drain begin, pending " + num(pending_.size()) + " bytes " +
                   num(bytes_));
        }
        for (;;) {
            size_t have = 0, bytes0 = 0, gas0 = 0;
            std::chrono::steady_clock::time_point window0{};
            {
                std::lock_guard lk{mu_};
                have = pending_.size();
                bytes0 = bytes_;
                gas0 = gas_;
                window0 = window_start_;
            }
            if (have == 0 || paused_.load(std::memory_order_relaxed) || halted_.load(std::memory_order_relaxed) ||
                flush_budget_.load(std::memory_order_relaxed) == 0)
                break;
            if (!commit_pending_()) break;  // failed: err_ waits for execute() to take it
            if (d_.log) {
                const auto window = clock::now() - window0;
                double blocks_s = 0, mgas_s = 0;
                const uint64_t landed = landed_.load(std::memory_order_relaxed);
                if (window.count() > 0) {
                    const double s = static_cast<double>(window.count()) * 1e-9;
                    blocks_s = static_cast<double>(landed) / s;
                    mgas_s = static_cast<double>(gas0 / 1'000'000ull) / s;
                }
                char rate[96];
                std::snprintf(rate, sizeof rate, "  exec %.1f blocks/s %.2f Mgas/s", blocks_s, mgas_s);
                d_.log("cl-catchup-commit: " + num(landed) + " blocks  bytes " + num(bytes0) + "  commit " +
                       num(static_cast<uint64_t>(last_commit_ms_.load(std::memory_order_relaxed))) + " ms  overlay " +
                       num(pending_bytes()) + " bytes" + rate);
            }
            {
                // Nothing is reclaimed here, even when the maps hold nothing
                // pending anymore: a block whose read snapshot predates this
                // commit may still be executing, and the rows it needs are in
                // the maps only. The engine thread reclaims between blocks
                // (reclaim()), where no reader can be older than the landing.
                std::lock_guard lk{mu_};
                if (pending_.empty()) {
                    gas_ = 0;
                    window_start_ = std::chrono::steady_clock::time_point{};
                }
            }
        }
        {
            // The drain is over -- landed, failed (fail_ already announced err_
            // to its waiter) or nothing to do. flush_pending() sleeps on this
            // cv until the batch is empty and no chunk is in flight, and only
            // this notify under the state's own lock makes that wait end: a
            // notify before the waiter's check would be a lost wakeup.
            std::lock_guard lk{mu_};
            cv_.notify_all();
        }
    }
}

bool CatchupBatch::commit_pending_() {
    {
        // The injected failure (test): nothing is taken out of pending, so
        // nothing lands; the error takes fail_'s usual path. The flag is read
        // and the lock RELEASED before fail_ runs -- fail_ takes mu_ itself,
        // and this mutex is not recursive.
        std::optional<Error> injected;
        {
            std::lock_guard lk{mu_};
            if (fail_flush_with_) injected = *fail_flush_with_;
        }
        if (injected) {
            std::vector<BlockWriteSet> none;
            return fail_(none, *injected);
        }
    }
    flushing_.store(true, std::memory_order_relaxed);
    struct Clear {
        std::atomic<bool>& f;
        ~Clear() { f.store(false, std::memory_order_relaxed); }
    } clear_flushing{flushing_};
    uint64_t landed_now = 0;
    while (!stop_.load(std::memory_order_relaxed) && !paused_.load(std::memory_order_relaxed) &&
           !halted_.load(std::memory_order_relaxed)) {
        if (const int b = flush_budget_.load(std::memory_order_relaxed); b == 0) break;
        else if (b > 0) flush_budget_.store(b - 1, std::memory_order_relaxed);
        std::vector<BlockWriteSet> chunk;
        {
            std::lock_guard lk{mu_};
            const size_t n = std::min<size_t>(chunk_blocks_.load(std::memory_order_relaxed), pending_.size());
            if (n == 0) break;
            chunk.reserve(n);
            size_t cost = 0;
            for (size_t i = 0; i < n; ++i) {
                cost += ws_cost(pending_[i]);
                chunk.push_back(std::move(pending_[i]));
            }
            pending_.erase(pending_.begin(), pending_.begin() + static_cast<std::ptrdiff_t>(n));
            // The chunk's accounted bytes leave with it: what it holds is
            // landing, and the bound (over_mem_bound, the append trigger)
            // counts only what is still uncommitted. bytes_ moves only under
            // this lock -- appends add, the drain subtracts, abandon zeroes.
            bytes_ -= std::min(bytes_, cost);
            // The chunk's numbers are out of pending_ until its transaction
            // commits (or fail_ puts it back): tracked, so the witness
            // thread's stop path does not take them for landed and abandon
            // erases their staged witnesses too.
            inflight_.clear();
            inflight_.reserve(n);
            for (const BlockWriteSet& ws : chunk) inflight_.push_back(ws.number);
            // A bound waiter (flush_to_bound) reads bytes_ here: the pop is
            // the moment the bound is back under what is pending.
            cv_.notify_all();
        }
        // Test only: the chunk sits in flight here, so a test can run the stop deadline against it.
        {
            std::unique_lock lk{mu_};
            cv_.wait(lk, [&] { return !inflight_hold_ || stop_.load(std::memory_order_relaxed); });
        }
        const auto t0 = std::chrono::steady_clock::now();
        const uint64_t mf0 = major_faults(false);  // this thread's, over the chunk's commit (commit_majflt)
        auto w = d_.db->begin_write();
        if (!w) return fail_(chunk, w.error());
        const auto t_begin_write = std::chrono::steady_clock::now();
        for (const BlockWriteSet& ws : chunk) {
            if (auto r = d_.db->commit_block(*w, ws); !r) return fail_(chunk, r.error());
        }
        const auto t_block = std::chrono::steady_clock::now();
        // The chunk's dirty bytes, the two txn_info loads the per-block commit_now takes (commit_bytes).
        uint64_t dirty_bytes = 0;
        {
            MDBX_txn_info info{};
            if (mdbx_txn_info(w->raw(), &info, /*scan_rlt=*/false) == MDBX_SUCCESS) dirty_bytes = info.txn_space_dirty;
        }
        if (auto r = w->commit(); !r) return fail_(chunk, r.error());
        // The chunk's blocks are in the database: the witness thread's stop
        // path may persist them from here on, and nothing else waits for
        // their landing.
        {
            std::lock_guard lk{mu_};
            if (chunk.back().number > committed_to_) committed_to_ = chunk.back().number;
            blocks_landed_ += chunk.size();
            inflight_.clear();
            // A landed chunk is a chunk's worth of backlog gone: a bound or
            // cap waiter (flush_to_bound, and the block cap that waits on the
            // landed count) wakes per chunk, not at the end of the drain.
            cv_.notify_all();
        }
        const auto t_txn = std::chrono::steady_clock::now();
        const uint32_t ms = static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
        last_commit_ms_.store(ms, std::memory_order_relaxed);
        landed_now += chunk.size();
        landed_.store(landed_now, std::memory_order_relaxed);
        for (const BlockWriteSet& ws : chunk) {
            if (d_.after_commit) {
                try {
                    d_.after_commit(ws.number);
                } catch (...) {
                }
            }
        }
        const auto t_after = std::chrono::steady_clock::now();
        // The chunk's phases, in microseconds (LandedPhases): the same hand-over
        // the per-block commit_now makes, so the next payload's VALID line keeps
        // saying what the commit took.
        const auto us_of = [](std::chrono::steady_clock::time_point a,
                              std::chrono::steady_clock::time_point b) {
            return static_cast<uint32_t>(
                std::min<uint64_t>(static_cast<uint64_t>(
                                       std::chrono::duration_cast<std::chrono::microseconds>(b - a).count()),
                                   UINT32_MAX));
        };
        LandedPhases phases{us_of(t0, t_begin_write), us_of(t_begin_write, t_block), us_of(t_block, t_txn),
                                  us_of(t_txn, t_after)};
        // The chunk's steady point, from the transaction the same way the
        // per-block commit_now reports it (zero when this chunk's commit made
        // none -- a chunk smaller than what is still owed to sync_every).
        phases.syncs = w->syncs();
        phases.sync_us = w->sync_us();
        phases.sync_fails = w->sync_fails();
        phases.majflt = faults_between(mf0, major_faults(false));
        phases.bytes = dirty_bytes;
        if (batch_trace() && d_.log && sys_debug_wanted()) {
            // bytes_ moves under mu_ (appends add, the drain subtracts); the
            // trace reads it under the lock like every other reader.
            size_t tr_bytes = 0, tr_pending = 0;
            {
                std::lock_guard lk{mu_};
                tr_bytes = bytes_;
                tr_pending = pending_.size();
            }
            d_.log("cl-catchup-commit trace: chunk " + num(chunk.front().number) + ".." + num(chunk.back().number) +
                   " ms " + num(static_cast<uint64_t>(ms)) + " bytes " + num(tr_bytes) + " pending " +
                   num(tr_pending));
        }
        if (d_.on_landed) d_.on_landed(landed_now, ms, phases);
        chunk.clear();  // the write sets free on this thread, not the engine's
    }
    return true;
}

bool CatchupBatch::fail_(std::vector<BlockWriteSet>& chunk, Error e) {
    // The database is as it was: the failed transaction aborted, and the
    // chunks before it landed and stay. The chunk goes back at the front of
    // pending so that the whole uncommitted range is in one place for
    // take_error() -- which abandons it on the engine thread, the only thread
    // that knows no block is executing on the overlay. Until then the overlay
    // keeps answering correctly and err_ keeps the flush from retrying. The
    // chunk's accounted bytes come back with it (the drain subtracted them).
    {
        std::lock_guard lk{mu_};
        size_t cost = 0;
        for (const BlockWriteSet& ws : chunk) cost += ws_cost(ws);
        pending_.insert(pending_.begin(), std::make_move_iterator(chunk.begin()),
                        std::make_move_iterator(chunk.end()));
        bytes_ += cost;
        err_ = e;
        flush_due_ = false;
        inflight_.clear();  // the chunk is back in pending_ (whole: nothing of it landed)
        // A flush_pending() waiter is sleeping on err_ (its predicate covers
        // it, but nothing else would wake it: the flush thread itself goes
        // straight back to its own sleep on this failure).
        cv_.notify_all();
    }
    if (d_.log) {
        d_.log(std::string{"cl-catchup-commit: flush failed ("} + to_string(e) +
               "); the batch waits for the next block to abandon it, and the head goes back to the database's");
    }
    return false;
}

void CatchupBatch::witness_run_() {
    lower_io_priority();
    while (!stop_.load(std::memory_order_relaxed)) {
        uint64_t n = 0;
        {
            std::unique_lock lk{mu_};
            cv_.wait(lk, [&] { return stop_.load(std::memory_order_relaxed) || !witness_q_.empty(); });
            if (stop_.load(std::memory_order_relaxed)) break;
            n = witness_q_.front();
        }
        if (d_.witness_store != nullptr) {
            (void)d_.witness_store->persist(n);  // false: erased, or the write failed (the store says so)
        }
        {
            std::lock_guard lk{mu_};
            if (!witness_q_.empty() && witness_q_.front() == n) witness_q_.pop_front();
        }
    }
    // Stopping. The flush thread is joined by stop() before this pass (flush_stopped_), so committed_to_ is final: a chunk in flight either
    // committed or is back in pending_ (fail_), and one in flight at stop is NOT landed until its transaction commits. What the flush committed
    // is persisted; everything above it is staged-only and goes with the batch (abandon() or the destructor's drop, the crash contract), left
    // for the re-execution's re-staging.
    std::unique_lock lk{mu_};
    cv_.wait(lk, [&] { return flush_stopped_.load(std::memory_order_relaxed); });
    while (!witness_q_.empty() && witness_q_.front() <= committed_to_) {
        const uint64_t front = witness_q_.front();
        if (d_.witness_store != nullptr) {
            (void)d_.witness_store->persist(front);  // false: erased, or the write failed
        }
        witness_q_.pop_front();
    }
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC