// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! The commit and witness tail of the pipeline: commit_now and the phases it
//! reports, the deferred witness, the head refresh, the shared-node cache load
//! and dump. Moved out of block_pipeline.cpp (pure move).

#include "block_pipeline.hpp"

#include <cassert>
#include <chrono>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

#include <zilk_core/core/common/util.hpp>  // to_hex
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/node/bundle_assembler.hpp>  // assemble_from_recorder, last_code_mismatch
#include <zilk_core/node/db_trace.hpp>    // --db-trace: the frame flush and the commit marks
#include <zilk_core/node/host_types.hpp>  // to_string(Error)
#include <zilk_core/node/pipeline_util.hpp>  // phase_us
#include <zilk_core/print.hpp>  // sys_println

namespace zilkworm::host {

Result<void> BlockPipeline::commit_now(const BlockWriteSet& ws, uint64_t number) {
    using clock = std::chrono::steady_clock;
    // Role 12; the frame is written after the commit landed, never before the reply.
    const dbtrace::RoleScope commit_role{dbtrace::kRoleCommit};
    dbtrace::mark(dbtrace::kMarkCommit0);
    const auto t0 = clock::now();
    const uint64_t mf0 = major_faults(false);  // this thread's, over its commit (commit_majflt)
    auto w = db_.begin_write();
    if (!w) return std::unexpected(w.error());
    const auto t_begin_write = clock::now();
    if (auto r = db_.commit_block(*w, ws); !r) return r;
    const auto t_block = clock::now();
    // What the block dirtied, for the write-coalescing meter and the line's commit_bytes. mdbx counts the pages as
    // they are touched, so this is two loads, not a walk; taken before the commit, which is what hands the pages to
    // the disk. The line's figure wants it always; the meter only reads it when it is on.
    uint64_t dirty_bytes = 0, retired_bytes = 0;
    {
        MDBX_txn_info info{};
        if (mdbx_txn_info(w->raw(), &info, /*scan_rlt=*/false) == MDBX_SUCCESS) {
            dirty_bytes = info.txn_space_dirty;
            retired_bytes = info.txn_space_retired;
        }
    }
    if (auto r = w->commit(); !r) return std::unexpected(r.error());
    const auto t_txn = clock::now();
    dbtrace::mark(dbtrace::kMarkCommit1);
    // The steady point this commit made (Options::sync_every, or F11's
    // pre-checkpoint sync), for the next block's line; zeros when it made
    // none. Read from the transaction while it still lives: no other commit
    // can land between this line and the report below.
    last_commit_phases_.syncs.store(w->syncs(), std::memory_order_relaxed);
    last_commit_phases_.sync_us.store(w->sync_us(), std::memory_order_relaxed);
    last_commit_phases_.sync_fails.store(w->sync_fails(), std::memory_order_relaxed);
    // Only now may the caches follow: a failed commit returned above and left them tagged with the parent head.
    clock::time_point t_shared;
    apply_caches(ws, &t_shared);
    const auto t_flat = clock::now();
    if (cfg_.after_commit) {
        try { cfg_.after_commit(number); } catch (...) {}
    }
    const auto t_after = clock::now();
    last_commit_at_ms_.store(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
    {
        std::lock_guard lk{pool_mu_};
        pool_kick_ = true;
    }
    pool_cv_.notify_one();
    // Below the commit's wall-clock stamp (last_commit_at_ms_, what the pool's
    // window loop guards on): six relaxed stores is nothing,
    // but they are not the commit's time either, and a reader cannot see a half-filled set anyway --
    // it reads them once this thread has been joined.
    last_commit_phases_.begin_write.store(phase_us(t0, t_begin_write), std::memory_order_relaxed);
    last_commit_phases_.block.store(phase_us(t_begin_write, t_block), std::memory_order_relaxed);
    last_commit_phases_.txn.store(phase_us(t_block, t_txn), std::memory_order_relaxed);
    last_commit_phases_.shared.store(phase_us(t_txn, t_shared), std::memory_order_relaxed);
    last_commit_phases_.flat.store(phase_us(t_shared, t_flat), std::memory_order_relaxed);
    last_commit_phases_.after.store(phase_us(t_flat, t_after), std::memory_order_relaxed);
    last_commit_phases_.majflt.store(faults_between(mf0, major_faults(false)), std::memory_order_relaxed);
    last_commit_phases_.bytes.store(dirty_bytes, std::memory_order_relaxed);
    // After the commit's own figure is taken: the meter's time is not the commit's. Only blocks that landed are
    // metered.
    if (cfg_.coalesce_meter) coalesce_.observe(ws, dirty_bytes, retired_bytes);
    dbtrace::flush_block();  // off: one branch; on: the drain and the frame write
    return {};
}

Result<void> BlockPipeline::commit_or_append(const BlockWriteSet& ws, uint64_t number, BlockPlan::Commit kind) {
    if (take_commit_fault()) return std::unexpected(Error::kDbIo);
    if (kind == BlockPlan::Commit::per_block) return commit_now(ws, number);
    if (kind != BlockPlan::Commit::overlay_only || !batch_.never_commit()) return std::unexpected(Error::kDbIo);
    try {
        batch_.append_overlay(ws);  // before the caches: a pool round reads the overlay
    } catch (...) {
        return std::unexpected(Error::kDbIo);
    }
    apply_caches(ws);
    return {};
}

void BlockPipeline::apply_caches(const BlockWriteSet& ws, std::chrono::steady_clock::time_point* t_shared) {
    shared_nodes_.apply(ws);
    if (t_shared != nullptr) *t_shared = std::chrono::steady_clock::now();
    ancestor_cache_.advance(ws.header);
    flat_cache_.apply(ws);
}

void BlockPipeline::read_commit_phases(Outcome::Micros& us) const noexcept {
    us.commit_begin_write = last_commit_phases_.begin_write.load(std::memory_order_relaxed);
    us.commit_block = last_commit_phases_.block.load(std::memory_order_relaxed);
    us.commit_txn = last_commit_phases_.txn.load(std::memory_order_relaxed);
    us.commit_shared = last_commit_phases_.shared.load(std::memory_order_relaxed);
    us.commit_flat = last_commit_phases_.flat.load(std::memory_order_relaxed);
    us.commit_after = last_commit_phases_.after.load(std::memory_order_relaxed);
    us.commit_persist = last_commit_phases_.persist.load(std::memory_order_relaxed);
    us.commit_flush = last_commit_phases_.flush.load(std::memory_order_relaxed);
    us.commit_majflt = last_commit_phases_.majflt.load(std::memory_order_relaxed);
    us.commit_bytes = last_commit_phases_.bytes.load(std::memory_order_relaxed);
    us.commit_syncs = last_commit_phases_.syncs.load(std::memory_order_relaxed);
    us.commit_sync_us = last_commit_phases_.sync_us.load(std::memory_order_relaxed);
    us.commit_sync_fails = last_commit_phases_.sync_fails.load(std::memory_order_relaxed);
    us.wit_defer_mode = last_wit_defer_.mode.load(std::memory_order_relaxed);
    us.wit_defer_us = last_wit_defer_.us.load(std::memory_order_relaxed);
    us.wit_defer_bytes = last_wit_defer_.bytes.load(std::memory_order_relaxed);
    us.wit_dump_us = last_wit_defer_.dump_us.load(std::memory_order_relaxed);
    us.rwo_late_us = last_rwo_.late_us.load(std::memory_order_relaxed);
    us.rwo_nodes_after = last_rwo_.nodes_after.load(std::memory_order_relaxed);
    us.rwo_wit_nodes = last_rwo_.wit_nodes.load(std::memory_order_relaxed);
    us.rwo_root_bad = last_rwo_.root_bad.load(std::memory_order_relaxed);
    us.rwo_ws_us = last_rwo_.ws_us.load(std::memory_order_relaxed);
    us.rwo_undo_us = last_rwo_.undo_us.load(std::memory_order_relaxed);
    us.rwo_body_us = last_rwo_.body_us.load(std::memory_order_relaxed);
    us.rwo_ws_put = last_rwo_.ws_put.load(std::memory_order_relaxed);
    us.rwo_ws_unlink = last_rwo_.ws_unlink.load(std::memory_order_relaxed);
}

// --log-detail (redesign-r2-io.md §1.7.4): the container's own cgroup counters, read
// after the reply (the engine API calls this), as the deltas against the previous
// block's reading. valid is false when the files cannot be read, and on the first
// block: there is no previous reading to delta against.
BlockPipeline::Outcome::Refault BlockPipeline::take_refault(Outcome::Mem* mem) {
    Outcome::Refault r;
    std::lock_guard lk{refault_mu_};
    const CgroupSample s = read_cgroup_counters();
    if (!s.ok) return r;
    if (mem != nullptr) {
        constexpr uint64_t kMiB = uint64_t{1} << 20;
        mem->valid = true;
        mem->max_mib = s.max_b == UINT64_MAX ? -1 : static_cast<int64_t>(s.max_b / kMiB);
        mem->cur_mib = static_cast<int64_t>(s.cur_b / kMiB);
        mem->anon_mib = static_cast<int64_t>(s.anon / kMiB);
        mem->file_mib = static_cast<int64_t>(s.file / kMiB);
        mem->file_mapped_mib = static_cast<int64_t>(s.file_mapped / kMiB);
        mem->pagetables_mib = static_cast<int64_t>(s.pagetables / kMiB);
        mem->flat_mib = static_cast<int64_t>(flat_cache_.bytes() / kMiB);
        if (cg_have_) {
            mem->high_ev = static_cast<int64_t>(s.ev_high) - static_cast<int64_t>(cg_prev_.ev_high);
            mem->max_ev = static_cast<int64_t>(s.ev_max) - static_cast<int64_t>(cg_prev_.ev_max);
            mem->oom_kill = static_cast<int64_t>(s.ev_oom_kill) - static_cast<int64_t>(cg_prev_.ev_oom_kill);
        }
    }
    // Run delay of the engine + worker threads since the last reading (per tid: a new or gone thread adds 0).
    std::vector<int> tids;
    tids.push_back(engine_tid_.load(std::memory_order_relaxed));
    if (pool_threads_) for (const int t : pool_threads_->tids()) tids.push_back(t);
    if (respec_pool_) for (const int t : respec_pool_->tids()) tids.push_back(t);
    std::vector<std::pair<int, uint64_t>> rd;
    rd.reserve(tids.size());
    uint64_t rd_delta = 0;
    for (const int t : tids) {
        if (t <= 0) continue;
        const uint64_t v = rd_reader_.read(t);
        rd.emplace_back(t, v);
        for (const auto& [pt, pv] : rd_prev_) {
            if (pt == t) {
                rd_delta += v >= pv ? v - pv : 0;
                break;
            }
        }
    }
    rd_prev_ = std::move(rd);
    if (cg_have_) {
        pressure_.note(cg_prev_, s);
        r = refault_delta(cg_prev_, s);
        r.run_delay_us = static_cast<int64_t>(rd_delta / 1000);
    }
    cg_prev_ = s;
    cg_have_ = true;
    return r;
}

BlockPipeline::Outcome::Refault BlockPipeline::refault_delta(const CgroupSample& a, const CgroupSample& b) noexcept {
    auto d = [](uint64_t x, uint64_t y) { return static_cast<int64_t>(y) - static_cast<int64_t>(x); };
    Outcome::Refault r;
    r.valid = true;
    r.workingset_refault_file = d(a.workingset_refault_file, b.workingset_refault_file);
    r.pgsteal = d(a.pgsteal, b.pgsteal);
    r.file = d(a.file, b.file);
    r.pgmajfault = d(a.pgmajfault, b.pgmajfault);
    r.io_some_us = d(a.io_some_us, b.io_some_us);
    r.io_full_us = d(a.io_full_us, b.io_full_us);
    r.mem_some_us = d(a.mem_some_us, b.mem_some_us);
    r.mem_full_us = d(a.mem_full_us, b.mem_full_us);
    r.rios = d(a.rios, b.rios);
    r.rbytes = d(a.rbytes, b.rbytes);
    return r;
}

void BlockPipeline::build_deferred_witness(BlockWriteSet& ws, uint64_t number, const Bytes& block_rlp,
                                           const std::vector<BlockHeader>& ancestors, bool& staged, bool& dump_due) {
    const auto t0 = std::chrono::steady_clock::now();
    Bytes genesis_rlp;
    silkworm::rlp::encode(genesis_rlp, cfg_.genesis);
    auto built = assemble_from_recorder(recorder_, ByteView{block_rlp}, ByteView{genesis_rlp}, ancestors, cfg_.network);
    uint32_t mode = 1, bytes = 0, dump_us = 0;
    if (built) {
        bytes = static_cast<uint32_t>(built->size());
        const auto asm_us = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count();
        if (witness_store_) {
            staged = true;
            dump_due = witness_store_->stage(number, std::move(*built));
            if (witness_dump_) {
                if (const auto w = witness_store_->get_shared(number)) {
                    dump_us = witness_dump_->write(number, ByteView{*w}, static_cast<uint64_t>(asm_us)).value_or(0);
                }
            }
        } else {
            if (witness_dump_) dump_us = witness_dump_->write(number, ByteView{*built}, static_cast<uint64_t>(asm_us)).value_or(0);
            ws.witness = std::move(*built);
        }
    } else {
        // Before the reply this would re-run the block without reuse; after it, the block is VALID (its root and receipts
        // were checked) and only its witness is missing. Loud, because it is our bug.
        mode = 3;
        std::string detail = std::string{"{\"witness_deferred_failed\":{\"block\":"} + std::to_string(number) +
                             ",\"error\":\"" + to_string(built.error()) + "\"";
        if (built.error() == Error::kWitnessCodeMismatch) {
            if (const auto m = last_code_mismatch()) {
                detail += ",\"key\":\"" + silkworm::to_hex(ByteView{m->key.bytes, 32}) + "\",\"keccak_of_bytes\":\"" +
                          silkworm::to_hex(ByteView{m->keccak_of_bytes.bytes, 32}) + "\",\"len\":" + std::to_string(m->len);
            }
        }
        sys_println(detail + "}}");
    }
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count();
    last_wit_defer_.mode.store(mode, std::memory_order_relaxed);
    last_wit_defer_.us.store(static_cast<uint32_t>(us) - dump_us, std::memory_order_relaxed);
    last_wit_defer_.bytes.store(bytes, std::memory_order_relaxed);
    last_wit_defer_.dump_us.store(dump_us, std::memory_order_relaxed);
}

void BlockPipeline::dump_stored(uint64_t number) {
    if (!witness_dump_ || !witness_store_) return;
    const auto w = witness_store_->get_shared(number);
    if (!w) return;
    const auto wb = witness_block(ByteView{*w});
    if (wb && witness_dump_->seen(number, wb->hash)) return;
    if (const auto us = witness_dump_->write(number, ByteView{*w}, 0)) {
        last_wit_defer_.dump_us.store(*us, std::memory_order_relaxed);
    }
}

//! Runs on whichever thread committed the block, once its commit has been
//! tried. A witness of a block that did not land goes before any dump, so a
//! dump written after this cannot hold it.
BlockPipeline::WitnessSettle BlockPipeline::settle_witness(uint64_t number, bool staged, bool dump_due, bool landed) {
    WitnessSettle st;
    if (!staged) return st;
    if (!landed) {
        if (witness_dump_) {
            if (const auto w = witness_store_->get_shared(number)) {
                if (const auto wb = witness_block(ByteView{*w})) witness_dump_->drop(number, wb->hash);
            }
        }
        witness_store_->erase(number);
        return st;
    }
    dump_stored(number);  // a witness built before the reply; a deferred one is written already
    using clock = std::chrono::steady_clock;
    const auto t_persist = clock::now();
    witness_store_->persist(number);  // incremental: this block's witness only
    const auto t_flush = clock::now();
    if (dump_due) witness_store_->flush();
    const auto t_end = clock::now();
    // The write the commit's own phases never saw: it is timed here because the commit thread spends it
    // after that figure is taken, and the next block waits for it in its sync().
    st.persist_us = phase_us(t_persist, t_flush);
    st.flush_us = phase_us(t_flush, t_end);
    return st;
}

void BlockPipeline::refresh_head() {
    auto r = db_.begin_read();
    if (!r) return;
    const Meta m = db_.get_meta(*r);
    set_head_(m.head, m.head_hash, m.state_root);
    // Every caller reaches here with no write in flight (sync() has joined the
    // commit thread, and the engine holds its mutex across unwind and apply), so
    // the head read here is the head this block will execute on. The caches keep
    // what they hold only if they were built for exactly that head.
    shared_nodes_.bind(m.head, m.head_hash);
    flat_cache_.bind(m.head, m.head_hash);
}

void BlockPipeline::caches_unwound(const std::vector<UndoRecord>& records, uint64_t old_number,
                                   const evmc::bytes32& old_hash) {
    if (records.empty()) return;
    // The unwind has landed: the database's head is the head the caches move
    // to. A read here is safe -- the engine holds its mutex across the unwind,
    // and no write is in flight. Without one, this does nothing and the next
    // refresh_head() drops the caches, as today.
    uint64_t new_number = 0;
    evmc::bytes32 new_hash{};
    if (auto r = db_.begin_read()) {
        const Meta m = db_.get_meta(*r);
        new_number = m.head;
        new_hash = m.head_hash;
    } else {
        return;
    }
    // Completeness before anything is applied: one record per block rolled
    // back, from the head the database was at (unwind_to returns it) down, and
    // both caches tagged with exactly that head -- the keys only go back in
    // from the tag they were taken from. A collection that gave up part-way
    // (no memory for a record) or a tag off that head would leave caches
    // holding rows of heads the records do not name; both caches go out whole
    // instead, which cannot disagree with the database.
    if (old_number > new_number && records.size() != old_number - new_number) {
        invalidate_shared_nodes();
        invalidate_flat_cache();
        sys_println(std::string{"{\"cache_targeted_unwind\":{\"blocks\":"} + std::to_string(new_number < old_number ? old_number - new_number : 0) +
                    ",\"keys\":0,\"applied\":false,\"why\":\"records short\",\"at\":" +
                    std::to_string(new_number) + "}}");
        return;
    }
    const auto st = shared_nodes_.tag();
    const auto ft = flat_cache_.tag();
    const bool node_right =
        !shared_nodes_.enabled() || (st.valid && st.number == old_number && st.hash == old_hash);
    const bool flat_right =
        !flat_cache_.enabled() || (ft.valid && ft.number == old_number && ft.hash == old_hash);
    if (!node_right || !flat_right) {
        invalidate_shared_nodes();
        invalidate_flat_cache();
        sys_println(std::string{"{\"cache_targeted_unwind\":{\"blocks\":"} +
                    std::to_string(records.size()) +
                    ",\"keys\":0,\"applied\":false,\"why\":\"tag\",\"at\":" +
                    std::to_string(new_number) + "}}");
        return;
    }
    // Both caches move together from the same old tag; the tags say whether
    // the keys went back in (the flat cache may have dropped whole instead,
    // when the sweep its records need would have walked too much of the slot
    // table, and a cache that is off has no tag to say anything).
    shared_nodes_.targeted_unwind(records, old_number, old_hash, new_number, new_hash);
    flat_cache_.targeted_unwind(records, old_number, old_hash, new_number, new_hash);
    const auto t = shared_nodes_.tag();
    const auto tf = flat_cache_.tag();
    const bool applied =
        (!shared_nodes_.enabled() || (t.valid && t.number == new_number && t.hash == new_hash)) &&
        (!flat_cache_.enabled() || (tf.valid && tf.number == new_number && tf.hash == new_hash));
    uint64_t keys = 0;
    for (const auto& u : records) keys += u.accounts.size() + u.storage.size() + u.nodes.size();
    sys_println(std::string{"{\"cache_targeted_unwind\":{\"blocks\":"} + std::to_string(records.size()) +
                ",\"keys\":" + std::to_string(keys) + ",\"applied\":" + (applied ? "true" : "false") +
                ",\"at\":" + std::to_string(new_number) + "}}");
}

BlockPipeline::SharedNodesIo BlockPipeline::load_shared_nodes(const std::filesystem::path& dir) {
    SharedNodesIo rep;
    rep.attempted = true;
    if (!shared_nodes_.enabled()) {
        rep.why = "the shared node cache is off";
        return rep;
    }
    const auto h = head();
    // The load itself leaves the cache as a cold start left it when its file
    // fails half-way (cache_persist.hpp); the report says which it was.
    auto r = cache_persist::load(shared_nodes_, dir, h.number, h.hash, h.state_root);
    shared_nodes_load_ = r;
    return r;
}

BlockPipeline::SharedNodesIo BlockPipeline::load_flat_cache(const std::filesystem::path& dir) {
    SharedNodesIo rep;
    rep.attempted = true;
    if (!flat_cache_.enabled()) {
        rep.why = "the flat cache is off";
        return rep;
    }
    const auto h = head();
    return cache_persist::load_flat(flat_cache_, dir, h.number, h.hash, h.state_root);
}

BlockPipeline::SharedNodesIo BlockPipeline::dump_flat_cache(const std::filesystem::path& dir) {
    SharedNodesIo rep;
    rep.attempted = true;
    if (!flat_cache_.enabled()) {
        rep.why = "the flat cache is off";
        return rep;
    }
    // As dump_shared_nodes(): join any background commit, so the file carries
    // the head its rows are valid at and nothing moves while they are read.
    if (auto r = sync(); !r) {
        rep.why = to_string(r.error());
        return rep;
    }
    // Label the file with the cache's tag, not the head the database has: the
    // rows are valid at the tag. An untagged cache holds nothing, and a tag the
    // head does not match would name a file a load would trust for rows of
    // another head -- refused, not written (nothing does, once sync() has run).
    const auto tag = flat_cache_.tag();
    if (!tag.valid) {
        rep.why = "the cache holds nothing";
        return rep;
    }
    const auto h = head();
    if (tag.number != h.number || !(tag.hash == h.hash)) {
        rep.why = "the cache is at head " + std::to_string(tag.number) + ", the database at " +
                  std::to_string(h.number);
        return rep;
    }
    return cache_persist::dump_flat(flat_cache_, dir, tag.number, tag.hash, h.state_root);
}

BlockPipeline::SharedNodesIo BlockPipeline::dump_shared_nodes(const std::filesystem::path& dir) {
    SharedNodesIo rep;
    rep.attempted = true;
    if (!shared_nodes_.enabled()) {
        rep.why = "the shared node cache is off";
        return rep;
    }
    // The caller has stopped everything that serves or executes; a background
    // commit can still be landing, and its apply() moves the tag while the
    // dump walks the shards. Join it, so the file carries the head its entries
    // are valid at and nothing moves while they are read.
    if (auto r = sync(); !r) {
        rep.why = to_string(r.error());
        return rep;
    }
    const auto tag = shared_nodes_.tag();
    if (!tag.valid) {
        rep.why = "the cache holds nothing";
        return rep;
    }
    // The state root is the tag's third part. The head has it when the two
    // agree on the block -- number and hash, or the root could be one a load
    // would pair with entries of another state; if they do not (nothing does,
    // once sync() has run), a zero root is written, which no load can mistake
    // for a match.
    evmc::bytes32 state_root{};
    const auto h = head();
    if (h.number == tag.number && h.hash == tag.hash) state_root = h.state_root;
    return cache_persist::dump(shared_nodes_, dir, tag.number, tag.hash, state_root);
}

}  // namespace zilkworm::host
