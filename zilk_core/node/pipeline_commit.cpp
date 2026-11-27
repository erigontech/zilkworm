// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! The commit and witness tail of the pipeline: commit_now and the phases it
//! reports, the deferred witness, the head refresh, the shared-node cache load
//! and dump. Moved out of block_pipeline.cpp (pure move).

#include "block_pipeline.hpp"

#include <chrono>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

#include <zilk_core/core/common/util.hpp>  // to_hex
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/node/bundle_assembler.hpp>  // assemble_from_recorder, last_code_mismatch
#include <zilk_core/node/host_types.hpp>  // to_string(Error)
#include <zilk_core/node/pipeline_util.hpp>  // phase_us
#include <zilk_core/print.hpp>  // sys_println

namespace zilkworm::host {

Result<void> BlockPipeline::commit_now(const BlockWriteSet& ws, uint64_t number) {
    using clock = std::chrono::steady_clock;
    const auto t0 = clock::now();
    auto w = db_.begin_write();
    if (!w) return std::unexpected(w.error());
    const auto t_begin_write = clock::now();
    if (auto r = db_.commit_block(*w, ws); !r) return r;
    const auto t_block = clock::now();
    // What the block dirtied, for the write-coalescing meter. mdbx counts the pages as they are touched, so this is two
    // loads, not a walk; taken before the commit, which is what hands the pages to the disk.
    uint64_t dirty_bytes = 0, retired_bytes = 0;
    if (cfg_.coalesce_meter) {
        MDBX_txn_info info{};
        if (mdbx_txn_info(w->raw(), &info, /*scan_rlt=*/false) == MDBX_SUCCESS) {
            dirty_bytes = info.txn_space_dirty;
            retired_bytes = info.txn_space_retired;
        }
    }
    if (auto r = w->commit(); !r) return std::unexpected(r.error());
    const auto t_txn = clock::now();
    // The database holds this block now, and only now may the shared node cache and
    // the flat cache follow it. A failed commit returned above and leaves them tagged
    // with the parent head, which is still what the database holds.
    shared_nodes_.apply(ws);
    const auto t_shared = clock::now();
    // Likewise the ancestors: the next block's window is this one's plus this block.
    ancestor_cache_.advance(ws.header);
    flat_cache_.apply(ws);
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
    // After the commit's own figure is taken: the meter's time is not the commit's. Only blocks that landed are
    // metered.
    if (cfg_.coalesce_meter) coalesce_.observe(ws, dirty_bytes, retired_bytes);
    return {};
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
    us.wit_defer_mode = last_wit_defer_.mode.load(std::memory_order_relaxed);
    us.wit_defer_us = last_wit_defer_.us.load(std::memory_order_relaxed);
    us.wit_defer_bytes = last_wit_defer_.bytes.load(std::memory_order_relaxed);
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

void BlockPipeline::build_deferred_witness(BlockWriteSet& ws, uint64_t number, const Bytes& block_rlp,
                                           const std::vector<BlockHeader>& ancestors, bool& staged, bool& dump_due) {
    const auto t0 = std::chrono::steady_clock::now();
    Bytes genesis_rlp;
    silkworm::rlp::encode(genesis_rlp, cfg_.genesis);
    auto built = assemble_from_recorder(recorder_, ByteView{block_rlp}, ByteView{genesis_rlp}, ancestors, cfg_.network);
    uint32_t mode = 1, bytes = 0;
    if (built) {
        bytes = static_cast<uint32_t>(built->size());
        if (witness_store_) {
            staged = true;
            dump_due = witness_store_->stage(number, std::move(*built));
        } else {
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
    last_wit_defer_.us.store(static_cast<uint32_t>(us), std::memory_order_relaxed);
    last_wit_defer_.bytes.store(bytes, std::memory_order_relaxed);
}

//! Runs on whichever thread committed the block, once its commit has been
//! tried. A witness of a block that did not land goes before any dump, so a
//! dump written after this cannot hold it.
BlockPipeline::WitnessSettle BlockPipeline::settle_witness(uint64_t number, bool staged, bool dump_due, bool landed) {
    WitnessSettle st;
    if (!staged) return st;
    if (!landed) {
        witness_store_->erase(number);
        return st;
    }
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
