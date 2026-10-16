// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The node's side of --parallel-folds: what RootChecker's storage folds
// (dev/parallel_folds.hpp) need from the helper pool and the database, neither of
// which dev/ can see. See docs/host-exec/speed-loop.md.

#pragma once

#ifdef HOST_EXEC

#include <algorithm>
#include <atomic>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <utility>

#include <zilk_core/dev/parallel_folds.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/prefetch.hpp>
#include <zilk_core/node/thread_pool.hpp>

namespace zilkworm::host {

//! --parallel-folds N: helper threads for one block's storage folds. 0, the default,
//! folds them one after another on the engine thread. Set once from the command line,
//! before the pipeline runs, like --shared-code-cache.
inline std::atomic<unsigned>& parallel_folds_setting() noexcept {
    static std::atomic<unsigned> n{0};
    return n;
}

//! A fold worker's node source: the block's node cache first, then mdbx through a read
//! transaction of its own. The pipeline's DbHostBackend reads mdbx with the engine
//! thread's transaction, which a pool thread may not use, and counts its cache hits in
//! plain integers, which several threads may not share; this is that backend, one per
//! worker, over a transaction of the worker's.
//!
//! Made on the worker's thread and dropped on it: the transaction belongs to the thread
//! that began it. It reads the database as it is now, which is the block's parent -- the
//! previous block's commit has landed (execute() syncs it first) and this block's has
//! not started -- the snapshot the engine thread's own transaction holds.
class PoolFoldBackend final : public ::zilkworm::HostBackend {
  public:
    //! Null when no read transaction can be had (no reader slot left): that worker then
    //! takes no fold.
    static std::unique_ptr<::zilkworm::HostBackend> open(const HostDb& db, const prefetch::NodeCache& cache,
                                                         std::atomic<size_t>& hits,
                                                         std::atomic<size_t>& misses) {
        auto txn = db.begin_read();
        if (!txn) return nullptr;
        return std::unique_ptr<::zilkworm::HostBackend>(
            new PoolFoldBackend{db, std::move(*txn), cache, hits, misses});
    }

    //! What this worker's reads found in the cache and what they had to ask mdbx for,
    //! added to the block's totals (the log's node_cache hits and misses).
    ~PoolFoldBackend() override {
        hits_.fetch_add(be_.node_cache_hits(), std::memory_order_relaxed);
        misses_.fetch_add(be_.node_cache_misses(), std::memory_order_relaxed);
    }

    bool get_account(const evmc::address& a, ::zilkworm::Account& out) const noexcept override {
        return be_.get_account(a, out);
    }
    bool get_storage(const evmc::address& a, const evmc::bytes32& k, evmc::bytes32& out) const noexcept override {
        return be_.get_storage(a, k, out);
    }
    ByteView get_code(const evmc::bytes32& h) const noexcept override { return be_.get_code(h); }
    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override { return be_.get_node(h); }
    std::optional<std::pair<evmc::bytes32, ByteView>>
    get_node_at(const evmc::bytes32& owner, std::span<const uint8_t> path) const noexcept override {
        return be_.get_node_at(owner, path);
    }

  private:
    PoolFoldBackend(const HostDb& db, HostDb::Txn&& txn, const prefetch::NodeCache& cache,
                    std::atomic<size_t>& hits, std::atomic<size_t>& misses)
        : txn_{std::move(txn)}, be_{db, txn_}, hits_{hits}, misses_{misses} {
        be_.set_node_cache(&cache);
    }

    HostDb::Txn txn_;  // before be_, which refers to it
    DbHostBackend be_;
    std::atomic<size_t>& hits_;
    std::atomic<size_t>& misses_;
};

//! The ParallelFolds for one block: `threads` workers on `pool`, reading through
//! PoolFoldBackend over `cache`, noting nodes into `recorder` (the one the block's
//! DirectState was attached to). Everything it refers to must outlive the check.
inline ::silkworm::cmd::state_transition::ParallelFolds make_parallel_folds(
    ThreadPool& pool, const HostDb& db, const prefetch::NodeCache& cache, ::zilkworm::WitnessSink& recorder,
    unsigned threads, std::atomic<size_t>& cache_hits, std::atomic<size_t>& cache_misses) {
    ::silkworm::cmd::state_transition::ParallelFolds pf;
    pf.threads = std::min(threads, pool.size());
    // The caller does not run a task itself: it holds an mdbx read transaction, and a
    // thread can hold only one (ThreadPool::parallel_for).
    pf.run = [&pool](unsigned n, const std::function<void(unsigned)>& fn) { pool.parallel_for(n, fn); };
    pf.open_backend = [&db, &cache, &cache_hits, &cache_misses] {
        return PoolFoldBackend::open(db, cache, cache_hits, cache_misses);
    };
    pf.recorder = &recorder;
    return pf;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
