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

#include <zilk_core/core/execution/task_meter.hpp>  // TaskMeter (--log-detail §1.7.1)
#include <zilk_core/dev/parallel_folds.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/db_trace.hpp>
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

//! A fold worker's node source: the block's node cache first, then mdbx through a read transaction of its own
//! (DbHostBackend's engine-thread transaction and plain-integer hit counters are not shareable by a pool thread).
//! Made and dropped on the worker's thread: the transaction belongs to the thread that began it.
//! It follows the block's snapshot (BlockHeld): with `on_overlay` (a batched catch-up's block) it reads the batch's overlay
//! first, so it sees the earlier unlanded blocks' trie positions (mdbx alone would answer stale: path_hash_bad or a missing
//! node, and the fold would re-run on the engine thread; a worker's result is used only when clean).
class PoolFoldBackend final : public ::zilkworm::HostBackend {
  public:
    //! Null when no read transaction can be had (no reader slot left): that worker then
    //! takes no fold. `hist` (--log-detail §1.7.3): the block's cold-read totals, which
    //! the destructor joins this backend's own histogram into.
    static std::unique_ptr<::zilkworm::HostBackend> open(const HostDb& db, const prefetch::NodeCache& cache,
                                                         std::atomic<size_t>& hits,
                                                         std::atomic<size_t>& misses, bool on_overlay = false,
                                                         MissHistTotals* hist = nullptr, bool locked_cache = false) {
        auto txn = on_overlay ? db.begin_read_overlay() : db.begin_read();
        if (!txn) return nullptr;
        return std::unique_ptr<::zilkworm::HostBackend>(
            new PoolFoldBackend{db, std::move(*txn), cache, hits, misses, hist, locked_cache});
    }

    //! What this worker's reads found in the cache and what they had to ask mdbx for,
    //! added to the block's totals (the log's node_cache hits and misses). Its cold-read
    //! histogram joins the block's too (--log-detail §1.7.3).
    ~PoolFoldBackend() override {
        hits_.fetch_add(be_.node_cache_hits(), std::memory_order_relaxed);
        misses_.fetch_add(be_.node_cache_misses(), std::memory_order_relaxed);
        if (hist_ != nullptr) be_.join_miss_hist(*hist_);
    }

    bool get_account(const evmc::address& a, ::zilkworm::Account& out) const noexcept override {
        return be_.get_account(a, out);
    }
    bool get_storage(const evmc::address& a, const evmc::bytes32& k, evmc::bytes32& out) const noexcept override {
        return be_.get_storage(a, k, out);
    }
    ByteView get_code(const evmc::bytes32& h,
                               std::shared_ptr<const Bytes>* held = nullptr) const noexcept override { return be_.get_code(h, held); }
    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override { return be_.get_node(h); }
    std::optional<std::pair<evmc::bytes32, ByteView>>
    get_node_at(const evmc::bytes32& owner, std::span<const uint8_t> path) const noexcept override {
        return be_.get_node_at(owner, path);
    }

  private:
    PoolFoldBackend(const HostDb& db, HostDb::Txn&& txn, const prefetch::NodeCache& cache,
                    std::atomic<size_t>& hits, std::atomic<size_t>& misses, MissHistTotals* hist, bool locked_cache)
        : txn_{std::move(txn)}, be_{db, txn_}, hits_{hits}, misses_{misses}, hist_{hist} {
        be_.set_node_cache(&cache, locked_cache);
        be_.set_detail(hist_ != nullptr);
    }

    HostDb::Txn txn_;  // before be_, which refers to it
    DbHostBackend be_;
    std::atomic<size_t>& hits_;
    std::atomic<size_t>& misses_;
    MissHistTotals* hist_{nullptr};
};

//! The ParallelFolds for one block: `threads` workers on `pool`, reading through
//! PoolFoldBackend over `cache`, noting nodes into `recorder` (the one the block's
//! DirectState was attached to). `on_overlay` says the block executes on the batched
//! catch-up's overlay (its own snapshot captured it): the workers read the same view.
//! `klass` (--log-detail §1.7.1): the class each fold task's own faults and off-CPU
//! time are summed into, one sample pair per task; null with the flag off.
//! Everything it refers to must outlive the check.
inline ::silkworm::cmd::state_transition::ParallelFolds make_parallel_folds(
    ThreadPool& pool, const HostDb& db, const prefetch::NodeCache& cache, ::zilkworm::WitnessSink& recorder,
    unsigned threads, std::atomic<size_t>& cache_hits, std::atomic<size_t>& cache_misses, bool on_overlay = false,
    ClassMeter* klass = nullptr, MissHistTotals* hist = nullptr) {
    ::silkworm::cmd::state_transition::ParallelFolds pf;
    pf.threads = std::min(threads, pool.size());
    // The caller does not run a task itself: it holds an mdbx read transaction, and a
    // thread can hold only one (ThreadPool::parallel_for).
    pf.run = [&pool, klass](unsigned n, const std::function<void(unsigned)>& fn) {
        pool.parallel_for(n, [&](unsigned t) {
            const dbtrace::RoleScope role{dbtrace::kRoleFoldWorker};
            // --log-detail: one task of the fold's class, one sample pair; nothing sampled
            // without a class.
            const TaskMeter tm{klass};
            fn(t);
        });
    };
    pf.open_backend = [&db, &cache, &cache_hits, &cache_misses, on_overlay, hist] {
        return PoolFoldBackend::open(db, cache, cache_hits, cache_misses, on_overlay, hist);
    };
    pf.recorder = &recorder;
    return pf;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
