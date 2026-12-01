// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --early-storage-fold: an account's storage fold starts as soon as its last writing transaction is applied, on a fold
// thread, so the check after the serial loop only folds the late accounts (docs/host-exec/early-fold.md).
//
// EarlyFolds watches the diffs the serial pass applies (AppliedObserver). An account written by transaction t whose last
// predicted writer (the published first captures' write sets) is <= t, with every later capture known, is copied (FoldSlots)
// and handed to a thread. A later write, deletion or code change of a started account marks its fold dirty. The check asks
// (EarlyFoldSource): a clean fold is merged as a worker's would be, anything else is folded by the check as before.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <queue>
#include <unordered_map>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/state_zz/host_backend.hpp>
#include <zilk_core/core/trie_zz/node_sink.hpp>
#include <zilk_core/dev/parallel_folds.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/thread_pool.hpp>

namespace zilkworm::host {

//! What one block's early folds did (Outcome::Micros::early_fold_*).
struct EarlyFoldMeters {
    uint32_t started{0};  //!< folds handed to a thread
    uint32_t used{0};     //!< ...whose result the check merged
    uint32_t redone{0};   //!< ...that the check folded itself: started - used
    uint32_t late{0};     //!< ...of which a later diff wrote, deleted or re-coded the account after the copy
    uint32_t writers{0};  //!< accounts the block's diffs wrote storage of
    uint32_t unknown{0};  //!< transactions that had no published capture when the serial pass ended
    uint32_t hook_us{0};  //!< the engine thread's time in the observer (copies included)
    uint32_t snap_us{0};  //!< ...of which copying the slots and queueing
    uint32_t work_us{0};  //!< the used folds' own wall time, which the check did not spend
    uint32_t wait_us{0};  //!< the check's wait for folds still running
};

//! A node source for a fold thread's snapshot: the block's own view, no per-block node cache (which is filled while the
//! serial pass runs and read without a lock). Null if no snapshot can be had.
std::unique_ptr<::zilkworm::HostBackend> open_early_backend(const HostDb& db, bool on_overlay);

//! One block's folds in flight, shared with the fold threads (which may outlive the block by one fold).
class EarlyFoldSet {
  public:
    using OpenBackend = std::function<std::unique_ptr<::zilkworm::HostBackend>()>;
    enum : uint8_t { kQueued, kRunning, kDone, kStolen };
    struct Task {
        ::silkworm::cmd::state_transition::FoldSlots slots;
        std::atomic<uint8_t> state{kQueued};
        bool clean{false};  //!< written before `state` is kDone
        ::silkworm::cmd::state_transition::EarlyResult result;
    };

    EarlyFoldSet(OpenBackend open, ::zilkworm::NodeSink* sink, uint32_t delay_us, int engine_cpu)
        : open_{std::move(open)}, sink_{sink}, delay_us_{delay_us}, engine_cpu_{engine_cpu} {}

    //! Engine thread. The task stays valid until the set is destroyed.
    Task* submit(::silkworm::cmd::state_transition::FoldSlots&& slots);
    //! Engine thread: takes a queued task back; false if a thread has begun it.
    bool steal(Task& t) noexcept;
    //! Engine thread: waits until a running task is done.
    void wait_done(Task& t) noexcept;
    //! The threads leave once the queue is empty (or at once, abandoned).
    void close(bool abandon) noexcept;
    //! A fold thread's loop: returns after close().
    void work() noexcept;

  private:
    const OpenBackend open_;
    ::zilkworm::NodeSink* const sink_;
    const uint32_t delay_us_;
    const int engine_cpu_;
    std::mutex mu_;
    std::condition_variable cv_, done_cv_;
    std::deque<Task*> queue_;
    std::vector<std::unique_ptr<Task>> tasks_;
    bool closed_{false}, abandoned_{false};
    unsigned sleeping_{0};              //!< threads in cv_.wait; under mu_
    std::atomic<bool> queued_{false};  //!< something to look at: a task or the close; what an idle thread polls
};

//! The fold threads, kept across blocks. One block's set runs on them at a time (the pool's batches are exclusive; the next
//! block's set waits for the last one's threads to leave, which they do once it is closed).
class EarlyFoldPool {
  public:
    explicit EarlyFoldPool(unsigned threads) : pool_{threads}, threads_{threads} {}
    unsigned threads() const noexcept { return threads_; }
    void launch(std::shared_ptr<EarlyFoldSet> set);

  private:
    ThreadPool pool_;
    const unsigned threads_;
    std::deque<ThreadPool::ErrandHandle> launchers_;  //!< the blocks' launchers, oldest first, until they have returned
};

//! One block's early-fold plan and tap. Engine thread only, except for what EarlyFoldSet says.
class EarlyFolds final : public ::silkworm::AppliedObserver, public ::silkworm::cmd::state_transition::EarlyFoldSource {
  public:
    struct Env {
        EarlyFoldPool& pool;
        EarlyFoldSet::OpenBackend open_backend;
        ::zilkworm::DirectState& state;
        ::silkworm::ReuseTable& table;
        size_t txs{0};
        ::zilkworm::NodeSink* sink{nullptr};
        bool first_write{false};  //!< tests: an account's last writer is taken to be its first (every later write is unpredicted)
        uint32_t delay_us{0};     //!< tests: a fold thread waits this long before each fold
        int engine_cpu{-1};       //!< the fold threads stay off it
    };
    explicit EarlyFolds(Env env);
    ~EarlyFolds() override { end(); }

    //! Starts the threads and reads the captures published so far.
    void begin();
    //! No more folds: the threads leave. Idempotent. The meters are final after it.
    void end() noexcept;
    //! Tests: waits until every fold started has run (or been taken back).
    void settle() noexcept;
    const EarlyFoldMeters& meters() const noexcept { return meters_; }

    void on_applied(uint32_t block_access_index, const evmone::state::StateDiff& diff) noexcept override;
    Claim claim(const evmc::address& addr) noexcept override;
    std::unique_ptr<::silkworm::cmd::state_transition::EarlyResult> take(const evmc::address& addr) noexcept override;

  private:
    static constexpr int32_t kNever = INT32_MAX;
    static constexpr int32_t kUnset = -2;  //!< tx indexes are >= -1 (-1: the block-start system calls)
    struct Acct {
        evmc::address addr;
        int32_t pred_last{kUnset};  //!< the last transaction a published capture writes its storage in; kNever: do not fold early
        int32_t wlast{kUnset};      //!< the last transaction whose applied diff wrote it
        uint32_t gen{0};            //!< of the queue entry that counts
        bool tainted{false};        //!< deleted or given code in this block: never folded early
        bool dirty{false};          //!< written after its copy
        bool queued{false};         //!< written and not started
        EarlyFoldSet::Task* task{nullptr};
    };
    struct Due {
        int32_t at;
        uint32_t gen;
        Acct* a;
        bool operator>(const Due& o) const noexcept { return at > o.at; }
    };

    Acct& acct(const evmc::address& a);
    void note_write(Acct& a, int32_t t);
    void taint(Acct& a);
    void queue_due(Acct& a, int32_t t);
    void rescan(int32_t t);
    void scan_capture(uint32_t i, const ::silkworm::TxCapture& c);
    void start(Acct& a);
    void requeue_waiting(int32_t t);

    Env env_;
    std::shared_ptr<EarlyFoldSet> set_;
    std::unordered_map<evmc::address, Acct> accts_;  // nodes keep their address: Due and the queue point into it
    std::priority_queue<Due, std::vector<Due>, std::greater<Due>> due_;
    std::vector<Acct*> waiting_;      //!< written, not started (entries that have started are dropped at the next rescan)
    std::vector<Acct*> moved_;        //!< accounts whose predicted last writer a rescan moved
    std::vector<Acct*> wrote_now_;    //!< accounts the diff being observed wrote
    std::vector<uint32_t> unscanned_;  //!< transactions whose capture has not been read
    int32_t unknown_{-1};              //!< the last of them, -1 if none
    int32_t last_rescan_{-100};
    bool began_{false}, ended_{false}, loop_done_{false}, seeded_{false};
    EarlyFoldMeters meters_;
    uint64_t hook_ns_{0}, snap_ns_{0};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
