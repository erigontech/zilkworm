// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --early-storage-fold: storage folds start under the serial pass. Design and invariants: docs/host-exec/early-fold.md.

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
#include <zilk_core/node/prefetch.hpp>
#include <zilk_core/node/thread_pool.hpp>

namespace zilkworm::host {

//! What one block's early folds did (Outcome::Micros::early_fold_*).
struct EarlyFoldMeters {
    uint32_t started{0};  //!< folds handed to a thread
    uint32_t used{0};     //!< ...whose result the check merged
    uint32_t redone{0};   //!< ...that the check folded itself: started - used
    uint32_t late{0};     //!< ...of which a later diff wrote, deleted or re-coded the account after its copy
    uint32_t writers{0};  //!< accounts the block's diffs wrote storage of
    //! --fold-parts (plan 6 §3): folds the check had to redo itself in a parts block -- taken back while queued
    //! behind the parts, or delivered unclean.
    uint32_t parts_unclean{0};
    uint32_t unknown{0};  //!< transactions that had no published capture when the serial pass ended
    uint32_t unknown_begin{0};  //!< ...when it began
    uint32_t hook_us{0};  //!< the engine thread's time in the observer (copies included)
    uint32_t snap_us{0};  //!< ...of which copying the slots and queueing
    uint32_t work_us{0};  //!< the used folds' own wall time, which the check did not spend
    //! The takes that waited for a fold still running (the early_fold_wait_us inside): awaited how many,
    //! await_slots the largest awaited fold's slots, await_work_us that fold's own wall, await_busy the
    //! fold threads busy at the first wait. Plan 6 idea 0: of that fold's written slots, await_slots_cap
    //! by captured transactions, await_slots_nocap by no-capture ones.
    uint32_t awaited{0}, await_slots{0}, await_work_us{0}, await_busy{0};
    uint32_t await_slots_cap{0}, await_slots_nocap{0};
    uint32_t parts_n{0};       //!< --fold-parts: parts of the folds taken
    uint32_t parts_engine{0};  //!< ...that the engine thread ran (no thread had begun them)
};

//! A fold thread's node source: the block's own view, over the block's node cache (read under its locks). Null: no snapshot.
std::unique_ptr<::zilkworm::HostBackend> open_early_backend(const HostDb& db, bool on_overlay,
                                                            const prefetch::NodeCache& cache);

//! One block's folds in flight, shared with the fold threads.
class EarlyFoldSet {
  public:
    using OpenBackend = std::function<std::unique_ptr<::zilkworm::HostBackend>()>;
    enum : uint8_t { kQueued, kRunning, kDone, kStolen };
    struct Task {
        ::silkworm::cmd::state_transition::FoldSlots slots;
        std::atomic<uint8_t> state{kQueued};
        bool clean{false};  //!< written before `state` is kDone
        ::silkworm::cmd::state_transition::EarlyResult result;
        bool split{false};         //!< --fold-parts: a thread splits it into parts (or folds it whole if it cannot)
        int8_t nib{-1};            //!< a part's nibble; -1: a whole fold
        bool last{false};          //!< the part of the highest nibble
        std::vector<Task*> parts;  //!< written before `state` is kDone; empty: folded whole
        ::silkworm::cmd::state_transition::PartResult part;  //!< a part's, valid if `clean`
    };

    EarlyFoldSet(OpenBackend open, ::zilkworm::NodeSink* sink, uint32_t delay_us, int engine_cpu,
                 bool unclean_for_test = false, bool hold_for_test = false)
        : open_{std::move(open)}, sink_{sink}, delay_us_{delay_us}, engine_cpu_{engine_cpu},
          unclean_for_test_{unclean_for_test}, hold_for_test_{hold_for_test} {}

    //! Engine thread; the task lives as long as the set.
    Task* submit(::silkworm::cmd::state_transition::FoldSlots&& slots, bool split = false);
    //! Engine thread: takes a queued task back; false if a thread has begun it.
    bool steal(Task& t) noexcept;
    //! Tests: a held task's thread goes on (take, settle, or the block's end; idempotent).
    void release_hold() noexcept;
    //! Engine thread: takes back the queued parts of a task already split.
    void steal_parts(Task& t) noexcept;
    //! Engine thread: waits until a running task is done.
    void wait_done(Task& t) noexcept;
    //! Fold threads with a task popped and not done, now (the take's wait meter).
    unsigned busy() noexcept;
    //! The threads leave once the queue is empty, or at once if abandoned.
    void close(bool abandon) noexcept;
    //! After close(true): waits until no thread is in a fold or holds a read snapshot.
    void drain() noexcept;
    //! A fold thread's loop: returns after close().
    void work() noexcept;

  private:
    bool split(Task& t);
    const OpenBackend open_;
    ::zilkworm::NodeSink* const sink_;
    const uint32_t delay_us_;
    const int engine_cpu_;
    const bool unclean_for_test_;            //!< tests: the first fold a thread runs comes back unclean, once
    const bool hold_for_test_;               //!< tests: a begun fold waits until the check takes it (no steal)
    std::atomic<bool> unclean_used_{false};
    std::mutex mu_;
    std::condition_variable cv_, done_cv_, hold_cv_;
    std::deque<Task*> queue_;
    std::vector<std::unique_ptr<Task>> tasks_;
    bool closed_{false}, abandoned_{false}, released_{false};  //!< released_: under mu_, the test's hold is over
    unsigned running_{0};               //!< tasks popped and not done; under mu_
    unsigned sessions_{0};              //!< threads holding a read snapshot; under mu_
};

//! The fold threads, kept across blocks; one block's set runs on them at a time.
class EarlyFoldPool {
  public:
    explicit EarlyFoldPool(unsigned threads, Prewake* prewake = nullptr) : pool_{threads, prewake} {}
    void launch(std::shared_ptr<EarlyFoldSet> set);

  private:
    ThreadPool pool_;
    std::deque<ThreadPool::ErrandHandle> launchers_;  //!< the blocks' launchers, oldest first, until they have returned
};

//! One block's early-fold plan and tap; engine thread only.
class EarlyFolds final : public ::silkworm::AppliedObserver, public ::silkworm::cmd::state_transition::EarlyFoldSource {
  public:
    struct Env {
        EarlyFoldPool& pool;
        EarlyFoldSet::OpenBackend open_backend;
        ::zilkworm::DirectState& state;
        ::silkworm::ReuseTable& table;
        size_t txs{0};
        ::zilkworm::NodeSink* sink{nullptr};
        bool first_write{false};  //!< tests: an account's last writer is taken to be its first
        uint32_t delay_us{0};     //!< tests: a fold thread waits this long before each fold
        int engine_cpu{-1};       //!< the fold threads stay off it
        bool wrong_root{false};   //!< tests: every fold taken names a wrong root
        bool parts{false};        //!< --fold-parts: folds of >= kFoldPartsMinSlots slots run as parts
        const ::zilkworm::HostBackend* engine_backend{nullptr};  //!< the engine's, for the parts it runs; null: it runs none
        bool unclean_for_test{false};  //!< tests: the first fold a thread runs comes back unclean, once
        bool hold_for_test{false};     //!< tests: a begun fold waits until the check takes it, and is never taken back
    };
    explicit EarlyFolds(Env env);
    ~EarlyFolds() override { end(); }

    //! Starts the threads and reads the captures published so far.
    void begin();
    //! The serial pass is over: no fold starts, the threads leave once the queue is empty.
    void finish_loop() noexcept;
    //! No more folds: the threads leave. Idempotent; the meters are final after it.
    void end() noexcept;
    //! Whether `addr` has a fold started that no later write voided (the prefetch need not warm its slots).
    bool covers(const evmc::address& addr) const noexcept;
    //! Whether that fold has read every path of its slots: done and clean, and every part done and clean.
    bool fold_done(const evmc::address& addr) const noexcept;
    //! Tests: waits until every fold started has run (or been taken back).
    void settle() noexcept;
    const EarlyFoldMeters& meters() const noexcept { return meters_; }

    void on_applied(uint32_t block_access_index, const evmone::state::StateDiff& diff, bool captured) noexcept override;
    Claim claim(const evmc::address& addr) noexcept override;
    std::unique_ptr<::silkworm::cmd::state_transition::EarlyResult> take(const evmc::address& addr) noexcept override;

  private:
    static constexpr int32_t kNever = INT32_MAX;
    static constexpr int32_t kUnset = -2;  //!< tx indexes are >= -1 (-1: the block-start calls)
    struct Acct {
        evmc::address addr;
        int32_t pred_last{kUnset};  //!< last tx whose published capture writes its storage; kNever: no early fold
        int32_t wlast{kUnset};      //!< the last transaction whose applied diff wrote it
        uint32_t gen{0};            //!< of the queue entry that counts
        int32_t heap_at{-3};        //!< the transaction that entry is for
        bool tainted{false};        //!< deleted or given code in this block: never folded early
        bool dirty{false};          //!< written after its copy
        bool queued{false};         //!< written and not started
        EarlyFoldSet::Task* task{nullptr};
        //! --log-detail (plan 6 idea 0): the slots its applied diffs wrote, by kind (writes, not distinct keys).
        uint32_t slots_cap{0}, slots_nocap{0};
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
    void void_fold(Acct& a);
    void queue_due(Acct& a, int32_t t);
    void rescan(int32_t t);
    void scan_capture(uint32_t i, const ::silkworm::TxCapture& c);
    void start(Acct& a);
    void requeue_waiting(int32_t t);
    void note_await(Acct& a, uint32_t slots) noexcept;
    std::unique_ptr<::silkworm::cmd::state_transition::EarlyResult> take_parts(EarlyFoldSet::Task& whole, Acct& a) noexcept;

    Env env_;
    std::shared_ptr<EarlyFoldSet> set_;
    std::unordered_map<evmc::address, Acct> accts_;  // node based: Due and waiting_ point into it
    std::priority_queue<Due, std::vector<Due>, std::greater<Due>> due_;
    std::vector<Acct*> waiting_;      //!< written, not started; started ones are dropped at the next requeue
    std::vector<Acct*> moved_;        //!< accounts whose predicted last writer a rescan moved
    std::vector<Acct*> wrote_now_;    //!< accounts the diff being observed wrote
    std::vector<uint32_t> unscanned_;  //!< txs whose capture has not been read
    int32_t unknown_{-1};              //!< the last of them, -1 if none
    int32_t last_rescan_{-100};
    bool began_{false}, ended_{false}, loop_done_{false}, seeded_{false};
    EarlyFoldMeters meters_;
    uint64_t hook_ns_{0}, snap_ns_{0};
    std::unique_ptr<::silkworm::cmd::state_transition::EarlyFoldWorker> engine_wk_;  //!< made at the first part the engine runs
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
