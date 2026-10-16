// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// A fixed set of worker threads for the per-block parallel passes. The node
// used to spawn and join ~60 threads per block (senders, speculative workers,
// prefetchers); creating a thread costs tens of microseconds and the first
// touch of its stack more, which added up to a few milliseconds on the
// critical path. The pool keeps the threads and hands them batches.

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <functional>
#include <mutex>
#include <thread>
#include <vector>

#ifdef __linux__
#include <sched.h>
#endif

namespace zilkworm::host {

//! A thread starts with the CPU mask of the thread that creates it, and the
//! thread that executes blocks is pinned to one CPU when BlockPipeline's
//! engine_cpu is set. Every thread it starts (the commit, the speculation
//! launcher, the node-store worker of a witness, the thread that frees a
//! dropped cache) would stay on that one core, beside the engine thread's next
//! payload. Such a thread gives the mask back with restore_startup().
namespace cpus {
#ifdef __linux__
//! The CPUs the process was started with (taskset, a cgroup's cpuset), as the
//! first caller saw them: BlockPipeline's constructor, which runs before any
//! thread of ours has pinned itself. Empty if the kernel would not say.
inline const cpu_set_t& startup() {
    static const cpu_set_t set = [] {
        cpu_set_t s;
        CPU_ZERO(&s);
        if (sched_getaffinity(0, sizeof(s), &s) != 0) CPU_ZERO(&s);
        return s;
    }();
    return set;
}

//! The calling thread goes back to the startup mask. Best effort.
inline void restore_startup() noexcept {
    const cpu_set_t& s = startup();
    if (CPU_COUNT(&s) > 0) (void)sched_setaffinity(0, sizeof(s), &s);
}
#else
inline void restore_startup() noexcept {}
#endif
}  // namespace cpus

class ThreadPool {
  public:
    explicit ThreadPool(unsigned threads) {
        for (unsigned i = 0; i < threads; ++i) workers_.emplace_back([this, i] { run(i); });
    }
    ~ThreadPool() {
        {
            std::lock_guard lk{mu_};
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& w : workers_) w.join();
    }
    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    unsigned size() const noexcept { return static_cast<unsigned>(workers_.size()); }

    //! Run fn(i) for i in [0, n) on the pool and return when all have run.
    //! Tasks are claimed in order; fn must not throw.
    void parallel_for(unsigned n, const std::function<void(unsigned)>& fn) {
        if (n == 0) return;
        Batch b;
        b.n = n;
        b.fn = &fn;
        {
            std::lock_guard lk{mu_};
            batch_ = &b;
            ++generation_;
        }
        cv_.notify_all();
        // The caller does not help: it may hold an mdbx read transaction,
        // and a thread can hold only one (MDBX_BAD_RSLOT otherwise).
        std::unique_lock lk{mu_};
        done_cv_.wait(lk, [&] { return b.done == b.n; });
        // No worker may still be inside this batch when it goes out of
        // scope: unpublish it under the lock (no new worker can enter), then
        // wait for the ones already in to leave.
        batch_ = nullptr;
        done_cv_.wait(lk, [&] { return b.active == 0; });
    }

  private:
    struct Batch {
        unsigned n{0};
        const std::function<void(unsigned)>* fn{nullptr};
        std::atomic<unsigned> next{0};
        std::atomic<unsigned> done{0};
        std::atomic<unsigned> active{0};  //!< workers currently inside work()
    };

    void work(Batch& b) {
        for (;;) {
            const unsigned i = b.next.fetch_add(1);
            if (i >= b.n) break;
            (*b.fn)(i);
            if (b.done.fetch_add(1) + 1 == b.n) {
                std::lock_guard lk{mu_};
                done_cv_.notify_all();
            }
        }
    }

    void run(unsigned) {
        uint64_t seen = 0;
        for (;;) {
            Batch* b = nullptr;
            {
                std::unique_lock lk{mu_};
                cv_.wait(lk, [&] { return stop_ || generation_ != seen; });
                if (stop_) return;
                seen = generation_;
                b = batch_;
                if (b != nullptr) b->active.fetch_add(1);  // under the lock: the caller cannot be past unpublishing
            }
            if (b != nullptr) {
                work(*b);
                if (b->active.fetch_sub(1) == 1) {
                    std::lock_guard lk{mu_};
                    done_cv_.notify_all();
                }
            }
        }
    }

    std::vector<std::thread> workers_;
    std::mutex mu_;
    std::condition_variable cv_, done_cv_;
    Batch* batch_{nullptr};
    uint64_t generation_{0};
    bool stop_{false};
};

}  // namespace zilkworm::host
