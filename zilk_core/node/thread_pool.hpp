// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// A fixed set of worker threads for the per-block parallel passes: spawning and joining ~60 threads per block (senders, speculative
// workers, prefetchers) costs tens of microseconds each plus the first touch of the stack, a few ms on the critical path. The pool
// keeps the threads and hands them batches.

#pragma once

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <utility>
#include <vector>

#include <zilk_core/node/prewake.hpp>

#ifdef __linux__
#include <sched.h>
#include <sys/syscall.h>
#include <unistd.h>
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
    //! `prewake`: --prewake's waker (null when off). An idle worker it nudges spins
    //! kPrewakeSpinUs on its core and waits again; a worker inside a batch ignores it.
    explicit ThreadPool(unsigned threads, Prewake* prewake = nullptr) : prewake_{prewake}, tids_(threads) {
        if (prewake_ != nullptr) prewake_->attach(cv_, threads);
        for (unsigned i = 0; i < threads; ++i) workers_.emplace_back([this, i] { run(i); });
    }
    ~ThreadPool() {
        {
            std::lock_guard lk{mu_};
            stop_ = true;
        }
        cv_.notify_all();
        for (auto& w : workers_) w.join();
        stop_errand_();
    }
    ThreadPool(const ThreadPool&) = delete;
    ThreadPool& operator=(const ThreadPool&) = delete;

    unsigned size() const noexcept { return static_cast<unsigned>(workers_.size()); }
    //! The workers' kernel thread ids (0 for one not started yet).
    std::vector<int> tids() const {
        std::vector<int> v;
        v.reserve(tids_.size());
        for (const auto& t : tids_) v.push_back(t.load(std::memory_order_relaxed));
        return v;
    }

    //! Run fn(i) for i in [0, n) on the pool and return when all have run.
    //! Tasks are claimed in order; fn must not throw. The batch owns a copy of
    //! its function, so a caller's temporary lambda is fine.
    void parallel_for(unsigned n, const std::function<void(unsigned)>& fn) {
        if (n == 0) return;
        Batch b;
        b.n = n;
        b.fn_owned = fn;  // the batch's own copy
        b.fn = &b.fn_owned;
        {
            std::lock_guard lk{mu_};
            batch_ = &b;
            generation_.fetch_add(1, std::memory_order_relaxed);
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

    //! A job submit() handed to the errand thread. wait() joins it, and so
    //! does the destructor.
    struct Errand {
        void wait() noexcept {
            if (done.load(std::memory_order_acquire)) return;
            std::unique_lock lk{pool_->errand_mu_};
            pool_->errand_done_cv_.wait(lk, [this] { return done.load(std::memory_order_acquire); });
        }
        ~Errand() { wait(); }

        friend class ThreadPool;
        std::atomic<bool> done{false};
        ThreadPool* pool_{nullptr};
    };

    using ErrandHandle = std::unique_ptr<Errand>;

    //! Runs `fn` on the pool's errand thread -- one persistent thread of its
    //! own, not one of the workers, so a caller that must not block (the
    //! engine thread between the serial pass and the fold) can hand one
    //! closure off without starting a thread per block. Jobs run one at a
    //! time, in order. Without a thread (std::thread threw), fn runs on the
    //! calling thread, as the per-block thread that could not be made always
    //! was: the handle then waits for nothing.
    ErrandHandle submit(std::function<void()> fn) {
        auto e = std::make_unique<Errand>();
        e->pool_ = this;
        {
            std::lock_guard lk{errand_mu_};
            if (!errand_started_) {
                try {
                    // Created here, mid-block, the errand thread would carry
                    // the engine's one-CPU mask (see cpus above): it gives it
                    // back for good before it takes its first job.
                    errand_ = std::thread([this] {
                        cpus::restore_startup();
                        errand_run_();
                    });
                    errand_started_ = true;
                } catch (...) {
                    errand_started_ = false;
                }
            }
            if (errand_started_) {
                errand_queue_.emplace_back(std::move(fn), e.get());
                errand_cv_.notify_one();
                return e;
            }
        }
        fn();
        e->done.store(true, std::memory_order_release);
        return e;
    }

  private:
    struct Batch {
        unsigned n{0};
        std::function<void(unsigned)> fn_owned;            //!< the batch's own copy of the caller's function
        const std::function<void(unsigned)>* fn{nullptr};  //!< points at fn_owned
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

    void run(unsigned i) {
#ifdef __linux__
        tids_[i].store(static_cast<int>(::syscall(SYS_gettid)), std::memory_order_relaxed);
#endif
        uint64_t seen = 0, prewake_seen = 0;
        const auto nudged = [&] { return prewake_ != nullptr && prewake_->nudged(prewake_seen); };
        for (;;) {
            Batch* b = nullptr;
            {
                std::unique_lock lk{mu_};
                cv_.wait(lk, [&] { return stop_ || generation_.load(std::memory_order_relaxed) != seen || nudged(); });
                if (stop_) return;
                if (generation_.load(std::memory_order_relaxed) == seen) {  // nudged and no batch: spin
                    prewake_seen = prewake_->epoch();
                    prewake_->note_spin();
                    lk.unlock();  // never spin under the pool's lock
                    // Poll in slices: a batch published mid-spin starts at once, never after the spin.
                    const auto end = std::chrono::steady_clock::now() + std::chrono::microseconds(kPrewakeSpinUs);
                    while (generation_.load(std::memory_order_relaxed) == seen &&
                           std::chrono::steady_clock::now() < end) {
                        prewake_spin_us(kPrewakeSpinSliceUs);
                    }
                    continue;
                }
                seen = generation_.load(std::memory_order_relaxed);
                b = batch_;
                if (b != nullptr) b->active.fetch_add(1);  // under the lock: the caller cannot be past unpublishing
            }
            if (b != nullptr) {
                work(*b);
                if (b->active.fetch_sub(1) == 1) {
                    std::lock_guard lk{mu_};
                    done_cv_.notify_all();
                }
                // A wake that landed while this worker was busy was for nothing: it was runnable all along.
                if (prewake_ != nullptr) prewake_seen = prewake_->epoch();
            }
        }
    }

    using ErrandJob = std::pair<std::function<void()>, Errand*>;

    void errand_run_() {
        for (;;) {
            ErrandJob job;
            {
                std::unique_lock lk{errand_mu_};
                errand_cv_.wait(lk, [&] { return errand_stop_ || !errand_queue_.empty(); });
                if (errand_queue_.empty()) return;  // stop, and nothing left to run
                job = std::move(errand_queue_.front());
                errand_queue_.pop_front();
            }
            job.first();
            job.second->done.store(true, std::memory_order_release);
            {
                std::lock_guard lk{errand_mu_};
                errand_done_cv_.notify_all();
            }
        }
    }

    //! Runs what is still queued (a caller may be waiting for one), then
    //! joins the errand thread.
    void stop_errand_() {
        std::thread t;
        {
            std::lock_guard lk{errand_mu_};
            if (!errand_started_) return;
            errand_stop_ = true;
            errand_cv_.notify_all();
            t = std::move(errand_);
            errand_started_ = false;
        }
        if (t.joinable()) t.join();
    }

    Prewake* prewake_{nullptr};
    std::vector<std::atomic<int>> tids_;
    std::vector<std::thread> workers_;
    std::mutex mu_;
    std::condition_variable cv_, done_cv_;
    Batch* batch_{nullptr};
    std::atomic<uint64_t> generation_{0};  //!< atomic so a prewake spin can poll it without the lock
    bool stop_{false};

    std::mutex errand_mu_;
    std::condition_variable errand_cv_, errand_done_cv_;
    std::deque<ErrandJob> errand_queue_;
    std::thread errand_;
    bool errand_started_{false};
    bool errand_stop_{false};
};

}  // namespace zilkworm::host
