// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! The per-block commit job's thread: a fresh std::thread per job, or one parked worker (--fixed-off-path),
//! which saves the thread create + join on the next block's sync(). join() has std::thread::join's contract
//! either way: the job has run and its captures are destroyed, and what it wrote happens-before the return.

#pragma once

#include <condition_variable>
#include <functional>
#include <mutex>
#include <thread>
#include <utility>

namespace zilkworm::host {

class CommitRunner {
  public:
    using Job = std::move_only_function<void()>;

    CommitRunner() = default;
    CommitRunner(const CommitRunner&) = delete;
    CommitRunner& operator=(const CommitRunner&) = delete;
    ~CommitRunner() {
        join();
        if (worker_.joinable()) {
            {
                std::lock_guard lk{mu_};
                stop_ = true;
            }
            cv_.notify_all();
            worker_.join();
        }
    }

    //! A job was started and not joined yet. Owner thread only.
    bool joinable() const noexcept { return thread_.joinable() || pending_; }

    void join() {
        if (thread_.joinable()) thread_.join();
        if (!pending_) return;
        std::unique_lock lk{mu_};
        cv_.wait(lk, [this] { return done_; });
        done_ = false;
        pending_ = false;
    }

    //! Pre: !joinable(). Throws (std::system_error, std::bad_alloc) when it cannot start; the job is dropped then.
    template <class F>
    void run(F&& f, bool parked) {
        if (!parked) {
            thread_ = std::thread(std::forward<F>(f));
            return;
        }
        Job job{std::forward<F>(f)};
        if (!worker_.joinable()) worker_ = std::thread([this] { loop_(); });
        {
            std::lock_guard lk{mu_};
            job_ = std::move(job);
            done_ = false;
        }
        pending_ = true;
        cv_.notify_one();
    }

  private:
    void loop_() {
        std::unique_lock lk{mu_};
        for (;;) {
            cv_.wait(lk, [this] { return stop_ || job_; });
            if (!job_) return;  // stop_ with no job left
            Job job = std::move(job_);
            job_ = nullptr;
            lk.unlock();
            job();
            job = nullptr;  // the captures go here, before done_, as a thread's did before its join
            lk.lock();
            done_ = true;
            cv_.notify_all();
        }
    }

    std::thread thread_;  //!< the per-job thread (parked = false)
    std::thread worker_;  //!< the parked worker, started by the first parked job
    std::mutex mu_;
    std::condition_variable cv_;
    Job job_;            //!< guarded by mu_
    bool done_{false};   //!< guarded by mu_
    bool stop_{false};   //!< guarded by mu_
    bool pending_{false};  //!< owner thread only
};

}  // namespace zilkworm::host
