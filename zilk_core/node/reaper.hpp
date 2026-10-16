// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// A thread that frees what a block held, after the block has been answered.
//
// A block leaves ~30 k small heap objects behind (the per-block node cache's strings and
// nodes, the state's hash-map nodes, every transaction's capture): freeing them took 3.8 ms
// at the median on mainnet, between the last line of BlockPipeline::execute() and its
// return, i.e. before the engine could answer VALID. Nothing needs them any more, so the
// pipeline hands them to this thread instead and returns.
//
// What keeps it from doing harm:
//   - It never holds more than `max_pending` items (queued and being destroyed together). An
//     item offered while it holds that many is destroyed by the caller, on the spot, so a
//     reaper that cannot keep up (a catch-up, a starved thread) costs what the old code cost
//     and memory stays bounded.
//   - submit() never waits for the thread: the queue's lock is held for a few instructions at a
//     time, so it is tried a bounded number of times (yielding between) and, if it stays taken,
//     the item is destroyed on the spot, so a reaper that was descheduled with the lock in hand
//     cannot stall the caller.
//   - It runs at the priority of the threads whose memory it frees, not below it: it frees into
//     their allocator arenas, behind locks, and a reaper that the scheduler has put behind a crowd
//     of busy threads while it holds one blocks whichever of them asks next. A reaper 14 nice
//     levels down stalled the engine thread for 30-180 ms in a few per cent of the blocks once the
//     CPUs were oversubscribed; at their own priority it never did (BlockPipeline's kReaperNice
//     has the figures). `nice` is there for callers whose objects belong to no other thread.
//   - It starts `start_delay` after the hand-over, not at once. The engine thread is answering
//     VALID just then (the log line, the reply, the consensus client's next request), and the
//     reaper's frees would take the allocator's locks and cache lines in that very moment:
//     measured on a mainnet-sized synthetic block, a reaper that started at once made the
//     reply's own allocations ~0.1-0.2 ms slower (p50, more at p90), and one that started
//     0.5 ms later did not. Nothing waits for the memory, so the delay costs nothing.
//   - Without a thread (creation failed) every item is destroyed by the caller.
//   - The destructor drains what is queued before it returns.
// An item must be destroyable on any thread: nothing that belongs to the thread that made it
// (an open mdbx read transaction, a thread_local) may still be in it.

#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>

#ifdef __linux__
#include <pthread.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace zilkworm::host {

//! Something to be destroyed later: the destructor does the freeing.
struct Reapable {
    Reapable() = default;
    Reapable(const Reapable&) = delete;
    Reapable& operator=(const Reapable&) = delete;
    virtual ~Reapable() = default;
};

class Reaper {
  public:
    //! What submit() did with the item.
    enum class Took : uint8_t {
        kQueued,    //!< the thread will destroy it
        kFull,      //!< the thread held `max_pending` already, or its queue stayed busy: the caller destroyed it
        kNoThread,  //!< there is no thread (or it is shutting down): the caller destroyed it
    };

    struct Stats {
        uint64_t queued{0};       //!< items taken by the thread
        uint64_t full{0};         //!< items destroyed by the caller because the thread was behind
        uint64_t no_thread{0};
        uint64_t reaped{0};       //!< items the thread has finished destroying
        uint64_t busy_us{0};      //!< the thread's time in item destructors, all items
        uint32_t last_us{0};      //!< ... the last item's
        uint32_t max_us{0};       //!< ... the longest item's
        size_t pending{0};        //!< queued or being destroyed now
        size_t max_pending_seen{0};
    };

    //! `max_pending`: items queued or being destroyed at once, at least 1. `nice`: the thread's niceness
    //! (0 = unchanged). `on_start`: run first on the new thread (CPU affinity). `start_delay`: how long
    //! after its submit() an item is left alone (never at shutdown, which drains at once).
    explicit Reaper(size_t max_pending = 2, int nice = 0, std::function<void()> on_start = {},
                    std::chrono::microseconds start_delay = std::chrono::microseconds{0})
        : max_pending_{max_pending == 0 ? 1 : max_pending}, start_delay_{start_delay} {
        try {
            thread_ = std::thread([this, nice, start = std::move(on_start)] { run(nice, start); });
            live_ = true;
        } catch (...) {
            // No thread: every submit() destroys its item on the spot.
        }
    }

    ~Reaper() {
        {
            std::lock_guard lk{mu_};
            stop_ = true;
            paused_ = false;
        }
        cv_.notify_all();
        if (thread_.joinable()) thread_.join();
    }

    Reaper(const Reaper&) = delete;
    Reaper& operator=(const Reaper&) = delete;

    //! Whether there is a thread to take items.
    bool live() const noexcept { return live_; }

    //! Hands `item` to the thread, or destroys it here (see Took). Never throws, never waits for the
    //! thread, and when it returns the item is either queued or gone.
    Took submit(std::unique_ptr<Reapable> item) noexcept {
        if (!item) return Took::kQueued;
        Took took = live_ ? Took::kFull : Took::kNoThread;
        if (live_) {
            try {
                // The thread holds the lock for a few instructions as it wakes and as it finishes an item:
                // try a bounded number of times, never sleep on it.
                std::unique_lock lk{mu_, std::try_to_lock};
                for (unsigned tries = 0; !lk.owns_lock() && tries < kLockTries; ++tries) {
                    std::this_thread::yield();
                    (void)lk.try_lock();
                }
                if (lk.owns_lock() && stop_) {
                    took = Took::kNoThread;
                } else if (lk.owns_lock() && pending_ < max_pending_) {
                    q_.emplace_back();  // if this throws, `item` still holds the object
                    q_.back().due = std::chrono::steady_clock::now() + start_delay_;
                    q_.back().item = std::move(item);
                    ++pending_;
                    ++queued_;
                    if (pending_ > max_pending_seen_) max_pending_seen_ = pending_;
                    took = Took::kQueued;
                }
            } catch (...) {
            }
        }
        if (took == Took::kQueued) {
            cv_.notify_one();
            return took;
        }
        (took == Took::kFull ? full_ : no_thread_).fetch_add(1, std::memory_order_relaxed);
        item.reset();  // the caller's thread pays, as it did before there was a reaper
        return took;
    }

    //! How long the thread took over the last item it finished, microseconds (0: none yet).
    uint32_t last_us() const noexcept { return last_us_.load(std::memory_order_relaxed); }

    Stats stats() const {
        std::lock_guard lk{mu_};
        Stats s;
        s.queued = queued_;
        s.full = full_.load(std::memory_order_relaxed);
        s.no_thread = no_thread_.load(std::memory_order_relaxed);
        s.reaped = reaped_;
        s.busy_us = busy_us_;
        s.last_us = last_us_.load(std::memory_order_relaxed);
        s.max_us = max_us_;
        s.pending = pending_;
        s.max_pending_seen = max_pending_seen_;
        return s;
    }

    //! Test only: the thread takes no new item until resume() (the one it is destroying, it finishes).
    void pause_for_test() {
        std::lock_guard lk{mu_};
        paused_ = true;
    }
    void resume_for_test() {
        {
            std::lock_guard lk{mu_};
            paused_ = false;
        }
        cv_.notify_all();
    }
    //! Waits until nothing is queued or being destroyed.
    void wait_idle() {
        std::unique_lock lk{mu_};
        idle_cv_.wait(lk, [&] { return pending_ == 0; });
    }

  private:
    void run(int nice, const std::function<void()>& start) noexcept {
        try {
            if (start) start();
        } catch (...) {
        }
#ifdef __linux__
        if (nice > 0) (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), nice);
        (void)pthread_setname_np(pthread_self(), "z6m-reaper");
#else
        (void)nice;
#endif
        for (;;) {
            std::unique_ptr<Reapable> item;
            {
                std::unique_lock lk{mu_};
                cv_.wait(lk, [&] { return (!q_.empty() && !paused_) || (stop_ && q_.empty()); });
                if (q_.empty()) return;  // stopping, and nothing left to drain
                Entry e = std::move(q_.front());
                q_.pop_front();
                item = std::move(e.item);
                // Not before its time; but a reaper that is being shut down does not wait.
                (void)cv_.wait_until(lk, e.due, [&] { return stop_; });
            }
            const auto t0 = std::chrono::steady_clock::now();
            item.reset();
            const auto us = static_cast<uint32_t>(
                std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0).count());
            {
                std::lock_guard lk{mu_};
                --pending_;
                ++reaped_;
                busy_us_ += us;
                if (us > max_us_) max_us_ = us;
                last_us_.store(us, std::memory_order_relaxed);
            }
            idle_cv_.notify_all();
        }
    }

    //! How many times submit() tries for the queue's lock (yielding between) before it gives up and
    //! destroys its item itself.
    static constexpr unsigned kLockTries = 256;

    struct Entry {
        std::chrono::steady_clock::time_point due;  //!< not destroyed before this
        std::unique_ptr<Reapable> item;
    };

    const size_t max_pending_;
    const std::chrono::microseconds start_delay_;
    bool live_{false};  //!< written once, by the constructor, before any submit()
    mutable std::mutex mu_;
    std::condition_variable cv_, idle_cv_;
    std::deque<Entry> q_;
    size_t pending_{0}, max_pending_seen_{0};
    bool stop_{false}, paused_{false};
    uint64_t queued_{0}, reaped_{0}, busy_us_{0};
    uint32_t max_us_{0};
    std::atomic<uint32_t> last_us_{0};
    std::atomic<uint64_t> full_{0}, no_thread_{0};
    std::thread thread_;  //!< last: it starts in the constructor and uses everything above
};

}  // namespace zilkworm::host
