// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// One queue for the trie-path warming of a block's speculative workers. A worker publishes the paths of the keys a transaction touched as
// soon as it has run; a path two workers touched is queued once; every thread with nothing else to do takes paths in chunks and warms
// them until the queue is empty and every worker has said it has nothing more to publish. (Per-worker warming left the slowest list on
// one thread: p90 330 ms, p99 over a second.)
//
// Width: a thread warming a cold path has one read in flight, so the threads inside the warm function ARE the queue depth the warming adds;
// the drive is slower past 16-32 reads in flight (docs/host-exec/speed-loop.md, "Drive queue-depth probe"). At most `width` threads hold a
// chunk; the rest wait for a place (no CPU, no read). The limit is on chunks: a place passes to the same thread's next chunk.
//
// Threads: any number may publish, take and drain; every field is behind the queue's mutex or atomic. A worker's last publish happens-before
// its producer_done(), so a drainer that sees the queue empty AND every producer done under the mutex has seen every path. A place is held
// only inside the warm function and a publisher never waits for one, so the width cannot deadlock.
//
// Cancellation is the caller's flag (BlockPipeline's spec_cancel): the queue owns no thread; whoever sets it calls wake(), and a waiter
// that missed it looks again after kBackstop.
//
// --warm-yield: set_yield(true) ends the drains at the next path boundary -- the block's prefetch has the drive, and the join before
// it (pf_join) waits for the warming -- so a worker returns instead of taking another path; the rest of its chunk goes back to the
// front of the queue, and set_yield(false) leaves whatever nobody took for a later drain. No thread waits on the switch, so no exit
// path can hang on it.

#pragma once

#ifdef HOST_EXEC

#include <algorithm>
#include <array>
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <mutex>
#include <span>
#include <unordered_set>
#include <vector>

#include <zilk_core/core/execution/task_meter.hpp>  // TaskMeter (--log-detail §1.7.1)
#include <zilk_core/node/prefetch.hpp>

namespace zilkworm::host::prefetch {

//! A set of (owner, key) trie paths that many threads insert into.
class JobSet {
  public:
    //! True if `j` was not in the set (and is now).
    bool insert(const PathJob& j) {
        const uint64_t h = hash_of(j);
        Shard& sh = shards_[static_cast<size_t>(h >> 58)];
        std::lock_guard lk{sh.mu};
        if (!sh.set.insert(Key{h, j}).second) return false;
        size_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    size_t size() const noexcept { return size_.load(std::memory_order_relaxed); }
    //! True if `j` is in the set.
    bool contains(const PathJob& j) const {
        const uint64_t h = hash_of(j);
        const Shard& sh = shards_[static_cast<size_t>(h >> 58)];
        std::lock_guard lk{sh.mu};
        return sh.set.contains(Key{h, j});
    }

  private:
    static constexpr size_t kShards = 64;  // the top six bits of the hash
    struct Key {
        uint64_t h;
        PathJob job;
        bool operator==(const Key& o) const noexcept { return job == o.job; }
    };
    struct KeyHash {
        size_t operator()(const Key& k) const noexcept { return static_cast<size_t>(k.h); }
    };
    struct Shard {
        mutable std::mutex mu;
        std::unordered_set<Key, KeyHash> set;
    };
    //! The paths are keccak outputs in a block, but a test's need not be: all 64 bytes are mixed.
    static uint64_t hash_of(const PathJob& j) noexcept {
        uint64_t w[8];
        std::memcpy(w, j.first.bytes, 32);
        std::memcpy(w + 4, j.second.bytes, 32);
        uint64_t h = 0x9E3779B97F4A7C15ull;
        for (const uint64_t x : w) {
            h ^= x;
            h *= 0xFF51AFD7ED558CCDull;
            h ^= h >> 32;
        }
        return h;
    }

    std::array<Shard, kShards> shards_;
    std::atomic<size_t> size_{0};
};

//! What one thread did in the warming, on steady_clock. A thread writes only its own; the reader looks after the thread
//! has been joined.
struct WarmTimes {
    using clock = std::chrono::steady_clock;
    clock::time_point first{}, last{};  //!< the start of its first warm and the end of its last
    std::chrono::nanoseconds busy{};    //!< the time inside warm calls
    uint32_t jobs{0};                   //!< warm calls made

    void add(clock::time_point t0, clock::time_point t1) noexcept {
        if (jobs++ == 0) first = t0;
        last = t1;
        busy += t1 - t0;
    }
};

//! One thread's side of a block's warming, a cache line of its own.
struct alignas(64) WarmSlot {
    WarmTimes warm;
    WarmTimes::clock::time_point exec_end{};  //!< when it ran its last transaction; unset for a thread that ran none
};

//! The figures the VALID line carries (Outcome::Micros), in microseconds unless a count.
struct WarmSummary {
    uint32_t threads{0};  //!< threads that warmed at least one path
    uint32_t done{0};     //!< paths warmed (calls to the warm function)
    uint32_t max_us{0};   //!< the busiest thread's time inside warm calls
    uint32_t mean_us{0};  //!< the same, averaged over the threads that warmed
    uint32_t span_us{0};  //!< from `t0` to the end of the last warm anywhere: the critical path of the warming
    uint32_t tail_us{0};  //!< from the last transaction anywhere to the end of the last warm; 0 if it ended first
};

inline uint32_t saturate_us(std::chrono::nanoseconds d) noexcept {
    const int64_t us = std::chrono::duration_cast<std::chrono::microseconds>(d).count();
    return static_cast<uint32_t>(std::clamp<int64_t>(us, 0, UINT32_MAX));
}

//! Folds the threads' times. `t0` is where the speculative pass started.
inline WarmSummary summarize(std::span<const WarmSlot> slots, WarmTimes::clock::time_point t0) {
    using clock = WarmTimes::clock;
    WarmSummary s;
    std::chrono::nanoseconds sum{}, longest{};
    clock::time_point last_warm{}, last_exec{};
    for (const WarmSlot& sl : slots) {
        if (sl.exec_end != clock::time_point{} && sl.exec_end > last_exec) last_exec = sl.exec_end;
        if (sl.warm.jobs == 0) continue;
        ++s.threads;
        s.done += sl.warm.jobs;
        sum += sl.warm.busy;
        longest = std::max(longest, sl.warm.busy);
        if (sl.warm.last > last_warm) last_warm = sl.warm.last;
    }
    if (s.threads == 0) return s;
    s.max_us = saturate_us(longest);
    s.mean_us = saturate_us(sum / s.threads);
    s.span_us = saturate_us(last_warm - t0);
    s.tail_us = last_exec == clock::time_point{} ? s.span_us : saturate_us(last_warm - last_exec);
    return s;
}

class WarmQueue {
  public:
    //! The most paths one take() hands out.
    static constexpr size_t kMaxChunk = 16;
    //! How long a waiter sleeps before it looks again whether it should stop.
    static constexpr std::chrono::milliseconds kBackstop{5};

    //! `producers` threads will each call producer_done() once; at most `drainers` threads take at a time (it sizes the
    //! chunks); `cancel` is the stop flag of the whole speculative pass (it may be null). `width`: the most threads that
    //! may hold a chunk (be inside the warm function) at once; 0, or `drainers` or more, sets no limit. `backstop`: how
    //! long a waiter sleeps before it looks again (a test makes it long, to see that every wake-up it relies on is sent).
    WarmQueue(unsigned producers, unsigned drainers, const std::atomic<bool>* cancel, unsigned width = 0,
              std::chrono::milliseconds backstop = kBackstop)
        : producers_{producers},
          drainers_{std::max(1u, drainers)},
          cancel_{cancel},
          width_{width >= drainers_ ? 0u : width},
          backstop_{backstop} {}
    WarmQueue(const WarmQueue&) = delete;
    WarmQueue& operator=(const WarmQueue&) = delete;

    //! Offers paths. A path some thread offered before (this block) is dropped. Returns how many were queued.
    size_t publish(std::span<const PathJob> jobs) {
        if (jobs.empty()) return 0;
        offered_.fetch_add(jobs.size(), std::memory_order_relaxed);
        std::vector<PathJob> fresh;
        fresh.reserve(jobs.size());
        for (const PathJob& j : jobs) {
            if (seen_.insert(j)) fresh.push_back(j);
        }
        if (fresh.empty()) return 0;
        size_t wake_n = 0;
        {
            std::lock_guard lk{mu_};
            q_.insert(q_.end(), fresh.begin(), fresh.end());
            wake_n = std::min<size_t>(fresh.size(), waiting_);
            // ...and no more than there are places for: the others would find them taken.
            const unsigned lim = limit();
            if (lim != 0) wake_n = std::min<size_t>(wake_n, active_ < lim ? lim - active_ : 0);
        }
        // One sleeper per path: more would only find the queue empty.
        for (size_t i = 0; i < wake_n; ++i) cv_.notify_one();
        return fresh.size();
    }

    //! The calling producer will publish nothing more. Exactly once per producer, on every way out of it.
    void producer_done() {
        bool last = false;
        {
            std::lock_guard lk{mu_};
            last = ++finished_ >= producers_;
        }
        // A waiter leaves when the queue is empty and every producer is done: only the last one changes that (the
        // others' paths wake their takers when they are published).
        if (last) cv_.notify_all();
    }

    //! The stop flag has been set (or something else changed): every waiter looks again.
    void wake() {
        { std::lock_guard lk{mu_}; }  // a waiter that has looked but not yet slept cannot miss the notify
        cv_.notify_all();
    }

    //! Ends every drain for good, after the path in hand; the paths left are not warmed (the caller's prefetch warms them).
    void stop() {
        stop_.store(true, std::memory_order_relaxed);
        wake();
    }

    //! Clears stop(): a later drain takes the paths the stopped ones left.
    void reopen() { stop_.store(false, std::memory_order_relaxed); }
    //! Paths queued now; after every drain has returned, the ones nobody warmed.
    size_t queued() const {
        std::lock_guard lk{mu_};
        return q_.size();
    }
    //! After every drain has returned: records the paths still queued (not warmed) for was_left(). Returns their count.
    size_t freeze_left() {
        std::lock_guard lk{mu_};
        for (const PathJob& j : q_) left_.insert(j);
        return q_.size();
    }
    //! `j` was queued but not warmed (freeze_left()).
    bool was_left(const PathJob& j) const { return left_.size() != 0 && left_.contains(j); }

    //! --warm-yield: while on, no drain takes another path. take() says there is nothing more (a worker returns, and the join
    //! before the prefetch finishes after the path in hand), and drain() puts back the rest of the chunk it holds. Clearing it
    //! leaves the paths nobody warmed for a later drain. Nothing waits on the switch.
    void set_yield(bool on) {
        std::unique_lock lk{mu_};
        if (on == yield_.load(std::memory_order_relaxed)) return;
        if (on) {
            yield_t0_ns_.store(WarmTimes::clock::now().time_since_epoch().count(), std::memory_order_relaxed);
        } else {
            yield_jobs_.store(saturate_count(q_.size()), std::memory_order_relaxed);
        }
        yield_.store(on, std::memory_order_release);
        lk.unlock();
        cv_.notify_all();  // a waiter for paths or a place leaves now, not at the backstop
    }
    bool yielding() const noexcept { return yield_.load(std::memory_order_acquire); }
    //! --warm-yield: us summed over the drains the switch ended (each its time in the way: from the switch, or its own start,
    //! to its leave), the paths left for a later drain (the queue's when it was cleared), and the paths warmed after the switch
    //! went on (the reads in flight then).
    uint32_t yield_us() const noexcept {
        const int64_t ns = yield_gated_ns_.load(std::memory_order_relaxed);
        return static_cast<uint32_t>(std::clamp<int64_t>(ns / 1000, 0, UINT32_MAX));
    }
    uint32_t yield_jobs() const noexcept { return yield_jobs_.load(std::memory_order_relaxed); }
    uint32_t yield_bypass() const noexcept { return yield_bypass_.load(std::memory_order_relaxed); }

    //! Moves the next chunk of paths into `out`, waiting while there are none and a producer may yet publish, and while `width` threads already
    //! hold a chunk. False: nothing more will come (queue empty and every producer done) or the pass was cancelled.
    //! With a limit, a true return gives the caller a place and `place` (the caller's record of holding one) is written under the same lock that
    //! moves the count, so a thread leaving by a throw gives back exactly what the flag says. The false return has given the place up; a thread
    //! leaving between calls release()s. No flag: an unlimited queue, or a thread that calls release() itself. (drain() does all of this.)
    bool take(std::vector<PathJob>& out, bool* place = nullptr) {
        out.clear();
        std::unique_lock lk{mu_};
        // A caller that hands take() its flag has that record written here and at the increment below and nowhere else, so
        // that it is never out of step with the count it describes. A thread that goes straight on from one chunk to the
        // next hands its place to itself here rather than giving it up and waking a waiter that would only find it taken.
        if (place != nullptr && *place) {
            // A thread that says it holds a place when the queue has none counted is giving one up twice, and active_ is
            // unsigned: it does not go below zero, it becomes the largest unsigned there is, every take() after it finds
            // the places full of threads that have gone, and no drain on this queue ever ends -- which is also what the
            // block that is waiting on that drain does, since its join has no timeout.
            assert(active_ > 0);
            --active_;
            *place = false;
        }
        const unsigned lim = limit();
        for (;;) {
            if (cancelled()) return false;
            if (yield_.load(std::memory_order_relaxed)) return false;  // --warm-yield: nothing more, and nothing waited on
            if (!q_.empty()) {
                if (lim == 0 || active_ < lim) break;
                // Paths, but every place is taken. The thread that finishes a chunk keeps its place for the next one; one
                // that leaves with paths still queued (release()) wakes a waiter; with nothing queued, none has anything to
                // take.
            } else if (finished_ >= producers_) {
                if (waiting_ > 0) cv_.notify_all();  // the ones that waited for a place have nothing left to wait for
                return false;
            }
            ++waiting_;
            cv_.wait_for(lk, backstop_);
            --waiting_;
        }
        const size_t n = chunk_for(q_.size());
        for (size_t i = 0; i < n; ++i) {
            out.push_back(q_.front());
            q_.pop_front();
        }
        taken_ += n;
        if (lim != 0) {
            ++active_;
            // More threads cannot hold a chunk than there are to hold one: `lim` was read here, under this lock, and is
            // the number this take() was admitted against, so the count cannot pass it, let alone the threads. Past them
            // is a place counted and never given back -- the other way the accounting goes wrong, and it ends the same
            // way, on a drain waiting for a place that is free and reading it as taken.
            assert(active_ <= drainers_);
            if (place != nullptr) *place = true;
        }
        return true;
    }

    //! Gives up the place that the caller's last take() gave it, when it will not call take() again (it is leaving: a
    //! throw, a stop). `held` is the caller's place flag as that take() left it, not whether a place is limited now: a
    //! take() that counted nothing (no width) has nothing to give back, and only the take() can answer that -- there is
    //! no default for the argument, and the value it would have defaulted to is the one that decrements.
    void release(bool held) {
        if (!held) return;
        bool one = false, all = false;
        {
            std::lock_guard lk{mu_};
            assert(active_ > 0);  // the place this thread was never given: see the decrement in take()
            --active_;
            if (waiting_ > 0) {
                if (!q_.empty()) one = true;
                else if (finished_ >= producers_) all = true;
            }
        }
        if (all) cv_.notify_all();
        else if (one) cv_.notify_one();
    }

    //! Takes and warms until take() says there is nothing more; `warm(job)` returns the positions it read. The paths
    //! of a chunk that a cancel or stop() interrupts go back to the queue. Returns the sum of what `warm` returned. `times` (optional)
    //! gets the time inside each call. `klass` (optional, --log-detail §1.7.1) meters each chunk as one warming task:
    //! its own faults and off-CPU time, one sample pair per chunk. A throw from `warm` leaves the rest of its chunk
    //! unwarmed and goes to the caller (the place it held is given back).
    template <class Warm>
    size_t drain(Warm&& warm, WarmTimes* times = nullptr, ClassMeter* klass = nullptr) {
        size_t n = 0;
        const int64_t t_drain0_ns = WarmTimes::clock::now().time_since_epoch().count();
        std::vector<PathJob> chunk;
        chunk.reserve(kMaxChunk);
        // The place this thread holds, from the take() that gave it to the next one or the way out. take() writes `held`
        // and the guard gives up the place it says is held, on every way out -- including the throw out of take() that
        // reaches the guard without running another line of this loop, which is why the flag is take()'s to write and not
        // this loop's to copy.
        struct Place {
            WarmQueue& q;
            bool held{false};
            ~Place() { q.release(held); }
        } place{*this};
        while (take(chunk, &place.held)) {
            // --log-detail: one chunk, one warming task (its faults and off-CPU time; nothing
            // sampled when the caller gave no class).
            const TaskMeter tm{klass};
            for (size_t i = 0; i < chunk.size(); ++i) {
                if (cancelled()) {
                    defer(chunk, i);  // queued again: after the drains, the queue holds exactly the paths not warmed
                    return n;
                }
                if (yield_.load(std::memory_order_relaxed)) {
                    // --warm-yield: the path in hand is done; the rest goes back for a later drain.
                    defer(chunk, i);
                    yield_ended(t_drain0_ns);
                    return n;
                }
                const PathJob& j = chunk[i];
                const auto t0 = WarmTimes::clock::now();
                n += warm(j);
                // Started before the switch went on: one of the reads the join before the prefetch waits for.
                if (yield_.load(std::memory_order_relaxed)) yield_bypass_.fetch_add(1, std::memory_order_relaxed);
                if (times != nullptr) times->add(t0, WarmTimes::clock::now());
            }
        }
        // take() said nothing more: when the switch is what ended the drain, its time is the way it was in.
        if (yield_.load(std::memory_order_relaxed)) yield_ended(t_drain0_ns);
        return n;
    }

    //! Paths offered, with repeats; paths queued (each distinct one once); paths taken so far.
    size_t offered() const noexcept { return offered_.load(std::memory_order_relaxed); }
    size_t distinct() const noexcept { return seen_.size(); }
    //! True if some thread published `j` this block (it was queued once; whether it was warmed is the drain's count).
    bool published(const PathJob& j) const { return seen_.contains(j); }
    size_t taken() const {
        std::lock_guard lk{mu_};
        return taken_;
    }
    //! The most threads that hold a chunk at once; 0: no limit (none was asked for, or it was no less than the threads).
    unsigned width() const noexcept { return width_; }
    //! The limit take() and publish() admit against: the width. 0: nothing is limited.
    unsigned limit() const noexcept { return width_; }
    //! The chunk a take() hands out when `remaining` paths are queued: a share of what is there for every thread that
    //! may be holding one (so the last paths go one at a time and no thread is left with a long run while the rest are
    //! idle), at most kMaxChunk (a lock per path would be most of the work when the paths are in memory).
    size_t chunk_for(size_t remaining) const noexcept {
        return std::clamp<size_t>(remaining / (2 * (limit() != 0 ? limit() : drainers_)), 1, kMaxChunk);
    }

  private:
    bool cancelled() const noexcept {
        return stop_.load(std::memory_order_relaxed) || (cancel_ != nullptr && cancel_->load(std::memory_order_relaxed));
    }

    static uint32_t saturate_count(size_t n) noexcept {
        return static_cast<uint32_t>(std::min<size_t>(n, UINT32_MAX));
    }
    //! Puts chunk[from..] back at the front of the queue: a drain the switch ended did not warm them.
    void defer(const std::vector<PathJob>& chunk, size_t from) {
        if (from >= chunk.size()) return;
        std::lock_guard lk{mu_};
        for (size_t k = chunk.size(); k > from; --k) q_.push_front(chunk[k - 1]);
    }
    //! Adds the time the calling drain was in the way of the switch: from the switch (or the drain's start) to now.
    void yield_ended(int64_t t_drain0_ns) noexcept {
        const int64_t t_switch = yield_t0_ns_.load(std::memory_order_relaxed);
        const int64_t now = WarmTimes::clock::now().time_since_epoch().count();
        const int64_t from = std::max(t_switch, t_drain0_ns);
        if (now > from) yield_gated_ns_.fetch_add(now - from, std::memory_order_relaxed);
    }

    const unsigned producers_;
    const unsigned drainers_;
    const std::atomic<bool>* const cancel_;
    const unsigned width_;  //!< 0: no limit
    const std::chrono::milliseconds backstop_;
    JobSet seen_;
    std::atomic<size_t> offered_{0};
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::deque<PathJob> q_;
    unsigned finished_{0};
    unsigned waiting_{0};
    unsigned active_{0};  //!< threads that hold a chunk (counted only while a width is on)
    size_t taken_{0};
    std::atomic<bool> stop_{false};  //!< stop()
    JobSet left_;                     //!< freeze_left()
    //! --warm-yield, all relaxed: the switch, when it went on, the drains' time in its way, the paths it left, the paths
    //! warmed after it went on.
    std::atomic<bool> yield_{false};
    std::atomic<int64_t> yield_t0_ns_{0};
    std::atomic<int64_t> yield_gated_ns_{0};
    std::atomic<uint32_t> yield_jobs_{0};
    std::atomic<uint32_t> yield_bypass_{0};
};

}  // namespace zilkworm::host::prefetch

#endif  // HOST_EXEC
