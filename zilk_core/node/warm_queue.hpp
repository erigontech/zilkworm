// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// One queue for the trie-path warming of a block's speculative workers.
//
// Each speculative worker used to warm the paths of the keys it had touched alone, one after another, once all of its
// transactions had run. Two things followed. A worker whose transactions touched many cold keys warmed them on one
// thread while the others, done, sat idle, and the join before the fold waited for the longest list (p90 330 ms, p99
// above a second on a drive whose queue depth averaged 3.7 in its slow states). And a worker published nothing until its
// last transaction had run, so the keys of the slowest worker only began to warm at the very end.
//
// Here a worker publishes the paths of the keys a transaction touched as soon as that transaction has run; a path that
// two workers touched (the token contracts, the fee recipient) is queued once; and every thread with nothing else to do
// -- a worker that has run its transactions, a worker that was given none, a helper that executes nothing -- takes
// paths off the queue in chunks and warms them, until the queue is empty and every worker has said that it has nothing
// more to publish.
//
// Width: a thread that is warming a cold path has one read in flight on the drive, so the threads inside the warm
// function ARE the queue depth the warming adds. The drive this runs on answers at its normal latency up to some 16-32
// reads in flight and slower past that (docs/host-exec/speed-loop.md, "Drive queue-depth probe": at 64 the slow state's
// reads took 2.7 times as long for 47 percent more of them, and two of its three onsets began inside the 64-deep bursts),
// and a worker per core would otherwise all drain at once. So at most `width` threads hold a chunk at a time and the
// rest wait for a place, which costs no CPU and no read. The cap is on chunks, not on paths: a place is taken with a
// chunk and handed straight on to the next chunk of the same thread, so a thread that has work goes on without waking
// the ones that have none.
//
// set_cap() narrows that limit from outside, for as long as the caller needs the drive for something else: BlockPipeline
// squeezes the drain to a few threads while the engine thread still waits at the barrier for the last speculated
// transaction, and hands the width back the moment the barrier opens, so that the warming does not queue reads behind
// each other for the threads that are still executing. It moves under a running drain, which the width never does: a
// thread inside a chunk finishes it and gives the place up before it waits for the next, so a cap can no more make a
// thread wait for a thread that waits for it than the width can. Because the limit now changes while threads hold
// places, a place is accounted for by the take() that gave it -- which writes the holder's own record of holding one,
// under the lock that counts them -- and not by whatever the limit happens to be when the holder leaves.
//
// Threads: any number may publish, take and drain at once; every field a thread reads is behind the queue's mutex or
// atomic. A worker's last publish happens-before its producer_done() (one thread, one mutex), so a drainer that sees
// the queue empty AND every producer done under the mutex has seen every path that was ever published: no path is lost
// to the order in which the two are checked. A place is held only inside the warm function, which waits for nothing
// the queue owns, and a publisher never waits for one: the width cannot make a thread wait for a thread that waits for
// it.
//
// Cancellation is the caller's flag (BlockPipeline's spec_cancel). The queue never owns a thread: whoever sets the flag
// calls wake(), and a waiter that was not woken looks again after kBackstop, so a missed wake-up delays a stop by a few
// milliseconds and never hangs it.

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

//! The old way: a thread warms the paths it was given, in order, and stops at once when `cancel` is set. Returns the
//! positions `warm` reported. (BlockPipeline's --warm-shared off; the harness's baseline.)
template <class Warm>
size_t warm_each(std::span<const PathJob> jobs, Warm&& warm, const std::atomic<bool>& cancel, WarmTimes& times) {
    size_t n = 0;
    for (const PathJob& j : jobs) {
        if (cancel.load(std::memory_order_relaxed)) break;
        const auto t0 = WarmTimes::clock::now();
        n += warm(j);
        times.add(t0, WarmTimes::clock::now());
    }
    return n;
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

    //! Narrow the drain to `n` threads while the caller needs the drive for something else, and hand the width back with
    //! set_cap(0) (BlockPipeline does that around the barrier that waits for its last speculative transaction). Unlike
    //! `width`, which is fixed when the queue is built, this moves under a drain that is already running: a thread
    //! inside a chunk finishes it, gives the place back and joins the others waiting for one.
    //!
    //! The store is under the mutex for the reason wake() gives (a thread that has looked at the cap but not yet slept
    //! must not miss the notify), and the notify is unconditional because a RAISED cap is the only thing that will wake
    //! what a lowered one parked: a waiter for a place is woken by a publish, by a place given up, by the stop flag or by
    //! the backstop, and none of those is a cap change. Without it the threads the barrier squeezed would restart a
    //! backstop late -- 5 ms, which is longer than the barrier wait the cap was set to shorten.
    void set_cap(unsigned n) {
        {
            std::lock_guard lk{mu_};
            cap_.store(n, std::memory_order_relaxed);
        }
        cv_.notify_all();
    }

    //! Moves the next chunk of paths into `out`, waiting while there are none and some producer may yet publish, and
    //! while as many threads as the limit (the width, or the cap set on it) already hold a chunk. False: nothing more
    //! will come (the queue is empty and every producer done), or the pass was cancelled.
    //!
    //! With a limit, a take() that returns true gives the caller one of the places, and `place` -- the caller's own record
    //! of whether it holds one -- is how it is told: take() writes it under the same lock that moves the count, so the
    //! caller never holds an answer that is older or newer than the accounting it describes. That is what a thread leaving
    //! by a throw needs, since such a thread reaches its guard without executing another line: a report read after the
    //! call is the one that never arrives, and the guard is left holding the answer to the question the call did not
    //! answer -- the place it has already given back, which it then gives back a second time. A thread that leaves without
    //! calling take() again gives back what the flag says it holds and no more; `limit()` is not the answer to that
    //! question once set_cap() has moved the cap under it. The call that returns false has given the place up, and the
    //! flag says so. A thread that leaves in between calls release(). A caller that passes no flag takes a place it is
    //! never told about -- an unlimited queue, or a thread that means to call release() itself, as the harness's do.
    //! (drain() does all of this.)
    bool take(std::vector<PathJob>& out, bool* place = nullptr) {
        out.clear();
        std::unique_lock lk{mu_};
        // A caller that hands take() its flag has that record written here and at the increment below and nowhere else, so
        // that it is never out of step with the count it describes. A thread that goes straight on from one chunk to the
        // next hands its place to itself here rather than giving it up and waking a waiter that would only find it taken;
        // one the cap has squeezed gives it up and joins the others waiting.
        if (place != nullptr && *place) {
            // A thread that says it holds a place when the queue has none counted is giving one up twice, and active_ is
            // unsigned: it does not go below zero, it becomes the largest unsigned there is, every take() after it finds
            // the places full of threads that have gone, and no drain on this queue ever ends -- which is also what the
            // block that is waiting on that drain does, since its join has no timeout.
            assert(active_ > 0);
            --active_;
            *place = false;
        }
        unsigned lim = 0;
        for (;;) {
            if (cancelled()) return false;
            // Read again on every turn: a thread that parked under the barrier's cap has to see the width come back when
            // set_cap() hands it over, and one that reads the cap once, before it sleeps, would go on finding the places
            // full for as long as it waits.
            lim = limit();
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
        const size_t n = chunk_for(q_.size(), lim);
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
    //! throw, a stop). `held` is the caller's place flag as that take() left it, not whether a place is limited now: the
    //! cap the barrier sets moves under the drain, so a thread that took its place while the queue was squeezed to one can
    //! be leaving after the width came back, and asking limit() here instead would leave that place counted to a thread
    //! that has gone -- and the next drain would wait on a house that is full of nobody: the backstop wakes it, it finds
    //! the places still counted full, and it sleeps again, for as long as the queue lives. A take() that counted nothing
    //! (no width and no cap) has nothing to give back, which is the case this used to ask the width about. There is no
    //! default for the argument: only the take() can answer it, and the value it would have defaulted to is the one that
    //! decrements.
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
    //! of a chunk that a cancel interrupts are dropped. Returns the sum of what `warm` returned. `times` (optional)
    //! gets the time inside each call. A throw from `warm` leaves the rest of its chunk unwarmed and goes to the
    //! caller (the place it held is given back).
    template <class Warm>
    size_t drain(Warm&& warm, WarmTimes* times = nullptr) {
        size_t n = 0;
        std::vector<PathJob> chunk;
        chunk.reserve(kMaxChunk);
        // The place this thread holds, from the take() that gave it to the next one or the way out. take() writes `held`
        // and the guard gives up the place it says is held, on every way out -- including the throw out of take() that
        // reaches the guard without running another line of this loop, which is why the flag is take()'s to write and not
        // this loop's to copy. What the limit allows is not the question the guard asks: between the take() and this
        // destructor the barrier's cap can have been set or handed back, and a place this thread was never given must not
        // be given up (nor one it was given, kept).
        struct Place {
            WarmQueue& q;
            bool held{false};
            ~Place() { q.release(held); }
        } place{*this};
        while (take(chunk, &place.held)) {
            for (const PathJob& j : chunk) {
                if (cancelled()) return n;
                const auto t0 = WarmTimes::clock::now();
                n += warm(j);
                if (times != nullptr) times->add(t0, WarmTimes::clock::now());
            }
        }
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
    //! The most threads that may hold a chunk right now: the width, or the cap while one is set, or the smaller of the
    //! two. 0: nothing is limited. A cap binds on its own where no width was asked for (width_ 0 means no limit was
    //! wanted, not a limit of none), which is how the barrier's A/B narrows a drain that had no width to narrow.
    unsigned limit() const noexcept {
        const unsigned c = cap_.load(std::memory_order_relaxed);
        if (c == 0) return width_;
        if (width_ == 0) return c;
        return std::min(c, width_);
    }
    //! The chunk a take() hands out when `remaining` paths are queued: a share of what is there for every thread that
    //! may be holding one (so the last paths go one at a time and no thread is left with a long run while the rest are
    //! idle), at most kMaxChunk (a lock per path would be most of the work when the paths are in memory).
    size_t chunk_for(size_t remaining) const noexcept { return chunk_for(remaining, limit()); }
    //! The same, for the limit a caller is working under: take() has to divide the queue among the threads that can hold
    //! a chunk at that moment (the barrier's cap, say), not among the width the queue was built with -- at a cap of one
    //! the whole queue would otherwise be split into kMaxChunk runs, one thread deep, while the rest waited.
    size_t chunk_for(size_t remaining, unsigned lim) const noexcept {
        return std::clamp<size_t>(remaining / (2 * (lim != 0 ? lim : drainers_)), 1, kMaxChunk);
    }

  private:
    bool cancelled() const noexcept { return cancel_ != nullptr && cancel_->load(std::memory_order_relaxed); }

    const unsigned producers_;
    const unsigned drainers_;
    const std::atomic<bool>* const cancel_;
    const unsigned width_;  //!< 0: no limit
    //! set_cap(): the most threads the caller wants warming at once, while it wants something else; 0: no cap. Read under
    //! mu_ only (set_cap() stores it there), so a waiter cannot see a cap it has not yet been notified of.
    std::atomic<unsigned> cap_{0};
    const std::chrono::milliseconds backstop_;
    JobSet seen_;
    std::atomic<size_t> offered_{0};
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::deque<PathJob> q_;
    unsigned finished_{0};
    unsigned waiting_{0};
    unsigned active_{0};  //!< threads that hold a chunk (counted only while a limit is on: the width, or the cap)
    size_t taken_{0};
};

}  // namespace zilkworm::host::prefetch

#endif  // HOST_EXEC
