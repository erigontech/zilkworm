// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Critical-read gate (--crit-read-gate n): while the engine thread (the serial pass,
// its re-speculation and the race runs it waits on) is inside a database call, the
// background readers -- warm walks, the prefetch threads, the scout, the pool's
// pre-execution -- hold at most `n` units in flight. A unit is one key lookup or one
// warm walk, taken before it starts and given back after: nothing already in flight
// is interrupted, and a critical reader never waits on the gate. With no critical
// reader inside a call, admission is free -- the gate does not narrow the warming
// globally. Results are identical; the gate only delays background work. The critical
// count is also what wakes held units when the last lookup ends.
//
// Off (width 0) every scope costs one relaxed atomic load.

#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>

namespace zilkworm::host {

class CritReadGate {
  public:
    //! kEngine: the serial pass (its lookups also sample the device meter). kCritical:
    //! the re-speculation's, the race runs' and the joined prefetch's lookups.
    //! kBackground: the readers the gate holds at its width.
    enum class Role : uint8_t { kNone, kEngine, kCritical, kBackground };
    static constexpr unsigned kBuckets = 8;  // 0, 1-2, 3-4, 5-8, 9-16, 17-32, 33-64, 65+

    explicit CritReadGate(unsigned width = 0) noexcept : width_{width} {}
    CritReadGate(const CritReadGate&) = delete;
    CritReadGate& operator=(const CritReadGate&) = delete;
    ~CritReadGate();

    unsigned width() const noexcept { return width_.load(std::memory_order_relaxed); }
    //! --slice-mode: the pipeline sets each block's width on the engine thread; 0 is off, as the flag's.
    void set_width(unsigned w) noexcept { width_.store(w, std::memory_order_relaxed); }

    //! The store device's inflight file, resolved once: `path` when given (a test's), else
    //! from `store_path`'s block device. Unreadable or not Linux: nothing is sampled.
    void open_meter(const std::string& path, const std::string& store_path) noexcept;

    struct Meters {
        uint64_t held{0};     //!< background units that had to wait
        uint64_t held_ns{0};  //!< their summed wait
        uint64_t samples{0};  //!< engine lookups that sampled the device
        std::array<uint64_t, kBuckets> inflight{};  //!< the samples' reads in flight, by bucket
    };
    Meters meters() const noexcept {
        Meters m;
        m.held = held_.load(std::memory_order_relaxed);
        m.held_ns = held_ns_.load(std::memory_order_relaxed);
        m.samples = samples_.load(std::memory_order_relaxed);
        for (unsigned k = 0; k < kBuckets; ++k) m.inflight[k] = inflight_h_[k].load(std::memory_order_relaxed);
        return m;
    }

    //! Test: the next inflight reading (-1: read the device file).
    void set_inflight_for_test(int v) noexcept { test_inflight_.store(v, std::memory_order_relaxed); }
    //! Test: called on the reading thread inside every scope that takes a place (null: none).
    void (*read_probe_for_test)(Role) = nullptr;
    unsigned critical_count() const noexcept { return critical_.load(std::memory_order_relaxed); }
    unsigned inflight_count() const noexcept { return inflight_.load(std::memory_order_relaxed); }

    //! One database call or warm walk. The constructor waits only while a critical reader is
    //! inside a call and the width's places are out; with none inside, admission is free.
    //! The destructor gives the place back. Inert with the gate off; a unit inside another
    //! unit of the same thread rides the outer place (no second wait).
    class ReadScope {
      public:
        ReadScope() noexcept {}
        ReadScope(CritReadGate* g, Role role) noexcept { acquire_(g, role); }
        ~ReadScope() { release_(); }
        ReadScope(const ReadScope&) = delete;
        ReadScope& operator=(const ReadScope&) = delete;

      private:
        void acquire_(CritReadGate* g, Role role) noexcept {
            if (g == nullptr) return;
            const unsigned n = g->width_.load(std::memory_order_relaxed);
            if (n == 0 || role == Role::kNone) return;
            gate_ = g;
            if (role == Role::kBackground || t_background) {
                // A unit inside another unit of this thread (a read inside a warm walk) rides the
                // outer place: taking a second one would hold the outer unit against itself.
                if (t_depth != 0) {
                    ++t_depth;
                    nested_ = true;
                    return;
                }
                ++t_depth;
                g->enter_background_(n);
                counted_ = true;
            } else {
                g->critical_.fetch_add(1, std::memory_order_relaxed);
                critical_ = true;
                if (role == Role::kEngine) g->sample_();
            }
            if (g->read_probe_for_test != nullptr) g->read_probe_for_test(role);
        }
        void release_() noexcept {
            if (gate_ == nullptr) return;
            if (nested_) {
                --t_depth;
                return;
            }
            if (counted_) {
                --t_depth;
                gate_->leave_background_();
            } else if (critical_ && gate_->critical_.fetch_sub(1, std::memory_order_relaxed) == 1) {
                gate_->wake_all_();  // the last lookup ended: every held unit may start
            }
        }
        CritReadGate* gate_{nullptr};
        bool counted_{false};
        bool critical_{false};
        bool nested_{false};
    };

    //! A thread that runs background reads even where its backend is critical (a scout run).
    class BackgroundThread {
      public:
        explicit BackgroundThread(CritReadGate* g) noexcept : prev_{t_background} {
            if (g != nullptr && g->width_.load(std::memory_order_relaxed) != 0) t_background = true;
        }
        ~BackgroundThread() { t_background = prev_; }
        BackgroundThread(const BackgroundThread&) = delete;
        BackgroundThread& operator=(const BackgroundThread&) = delete;

      private:
        bool prev_;
    };

  private:
    static uint64_t now_ns_() noexcept {
        return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count());
    }

    void enter_background_(unsigned n) noexcept {
        // Free admission while no critical reader is inside a call. The re-check after taking
        // the place sends a unit that met a lookup which began in between through the gate.
        for (;;) {
            if (critical_.load(std::memory_order_relaxed) != 0) break;
            unsigned cur = inflight_.load(std::memory_order_relaxed);
            if (!inflight_.compare_exchange_weak(cur, cur + 1, std::memory_order_relaxed)) continue;
            if (critical_.load(std::memory_order_relaxed) == 0) return;
            leave_background_();  // the lookup began in between: give the place back, then gate it
            break;
        }
        uint64_t t0 = 0;
        bool listed = false;
        try {
            std::unique_lock lk{mu_};
            // Listed before the predicate check, so a wake cannot slip between the two.
            waiters_.fetch_add(1, std::memory_order_relaxed);
            listed = true;
            while (critical_.load(std::memory_order_relaxed) != 0 &&
                   inflight_.load(std::memory_order_relaxed) >= n) {
                if (t0 == 0) t0 = now_ns_();
                cv_.wait(lk);
            }
            waiters_.fetch_sub(1, std::memory_order_relaxed);
            listed = false;
            inflight_.fetch_add(1, std::memory_order_relaxed);
        } catch (...) {
            // A lock that cannot be taken must not fail the read: run it ungated.
            if (listed) waiters_.fetch_sub(1, std::memory_order_relaxed);
            inflight_.fetch_add(1, std::memory_order_relaxed);
        }
        if (t0 != 0) {
            held_.fetch_add(1, std::memory_order_relaxed);
            held_ns_.fetch_add(now_ns_() - t0, std::memory_order_relaxed);
        }
    }

    void leave_background_() noexcept {
        const unsigned before = inflight_.fetch_sub(1, std::memory_order_relaxed);
        // A place is free when the count left out is below the width. The check reads it after
        // the decrement so a racer's own give-back cannot hide a waiter's place.
        if (before != 0 && before - 1 < width_.load(std::memory_order_relaxed) &&
            critical_.load(std::memory_order_relaxed) != 0 && waiters_.load(std::memory_order_relaxed) != 0) {
            try {
                std::lock_guard lk{mu_};
                cv_.notify_one();
            } catch (...) {
            }
        }
    }

    void wake_all_() noexcept {
        if (waiters_.load(std::memory_order_relaxed) == 0) return;  // no lock on the engine's reads without waiters
        try {
            std::lock_guard lk{mu_};
            cv_.notify_all();
        } catch (...) {
        }
    }

    //! At most one in sixteen engine lookups reads the device's inflight file.
    void sample_() noexcept;
    static unsigned bucket_(unsigned v) noexcept {
        return v == 0 ? 0 : v <= 2 ? 1 : v <= 4 ? 2 : v <= 8 ? 3 : v <= 16 ? 4 : v <= 32 ? 5 : v <= 64 ? 6 : 7;
    }

    inline static thread_local bool t_background{false};
    inline static thread_local unsigned t_depth{0};  // background units this thread holds (nested ones ride along)

    std::atomic<unsigned> width_;
    std::atomic<unsigned> critical_{0};
    std::atomic<unsigned> inflight_{0};
    std::atomic<unsigned> waiters_{0};
    std::atomic<uint64_t> held_{0}, held_ns_{0};
    std::atomic<uint32_t> sample_n_{0};
    std::atomic<uint64_t> samples_{0};
    std::atomic<uint64_t> inflight_h_[kBuckets]{};
    std::atomic<int> test_inflight_{-1};
    int meter_fd_{-1};
    std::mutex mu_;
    std::condition_variable cv_;
};

}  // namespace zilkworm::host
