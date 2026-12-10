// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --prewake off|on|random: a payload arriving at an idle node finds the cores of the
// threads that will run it in a deep C-state, and the first work on each pays ~0.3 ms
// to bring it back (idlehold, 12-10: parse -0.07, front -0.16, ent_pin -0.19,
// spec_setup -0.07 ms in 3/3 pairs; a host-wide hold also woke busy cores, rebase +0.11,
// spec_t90 +0.33). This wakes our own idle threads only -- the per-block pools, the
// certain readers, the early folds -- at the request's first bytes that name a
// newPayload, before its body is read, and touches the engine CPU from a thread pinned
// to it. A woken thread spins at most kPrewakeSpinUs and waits again as it always did;
// a busy thread is never touched (a condition variable wakes only its waiters).

#pragma once

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <thread>

namespace zilkworm::host {

//! The bounded spin a woken thread does: long enough to leave a deep C-state, short
//! enough to end before the payload's own work (the wake's lead is ~0.1-0.5 ms).
inline constexpr uint32_t kPrewakeSpinUs = 200;

//! The spin runs in slices and polls its pool's generation between them, so a batch
//! published mid-spin starts within one slice, never after the whole spin.
inline constexpr uint32_t kPrewakeSpinSliceUs = 5;

//! The HTTP hook searches only this much of the body's head for the method (the CL
//! puts it in the first few bytes): params before the method simply do not prewake.
inline constexpr size_t kPrewakeMethodBytes = 4096;

//! Busy work for `us` microseconds. Never a sleep: a sleeping thread's core parks again.
inline void prewake_spin_us(uint32_t us) noexcept {
    const auto end = std::chrono::steady_clock::now() + std::chrono::microseconds(us);
    volatile uint32_t x = 0x9e3779b9u;
    do {
        for (int i = 0; i < 64; ++i) x = x * 1664525u + 1013904223u;
    } while (std::chrono::steady_clock::now() < end);
}

//! The waker. Created by BlockPipeline when --prewake is on or random; the pools attach
//! their idle wait's condition variable, and the HTTP server calls request_start().
class Prewake {
  public:
    enum class Mode : uint8_t { kOff = 0, kOn = 1, kRandom = 2 };
    static constexpr unsigned kMaxTargets = 8;

    //! The engine-CPU touch thread is made only on Linux when engine_cpu is one of the
    //! process's CPUs (the engine's own pin is Linux-only); without it the pools are
    //! still woken. `busy` (the pipeline's executing flag, may be null): a wake that
    //! lands while a block is executing skips the touch -- the core is in use.
    Prewake(Mode mode, int engine_cpu, const std::atomic<bool>* busy = nullptr);
    ~Prewake();

    Prewake(const Prewake&) = delete;
    Prewake& operator=(const Prewake&) = delete;

    Mode mode() const noexcept { return mode_; }
    //! A waiter's test: a wake has landed after `seen` (the epoch it read at its last
    //! spin, or after its last work). Pass to the wait's predicate; spin when true.
    bool nudged(uint64_t seen) const noexcept { return epoch_.load(std::memory_order_relaxed) != seen; }
    uint64_t epoch() const noexcept { return epoch_.load(std::memory_order_relaxed); }

    //! A pool's idle wait: every wake notifies `cv`, whose `threads` waiters test nudged().
    //! Called from the pool's constructor, before its threads start.
    void attach(std::condition_variable& cv, unsigned threads) noexcept;

    //! A waiter that entered its spin says so: the test's proof the spin ran (a wake can
    //! legitimately be missed, so counting spins is the only observable that is exact).
    void note_spin() noexcept { spins_.fetch_add(1, std::memory_order_relaxed); }
    uint64_t spin_count() const noexcept { return spins_.load(std::memory_order_relaxed); }

    //! serve(): the first body bytes that name an engine_newPayload request. Draws the
    //! request's arm (random: a hash of a per-request counter) and, when it is on, nudges
    //! the attached pools and the engine CPU. Sets prewake_stamp for the block line.
    void request_start() noexcept;

  private:
    void touch_loop_() noexcept;

    Mode mode_;
    int engine_cpu_;
    const std::atomic<bool>* busy_;
    std::atomic<uint64_t> epoch_{0};  //!< one per wake; the waiters' nudged()
    std::atomic<uint64_t> draws_{0};  //!< newPayload requests seen: the random arm's input
    std::atomic<unsigned> targets_{0};
    std::atomic<unsigned> threads_{0};  //!< the attached pools' waiters, for the line's woken
    std::atomic<uint64_t> spins_{0};    //!< waiters that entered a spin (note_spin)
    std::array<std::condition_variable*, kMaxTargets> cvs_{};
    std::mutex touch_mu_;
    std::condition_variable touch_cv_;
    bool touch_stop_{false};
    std::thread touch_;
};

//! The wake one request got. serve() writes it on the request's thread before the
//! handler runs; the handler reads it there (a connection lives on one worker, the
//! cl_stamps.hpp rule).
struct PrewakeStamp {
    uint8_t mode{0};    //!< Prewake::Mode of the node: 0 off, 1 on, 2 random
    uint8_t on{0};      //!< the request drew a wake
    uint16_t woken{0};  //!< threads it nudged
    std::chrono::steady_clock::time_point at{};  //!< when the wake was sent
};
inline thread_local PrewakeStamp prewake_stamp;

}  // namespace zilkworm::host
