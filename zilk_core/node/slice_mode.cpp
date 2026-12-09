// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "slice_mode.hpp"

#include <chrono>

#ifdef __linux__
#include <pthread.h>
#endif

namespace zilkworm::host {

SliceDetector::~SliceDetector() {
    stop();
}

void SliceDetector::open(const std::string& stat_path) noexcept {
    std::lock_guard lk{mu_};
    dev_.open_stat(stat_path);
    if (!dev_.open_()) return;
    const FaDevCounters c = dev_.read();  // the first sample deltas from here
    prev_reads_ = c.reads;
    prev_read_ms_ = c.read_ms;
    prev_t_ = std::chrono::steady_clock::now();
}

void SliceDetector::set_thresholds(uint32_t on_us, uint32_t off_us) noexcept {
    on_us_.store(on_us, std::memory_order_relaxed);
    off_us_.store(off_us, std::memory_order_relaxed);
}

void SliceDetector::set_idle_exit_ms(uint32_t ms) noexcept {
    idle_exit_ms_.store(ms, std::memory_order_relaxed);
}

void SliceDetector::sample() noexcept {
    std::lock_guard lk{mu_};
    if (!dev_.open_()) return;
    const FaDevCounters c = dev_.read();
    const auto now = std::chrono::steady_clock::now();
    const uint64_t reads = c.reads >= prev_reads_ ? c.reads - prev_reads_ : 0;
    const uint64_t read_ms = c.read_ms >= prev_read_ms_ ? c.read_ms - prev_read_ms_ : 0;
    const uint64_t ms = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(now - prev_t_).count());
    prev_reads_ = c.reads;
    prev_read_ms_ = c.read_ms;
    prev_t_ = now;
    if (ms == 0) return;
    // A zero-read interval still goes in: it times an idle arm out (slice_step).
    slice_step(state_, reads, read_ms, ms, on_us_.load(std::memory_order_relaxed),
               off_us_.load(std::memory_order_relaxed), idle_exit_ms_.load(std::memory_order_relaxed));
}

SliceState SliceDetector::state() const noexcept {
    std::lock_guard lk{mu_};
    return state_;
}

void SliceDetector::start() noexcept {
    if (!open_() || thread_.joinable()) return;
    stop_.store(false, std::memory_order_relaxed);
    try {
        thread_ = std::thread([this] { loop_(); });
    } catch (...) {
    }
}

void SliceDetector::loop_() noexcept {
#ifdef __linux__
    (void)pthread_setname_np(pthread_self(), "z6m-slice");
#endif
    std::unique_lock lk{cv_mu_};
    while (!stop_.load(std::memory_order_relaxed)) {
        cv_.wait_for(lk, std::chrono::milliseconds(kSampleMs));
        if (stop_.load(std::memory_order_relaxed)) return;
        lk.unlock();
        sample();
        lk.lock();
    }
}

void SliceDetector::stop() noexcept {
    stop_.store(true, std::memory_order_relaxed);
    {
        std::lock_guard lk{cv_mu_};
    }
    cv_.notify_all();
    if (thread_.joinable()) thread_.join();
}

}  // namespace zilkworm::host
