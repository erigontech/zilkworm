// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <zilk_core/node/prewake.hpp>

#ifdef __linux__
#include <sched.h>
#endif

#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/thread_pool.hpp>  // cpus::startup, cpus::restore_startup

namespace zilkworm::host {

Prewake::Prewake(Mode mode, int engine_cpu, const std::atomic<bool>* busy)
    : mode_{mode}, engine_cpu_{engine_cpu}, busy_{busy} {
#ifdef __linux__
    if (mode_ == Mode::kOff || engine_cpu_ < 0) return;
    const cpu_set_t& cpus = cpus::startup();
    if (CPU_COUNT(&cpus) > 0 && !CPU_ISSET(static_cast<size_t>(engine_cpu_), &cpus)) return;
    try {
        touch_ = std::thread([this] { touch_loop_(); });
    } catch (...) {
    }
#endif
}

Prewake::~Prewake() {
    {
        std::lock_guard lk{touch_mu_};
        touch_stop_ = true;
    }
    touch_cv_.notify_all();
    if (touch_.joinable()) touch_.join();
}

void Prewake::attach(std::condition_variable& cv, unsigned threads) noexcept {
    const unsigned i = targets_.load(std::memory_order_relaxed);
    if (i >= kMaxTargets) return;
    cvs_[i] = &cv;
    threads_.fetch_add(threads, std::memory_order_relaxed);
    targets_.store(i + 1, std::memory_order_release);  // publishes cvs_[i] to the waking thread
}

void Prewake::request_start() noexcept {
    if (mode_ == Mode::kOff) return;
    prewake_stamp.mode = static_cast<uint8_t>(mode_);
    prewake_stamp.on = 0;
    prewake_stamp.woken = 0;
    prewake_stamp.at = {};
    if (mode_ == Mode::kRandom && !prewake_arm(draws_.fetch_add(1, std::memory_order_relaxed))) return;
    prewake_stamp.at = std::chrono::steady_clock::now();
    epoch_.fetch_add(1, std::memory_order_relaxed);
    const unsigned n = targets_.load(std::memory_order_acquire);
    for (unsigned i = 0; i < n; ++i) cvs_[i]->notify_all();
    unsigned woken = threads_.load(std::memory_order_relaxed);  // the waiters the cvs hold
    {
        // Notified under the lock: the touch thread may be between its wait and its spin.
        std::lock_guard lk{touch_mu_};
        if (touch_.joinable()) {
            touch_cv_.notify_one();
            ++woken;
        }
    }
    prewake_stamp.on = 1;
    prewake_stamp.woken = static_cast<uint16_t>(woken);
}

void Prewake::touch_loop_() noexcept {
    cpus::restore_startup();  // its creator's mask is not its own
#ifdef __linux__
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(static_cast<size_t>(engine_cpu_), &set);
    (void)sched_setaffinity(0, sizeof(set), &set);
#endif
    uint64_t seen = 0;
    for (;;) {
        {
            std::unique_lock lk{touch_mu_};
            touch_cv_.wait(lk, [&] { return touch_stop_ || !nudged(seen); });
            if (touch_stop_) return;
            seen = epoch();
        }
        // A block already executing (a second connection's payload) owns the core: skip.
        if (busy_ == nullptr || !busy_->load(std::memory_order_relaxed)) prewake_spin_us(kPrewakeSpinUs);
    }
}

}  // namespace zilkworm::host
