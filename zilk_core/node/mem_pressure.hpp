// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Memory-pressure state from the container's cgroup deltas: on while, in the last
// `window` blocks, memory.events high/max fired or the file cache refaulted.
// Only a cgroup with a numeric memory.max can be under pressure.

#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

#include <zilk_core/node/pipeline_util.hpp>  // CgroupSample

namespace zilkworm::host {

class MemPressure {
  public:
    static constexpr size_t kMaxWindow = 64;
    struct Config {
        size_t window{8};              //!< blocks a reading counts for (~96 s)
        int64_t refault_pages{1024};   //!< file pages refaulted over the window that count as pressure
    };

    MemPressure() = default;
    explicit MemPressure(Config c) : cfg_(c) {
        if (cfg_.window == 0) cfg_.window = 1;
        if (cfg_.window > kMaxWindow) cfg_.window = kMaxWindow;
    }

    //! One block's deltas (single writer: the thread that reads the cgroup). `capped`: memory.max is a number.
    void note(bool capped, int64_t max_ev, int64_t high_ev, int64_t refault) noexcept {
        auto& s = ring_[head_++ % cfg_.window];
        s = {capped ? max_ev + high_ev : 0, capped ? refault : 0};
        int64_t ev = 0, rf = 0;
        for (size_t i = 0; i < cfg_.window; ++i) {
            ev += ring_[i].ev > 0 ? ring_[i].ev : 0;
            rf += ring_[i].refault > 0 ? ring_[i].refault : 0;
        }
        const bool now = capped && (ev > 0 || rf >= cfg_.refault_pages);
        if (now && !on_.load(std::memory_order_relaxed)) entered_.fetch_add(1, std::memory_order_relaxed);
        on_.store(now, std::memory_order_relaxed);
        blocks_.fetch_add(1, std::memory_order_relaxed);
        if (now) blocks_on_.fetch_add(1, std::memory_order_relaxed);
    }

    //! The same from two consecutive cgroup readings.
    void note(const CgroupSample& prev, const CgroupSample& cur) noexcept {
        note(cur.max_b != UINT64_MAX, static_cast<int64_t>(cur.ev_max) - static_cast<int64_t>(prev.ev_max),
             static_cast<int64_t>(cur.ev_high) - static_cast<int64_t>(prev.ev_high),
             static_cast<int64_t>(cur.workingset_refault_file) - static_cast<int64_t>(prev.workingset_refault_file));
    }

    bool active() const noexcept { return on_.load(std::memory_order_relaxed); }
    //! For the warmer and the pool, which poll it.
    const std::atomic<bool>* flag() const noexcept { return &on_; }
    uint64_t blocks() const noexcept { return blocks_.load(std::memory_order_relaxed); }
    uint64_t blocks_on() const noexcept { return blocks_on_.load(std::memory_order_relaxed); }
    uint64_t entered() const noexcept { return entered_.load(std::memory_order_relaxed); }

  private:
    struct Sample {
        int64_t ev{0}, refault{0};
    };
    Config cfg_{};
    std::array<Sample, kMaxWindow> ring_{};
    size_t head_{0};
    std::atomic<bool> on_{false};
    std::atomic<uint64_t> blocks_{0}, blocks_on_{0}, entered_{0};
};

}  // namespace zilkworm::host
