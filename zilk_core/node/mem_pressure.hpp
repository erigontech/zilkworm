// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Memory-pressure state from the container's cgroup deltas, per block. On while, over the last
// `window` blocks, memory.events high/max fired at a rate, or the file cache refaulted more than
// `refault_ratio` times this container's own recent level (an EWMA over about an hour).
// Only a cgroup with a numeric memory.max (not 0, not "max") can be under pressure.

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
        double ev_per_block{2.0};      //!< mean memory.events high+max per block over the window
        double refault_ratio{3.0};     //!< window-mean refaults against the baseline
        double refault_floor{128.0};   //!< ... and at least this many pages per block, whatever the baseline
        double baseline_blocks{300.0}; //!< EWMA length (~1 h of 12 s blocks)
    };

    MemPressure() = default;
    explicit MemPressure(Config c) : cfg_(c) {
        if (cfg_.window == 0) cfg_.window = 1;
        if (cfg_.window > kMaxWindow) cfg_.window = kMaxWindow;
        if (cfg_.baseline_blocks < 1) cfg_.baseline_blocks = 1;
    }

    //! One block's deltas (single writer: the thread that reads the cgroup). `capped`: memory.max is a number.
    void note(bool capped, int64_t max_ev, int64_t high_ev, int64_t refault) noexcept {
        auto& s = ring_[head_++ % cfg_.window];
        s = {max_ev + high_ev > 0 ? max_ev + high_ev : 0, refault > 0 ? refault : 0};
        double ev = 0, rf = 0;
        for (size_t i = 0; i < cfg_.window; ++i) {
            ev += static_cast<double>(ring_[i].ev);
            rf += static_cast<double>(ring_[i].refault);
        }
        const double w = static_cast<double>(cfg_.window);
        const double rf_mean = rf / w;
        const bool now = capped && (ev / w >= cfg_.ev_per_block ||
                                    (rf_mean >= cfg_.refault_floor && rf_mean > cfg_.refault_ratio * baseline_));
        // The baseline follows the level the container lives at; one spike cannot drag it past 3x + floor.
        const double x = static_cast<double>(s.refault);
        const double clamped = x < cfg_.refault_ratio * baseline_ + cfg_.refault_floor ? x
                                                                                        : cfg_.refault_ratio * baseline_ + cfg_.refault_floor;
        baseline_ += (clamped - baseline_) / cfg_.baseline_blocks;
        if (now && !on_.load(std::memory_order_relaxed)) entered_.fetch_add(1, std::memory_order_relaxed);
        on_.store(now, std::memory_order_relaxed);
        blocks_.fetch_add(1, std::memory_order_relaxed);
        if (now) blocks_on_.fetch_add(1, std::memory_order_relaxed);
    }

    //! The same from two consecutive cgroup readings.
    void note(const CgroupSample& prev, const CgroupSample& cur) noexcept {
        note(cur.max_b != 0 && cur.max_b != UINT64_MAX,
             static_cast<int64_t>(cur.ev_max) - static_cast<int64_t>(prev.ev_max),
             static_cast<int64_t>(cur.ev_high) - static_cast<int64_t>(prev.ev_high),
             static_cast<int64_t>(cur.workingset_refault_file) - static_cast<int64_t>(prev.workingset_refault_file));
    }

    bool active() const noexcept { return on_.load(std::memory_order_relaxed); }
    //! For the warmer, which polls it.
    const std::atomic<bool>* flag() const noexcept { return &on_; }
    uint64_t blocks() const noexcept { return blocks_.load(std::memory_order_relaxed); }
    uint64_t blocks_on() const noexcept { return blocks_on_.load(std::memory_order_relaxed); }
    uint64_t entered() const noexcept { return entered_.load(std::memory_order_relaxed); }
    double baseline() const noexcept { return baseline_; }  //!< refault pages per block (writer thread)

  private:
    struct Sample {
        int64_t ev{0}, refault{0};
    };
    Config cfg_{};
    std::array<Sample, kMaxWindow> ring_{};
    size_t head_{0};
    double baseline_{0};
    std::atomic<bool> on_{false};
    std::atomic<uint64_t> blocks_{0}, blocks_on_{0}, entered_{0};
};

}  // namespace zilkworm::host
