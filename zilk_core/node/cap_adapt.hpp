// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! --exec-start-cap adapt|random: the serial pass's release cap from a grid of levels, keyed by the block's header
//! gasUsed. Adapt learns one score per (gas bucket, level) from us.prewarm + us.exec; random draws a level per
//! block. Both are timing only: every level leaves the block's result the same.

#pragma once

#include <array>
#include <cmath>
#include <cstdint>
#include <optional>

namespace zilkworm::host {

//! --exec-start-cap adapt: 4 cap levels; 8 log-spaced gas buckets over [8 Mi, 64 Mi) gas (cell edges at ~17.4,
//! 22.6, 29.3 and 38 Mi, near the design's 23/29/35 bands); per bucket and level an EWMA of us.prewarm + us.exec
//! with a 200-block half-life. Bounded (8 x 4 cells), per process, never persisted; an unseen bucket starts at
//! 2000 us.
struct CapAdapt {
    static constexpr unsigned kBuckets = 8;
    static constexpr unsigned kLevels = 4;
    static constexpr uint32_t kLevelUs[kLevels] = {750, 1000, 1500, 2000};
    static constexpr uint64_t kHalfLife = 200;  // blocks
    static constexpr uint64_t kGasLow = 1ull << 23;   // 8 Mi gas, the grid's floor
    static constexpr uint64_t kGasHigh = 1ull << 26;  // 64 Mi gas, the grid's ceiling

    static uint32_t level_us(unsigned level) noexcept { return kLevelUs[level < kLevels ? level : kLevels - 1]; }

    //! The block's gas bucket (0..7): 8 log-spaced cells over [8 Mi, 64 Mi) gas, clamped outside.
    static unsigned bucket(uint64_t gas) noexcept {
        if (gas <= kGasLow) return 0;
        constexpr double kOctaves = 3.0;  // log2(kGasHigh / kGasLow)
        const unsigned b = static_cast<unsigned>(std::log2(static_cast<double>(gas) / double(kGasLow)) *
                                               double(kBuckets) / kOctaves);
        return b < kBuckets ? b : kBuckets - 1;
    }

    //! The bucket's score for the level; unset until the level was observed.
    std::optional<double> score(unsigned b, unsigned level) const noexcept {
        const Cell& c = cells[b][level];
        if (!c.seen) return std::nullopt;
        return c.ewma;
    }

    //! The level for this block: the lowest score, every tenth coin a neighbour of it (so untried levels get tried);
    //! 2000 us until the bucket has a score.
    unsigned pick(uint64_t coin, unsigned b) const noexcept {
        unsigned best = kLevels - 1;
        bool any = false;
        for (unsigned level = 0; level < kLevels; ++level) {
            if (!cells[b][level].seen) continue;
            if (!any || cells[b][level].ewma < cells[b][best].ewma) best = level;
            any = true;
        }
        if (!any || coin % 10 != 0) return best;
        const bool up = ((coin >> 32) & 1) != 0;
        if (up && best + 1 < kLevels) return best + 1;
        if (!up && best > 0) return best - 1;
        return best;
    }

    //! One block's observation of its level: an EWMA whose old score decays by half every kHalfLife blocks.
    void observe(unsigned b, unsigned level, uint64_t score_us, uint64_t number) noexcept {
        Cell& c = cells[b][level];
        const uint64_t delta = number > c.last ? number - c.last : 1;
        const double w = std::exp2(-double(delta) / double(kHalfLife));  // the old score's weight
        c.ewma = c.seen ? c.ewma * w + double(score_us) * (1.0 - w) : double(score_us);
        c.seen = true;
        c.last = number;
    }

  private:
    struct Cell {
        double ewma{0};
        uint64_t last{0};
        bool seen{false};
    };
    std::array<std::array<Cell, kLevels>, kBuckets> cells{};
};

}  // namespace zilkworm::host
