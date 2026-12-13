// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! --exec-start-cap adapt|random|adapt-ab: the serial pass's release cap from a grid of levels, keyed by the block's
//! header gasUsed. Adapt learns one score per (gas bucket, level) from us.prewarm + us.exec; random draws a level per
//! block; adapt-ab draws per block between adapt's level and the fixed cap. All timing only: every cap leaves the
//! block's result the same.

#pragma once

#include <array>
#include <cmath>
#include <cstdint>
#include <optional>

#include <zilk_core/node/arm_draw.hpp>

namespace zilkworm::host {

//! --exec-start-cap: fixed (the ms/us/choices cap, today's behaviour), random (a uniform draw from the levels),
//! adapt (a level learned per gas bucket), adapt-ab (per block a draw between adapt's level and the fixed cap).
enum class CapMode : uint8_t { kFixed = 0, kRandom = 1, kAdapt = 2, kAdaptAb = 3 };

//! --exec-start-cap adapt: 4 cap levels; 8 log-spaced gas buckets over [8 Mi, 64 Mi) gas, interior cell edges at
//! 10.4/13.5/17.4/22.6/29.3/38.1/49.3 Mi (the design's 23/29/35 bands fall in cells 4/4/5); per bucket and level an
//! EWMA of us.prewarm + us.exec with a 200-block half-life. Bounded (8 x 4 cells), per process, never persisted;
//! an unseen bucket starts at 2000 us. It must see one block at a time (BlockPipeline's execute contract).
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
        if (up) return best + 1 < kLevels ? best + 1 : best;
        return best > 0 ? best - 1 : best;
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

//! The cap fields a random/adapt/adapt-ab run leaves on the VALID line. us set: the block ran a grid level
//! (level is its index); us unset: adapt-ab's fixed arm (the ms/us/choices path caps the block).
struct ExecCapChoice {
    bool drew{false};
    std::optional<uint32_t> us;
    uint8_t arm{0};  // 1 random, 2 adapt (adapt-ab's adapt arm), 0 adapt-ab's fixed arm
    uint8_t level{0}, bucket{0};
};

//! The block's cap under --exec-start-cap random|adapt|adapt-ab; drew false under fixed (the ms/us/choices path decides).
//! adapt-ab's fixed arm is drawn only when it runs: the learning table sees adapt-arm blocks alone, so its scores are
//! always for a grid level (a fixed-arm cap is any ms/us value, not a level's score).
inline ExecCapChoice exec_cap_choice(CapMode mode, const CapAdapt& adapt, uint64_t number, uint64_t gas) noexcept {
    ExecCapChoice ch;
    if (mode == CapMode::kFixed) return ch;
    ch.drew = true;
    ch.bucket = static_cast<uint8_t>(CapAdapt::bucket(gas));
    switch (mode) {
        case CapMode::kRandom:
            ch.arm = 1;
            ch.level = static_cast<uint8_t>(exec_start_cap_arm(number, CapAdapt::kLevels));
            break;
        case CapMode::kAdapt:
            ch.arm = 2;
            ch.level = static_cast<uint8_t>(adapt.pick(cap_adapt_coin(number), ch.bucket));
            break;
        case CapMode::kAdaptAb:
            if (!cap_adapt_ab_arm(number)) return ch;  // arm 0: the fixed cap decides
            ch.arm = 2;
            ch.level = static_cast<uint8_t>(adapt.pick(cap_adapt_coin(number), ch.bucket));
            break;
        default:
            return ch;
    }
    ch.us = CapAdapt::level_us(ch.level);
    return ch;
}

}  // namespace zilkworm::host
