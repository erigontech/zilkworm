// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! Test-only knobs for the seeded random campaigns (reuse_test.cpp's [campaign] tables, the [map] and
//! [prediction] campaigns, and spec_chains_test.cpp's random blocks): a soak gives every process a fresh
//! seed, so that rare divergences surface after hours instead of staying behind the tables' fixed seeds.
//! Both unset (the default) the campaigns run exactly as their tables say.
//!
//!   Z6M_SOAK_SEED=SEED      every non-pinned campaign entry runs on SEED instead of its table seed
//!                           (the printed failure -- "random block (seed S, iteration I)" -- names it, so
//!                           a failure is replayed as the line below)
//!   Z6M_SOAK_SEED=SEED/ITER the replay form: every non-pinned entry runs one block, at (SEED, ITER);
//!                           the campaigns' usefulness ratios (skips, conflicts, predictions) are
//!                           relaxed, so only a real divergence fails
//!   Z6M_SOAK_SCALE=N        multiplies the non-pinned entries' block counts (SEED alone still replaces)
//!
//! Pinned entries (the reuse table's `.txs` blocks, which pin the generator's shape at its historical
//! seeds) are never overridden, and are left out of a replay. spec_chains_test.cpp's random blocks take
//! the SEED only: their rounds are a single stream, there is no iteration to pin.

#pragma once

#include <cstdint>
#include <cstdlib>
#include <string>

namespace silkworm::test {

struct Soak {
    bool seed_set{false};  // Z6M_SOAK_SEED is in the environment
    bool replay{false};    // the SEED/ITER form: one block per entry
    uint64_t seed{0}, iteration{0};
    uint64_t scale{1};  // Z6M_SOAK_SCALE (1: the counts as written)

    Soak() {
        if (const char* v = std::getenv("Z6M_SOAK_SEED")) {
            seed_set = true;
            std::string text{v};
            if (const size_t slash = text.find('/'); slash != std::string::npos) {
                replay = true;
                iteration = std::strtoull(text.c_str() + slash + 1, nullptr, 10);
                text.resize(slash);
            }
            seed = std::strtoull(text.c_str(), nullptr, 10);
        }
        if (const char* v = std::getenv("Z6M_SOAK_SCALE")) {
            const unsigned long long n = std::strtoull(v, nullptr, 10);
            if (n != 0) scale = static_cast<uint64_t>(n);
        }
    }
};

inline Soak soak() {
    static const Soak s;
    return s;
}

//! Applies the knobs to one campaign-table entry, in place. `pinned` marks an entry that pins the
//! generator at a historical seed (it is never overridden). Returns false for an entry the soak
//! leaves out: a pinned one, in replay mode.
inline bool soak_entry(uint64_t& seed, uint64_t& first, uint64_t& count, bool pinned = false) {
    const Soak& s = soak();
    if (s.seed_set && s.replay) {
        if (pinned) return false;
        seed = s.seed;
        first = s.iteration;
        count = 1;
        return true;
    }
    if (!pinned) {
        if (s.seed_set) seed = s.seed;
        count *= s.scale;
    }
    return true;
}

//! The seed a single-stream generator (no campaign table, e.g. spec_chains_test.cpp's) runs on.
inline uint64_t soak_seed(uint64_t table_seed) {
    const Soak& s = soak();
    return s.seed_set ? s.seed : table_seed;
}

}  // namespace silkworm::test