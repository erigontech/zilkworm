// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#pragma once
// Host build: results of precompile calls priced >= min_gas, keyed by (index, revision, max output, input
// bytes). A precompile is a pure function of these, so a hit is exact. Process-wide, thread-safe: 16 shards
// by a keyed hash (a per-process seed), so callers do not serialize on one lock and the keys a block chooses
// cannot be aimed at one shard or one hash. Counters are process-wide cumulatives; the VALID line reports
// each block's share as the difference across the block.

#include <cstddef>
#include <cstdint>

namespace silkworm::precompile_cache {

struct Stats {
    uint64_t hits{0}, hit_gas{0}, stores{0};
};

// 0 = off. The node sets it per block (--precompile-cache); one block executes at a time.
void set_min_gas(uint64_t min_gas) noexcept;
uint64_t min_gas() noexcept;

// true: out[0, *out_size) and *status are the cached result (out has room for max_out).
bool lookup(uint16_t index, int rev, size_t max_out, const uint8_t* in, size_t in_size, int64_t gas,
            uint8_t* out, size_t* out_size, int* status) noexcept;
void store(uint16_t index, int rev, size_t max_out, const uint8_t* in, size_t in_size, const uint8_t* out,
           size_t out_size, int status) noexcept;

Stats stats() noexcept;  // cumulative
void clear() noexcept;

inline constexpr size_t kMaxInput = 8192;     // larger inputs are not cached
inline constexpr size_t kMaxEntries = 4096;   // FIFO eviction past this, split evenly over the shards
inline constexpr size_t kMaxBytes = 8 << 20;  // keys + outputs, split evenly over the shards

}  // namespace silkworm::precompile_cache
