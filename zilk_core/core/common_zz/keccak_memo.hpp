// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>

#include <evmone_precompiles/keccak.hpp>

namespace zilkworm {

// Memoized keccak256; keccak is pure, so entries never go stale.
// size must be 1..32 and is NOT checked — larger overflows the 32-byte slot buffer.
ethash::hash256 keccak256_memo(const uint8_t* data, size_t size) noexcept;

// Memoized keccak256 of n inputs, hashed in one go: memo hits return straight
// away, misses are hashed in 4-way AVX2 batches where the CPU has them (four
// scalar hashes otherwise) and filled into the slots keccak256_memo uses. A
// duplicate key inside one batch hashes twice (its probe ran before the first
// copy's fill landed), while the per-key path hits instead; both leave that
// slot with the same content, so the table state matches the per-key path's.
// Bit-identical to calling keccak256_memo per input; every size must be 1..32
// (unchecked, like the single-input form). data[i]/out[i] go in and out in the
// caller's order. Host-only (HOST_EXEC): the callers are node code, and the
// scratch state fences thread_local out of the guest.
#ifdef HOST_EXEC
void keccak256_memo_batch(const uint8_t* const* data, const size_t* size, ethash::hash256* out,
    size_t n) noexcept;
#endif

}  // namespace zilkworm
