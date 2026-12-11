// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

// BN254 arithmetic for the host build's ecAdd/ecMul/ecPairing (herumi/mcl). The precompiles
// (evmone test/state/precompiles.cpp) parse and validate with evmone's code, then call these.
// All inputs are EVM big-endian bytes whose coordinates are already < p.

#include <cstddef>
#include <cstdint>

namespace silkworm::bn254_mcl {

// Once per process, thread-safe; false if mcl rejects the curve or fails its known answer.
bool init() noexcept;

// in: two G1 points (on the curve or (0,0)).
void add(uint8_t out[64], const uint8_t in[128]) noexcept;

// in: a G1 point (on the curve or (0,0)) and a 32-byte scalar.
void mul(uint8_t out[64], const uint8_t in[96]) noexcept;

// in: n pairs of 192 bytes, G1 points validated, G2 points on the twist and in G2 or all zero.
bool pairing_check(const uint8_t* in, size_t n) noexcept;

}  // namespace silkworm::bn254_mcl
