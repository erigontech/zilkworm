// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#pragma once
// BLAKE2b F compression (EIP-152) on AVX2 / SSE4.1 kernels for the host build's BLAKE2F
// precompile, any round count. Kernels: sneves/blake2-avx2 and BLAKE2/BLAKE2 sse (CC0).

#include <cstdint>

namespace silkworm::blake2f_simd {

using Compress = void (*)(uint32_t rounds, uint64_t h[8], const uint64_t m[16], const uint64_t t[2],
                          bool last) noexcept;

// Picked once per process from cpuid: AVX2, else SSE4.1; nullptr if neither (caller keeps evmone's).
Compress kernel() noexcept;
// "avx2" | "sse41" | "portable".
const char* path() noexcept;
// Once per process: false if the picked kernel fails the EIP-152 known answers.
bool init() noexcept;

void compress_avx2(uint32_t rounds, uint64_t h[8], const uint64_t m[16], const uint64_t t[2], bool last) noexcept;
void compress_sse41(uint32_t rounds, uint64_t h[8], const uint64_t m[16], const uint64_t t[2], bool last) noexcept;
bool cpu_has_avx2() noexcept;
bool cpu_has_sse41() noexcept;

}  // namespace silkworm::blake2f_simd
