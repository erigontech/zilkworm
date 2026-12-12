// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#pragma once
// MODEXP on evmone's native x86 kernels (MULX/ADX, AVX-512 IFMA; picked by CPUID).

namespace silkworm::modexp_native {

// Once per process: every kernel the CPU offers must give the known answers and match the portable
// code; a failing kernel is capped off. Returns the kernel name, or nullptr if the portable code fails.
const char* init() noexcept;

}  // namespace silkworm::modexp_native
