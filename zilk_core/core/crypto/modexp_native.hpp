// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#pragma once
// MODEXP on evmone's native x86 kernels (MULX/ADX, AVX-512 IFMA; picked by CPUID).

namespace silkworm::modexp_native {

// Runs evmone's MODEXP self-check now (x86::self_check: a failing kernel is capped off). Returns the
// kernel name, or nullptr if the portable code fails its known answers.
const char* init() noexcept;

}  // namespace silkworm::modexp_native
