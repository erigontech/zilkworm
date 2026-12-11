// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#pragma once
// The host build's MODEXP runs on GMP (evmone's expmod_execute_gmp, EVMONE_PRECOMPILES_GMP).

namespace silkworm::modexp_gmp {

// Once per process: false if GMP is not the pinned version or MODEXP misses its known answers.
bool init() noexcept;
// GMP's runtime version string.
const char* version() noexcept;

}  // namespace silkworm::modexp_gmp
