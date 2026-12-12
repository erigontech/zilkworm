// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <evmone_precompiles/modexp_x86.hpp>
#include <zilk_core/core/crypto/modexp_native.hpp>

namespace silkworm::modexp_native {

namespace x86 = evmone::crypto::x86;

// The checks live in evmone (x86::self_check, run once at first use); the node runs them at startup.
const char* init() noexcept { return x86::self_check() ? x86::name(x86::kernel()) : nullptr; }

}  // namespace silkworm::modexp_native
