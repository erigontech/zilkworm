// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

// BN254 arithmetic for the host build's ecMul/ecPairing (herumi/mcl). The precompiles
// (evmone test/state/precompiles.cpp) call these; bytes are the EVM's big-endian encoding.

#include <cstddef>
#include <cstdint>
#include <optional>

namespace silkworm::bn254_mcl {

// Once per process, thread-safe; false if mcl rejects the curve or fails its known answer.
bool init() noexcept;

// The Fp code mcl picked at runtime: "jit-bmi2-adx" (Xbyak, mulx/adcx/adox) or "portable".
const char* fp_path() noexcept;

// in: a G1 point validated by evmone (on the curve or (0,0)) and a 32-byte scalar.
void mul(uint8_t out[64], const uint8_t in[96]) noexcept;

// in: n pairs of 192 bytes, unvalidated; checked by evmone's rules (coordinates < p, G1 on the curve, G2 on the
// twist and in G2, all-zero = infinity). nullopt = invalid input.
std::optional<bool> pairing_check(const uint8_t* in, size_t n) noexcept;

}  // namespace silkworm::bn254_mcl
