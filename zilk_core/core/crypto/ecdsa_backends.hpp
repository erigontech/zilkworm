// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The secp256k1 public-key recovery backends behind silkworm_recover_address.
//
// Both recover in the malleable mode: s anywhere in [1, n-1]. The EIP-2 low-s
// rule for transaction signatures is enforced by the callers (protocol
// validation, and the ECRECOVER precompile deliberately skips it), not here.
//
// Inputs and the contract shared by every backend:
//   message   : the 32-byte hash; reduced mod n
//   signature : r || s, 32 bytes each, big-endian
//   odd_y_parity : the y parity of R; R.x is always r (never r + n)
// Fails (returns false, leaves `out` unspecified) when r or s is 0 or >= n,
// when r is not the x coordinate of a curve point, or when the recovered key
// is the point at infinity. On success `out` is the 20-byte address.
//
// Exposed so the differential test can run both side by side.

#include <cstdint>

namespace silkworm::crypto {

//! evmone's evmmax implementation. The guest builds use only this one.
bool recover_address_evmmax(uint8_t out[20], const uint8_t message[32], const uint8_t signature[64],
                            bool odd_y_parity) noexcept;

#if defined(HOST_EXEC)
//! bitcoin-core libsecp256k1 with its recovery module: the host build's backend.
bool recover_address_libsecp256k1(uint8_t out[20], const uint8_t message[32], const uint8_t signature[64],
                                  bool odd_y_parity) noexcept;

//! Known answers (both backends, high s, r = 0, s = n). z6m_node refuses to start on false.
bool libsecp256k1_known_answers() noexcept;
#endif

}  // namespace silkworm::crypto
