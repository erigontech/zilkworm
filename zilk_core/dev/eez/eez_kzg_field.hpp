// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EIP-4844 blob proof field steps, guest and host.

#pragma once

#ifdef Z6M_EEZ

#include <cstddef>
#include <cstdint>

#include <blst.h>

#include <zilk_core/dev/eez/eez_blob.hpp>

namespace zilkworm::eez::kzg {

//! Domain ‖ u128be(4096) ‖ blob ‖ commitment.
inline constexpr size_t kChallengeBlobOffset = 32;
inline constexpr size_t kChallengeInputSize = kChallengeBlobOffset + kBytesPerBlob + 48;

void write_challenge_prefix(uint8_t* input) noexcept;

void compute_challenge(blst_fr& z, const uint8_t* input) noexcept;

//! False unless below the modulus.
bool fr_from_bytes(blst_fr& out, const uint8_t* be) noexcept;

void fr_to_bytes(uint8_t* be, const blst_fr& a) noexcept;

//! Safe on 32-bit limbs, unlike blst_fr_from_uint64.
void fr_from_u64(blst_fr& out, uint64_t v) noexcept;

//! 7^((r-1)/4096).
void root_of_unity(blst_fr& out) noexcept;

void brp_roots(blst_fr* out) noexcept;

//! False on a non-canonical element.
bool evaluate_blob(blst_fr& y, const uint8_t* blob, const blst_fr& z) noexcept;

//! Input holds prefix, blob and commitment.
bool verify_challenge_input(const uint8_t* input, const uint8_t* proof) noexcept;

}  // namespace zilkworm::eez::kzg

#endif
