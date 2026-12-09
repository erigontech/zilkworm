// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EEZ blob profile: packing and EIP-4844 proofs.

#pragma once

#ifdef Z6M_EEZ

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

#include <zilk_core/core/eez/types.hpp>

namespace zilkworm::eez {

inline constexpr size_t kBytesPerBlob = 131072;
inline constexpr size_t kFieldElementsPerBlob = 4096;
inline constexpr size_t kBytesPerFieldElement = 32;
inline constexpr size_t kLogicalBytesPerElement = 31;
inline constexpr size_t kLogicalBytesPerBlob = kFieldElementsPerBlob * kLogicalBytesPerElement;
inline constexpr uint8_t kCloseBlobStream = 0x01;

//! ceil((len + 1) / 126976).
constexpr size_t blob_count_for(size_t stream_len) noexcept {
    return (stream_len + kLogicalBytesPerBlob) / kLogicalBytesPerBlob;
}

//! Blob `index` of stream ‖ 0x01 ‖ zeros.
void pack_blob(std::span<const uint8_t> stream, size_t index, uint8_t* out) noexcept;

Buf pack_blobs(std::span<const uint8_t> stream);

Hash versioned_hash(const uint8_t* commitment) noexcept;

bool verify_blob_kzg_proof(const uint8_t* blob, const uint8_t* commitment, const uint8_t* proof) noexcept;

//! S9; records are commitment ‖ proof per blob.
bool verify_blob_stream(std::span<const uint8_t> stream, std::span<const uint8_t> records,
                        std::vector<Hash>& versioned);

}  // namespace zilkworm::eez

#endif
