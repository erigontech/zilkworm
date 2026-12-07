// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "state_transition.hpp"

namespace silkworm::cmd::state_transition::public_values_v1 {

inline constexpr size_t kSize = 256;
inline constexpr uint32_t kSchema = 0x474E5631;
inline constexpr uint32_t kSchemaEez = 0x455A5631;
inline constexpr size_t kEezHashOffset = 156;  // slots 39..46

namespace detail {

inline void store_le(uint8_t* dst, uint64_t value, size_t n) noexcept {
    for (size_t i = 0; i < n; ++i) dst[i] = static_cast<uint8_t>(value >> (8 * i));
}

}  // namespace detail

inline void pack(const StateTransition::Result& r, uint8_t (&out)[kSize]) noexcept {
    std::memset(out, 0, kSize);
    if (!r.success) return;
#ifdef Z6M_ROLLUP_EEZ
    if (r.eez) {
        detail::store_le(out + 0, kSchemaEez, 4);
        std::memcpy(out + kEezHashOffset, r.public_inputs_hash.bytes, 32);
        return;
    }
#endif
    detail::store_le(out + 0, kSchema, 4);
    detail::store_le(out + 4, r.chain_id, 8);
    detail::store_le(out + 12, r.parent_number, 8);
    std::memcpy(out + 20, r.parent_hash.bytes, 32);
    std::memcpy(out + 52, r.pre_state_root.bytes, 32);
    detail::store_le(out + 84, r.block_number, 8);
    std::memcpy(out + 92, r.block_hash.bytes, 32);
    std::memcpy(out + 124, r.post_state_root.bytes, 32);
}

}  // namespace silkworm::cmd::state_transition::public_values_v1
