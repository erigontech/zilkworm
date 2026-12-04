// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#if defined(ZISK) && defined(Z6M_KEYED_HASH)

#include <cstdint>
#include <cstring>

#include <evmc/keyed_hash.hpp>
#include <zilk_core/core/common/util.hpp>

namespace zilkworm {

inline bool g_keyed_hash_seeded = false;

inline void seed_keyed_hash(silkworm::ByteView material) noexcept {
    if (g_keyed_hash_seeded) return;
    g_keyed_hash_seeded = true;
    constexpr char kTag[] = "z6m.keyed_hash.v1";
    constexpr size_t kTagLen = sizeof(kTag) - 1;
    const auto seed = silkworm::keccak256(material);
    uint8_t in[kTagLen + 32 + 1];
    std::memcpy(in, kTag, kTagLen);
    std::memcpy(in + kTagLen, seed.bytes, 32);
    uint64_t words[12];
    for (uint8_t ctr = 0; ctr < 3; ++ctr) {
        in[kTagLen + 32] = ctr;
        const auto h = silkworm::keccak256(silkworm::ByteView{in, sizeof in});
        std::memcpy(words + 4 * ctr, h.bytes, 32);
    }
    std::memcpy(evmc::keyed_hash::g_key, words, sizeof evmc::keyed_hash::g_key);
}

}  // namespace zilkworm

#endif
