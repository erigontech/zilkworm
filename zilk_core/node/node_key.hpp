// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Node-store row identity for the path-keyed trie. See docs/host-exec/impl/17 §17.3.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <cstring>
#include <span>

#include <evmc/evmc.hpp>

namespace zilkworm::host {

//! owner(32) ‖ packed_path ‖ len(1).
//!
//! `len` goes LAST, not first, so every node under a common prefix sorts
//! together and a subtree is one contiguous range. That is what makes dropping
//! a deleted account's storage trie a single range delete, and the live-set walk
//! a sequential scan. It also disambiguates the pack: path [1] and path [1,0]
//! both pack to 0x10.
constexpr size_t kNodeKeyMax = 32 + 32 + 1;

//! `out` is a reference to a correctly sized array rather than a pointer, so the
//! buffer's extent is part of the type. With a bare pointer the optimiser cannot
//! prove the 32-byte owner copy fits and rejects the write at -O2.
inline size_t encode_node_key(const evmc::bytes32& owner, std::span<const uint8_t> path,
                              uint8_t (&out)[kNodeKeyMax]) noexcept {
    std::memcpy(out, owner.bytes, 32);
    size_t n = 32;
    size_t i = 0;
    for (; i + 1 < path.size(); i += 2) {
        out[n++] = static_cast<uint8_t>((path[i] << 4) | (path[i + 1] & 0x0F));
    }
    if (i < path.size()) out[n++] = static_cast<uint8_t>(path[i] << 4);
    out[n++] = static_cast<uint8_t>(path.size());
    return n;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
