// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Node-store row identity for the path-keyed trie. See docs/host-exec/impl/17 §17.3
// and impl/18 §18.5 (schema 3).

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <cstring>
#include <span>

#include <evmc/evmc.hpp>

namespace zilkworm::host {

//! Schema 3 key: owner_id(6) ‖ packed_path ‖ len(1).
//!
//! The owner id is a 6-byte big-endian counter from the `owners` index; 0 is
//! the account trie. Schema 2 keyed by the 32-byte keccak of the address, which
//! cost 26 bytes on every one of the 2.3 B storage-trie rows (§17.3).
//!
//! `len` goes LAST, not first, so every node under a common prefix sorts
//! together and a subtree is one contiguous range. That is what makes dropping
//! a deleted account's storage trie a single range delete, and the live-set walk
//! a sequential scan. It also disambiguates the pack: path [1] and path [1,0]
//! both pack to 0x10.
constexpr size_t kOwnerIdLen = 6;
constexpr uint64_t kAccountTrieId = 0;
constexpr uint64_t kOwnerIdMax = (uint64_t{1} << 48) - 1;
constexpr size_t kNodeKeyMax = kOwnerIdLen + 32 + 1;

//! Schema 3 row value: fp(8) ‖ payload. The fingerprint is the first 8 bytes
//! of the node's keccak. Every reader of the hash column compares it against
//! the 32-byte reference it followed (the parent's child hash, the header's
//! state root); none sources a hash from a row, so 8 bytes carry the whole
//! integrity check and save 24 bytes on every row (disk report §5, lever 2).
constexpr size_t kRowHash = 8;

inline void put_owner_id(uint64_t id, uint8_t* out) noexcept {
    for (size_t i = 0; i < kOwnerIdLen; ++i) {
        out[i] = static_cast<uint8_t>(id >> (8 * (kOwnerIdLen - 1 - i)));
    }
}

inline uint64_t get_owner_id(const uint8_t* in) noexcept {
    uint64_t id = 0;
    for (size_t i = 0; i < kOwnerIdLen; ++i) id = (id << 8) | in[i];
    return id;
}

//! `out` is a reference to a correctly sized array rather than a pointer, so the
//! buffer's extent is part of the type.
inline size_t encode_node_key(uint64_t owner_id, std::span<const uint8_t> path,
                              uint8_t (&out)[kNodeKeyMax]) noexcept {
    put_owner_id(owner_id, out);
    size_t n = kOwnerIdLen;
    size_t i = 0;
    for (; i + 1 < path.size(); i += 2) {
        out[n++] = static_cast<uint8_t>((path[i] << 4) | (path[i + 1] & 0x0F));
    }
    if (i < path.size()) out[n++] = static_cast<uint8_t>(path[i] << 4);
    out[n++] = static_cast<uint8_t>(path.size());
    return n;
}

//! In-memory key for the node caches and the sink's dedupe: owner keccak
//! (32) ‖ packed_path ‖ len. Not a stored key -- the store keys by owner id --
//! but a hash-map key that needs no id lookup and no transaction.
constexpr size_t kMemKeyMax = 32 + 32 + 1;
inline size_t encode_mem_key(const evmc::bytes32& owner, std::span<const uint8_t> path,
                             uint8_t (&out)[kMemKeyMax]) noexcept {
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

//! The fingerprint of a full hash, as a bytes32 whose tail is zero: what
//! get_node_at hands back for the hash column.
inline evmc::bytes32 node_fp(const evmc::bytes32& full) noexcept {
    evmc::bytes32 fp{};
    std::memcpy(fp.bytes, full.bytes, kRowHash);
    return fp;
}

//! Whether a stored hash column (fingerprint, tail zero) and a reference hash
//! (full, or itself a fingerprint) name the same node.
inline bool node_hash_matches(const evmc::bytes32& stored, const evmc::bytes32& reference) noexcept {
    return std::memcmp(stored.bytes, reference.bytes, kRowHash) == 0;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
