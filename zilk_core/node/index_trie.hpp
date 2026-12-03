// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The ordered-list trie root (keys rlp(i), trie::root_hash's), split so its leaves can be hashed in
// parallel: the shape depends on the count alone, so each leaf's node is known before its siblings.

#pragma once

#ifdef HOST_EXEC

#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

#include <evmc/evmc.hpp>

#include <zilk_core/core/common/bytes.hpp>

namespace zilkworm::host {

class IndexTrie {
  public:
    //! Keys rlp(i) up to 4 bytes: i < 2^24.
    static constexpr size_t kMaxSize = size_t{1} << 24;
    explicit IndexTrie(size_t n);
    size_t size() const noexcept { return depth_.size(); }

    //! Leaf i's reference in its parent (node RLP if < 32 bytes, else 0xa0 + keccak). Const: any thread.
    void leaf_ref(size_t i, silkworm::ByteView value, silkworm::Bytes& ref) const;

    //! The root, given every leaf's reference by index.
    evmc::bytes32 root(const std::vector<silkworm::Bytes>& refs) const;

  private:
    struct Key {
        std::array<uint8_t, 8> nib;  // rlp(i) as nibbles
        uint8_t len;
        silkworm::ByteView view() const noexcept { return {nib.data(), len}; }
    };
    std::vector<Key> keys_;
    std::vector<uint32_t> order_;        // indices by key
    std::vector<uint8_t> depth_;         // nibbles above leaf i

    void shape_(size_t lo, size_t hi, size_t depth);
    silkworm::Bytes node_(size_t lo, size_t hi, size_t depth, const std::vector<silkworm::Bytes>& refs) const;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
