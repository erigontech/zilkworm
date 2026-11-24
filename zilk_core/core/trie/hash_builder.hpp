// Copyright 2026 The Zilkworm Authors (modifications)
// Copyright 2025 The Original Silkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <functional>
#include <optional>
#include <variant>
#include <vector>

#include <zilk_core/core/common/base.hpp>
#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/trie/node.hpp>

namespace silkworm::trie {

// Erigon HashCollector2
using NodeCollector = std::function<void(ByteView nibbled_key, const Node&)>;

// Calculates root hash of a Modified Merkle Patricia Trie.
// See Appendix D "Modified Merkle Patricia Trie" of the Yellow Paper
// and https://eth.wiki/fundamentals/patricia-tree
class HashBuilder {
  public:
    HashBuilder() = default;

    // Not copyable nor movable
    HashBuilder(const HashBuilder&) = delete;
    HashBuilder& operator=(const HashBuilder&) = delete;

    //! \details Entries (leaves, nodes) must be added in the strictly increasing lexicographic order (by key).
    //! Consequently, duplicate keys are not allowed.
    //! The key should be unpacked, i.e. have one nibble per byte.
    //! In addition, a leaf key may not be a prefix of another leaf key
    //! (e.g. leaves with keys 0a0b & 0a0b0005 may not coexist).
    //! Value is borrowed until the next add_*/root_hash.
    void add_leaf(Bytes nibbled_key, ByteView value);

    //! \details Entries (leaves, nodes) must be added in the strictly increasing lexicographic order (by key).
    //! Consequently, duplicate keys are not allowed.
    //! The key should be unpacked, i.e. have one nibble per byte.
    //! Nodes whose RLP is shorter than 32 bytes may not be added.
    void add_branch_node(Bytes nibbled_key, const evmc::bytes32& hash, bool is_in_db_trie = false);

    //! \brief Returns the root hash computed on behalf of added entries
    //! \remarks If no entries in the stack_ the kEmptyRoot is returned
    evmc::bytes32 root_hash();

    //! \brief Pointer to function for collecting nodes in etl.
    NodeCollector node_collector{nullptr};

    //! \brief Optional per-node-RLP collector.
    //! Fires once for every emitted node RLP whose length is >= 32 bytes
    //! (the ones that get keccak-hashed and become referenced by hash).
    //! The callback receives the node's nibble path from the root followed by
    //! the raw node RLP bytes; the caller is responsible for keccak'ing if a
    //! (hash → rlp) map is needed.
    //!
    //! The path makes this usable to populate a path-keyed node store directly
    //! (unit 17 / unit 09 §9.4). It is free to supply: gen_struct_step already
    //! knows where each node it emits sits, since a node's position is just the
    //! part of the current key preceding the node's own remaining path.
    //! Default-nullptr — no cost for guest / non-witness-producer callers.
    using RlpCollector = std::function<void(ByteView path_nibbles, ByteView node_rlp)>;
    RlpCollector rlp_collector{nullptr};

    //! \brief As rlp_collector, with the node's keccak, which the builder
    //! computes anyway to reference the node: a caller that keys rows by hash
    //! need not hash every node a second time. Fires after rlp_collector.
    using RlpHashCollector =
        std::function<void(ByteView path_nibbles, ByteView node_rlp, const evmc::bytes32& node_hash)>;
    RlpHashCollector rlp_hash_collector{nullptr};

    //! \brief Resets the builder as newly created
    void reset();

  private:
    evmc::bytes32 root_hash(bool auto_finalize);

    void finalize();

    // See Erigon GenStructStep
    void gen_struct_step(ByteView current, ByteView succeeding);

    std::vector<Bytes> branch_ref(ByteView path, uint16_t state_mask, uint16_t hash_mask);

    ByteView leaf_node_rlp(ByteView path, ByteView value);

    ByteView extension_node_rlp(ByteView path, ByteView child_ref);

    Bytes key_;                                 // unpacked – one nibble per byte
    std::variant<ByteView, evmc::bytes32> value_;  // leaf value (borrowed) or node hash
    bool is_in_db_trie_{false};

    std::vector<uint16_t> groups_;
    std::vector<uint16_t> tree_masks_;
    std::vector<uint16_t> hash_masks_;
    std::vector<Bytes> stack_;  // node references: hashes or embedded RLPs

    Bytes rlp_buffer_;
};

}  // namespace silkworm::trie
