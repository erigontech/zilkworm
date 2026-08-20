// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <array>
#include <cstdint>
#include <functional>
#include <span>
#include <unordered_map>

#include <evmc/evmc.hpp>
#include <zilk_core/core/common/base.hpp>
#include <zilk_core/core/common/bytes.hpp>

namespace zilkworm::witness {

// keccak256(node_rlp) -> raw node RLP bytes.
struct NodeHash {
    size_t operator()(const evmc::bytes32& h) const noexcept {
        size_t v;
        std::memcpy(&v, h.bytes, sizeof(v));
        return v;
    }
};
using NodeMap = std::unordered_map<evmc::bytes32, silkworm::ByteView, NodeHash>;

using LeafCb = std::function<void(std::span<const uint8_t> nibbles, silkworm::ByteView value)>;

// Partial tries are normal; missing subtrees are silently skipped.
void for_each_leaf(const NodeMap& nodes, const evmc::bytes32& root, LeafCb cb);

//! Every node that owns a store row, with its nibble position from `root`.
//!
//! "Owns a row" means reached through a 32-byte hash reference, or the root
//! itself. A node encoded in under 32 bytes is embedded in its parent and has no
//! row of its own -- the same rule the fold's NodeSink applies, so an imported
//! store and a folded one agree on which positions exist.
using NodeCb = std::function<void(std::span<const uint8_t> path, const evmc::bytes32& hash,
                                  silkworm::ByteView rlp)>;
void for_each_node(const NodeMap& nodes, const evmc::bytes32& root, NodeCb cb);

}  // namespace zilkworm::witness
