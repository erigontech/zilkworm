// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Accumulates a block's trie node writes into a BlockWriteSet.
// See docs/host-exec/impl/04-trie-node-sink.md §4.3.

#pragma once

#include <cstring>
#include <span>
#include <string>
#include <vector>

#include <zilk_core/core/common/hash_maps.hpp>
#include <zilk_core/core/trie_zz/node_sink.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/node_key.hpp>

namespace zilkworm::host {

using ::silkworm::FlatHashSet;

class CollectingNodeSink final : public ::zilkworm::NodeSink {
  public:
    void put(const evmc::bytes32& owner, std::span<const uint8_t> path,
             const evmc::bytes32& hash, ByteView rlp) override {
        // Positions, for unit 17: a path-keyed store holds one row per position,
        // so this is what it would actually write. Counted before the hash dedup
        // below, whose difference from this is the cross-account subtree sharing
        // that hash-keying gets for free and path-keying cannot.
        uint8_t kbuf[kNodeKeyMax];
        const size_t klen = encode_node_key(owner, path, kbuf);
        ++put_calls_;
        if (pos_seen_.insert(std::string{reinterpret_cast<const char*>(kbuf), klen}).second) {
            ++distinct_positions_;
        }

        // Dedup within the block: check_root reuses one GridMPT across accounts
        // and folds both the account trie and every storage trie through the
        // same path, so the same node can be emitted more than once.
        if (!seen_.insert(hash).second) return;
        // MUST copy. encode_line returns a reference to a shared static buffer
        // that the next fold overwrites (trie_zz/rlp_sw.hpp:87,166); holding the
        // view would be a use-after-free that looks like trie corruption.
        auto& put = puts_.emplace_back();
        put.owner = owner;
        put.hash = hash;
        put.rlp.assign(rlp.begin(), rlp.end());
        put.path_len = static_cast<uint8_t>(path.size());
        if (!path.empty()) std::memcpy(put.path.data(), path.data(), path.size());
    }

    void unlink(const evmc::bytes32& old_hash) override { unlinks_.push_back(old_hash); }

    std::vector<BlockWriteSet::NodePut> take_puts() { return std::move(puts_); }
    std::vector<evmc::bytes32> take_unlinks() { return std::move(unlinks_); }

    const std::vector<BlockWriteSet::NodePut>& puts() const noexcept { return puts_; }
    const std::vector<evmc::bytes32>& unlinks() const noexcept { return unlinks_; }

    void reset() noexcept {
        puts_.clear();
        unlinks_.clear();
        seen_.clear();
        pos_seen_.clear();
        put_calls_ = 0;
        distinct_positions_ = 0;
    }

    //! Rows a path-keyed store would write this block.
    size_t distinct_positions() const noexcept { return distinct_positions_; }
    //! Total emissions, before either dedup.
    size_t put_calls() const noexcept { return put_calls_; }

  private:
    std::vector<BlockWriteSet::NodePut> puts_;
    std::vector<evmc::bytes32> unlinks_;
    FlatHashSet<evmc::bytes32> seen_;
    FlatHashSet<std::string> pos_seen_;
    size_t put_calls_{0};
    size_t distinct_positions_{0};
};

}  // namespace zilkworm::host
