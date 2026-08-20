// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Accumulates a block's trie node writes into a BlockWriteSet.
// See temp/impl/04-trie-node-sink.md §4.3.

#pragma once

#include <vector>

#include <zilk_core/core/common/hash_maps.hpp>
#include <zilk_core/core/trie_zz/node_sink.hpp>
#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

using ::silkworm::FlatHashSet;

class CollectingNodeSink final : public ::zilkworm::NodeSink {
  public:
    void put(const evmc::bytes32& hash, ByteView rlp) override {
        // Dedup within the block: check_root reuses one GridMPT across accounts
        // and folds both the account trie and every storage trie through the
        // same path, so the same node can be emitted more than once.
        if (!seen_.insert(hash).second) return;
        // MUST copy. encode_line returns a reference to a shared static buffer
        // that the next fold overwrites (trie_zz/rlp_sw.hpp:87,166); holding the
        // view would be a use-after-free that looks like trie corruption.
        puts_.emplace_back(hash, Bytes{rlp.data(), rlp.size()});
    }

    void unlink(const evmc::bytes32& old_hash) override { unlinks_.push_back(old_hash); }

    std::vector<std::pair<evmc::bytes32, Bytes>> take_puts() { return std::move(puts_); }
    std::vector<evmc::bytes32> take_unlinks() { return std::move(unlinks_); }

    const std::vector<std::pair<evmc::bytes32, Bytes>>& puts() const noexcept { return puts_; }
    const std::vector<evmc::bytes32>& unlinks() const noexcept { return unlinks_; }

    void reset() noexcept {
        puts_.clear();
        unlinks_.clear();
        seen_.clear();
    }

  private:
    std::vector<std::pair<evmc::bytes32, Bytes>> puts_;
    std::vector<evmc::bytes32> unlinks_;
    FlatHashSet<evmc::bytes32> seen_;
};

}  // namespace zilkworm::host
