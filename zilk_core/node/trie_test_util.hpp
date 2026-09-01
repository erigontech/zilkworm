// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Test-only trie oracle. Shared so there is exactly one copy: an oracle that
// drifts between test files is worse than no oracle at all.

#pragma once

#ifdef HOST_EXEC

#include <cstring>
#include <map>
#include <span>
#include <string>
#include <vector>

#include <zilk_core/core/common_zz/mphf_builder.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/trie_zz/mpt.hpp>

namespace zilkworm::host::testutil {

struct Bytes32Less {
    bool operator()(const evmc::bytes32& a, const evmc::bytes32& b) const {
        return std::memcmp(a.bytes, b.bytes, 32) < 0;
    }
};
using LeafMap = std::map<evmc::bytes32, silkworm::Bytes, Bytes32Less>;

//! Root of a trie over (hashed key -> value RLP), computed with GridMPT.
//!
//! GridMPT is the oracle rather than HashBuilder because the code under test
//! (BulkTrieBuilder, and the import that drives it) IS HashBuilder, and because
//! GridMPT is the engine validated block-by-block against mainnet.
//!
//! Returns kEmptyRoot for an empty map. Aborts nothing: callers assert.
inline evmc::bytes32 gridmpt_root(const LeafMap& leaves, bool* failed = nullptr) {
    if (failed != nullptr) *failed = false;
    if (leaves.empty()) return silkworm::kEmptyRoot;

    auto prestate =
        ::zilkworm::DirectState::build_blob_from_accounts({}, /*block_hashes=*/{},
                                                         /*code_store=*/{});
    std::vector<uint8_t> empty_nodes;
    {
        ::zilkworm::MphfBuilder<32> nb{::zilkworm::kMphfNodeStoreMagic,
                                       ::zilkworm::kMphfMapVersion};
        empty_nodes = std::move(nb).finalize();
    }
    ::zilkworm::DirectState direct{std::span<uint8_t>{prestate}, std::span<uint8_t>{empty_nodes}};

    std::vector<::zilkworm::TrieNodeFlat> updates;
    updates.reserve(leaves.size());
    for (const auto& [k, v] : leaves) {
        if (v.size() > 112) {
            if (failed != nullptr) *failed = true;
            return {};
        }
        auto& n = updates.emplace_back(k);
        n.self_initial_len = 0;  // insert: no pre-existing leaf
        n.ext_initial = {};
        std::memcpy(n.buf, v.data(), v.size());
        n.current_off = 0;
        n.current_len = static_cast<uint8_t>(v.size());
    }
    ::zilkworm::GridMPT<true> trie{direct, silkworm::kEmptyRoot};
    const auto root = trie.calc_root_from_updates({updates.data(), updates.size()});
    if (trie.failed() && failed != nullptr) *failed = true;
    return root;
}

//! Root plus the full (path -> node hash) map a fold produces, so a caller can
//! compare *layout* and not only the root.
inline evmc::bytes32 gridmpt_positions(const LeafMap& leaves,
                                       std::map<std::string, evmc::bytes32>& out) {
    if (leaves.empty()) return silkworm::kEmptyRoot;
    auto prestate =
        ::zilkworm::DirectState::build_blob_from_accounts({}, /*block_hashes=*/{},
                                                         /*code_store=*/{});
    std::vector<uint8_t> empty_nodes;
    {
        ::zilkworm::MphfBuilder<32> nb{::zilkworm::kMphfNodeStoreMagic,
                                       ::zilkworm::kMphfMapVersion};
        empty_nodes = std::move(nb).finalize();
    }
    ::zilkworm::DirectState direct{std::span<uint8_t>{prestate}, std::span<uint8_t>{empty_nodes}};

    struct Sink final : ::zilkworm::NodeSink {
        std::map<std::string, evmc::bytes32>* out;
        void put(const evmc::bytes32&, std::span<const uint8_t> path, const evmc::bytes32& hash,
                 silkworm::ByteView) override {
            (*out)[std::string(path.begin(), path.end())] = hash;
        }
        void unlink(const evmc::bytes32&) override {}
    } sink;
    sink.out = &out;

    std::vector<::zilkworm::TrieNodeFlat> updates;
    updates.reserve(leaves.size());
    for (const auto& [k, v] : leaves) {
        auto& n = updates.emplace_back(k);
        n.self_initial_len = 0;
        n.ext_initial = {};
        std::memcpy(n.buf, v.data(), v.size());
        n.current_off = 0;
        n.current_len = static_cast<uint8_t>(v.size());
    }
    ::zilkworm::GridMPT<true> trie{direct, silkworm::kEmptyRoot};
    trie.set_node_sink(&sink);
    return trie.calc_root_from_updates({updates.data(), updates.size()});
}

}  // namespace zilkworm::host::testutil

#endif  // HOST_EXEC
