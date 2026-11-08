// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// What a block that failed its state root check would have written.
//
// A root that differs from the header's says that something is wrong and nothing
// about where. The write set says where: compared with an archive node's
// eth_getProof at the same block, the first account or slot that differs names
// the fold or the transaction at fault. Written once per block hash, however
// many times the catch-up retries it.

#pragma once

#include <cstddef>
#include <filesystem>
#include <optional>

#include <evmc/evmc.hpp>

#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host {

struct RootMismatchInfo {
    uint64_t number{0};
    evmc::bytes32 block_hash{};
    evmc::bytes32 expected_root{};
    evmc::bytes32 computed_root{};
    evmc::bytes32 prev_root{};
    bool prev_root_valid{false};
    size_t missing_nodes{0};
    uint64_t path_checks{0};
    uint64_t path_walk_bad{0};
    uint64_t path_consumed_drift{0};
    size_t path_hash_bad{0};
    size_t hash_fallbacks{0};
    uint64_t stub_reads{0};
    uint64_t stub_unresolved{0};
    uint64_t stub_hash_bad{0};
    bool reuse_used{false};
    bool flat_served{false};
    bool shared_nodes{false};
};

//! Write `<dir>/root-mismatch-<number>-<hash prefix>.jsonl` and return its path; nothing when it cannot
//! be written, since a diagnostic must never be what fails the block. Line 1 is `info`, then one
//! `{"a":...}` per account, `{"s":...}` per slot (pre and post, from ws.undo and ws) and `{"n":...}` per
//! trie node the block's fold put. `ws.undo` must have been projected.
std::optional<std::filesystem::path> write_root_mismatch(const std::filesystem::path& dir, const RootMismatchInfo& info,
                                                         const BlockWriteSet& ws);

}  // namespace zilkworm::host
