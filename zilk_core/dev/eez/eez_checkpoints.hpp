// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Candidate blocks of an EEZ terminal block: the settling header over a transaction prefix
// (eez-proof-signer validate/support.rs candidate_block_hash).

#pragma once

#if defined(Z6M_EEZ) && !defined(Z6M_HASH_STATE)

#include <cstddef>
#include <optional>
#include <span>
#include <vector>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/eez/types.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types/receipt.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/dev/eez/eez_effects.hpp>
#include <zilk_core/dev/eez/eez_statement.hpp>

namespace zilkworm::eez {

//! Hash of the settling header with the prefix's state root, roots, bloom and gas; nullopt when the
//! header carries what no prefix reproduces (access list, requests, blob gas).
std::optional<Hash> candidate_hash(const silkworm::BlockHeader& settling, std::span<const silkworm::Transaction> txs,
                                   std::span<const silkworm::Receipt> receipts, const Hash& state_root);

//! Executes `block` (header fields must match the transactions it holds) on a fresh copy of a flat
//! bundle and returns the post-state root; fills the receipts and the proxy words of `lookups`.
std::optional<Hash> run_prefix(std::span<const uint8_t> bundle, const silkworm::ChainConfig& config,
                               const silkworm::Block& block, std::vector<silkworm::Receipt>& receipts,
                               std::span<const evmc::address> lookups, std::vector<ProxyRecord>* words);

//! State root after the pre-block calls and the first `count` transactions of `terminal`, re-executed
//! on a fresh copy of the terminal's flat bundle. `receipts` are the terminal's own.
std::optional<Hash> prefix_state_root(std::span<const uint8_t> bundle, const silkworm::ChainConfig& config,
                                      const silkworm::Block& terminal, std::span<const silkworm::Receipt> receipts,
                                      size_t count);

//! The terminal block as executed, kept for the effects after the run.
struct TerminalRun {
    silkworm::Block block;
    std::vector<silkworm::Receipt> receipts;
    std::vector<ProxyRecord> proxies;
    std::vector<uint8_t> bundle;  // pristine terminal bundle bytes, live only
};

//! `authorizedProxies` words of the outbound event proxies, read from the post-block state.
std::vector<ProxyRecord> read_proxies(std::span<const silkworm::Receipt> receipts, DirectState& state);

//! Candidates at the pre-execution position and each group end; the last must be the terminal itself.
const char* terminal_candidates(const TerminalRun& run, const silkworm::ChainConfig& config,
                                std::span<const Group> groups, std::vector<Hash>& out);

//! What P folds besides the vkey and blobs: entries, the DA stream, custom data.
struct Batch {
    std::vector<ExecutionEntry> entries;
    Buf stream;
    Buf custom_data;
};

//! Groups, checkpoints, effects, terminal DA and custom data of a run; the reason on reject.
const char* build_batch(const TerminalRun& run, const silkworm::ChainConfig& config, Window& window,
                        const LiveContext& ctx, const Hash& anchor_parent, Batch& out);

}  // namespace zilkworm::eez

#endif
