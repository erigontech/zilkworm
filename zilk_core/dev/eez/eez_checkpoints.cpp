// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "eez_checkpoints.hpp"

#if defined(Z6M_EEZ) && !defined(Z6M_HASH_STATE)

#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/protocol/eez_param.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/trie/hash_builder.hpp>
#include <zilk_core/core/trie/nibbles.hpp>
#include <zilk_core/core/trie/vector_root.hpp>
#include <zilk_core/core/types/bloom.hpp>
#include <zilk_core/core/types_zz/flat_bundle.hpp>
#include <zilk_core/dev/root_checker.hpp>

#include <string>
#include <zilk_core/core/common/util.hpp>

namespace zilkworm::eez {

namespace {

    template <class Encode>
    Hash ordered_root(size_t n, Encode encode) {
        silkworm::Bytes index_rlp;
        silkworm::Bytes value[2];
        silkworm::trie::HashBuilder hb;
        for (size_t j = 0; j < n; ++j) {
            const size_t index = silkworm::trie::adjust_index_for_rlp(j, n);
            index_rlp.clear();
            silkworm::rlp::encode(index_rlp, index);
            silkworm::Bytes& v = value[j & 1];
            v.clear();
            encode(index, v);
            hb.add_leaf(silkworm::trie::unpack_nibbles(index_rlp), v);
        }
        return hb.root_hash();
    }

    // Header fields that depend on the prefix only through its receipts.
    void seal_receipts(silkworm::BlockHeader& h, std::span<const silkworm::Receipt> receipts) {
        h.receipts_root = ordered_root(receipts.size(), [&](size_t i, silkworm::Bytes& out) {
            silkworm::rlp::encode(out, receipts[i]);
        });
        silkworm::Bloom bloom{};
        for (const silkworm::Receipt& r : receipts) silkworm::join(bloom, r.bloom);
        h.logs_bloom = bloom;
        h.gas_used = receipts.empty() ? 0 : receipts.back().cumulative_gas_used;
    }

}  // namespace

std::optional<Hash> candidate_hash(const silkworm::BlockHeader& settling, std::span<const silkworm::Transaction> txs,
                                   std::span<const silkworm::Receipt> receipts, const Hash& state_root) {
    if (settling.block_access_list_hash || settling.blob_gas_used.value_or(0) != 0 ||
        (settling.requests_hash && *settling.requests_hash != silkworm::protocol::eez::kEmptyRequestsHash))
        [[unlikely]]
        return std::nullopt;
    for (const silkworm::Transaction& t : txs) {
        if (t.rlp_encoded().empty()) [[unlikely]] return std::nullopt;
    }
    silkworm::BlockHeader h = settling;
    h.state_root = state_root;
    h.transactions_root = ordered_root(txs.size(), [&](size_t i, silkworm::Bytes& out) {
        const silkworm::ByteView raw = txs[i].rlp_encoded();
        out.assign(raw.begin(), raw.end());
    });
    seal_receipts(h, receipts);
    return h.hash();
}

std::optional<Hash> run_prefix(std::span<const uint8_t> bundle, const silkworm::ChainConfig& config,
                               const silkworm::Block& block, std::vector<silkworm::Receipt>& receipts,
                               std::span<const evmc::address> lookups, std::vector<ProxyRecord>* words) {
    std::vector<uint8_t> copy(bundle.begin(), bundle.end());
    auto fb = load_flat_bundle(std::span<uint8_t>{copy.data(), copy.size()});
    if (!fb || !fb->direct.sanitize()) [[unlikely]] return std::nullopt;
    for (const silkworm::BlockHeader& h : fb->ancestors) fb->direct.insert_header(h);
    fb->direct.insert_header(fb->genesis.header);
    fb->direct.set_multi_block(false);
    fb->direct.require_block_hash_headers(!fb->engine_records.empty());
    const auto rule_set = silkworm::protocol::rule_set_factory(config);
    if (!rule_set) [[unlikely]] return std::nullopt;
    fb->direct.reset_witness_incomplete();
    {
        silkworm::ExecutionProcessor processor{block, *rule_set, fb->direct, config};
        if (processor.execute_block(receipts) != silkworm::ValidationResult::kOk) [[unlikely]] return std::nullopt;
    }
    if (fb->direct.witness_incomplete() || fb->direct.ancestor_missing()) [[unlikely]] return std::nullopt;
    silkworm::cmd::state_transition::RootChecker checker{fb->direct};
    silkworm::BlockHeader h = block.header;
    const auto r = checker.check(h, config.revision(h.number, h.timestamp));
    if (!r.prev_root_valid || evmc::is_zero(r.computed_root)) [[unlikely]] return std::nullopt;
    if (words != nullptr) {
        for (const evmc::address& proxy : lookups) {
            words->push_back(ProxyRecord{
                proxy, fb->direct.read_storage(silkworm::protocol::eez::kL2Address, proxy_slot(proxy))});
        }
    }
    return r.computed_root;
}

std::optional<Hash> prefix_state_root(std::span<const uint8_t> bundle, const silkworm::ChainConfig& config,
                                      const silkworm::Block& terminal, std::span<const silkworm::Receipt> receipts,
                                      size_t count) {
    silkworm::Block prefix;
    prefix.header = terminal.header;
    prefix.ommers = terminal.ommers;
    prefix.withdrawals = terminal.withdrawals;
    prefix.transactions.assign(terminal.transactions.begin(),
                               terminal.transactions.begin() + static_cast<std::ptrdiff_t>(count));
    seal_receipts(prefix.header, receipts.first(count));
    std::vector<silkworm::Receipt> got;
    return run_prefix(bundle, config, prefix, got, {}, nullptr);
}

std::vector<ProxyRecord> read_proxies(std::span<const silkworm::Receipt> receipts, DirectState& state) {
    std::vector<ProxyRecord> out;
    for (const evmc::address& proxy : outbound_event_proxies(receipts)) {
        out.push_back(ProxyRecord{proxy, state.read_storage(silkworm::protocol::eez::kL2Address, proxy_slot(proxy))});
    }
    return out;
}

const char* terminal_candidates(const TerminalRun& run, const silkworm::ChainConfig& config,
                                std::span<const Group> groups, std::vector<Hash>& out) {
    const auto& txs = run.block.transactions;
    const std::span<const silkworm::Receipt> receipts{run.receipts};
    if (receipts.size() != txs.size()) [[unlikely]] return "receipt count";
    out.clear();
    for (size_t k = 0; k <= groups.size(); ++k) {
        const size_t count = k == 0 ? 0 : groups[k - 1].end + size_t{1};
        std::optional<Hash> root;
        if (count == txs.size()) {
            root = run.block.header.state_root;
        } else if (!run.bundle.empty()) {
            root = prefix_state_root(run.bundle, config, run.block, receipts, count);
        }
        if (!root) [[unlikely]] return "prefix state root";
        const auto cand = candidate_hash(run.block.header, std::span<const silkworm::Transaction>{txs}.first(count),
                                         receipts.first(count), *root);
        if (!cand) [[unlikely]] return "terminal header cannot seal a prefix";
        out.push_back(*cand);
    }
    if (out.back() != run.block.header.hash()) [[unlikely]] return "last candidate is not the terminal block";
    return nullptr;
}

const char* build_batch(const TerminalRun& run, const silkworm::ChainConfig& config, Window& window,
                        const LiveContext& ctx, const Hash& anchor_parent, Batch& out) {
    if (ctx.live && evmc::is_zero(ctx.l1_parent)) [[unlikely]] return "live batch without an L1 parent";
    const auto groups = terminal_groups(run.block);
    if (!groups) [[unlikely]] return "unpaired load or unsupported system transaction";
    if (const char* why = check_framing(run.block, *groups, ctx.live)) [[unlikely]] return why;
    std::vector<Hash> candidates;
    if (const char* why = terminal_candidates(run, config, *groups, candidates)) [[unlikely]] return why;
    Effects fx;
    if (const char* why = derive_effects(run.block, run.receipts, *groups, candidates, anchor_parent, run.proxies, ctx, fx))
        [[unlikely]]
        return why;
    if (!window.add_da(run.block.header.beneficiary, run.block.header.extra_data, fx.retained)) [[unlikely]]
        return "extra data too long";
    out.entries = std::move(fx.entries);
    out.stream = window.call_data(ctx.rollup_id);
    append_actions(out.stream, fx.actions);
    out.custom_data = ctx.live ? live_custom_data(run.block.header.timestamp, ctx.l1_parent) : Buf{};
    return nullptr;
}

}  // namespace zilkworm::eez

#endif
