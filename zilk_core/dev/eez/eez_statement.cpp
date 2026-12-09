// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "eez_statement.hpp"

#ifdef Z6M_EEZ

#include <cstring>
#include <string_view>

#include <zilk_core/core/eez/public_inputs.hpp>
#include <zilk_core/core/protocol/eez_param.hpp>

namespace zilkworm::eez {

namespace {

Hash keccak_text(std::string_view s) {
    return keccak(std::span<const uint8_t>{reinterpret_cast<const uint8_t*>(s.data()), s.size()});
}

}  // namespace

Hash domain_tag() { return keccak_text("ZILKWORM_EEZ_GUEST_V2"); }

Hash derive_vkey(uint64_t l1_chain_id, const evmc::address& registry, const Hash& rules_hash) {
    uint8_t buf[128]{};
    const Hash domain = domain_tag();
    std::memcpy(buf, domain.bytes, 32);
    abi::store_u64(buf + 32, l1_chain_id);
    std::memcpy(buf + 64 + 12, registry.bytes, 20);
    std::memcpy(buf + 96, rules_hash.bytes, 32);
    return keccak(buf);
}

Hash anchor_rolling_hash(uint64_t rollup_id, const Hash& current_root) {
    uint8_t seed[72]{};
    for (int i = 0; i < 8; ++i) seed[32 + i] = static_cast<uint8_t>(rollup_id >> (56 - 8 * i));
    std::memcpy(seed + 40, current_root.bytes, 32);
    const Hash state = keccak(seed);
    uint8_t fold[64]{};
    std::memcpy(fold, state.bytes, 32);
    return keccak(fold);
}

ExecutionEntry anchor_entry(uint64_t rollup_id, const Hash& current_root, const Hash& new_root) {
    ExecutionEntry e{};
    e.rollup_updates.push_back(RollupUpdate{rollup_id, intx::uint256{0}, current_root, new_root});
    e.rolling_hash = anchor_rolling_hash(rollup_id, current_root);
    e.destination_rollup_id = rollup_id;
    e.success = true;
    return e;
}

Hash public_inputs_batch(uint64_t rollup_id, const Hash& vkey, std::span<const Hash> entry_hashes,
                         std::span<const Hash> blob_hashes, std::span<const uint8_t> call_data,
                         std::span<const uint8_t> custom_data) {
    const Hash custom = custom_data_hash(rollup_id, custom_data);
    const Hash shared = shared_public_input(entry_hashes, {}, blob_hashes, call_data,
                                            std::span<const Hash>{&custom, 1}, evmc::address{});
    const RollupVkey rollup{rollup_id, vkey};
    return public_inputs_hash(shared, vkey_accumulator(std::span<const RollupVkey>{&rollup, 1}));
}

Hash public_inputs_raw_vkey(uint64_t rollup_id, const Hash& vkey_word, const Hash& current_root,
                            const Hash& new_root, std::span<const uint8_t> call_data) {
    const Hash entry = entry_hash(anchor_entry(rollup_id, current_root, new_root));
    return public_inputs_batch(rollup_id, vkey_word, std::span<const Hash>{&entry, 1}, {}, call_data, {});
}

Hash public_inputs(uint64_t rollup_id, const Hash& vkey, const Hash& current_root, const Hash& new_root,
                   std::span<const uint8_t> call_data) {
    return public_inputs_raw_vkey(rollup_id, vkey, current_root, new_root, call_data);
}

void put_uvarint(Buf& out, uint32_t value) {
    while (value >= 0x80) {
        out.push_back(static_cast<uint8_t>(value | 0x80));
        value >>= 7;
    }
    out.push_back(static_cast<uint8_t>(value));
}

Window::Window()
    : outbound_topic_{keccak_text("CrossChainCallExecuted(bytes32,address,address,bytes,uint256,uint64)")} {}

bool Window::add_da(const evmc::address& beneficiary, silkworm::ByteView extra_data,
                    std::span<const silkworm::ByteView> txs) {
    if (extra_data.size() > kExtraDataMax) [[unlikely]] return false;
    BlockRec rec{};
    rec.beneficiary = beneficiary;
    rec.extra_len = static_cast<uint8_t>(extra_data.size());
    std::memcpy(rec.extra, extra_data.data(), rec.extra_len);
    rec.tx_count = static_cast<uint32_t>(txs.size());
    blocks_.push_back(rec);
    for (const silkworm::ByteView& tx : txs) {
        tx_lens_.push_back(static_cast<uint32_t>(tx.size()));
        tx_bytes_.insert(tx_bytes_.end(), tx.begin(), tx.end());
    }
    return true;
}

bool Window::add_block(const silkworm::Block& block, std::span<const silkworm::Receipt> receipts) {
    std::vector<silkworm::ByteView> txs;
    txs.reserve(block.transactions.size());
    for (const silkworm::Transaction& txn : block.transactions) {
        if (txn.type == silkworm::TransactionType::kEezSystem) [[unlikely]] return false;
        const auto sender = txn.sender();
        if (!sender || *sender == silkworm::protocol::eez::kSystemAddress) [[unlikely]] return false;
        if (txn.rlp_encoded().empty()) [[unlikely]] return false;
        txs.push_back(txn.rlp_encoded());
    }
    for (const silkworm::Receipt& receipt : receipts) {
        for (const silkworm::Log& log : receipt.logs) {
            if (log.address == silkworm::protocol::eez::kL2Address && !log.topics.empty() &&
                log.topics[0] == outbound_topic_) [[unlikely]]
                return false;
        }
    }
    return add_da(block.header.beneficiary, block.header.extra_data, txs);
}

Buf Window::call_data(uint64_t rollup_id) const {
    Buf ops;
    ops.push_back(0x00);
    put_uvarint(ops, static_cast<uint32_t>(blocks_.size()));
    for (const BlockRec& b : blocks_) put_uvarint(ops, b.tx_count);

    for (size_t i = 0; i < blocks_.size();) {
        size_t j = i + 1;
        while (j < blocks_.size() && blocks_[j].beneficiary == blocks_[i].beneficiary) ++j;
        put_uvarint(ops, static_cast<uint32_t>(j - i));
        ops.insert(ops.end(), blocks_[i].beneficiary.bytes, blocks_[i].beneficiary.bytes + 20);
        i = j;
    }
    for (size_t i = 0; i < blocks_.size();) {
        const BlockRec& first = blocks_[i];
        size_t j = i + 1;
        while (j < blocks_.size() && blocks_[j].extra_len == first.extra_len &&
               std::memcmp(blocks_[j].extra, first.extra, first.extra_len) == 0)
            ++j;
        put_uvarint(ops, static_cast<uint32_t>(j - i));
        ops.push_back(first.extra_len);
        ops.insert(ops.end(), first.extra, first.extra + first.extra_len);
        i = j;
    }
    for (const uint32_t len : tx_lens_) put_uvarint(ops, len);
    ops.insert(ops.end(), tx_bytes_.begin(), tx_bytes_.end());

    Buf out;
    out.reserve(ops.size() + 16);
    out.push_back(0x00);
    out.push_back(0x02);
    for (int i = 0; i < 8; ++i) out.push_back(static_cast<uint8_t>(rollup_id >> (8 * i)));
    put_uvarint(out, static_cast<uint32_t>(ops.size()));
    out.insert(out.end(), ops.begin(), ops.end());
    return out;
}

}  // namespace zilkworm::eez

#endif
