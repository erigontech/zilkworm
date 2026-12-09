// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "eez_envelope.hpp"

#ifdef Z6M_EEZ

#include <cstring>

#include <zilk_core/core/eez/public_inputs.hpp>
#include <zilk_core/core/protocol/eez_param.hpp>

namespace zilkworm::eez {

namespace {

uint64_t load_u64(const uint8_t* p) noexcept {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = v << 8 | p[i];
    return v;
}

uint32_t load_u32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) | static_cast<uint32_t>(p[1]) << 8 | static_cast<uint32_t>(p[2]) << 16 |
           static_cast<uint32_t>(p[3]) << 24;
}

evmc::address load_address(const uint8_t* p) noexcept {
    evmc::address a;
    std::memcpy(a.bytes, p, 20);
    return a;
}

}  // namespace

std::optional<Rules> parse_rules(std::span<const uint8_t> record) noexcept {
    if (record.size() != kRulesSize) [[unlikely]] return std::nullopt;
    const uint8_t* const r = record.data();
    Rules rules;
    rules.l2_chain_id = load_u64(r);
    rules.shanghai_time = load_u64(r + 8);
    rules.cancun_time = load_u64(r + 16);
    rules.prague_time = load_u64(r + 24);
    rules.osaka_time = load_u64(r + 32);
    if (rules.l2_chain_id == 0 || r[40] > 1) [[unlikely]] return std::nullopt;
    rules.has_fee_collector = r[40] == 1;
    rules.fee_collector = load_address(r + 41);
    if (!rules.has_fee_collector && !evmc::is_zero(rules.fee_collector)) [[unlikely]] return std::nullopt;
    if (load_address(r + 61) != silkworm::protocol::eez::kSystemAddress) [[unlikely]] return std::nullopt;
    if (load_address(r + 81) != silkworm::protocol::eez::kL2Address) [[unlikely]] return std::nullopt;
    rules.l2_block_time_secs = load_u64(r + 101);
    rules.l2_gas_limit = load_u64(r + 109);
    if (rules.l2_block_time_secs == 0 || rules.l2_gas_limit == 0) [[unlikely]] return std::nullopt;
    for (size_t i = 117; i < kRulesSize; ++i) {
        if (r[i] != 0) [[unlikely]] return std::nullopt;
    }
    return rules;
}

std::optional<Envelope> parse_envelope(std::span<uint8_t> bytes) noexcept {
    if (bytes.size() < kEnvelopeFixedSize) [[unlikely]] return std::nullopt;
    const uint8_t* const p = bytes.data();
    const uint32_t version = load_u32(p + 4);
    if (load_u32(p) != kInputMagicEEZ1 || (version != kEnvelopeVersion && version != kEnvelopeVersion2)) [[unlikely]]
        return std::nullopt;
    Envelope env;
    env.version = version;
    env.rollup_id = load_u64(p + 8);
    env.l1_chain_id = load_u64(p + 16);
    env.registry = load_address(p + 24);
    if (env.rollup_id == 0 || load_u32(p + 44) != kRulesSize) [[unlikely]] return std::nullopt;
    const std::span<const uint8_t> record{p + kEnvelopeHeaderSize, kRulesSize};
    const auto rules = parse_rules(record);
    if (!rules) [[unlikely]] return std::nullopt;
    env.rules = *rules;
    env.rules_hash = keccak(record);
    if (version == kEnvelopeVersion) {
        env.mfbd = bytes.subspan(kEnvelopeFixedSize);
        return env;
    }
    if (bytes.size() < kEnvelopeFixedSize + kSettlementFixedSize) [[unlikely]] return std::nullopt;
    const uint8_t* const s = p + kEnvelopeFixedSize;
    env.flags = s[0];
    if ((env.flags & ~(kFlagLive | kFlagBlob)) != 0) [[unlikely]] return std::nullopt;
    std::memcpy(env.l1_parent_hash.bytes, s + 1, 32);
    if (!env.live() && !evmc::is_zero(env.l1_parent_hash)) [[unlikely]] return std::nullopt;
    const uint32_t n = load_u32(s + 33);
    if (env.blob() ? (n == 0 || n > kMaxBlobs) : n != 0) [[unlikely]] return std::nullopt;
    if ((s[37] | s[38] | s[39]) != 0) [[unlikely]] return std::nullopt;
    const size_t records = size_t{n} * kBlobRecordSize;
    const size_t head = kEnvelopeFixedSize + kSettlementFixedSize;
    if (bytes.size() - head < records) [[unlikely]] return std::nullopt;
    env.blob_records = std::span<const uint8_t>{p + head, records};
    env.mfbd = bytes.subspan(head + records);
    return env;
}

silkworm::ChainConfig chain_config(const Rules& rules) {
    silkworm::ChainConfig c{};
    c.chain_id = rules.l2_chain_id;
    c.homestead_block = 0;
    c.tangerine_whistle_block = 0;
    c.spurious_dragon_block = 0;
    c.byzantium_block = 0;
    c.constantinople_block = 0;
    c.petersburg_block = 0;
    c.istanbul_block = 0;
    c.muir_glacier_block = 0;
    c.berlin_block = 0;
    c.london_block = 0;
    c.arrow_glacier_block = 0;
    c.gray_glacier_block = 0;
    c.terminal_total_difficulty = 0;
    c.merge_netsplit_block = 0;
    c.shanghai_time = rules.shanghai_time;
    c.cancun_time = rules.cancun_time;
    c.prague_time = rules.prague_time;
    c.osaka_time = rules.osaka_time;
    silkworm::EezRules eez;
    if (rules.has_fee_collector) eez.fee_collector = rules.fee_collector;
    eez.l2_block_time_secs = rules.l2_block_time_secs;
    eez.l2_gas_limit = rules.l2_gas_limit;
    c.eez = eez;
    return c;
}

}  // namespace zilkworm::eez

#endif
