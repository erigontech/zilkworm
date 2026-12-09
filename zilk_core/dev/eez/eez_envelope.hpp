// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EEZ1 guest input envelope, versions 1 and 2 (docs/rollup/eez_guest.md).

#pragma once

#ifdef Z6M_EEZ

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

#include <evmc/evmc.hpp>
#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/eez/types.hpp>

namespace zilkworm::eez {

inline constexpr uint32_t kInputMagicEEZ1 = 0x315A4545u;  // "EEZ1"
inline constexpr uint32_t kEnvelopeVersion = 1;
inline constexpr uint32_t kEnvelopeVersion2 = 2;
inline constexpr size_t kEnvelopeHeaderSize = 48;
inline constexpr size_t kRulesSize = 128;
inline constexpr size_t kEnvelopeFixedSize = kEnvelopeHeaderSize + kRulesSize;
// Trailing 3 zero bytes keep MFBD 8-aligned.
inline constexpr size_t kSettlementFixedSize = 1 + 32 + 4 + 3;
inline constexpr size_t kBlobRecordSize = 96;
inline constexpr size_t kKzgPointSize = 48;
inline constexpr uint32_t kMaxBlobs = 16;
inline constexpr uint8_t kFlagLive = 0x01;
inline constexpr uint8_t kFlagBlob = 0x02;
inline constexpr std::string_view kNetworkName = "eez";

struct Rules {
    uint64_t l2_chain_id{0};
    uint64_t shanghai_time{0};
    uint64_t cancun_time{0};
    uint64_t prague_time{0};
    uint64_t osaka_time{0};
    bool has_fee_collector{false};
    evmc::address fee_collector{};
    uint64_t l2_block_time_secs{0};
    uint64_t l2_gas_limit{0};
};

struct Envelope {
    uint32_t version{0};
    uint64_t rollup_id{0};
    uint64_t l1_chain_id{0};
    evmc::address registry{};
    Rules rules{};
    Hash rules_hash{};
    uint8_t flags{0};
    // Untrusted; L1 checks it.
    Hash l1_parent_hash{};
    std::span<const uint8_t> blob_records{};
    std::span<uint8_t> mfbd{};

    bool live() const noexcept { return (flags & kFlagLive) != 0; }
    bool blob() const noexcept { return (flags & kFlagBlob) != 0; }
    size_t blob_count() const noexcept { return blob_records.size() / kBlobRecordSize; }
    const uint8_t* commitment(size_t i) const noexcept { return blob_records.data() + i * kBlobRecordSize; }
    const uint8_t* proof(size_t i) const noexcept { return commitment(i) + kKzgPointSize; }
};

std::optional<Rules> parse_rules(std::span<const uint8_t> record) noexcept;

std::optional<Envelope> parse_envelope(std::span<uint8_t> bytes) noexcept;

silkworm::ChainConfig chain_config(const Rules& rules);

}  // namespace zilkworm::eez

#endif
