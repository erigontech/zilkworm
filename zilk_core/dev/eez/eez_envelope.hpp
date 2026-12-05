// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EEZ1 guest input envelope (docs/rollup/eez_guest.md).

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
inline constexpr size_t kEnvelopeHeaderSize = 48;
inline constexpr size_t kRulesSize = 128;
inline constexpr size_t kEnvelopeFixedSize = kEnvelopeHeaderSize + kRulesSize;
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
    uint64_t rollup_id{0};
    uint64_t l1_chain_id{0};
    evmc::address registry{};
    Rules rules{};
    Hash rules_hash{};
    std::span<uint8_t> mfbd{};
};

std::optional<Rules> parse_rules(std::span<const uint8_t> record) noexcept;

std::optional<Envelope> parse_envelope(std::span<uint8_t> bytes) noexcept;

silkworm::ChainConfig chain_config(const Rules& rules);

}  // namespace zilkworm::eez

#endif
