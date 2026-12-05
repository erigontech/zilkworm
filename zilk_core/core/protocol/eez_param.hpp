// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#ifdef Z6M_EEZ

#include <cstdint>

#include <evmc/evmc.hpp>

namespace silkworm::protocol::eez {

using namespace evmc::literals;

inline constexpr uint8_t kSystemTxType{0x45};
inline constexpr evmc::address kSystemAddress{0xfffffffffffffffffffffffffffffffffffffffe_address};
inline constexpr evmc::address kL2Address{0x4200000000000000000000000000000000000007_address};
inline constexpr uint64_t kSystemTxGasCap{16'777'216};

//! The only gas limit a native transaction may carry at its position in the block
constexpr uint64_t system_tx_gas_limit(uint64_t block_gas_limit, uint64_t cumulative_gas_used) noexcept {
    const uint64_t remaining{block_gas_limit > cumulative_gas_used ? block_gas_limit - cumulative_gas_used : 0};
    return remaining < kSystemTxGasCap ? remaining : kSystemTxGasCap;
}

}  // namespace silkworm::protocol::eez

#endif
