// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

namespace zilkworm::host {

//! The test::kNetworkConfig key a bundle of this chain runs under, or nullptr.
constexpr const char* network_name_for_chain(uint64_t chain_id) noexcept {
    switch (chain_id) {
        case 1: return "Mainnet";
        case 100: return "gnosis";
        case 10200: return "chiado";
        case 11155111: return "sepolia";
        case 17000:
        case 560048: return "Mainnet";  // no config of their own
        default: return nullptr;
    }
}

//! Erigon's name for a chain, as its integration tool's --chain wants it.
constexpr const char* erigon_chain_name(uint64_t chain_id) noexcept {
    switch (chain_id) {
        case 1: return "mainnet";
        case 560048: return "hoodi";
        case 11155111: return "sepolia";
        case 17000: return "holesky";
        case 10200: return "chiado";
        case 100: return "gnosis";
        default: return nullptr;
    }
}

}  // namespace zilkworm::host
