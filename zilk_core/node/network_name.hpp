// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>

namespace zilkworm::host {

//! Key in test::kNetworkConfig whose rules a bundle of this chain must run under.
//! Holesky and hoodi have no entry there and keep the label they always had.
constexpr const char* network_name_for_chain(uint64_t chain_id) noexcept {
    switch (chain_id) {
        case 10200: return "chiado";
        case 11155111: return "sepolia";
        default: return "Mainnet";
    }
}

}  // namespace zilkworm::host
