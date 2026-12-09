// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <vector>

#include <evmc/evmc.hpp>
#include <intx/intx.hpp>

namespace zilkworm::eez {

using Hash = evmc::bytes32;
using Buf = std::vector<uint8_t>;

struct RollupUpdate {
    uint64_t rollup_id;
    intx::uint256 ether_delta;  // int192, sign-extended to 256 bits
    Hash current_root;
    Hash new_root;
};

struct ExpectedRootPerRollup {
    uint64_t rollup_id;
    Hash root;
};

struct L2ToL1Call {
    uint16_t revert_next_n_calls;
    bool is_static;
    uint64_t gas;
    evmc::address source_address;
    uint64_t source_rollup_id;
    evmc::address target_address;
    intx::uint256 value;
    Buf data;
};

struct ExpectedL1ToL2Call {
    Hash expected_l1_to_l2_hash;
    std::vector<L2ToL1Call> l2_to_l1_calls;
    Hash reverted_or_static_rolling_hash;
    bool success;
    Buf return_data;
};

struct ExecutionEntry {
    std::vector<RollupUpdate> rollup_updates;
    Hash proxy_entry_hash;
    std::vector<L2ToL1Call> l2_to_l1_calls;
    std::vector<ExpectedL1ToL2Call> expected_l1_to_l2_calls;
    Hash rolling_hash;
    uint64_t destination_rollup_id;
    bool success;
    Buf return_data;
};

// IEEZL2 ExecutionEntry with no expected outgoing calls; incoming calls use the L2ToL1Call layout.
struct L2ExecutionEntry {
    Hash proxy_entry_hash;
    std::vector<L2ToL1Call> incoming_calls;
    Hash rolling_hash;
    bool success;
    Buf return_data;
};

struct StaticExecutionEntry {
    std::vector<ExpectedRootPerRollup> expected_roots;
    Hash proxy_entry_hash;
    std::vector<L2ToL1Call> l2_to_l1_calls;
    Hash rolling_hash;
    uint64_t destination_rollup_id;
    bool success;
    Buf return_data;
};

struct RollupVkey {
    uint64_t rollup_id;
    Hash vkey;
};

}  // namespace zilkworm::eez
