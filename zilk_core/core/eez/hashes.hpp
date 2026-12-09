// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EEZ hash formulas: cross-chain call hash, entry rolling hashes (signer SPEC Annex B), native source hash.

#pragma once

#include <cstdint>
#include <cstring>
#include <span>

#include <zilk_core/core/eez/abi.hpp>
#include <zilk_core/core/eez/public_inputs.hpp>
#include <zilk_core/core/eez/types.hpp>

namespace zilkworm::eez {

inline Hash call_hash(bool is_static, const evmc::address& source, uint64_t source_rollup,
                      const evmc::address& target, uint64_t target_rollup, const intx::uint256& value,
                      uint64_t call_gas, std::span<const uint8_t> data) {
    return keccak(abi::encode_call_hash_preimage(is_static, source, source_rollup, target, target_rollup, value,
                                                 call_gas, data));
}

struct RootUpdate {
    uint64_t rollup_id;
    Hash current_root;
};

inline Hash l1_seed(std::span<const RootUpdate> updates, const Hash& proxy_entry_hash) {
    uint8_t buf[72]{};
    for (const RootUpdate& u : updates) {
        for (int i = 0; i < 8; ++i) buf[32 + i] = static_cast<uint8_t>(u.rollup_id >> (56 - 8 * i));
        std::memcpy(buf + 40, u.current_root.bytes, 32);
        const Hash state = keccak(std::span<const uint8_t>{buf, 72});
        std::memcpy(buf, state.bytes, 32);
    }
    std::memcpy(buf + 32, proxy_entry_hash.bytes, 32);
    return keccak(std::span<const uint8_t>{buf, 64});
}

inline Hash l2_seed(const Hash& proxy_entry_hash) {
    uint8_t buf[64]{};
    std::memcpy(buf + 32, proxy_entry_hash.bytes, 32);
    return keccak(buf);
}

inline Hash call_begin(const Hash& prev, const Hash& call) {
    uint8_t buf[65];
    std::memcpy(buf, prev.bytes, 32);
    buf[32] = 0x01;
    std::memcpy(buf + 33, call.bytes, 32);
    return keccak(buf);
}

inline Hash call_end(const Hash& prev, bool success, std::span<const uint8_t> return_data) {
    Buf buf(prev.bytes, prev.bytes + 32);
    buf.push_back(0x02);
    buf.push_back(success ? 1 : 0);
    buf.insert(buf.end(), return_data.begin(), return_data.end());
    return keccak(buf);
}

// keccak(abi.encode("SOURCE_ENTRY_V1", uint256 l2ChainId, bytes32 l1Parent, uint64 groupIndex))
inline Hash source_hash(uint64_t l2_chain_id, const Hash& l1_parent, uint64_t group_index) {
    return keccak(abi::encode_source_entry("SOURCE_ENTRY_V1", l2_chain_id, l1_parent, group_index));
}

}  // namespace zilkworm::eez
