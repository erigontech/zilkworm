// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// EEZ publicInputsHash, mirroring EEZ._verifyProofSystemBatch (EEZ.sol).

#pragma once

#include <cstdint>
#include <span>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/eez/abi.hpp>
#include <zilk_core/core/eez/types.hpp>

namespace zilkworm::eez {

inline Hash keccak(std::span<const uint8_t> d) {
    const ethash::hash256 h = silkworm::keccak256(silkworm::ByteView{d.data(), d.size()});
    Hash r;
    std::memcpy(r.bytes, h.bytes, 32);
    return r;
}

inline Hash entry_hash(const ExecutionEntry& e) { return keccak(abi::encode(e)); }

inline Hash static_entry_hash(const StaticExecutionEntry& e) { return keccak(abi::encode(e)); }

inline Hash custom_data_hash(uint64_t rollup_id, std::span<const uint8_t> custom_data) {
    Buf o;
    abi::put_id_bytes(o, rollup_id, custom_data);
    return keccak(o);
}

// bound_sender is the zero address when the batch does not bind msg.sender.
inline Hash shared_public_input(std::span<const Hash> entry_hashes, std::span<const Hash> static_entry_hashes,
                                std::span<const Hash> blob_hashes, std::span<const uint8_t> call_data,
                                std::span<const Hash> custom_data_hashes, const evmc::address& bound_sender) {
    Buf o;
    abi::put_hash_array(o, entry_hashes);
    abi::put_hash_array(o, static_entry_hashes);
    abi::put_hash_array(o, blob_hashes);
    abi::put_hash(o, keccak(call_data));
    abi::put_hash_array(o, custom_data_hashes);
    o.insert(o.end(), bound_sender.bytes, bound_sender.bytes + 20);
    return keccak(o);
}

// One fold step: keccak(abi.encode(bytes32 acc, uint64 rollupId, bytes32 vkey)).
inline Hash vkey_fold(const Hash& acc, uint64_t rollup_id, const Hash& vkey) {
    uint8_t buf[96]{};
    std::memcpy(buf, acc.bytes, 32);
    abi::store_u64(buf + 32, rollup_id);
    std::memcpy(buf + 64, vkey.bytes, 32);
    return keccak(buf);
}

// Rollups in ascending rollupId order, only those selecting this proof system.
inline Hash vkey_accumulator(std::span<const RollupVkey> rollups) {
    Hash acc{};
    for (const RollupVkey& r : rollups) acc = vkey_fold(acc, r.rollup_id, r.vkey);
    return acc;
}

inline Hash public_inputs_hash(const Hash& shared, const Hash& acc) {
    uint8_t buf[64];
    std::memcpy(buf, shared.bytes, 32);
    std::memcpy(buf + 32, acc.bytes, 32);
    return keccak(buf);
}

}  // namespace zilkworm::eez
