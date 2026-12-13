// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Config::pool_warm_dump (10): what a head's pool pre-execution selected when its budget ran out,
// and which of it had left the pool by the next head (a block took it, or it expired).

#pragma once

#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include <zilk_core/node/txpool.hpp>

#ifdef HOST_EXEC
namespace zilkworm::host {

namespace pool_dump {

using Sel = std::vector<std::shared_ptr<const TxPool::Entry>>;
constexpr size_t kMaxEntries = 1024;

inline std::string hex6(const evmc::address& a) {
    static const char* const d = "0123456789abcdef";
    std::string s;
    for (int i = 0; i < 6; ++i) {
        s += d[a.bytes[i] >> 4];
        s += d[a.bytes[i] & 15];
    }
    return s;
}

//! The effective tip against `base_fee`, in wei, saturated to 64 bits.
inline uint64_t tip_of(const TxPool::Entry& e, const intx::uint256& base_fee) {
    const auto& tx = e.tx;
    if (tx.max_fee_per_gas < base_fee) return 0;
    const intx::uint256 t = std::min(tx.max_priority_fee_per_gas, tx.max_fee_per_gas - base_fee);
    return t > intx::uint256{UINT64_MAX} ? UINT64_MAX : static_cast<uint64_t>(t);
}

//! One line: [sender(6 bytes hex), nonce, tip, gas, age in heads] per entry, in selection order (first kMaxEntries).
inline std::string selected_json(uint64_t head, const Sel& sel, const intx::uint256& base_fee) {
    uint64_t gas = 0;
    std::vector<evmc::address> senders;
    senders.reserve(sel.size());
    std::string e;
    for (size_t i = 0; i < sel.size(); ++i) {
        const auto& x = *sel[i];
        gas += x.tx.gas_limit;
        senders.push_back(x.sender);
        if (i >= kMaxEntries) continue;
        if (i != 0) e += ',';
        e += "[\"" + hex6(x.sender) + "\"," + std::to_string(x.nonce) + "," + std::to_string(tip_of(x, base_fee)) + "," +
             std::to_string(x.tx.gas_limit) + "," + std::to_string(head >= x.added_at ? head - x.added_at : 0) + "]";
    }
    std::sort(senders.begin(), senders.end());
    senders.erase(std::unique(senders.begin(), senders.end()), senders.end());
    return "{\"pool_warm_dump\":{\"head\":" + std::to_string(head) + ",\"n\":" + std::to_string(sel.size()) +
           ",\"senders\":" + std::to_string(senders.size()) + ",\"gas\":" + std::to_string(gas) + ",\"e\":[" + e + "]}}";
}

//! One line: how many of the dumped entries had left the pool (`gone[i]`), and their indexes (first kMaxEntries).
inline std::string landed_json(uint64_t head, uint64_t dump_head, const std::vector<uint8_t>& gone) {
    size_t n = 0;
    std::string idx;
    for (size_t i = 0; i < gone.size(); ++i) {
        if (!gone[i]) continue;
        if (++n <= kMaxEntries) idx += (idx.empty() ? "" : ",") + std::to_string(i);
    }
    return "{\"pool_warm_landed\":{\"head\":" + std::to_string(head) + ",\"dump_head\":" + std::to_string(dump_head) +
           ",\"n\":" + std::to_string(gone.size()) + ",\"gone\":" + std::to_string(n) + ",\"idx\":[" + idx + "]}}";
}

}  // namespace pool_dump
}  // namespace zilkworm::host
#endif
