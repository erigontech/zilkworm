// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "write_set.hpp"

#include <cstring>

namespace zilkworm::host {

BlockWriteSet collect_write_set(DirectState& s, CollectingNodeSink& sink,
                                const ::silkworm::FlatHashMap<evmc::address, evmc::bytes32>&
                                    computed_storage_roots,
                                const BlockHeader& header, evmc_revision rev) {
    BlockWriteSet ws{};
    ws.number = header.number;
    ws.header = header;
    ws.block_hash = header.hash();
    ws.state_root = header.state_root;

    const bool clear_empty = rev >= EVMC_SPURIOUS_DRAGON;

    for (const auto& addr : s.changed_addresses_journal()) {
        if (s.is_deleted(addr) || (clear_empty && s.is_empty_account(addr))) {
            ws.accounts.emplace_back(addr, std::nullopt);
            continue;
        }
        const Account* pa = s.read_account(addr);
        if (pa == nullptr) {
            ws.accounts.emplace_back(addr, std::nullopt);
            continue;
        }
        AccountRow row = AccountRow::from_pod(*pa);
        // Authoritative post-block value: what check_root put in the leaf.
        if (const auto it = computed_storage_roots.find(addr);
            it != computed_storage_roots.end()) {
            row.storage_root = it->second;
        }
        ws.accounts.emplace_back(addr, row);
    }

    for (const auto& [addr, keys] : s.changed_storage_journal()) {
        for (const auto& k : keys) {
            ws.storage.emplace_back(addr, k, s.read_storage(addr, k));
        }
    }

    for (const auto& [k8, entry] : s.created_code()) {
        (void)k8;
        ws.code.emplace_back(entry.full_hash, Bytes{entry.bytes.data(), entry.bytes.size()});
    }
    for (const auto& [h, bytes] : s.created_code_collisions()) {
        ws.code.emplace_back(h, Bytes{bytes.data(), bytes.size()});
    }

    ws.nodes_put = sink.take_puts();
    ws.nodes_unlink = sink.take_unlinks();
    return ws;
}

UndoRecord project_undo(const WitnessRecorder& rec, const BlockWriteSet& ws) {
    UndoRecord u{};
    u.accounts.reserve(ws.accounts.size());
    for (const auto& [addr, _] : ws.accounts) {
        u.accounts.emplace_back(addr, rec.pre_account(addr));
    }
    u.storage.reserve(ws.storage.size());
    for (const auto& [addr, key, _] : ws.storage) {
        u.storage.emplace_back(addr, key, rec.pre_storage(addr, key));
    }
    return u;
}

}  // namespace zilkworm::host
