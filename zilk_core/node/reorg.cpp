// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "reorg.hpp"

#ifdef HOST_EXEC

namespace zilkworm::host {

Result<ReorgPlan> plan_reorg(const HostDb& db, const HostDb::Txn& txn, HeaderSource& src,
                             const evmc::bytes32& target, uint64_t max_depth) {
    ReorgPlan plan{};

    const Meta m = db.get_meta(txn);
    if (target == m.head_hash) {
        plan.common_ancestor = m.head;
        plan.is_extension = true;
        return plan;
    }

    auto h = src.by_hash(target);
    if (!h) return std::unexpected(Error::kNotFound);

    // Walk the target's ancestry down. At each height, ask whether this database
    // already has that exact block canonical. The first height where it does is
    // the fork point: everything above it on our side has to be undone.
    auto agree_at = [&](uint64_t n, const evmc::bytes32& hash) {
        const auto mine = db.get_canonical(txn, n);
        return mine && *mine == hash;
    };
    auto settle = [&](uint64_t n) {
        plan.common_ancestor = n;
        // Agreement at or above our own head means the target extends us rather
        // than competing with us, so nothing needs undoing.
        plan.is_extension = n >= m.head;
        plan.depth = n >= m.head ? 0 : m.head - n;
        return plan;
    };

    for (uint64_t steps = 0; steps <= max_depth; ++steps) {
        const uint64_t n = h->number;
        if (agree_at(n, h->hash())) return settle(n);
        if (n == 0) break;
        // Check the parent before fetching it. Every header already carries its
        // parent's hash, so the common ancestor can be recognised one level down
        // without a round trip -- which matters because the usual reorg is one
        // block deep, and because that ancestor is a block we have and the
        // source may not.
        if (agree_at(n - 1, h->parent_hash)) return settle(n - 1);
        auto parent = src.by_hash(h->parent_hash);
        if (!parent) return std::unexpected(Error::kNotFound);
        h = parent;
    }
    // Deeper than we can undo. Reporting this is more useful than unwinding as
    // far as possible and leaving the node in a state matching neither branch.
    return std::unexpected(Error::kNotFound);
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
