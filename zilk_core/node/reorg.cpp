// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "reorg.hpp"

#ifdef HOST_EXEC

namespace zilkworm::host {

Result<ReorgPlan> plan_reorg(const HostDb& db, const HostDb::Txn& txn, HeaderSource& src,
                             const evmc::bytes32& target, uint64_t max_unwind) {
    ReorgPlan plan{};

    const Meta m = db.get_meta(txn);
    if (target == m.head_hash) {
        plan.common_ancestor = m.head;
        plan.is_extension = true;
        return plan;
    }

    // Fast path: if the source can index by number, binary search for the
    // highest height at which the two chains still agree. O(log n) lookups
    // instead of one per block between the two heads.
    if (auto probe = src.canonical_at(m.head); probe.has_value()) {
        if (*probe == m.head_hash) {
            plan.common_ancestor = m.head;
            plan.is_extension = true;
            return plan;
        }
        uint64_t lo = m.head > max_unwind ? m.head - max_unwind : 0;
        uint64_t hi = m.head;  // known to disagree
        // Refuse early if even the oldest block we could unwind to disagrees:
        // the fork is deeper than we can undo.
        auto lo_theirs = src.canonical_at(lo);
        auto lo_mine = db.get_canonical(txn, lo);
        if (!lo_theirs || !lo_mine || *lo_theirs != *lo_mine) {
            return std::unexpected(Error::kNotFound);
        }
        while (hi - lo > 1) {
            const uint64_t mid = lo + (hi - lo) / 2;
            auto theirs = src.canonical_at(mid);
            auto mine = db.get_canonical(txn, mid);
            if (theirs && mine && *theirs == *mine) lo = mid; else hi = mid;
        }
        plan.common_ancestor = lo;
        plan.depth = m.head - lo;
        plan.is_extension = false;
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

    for (uint64_t steps = 0; steps <= max_unwind; ++steps) {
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
