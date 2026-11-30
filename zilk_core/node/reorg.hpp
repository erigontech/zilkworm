// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Following the consensus client onto a different branch.
//
// engine_forkchoiceUpdated compares the CL's head to ours and, when the chain reorged, the node must follow it onto the new branch (unwind_to
// plus the node undo journal) instead of staying on the abandoned one.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <optional>

#include <evmc/evmc.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

//! Where headers for the *other* branch come from. Ours are in the database;
//! the branch the CL wants is not, so it has to be fetched -- from the beacon
//! blocks the CL already holds, or from a peer execution client.
struct HeaderSource {
    virtual ~HeaderSource() = default;
    virtual std::optional<BlockHeader> by_hash(const evmc::bytes32&) = 0;

    //! The target chain's canonical hash at a height, if the source can index by
    //! number. A peer execution client can; a bare chain of beacon blocks cannot.
    //!
    //! When available this turns the search from a walk into a binary search,
    //! which matters enormously: the fork point sits near OUR head, while the
    //! walk starts at THEIRS, so a node far behind pays the whole distance
    //! between them just to find a fork one block deep.
    virtual std::optional<evmc::bytes32> canonical_at(uint64_t) { return std::nullopt; }
};

struct ReorgPlan {
    //! Highest block whose hash both branches agree on. Unwinding to it makes
    //! the target reachable by ordinary forward execution.
    uint64_t common_ancestor{0};
    //! How far back that is from our head. Zero means the target is already an
    //! ancestor or descendant of ours and nothing needs undoing.
    uint64_t depth{0};
    //! The target was found to descend from our canonical chain, so this is a
    //! plain catch-up rather than a reorg.
    bool is_extension{false};
};

//! Walks back from `target` until reaching a block this database has canonical at the same height. `max_depth` bounds the search (a
//! divergence deeper than the retention window cannot be undone: better to find out early); `max_unwind` bounds how far back OUR chain may be
//! rolled (the retention window). They differ on purpose: conflating them refuses one-block reorgs just because the peer is far ahead.
Result<ReorgPlan> plan_reorg(const HostDb&, const HostDb::Txn&, HeaderSource&,
                             const evmc::bytes32& target, uint64_t max_unwind);

}  // namespace zilkworm::host

#endif  // HOST_EXEC
