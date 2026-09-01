// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Following the consensus client onto a different branch.
//
// engine_forkchoiceUpdated only *reported* until now -- it compared the CL's
// head to ours and answered VALID or SYNCING without ever acting. So when the
// chain reorged, the node stayed on the abandoned branch permanently: on hoodi
// it sat on a block Erigon had never heard of, and no amount of catching up
// could help, because there was nothing to catch up to. The storage layer could
// already do this (unwind_to plus the node undo journal, proven by rolling a
// mainnet database back to an exact state root); the API simply never called it.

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

//! Walk back from `target` until reaching a block this database has canonical at
//! the same height.
//!
//! Bounded by `max_depth`: a divergence deeper than the retention window cannot
//! be undone, and discovering that early is better than unwinding most of the
//! way and failing.
Result<ReorgPlan> plan_reorg(const HostDb&, const HostDb::Txn&, HeaderSource&,
                             const evmc::bytes32& target, uint64_t max_depth);

}  // namespace zilkworm::host

#endif  // HOST_EXEC
