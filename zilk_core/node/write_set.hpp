// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Turning an executed block into a BlockWriteSet and its undo journal.
// Extracted from the pipeline (unit 08 §8.3, §8.6) so it can be tested without
// standing up a Blockchain.

#pragma once

#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/witness_recorder.hpp>

namespace zilkworm::host {

using ::zilkworm::DirectState;

//! Project the executed state into the rows one block writes.
//!
//! Two traps live here (unit 08 §8.3):
//!   - the storage root MUST come from RootChecker::computed_storage_roots().
//!     Account::storage_root is never updated by execution, and
//!     DirectState::account_storage_root() rebuilds the trie from
//!     overflow_slots_ -- which on the host path holds only the slots this
//!     block touched, so it drops untouched storage. Either wrong value
//!     corrupts the NEXT block's trie walk, one block after the mistake.
//!   - empty-account clearing (EIP-158) must use the same predicate check_root
//!     used, or the flat state and the trie disagree about which accounts exist.
BlockWriteSet collect_write_set(DirectState&, CollectingNodeSink&,
                                const ::silkworm::FlatHashMap<evmc::address, evmc::bytes32>&
                                    computed_storage_roots,
                                const BlockHeader&, evmc_revision);

//! The pre-image of every key the block wrote. Not a second source of truth:
//! writing a key requires reading it, so this is a projection of the witness
//! read set (seam B).
UndoRecord project_undo(const WitnessRecorder&, const BlockWriteSet&);

}  // namespace zilkworm::host
