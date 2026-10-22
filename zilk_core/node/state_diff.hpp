// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// State diffs over a block range, so a base snapshot can be brought forward
// without re-exporting all of it.
//
// A full export of mainnet is 219 GB and takes half an hour; the state that
// actually changes over a few thousand blocks is a rounding error beside it. So
// a receiver takes base-<N> once and then diff-<N+1>-<M> to reach M, which is
// what makes a snapshot reusable instead of stale the moment it is written.
//
// Where the diff comes from: the undo journal already records WHICH keys each
// block touched -- it has to, to roll them back -- and the database holds their
// CURRENT values. The pair is the diff, so nothing new has to be recorded during
// execution.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <filesystem>

#include <evmc/evmc.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

namespace bal {
    struct DiffSet;  // bal.hpp: the net change over a range, in memory
}

struct DiffReport {
    uint64_t chain_id{0};
    uint64_t from_block{0};  //!< state as of this block is the diff's base
    uint64_t to_block{0};
    evmc::bytes32 from_state_root{};
    evmc::bytes32 to_state_root{};

    uint64_t accounts{0};      //!< account rows written
    uint64_t accounts_gone{0}; //!< accounts the range deleted
    uint64_t slots{0};
    uint64_t slots_gone{0};
    uint64_t codes{0};
    uint64_t code_bytes{0};
    uint64_t headers{0};
    uint64_t nodes{0};         //!< trie positions the fold wrote (apply only)
};

//! Write the net change between `from` and `to` (inclusive of to).
//!
//! `from` must be within the retention window: the undo journal is what says
//! which keys moved, and beyond retention that record is gone.
Result<DiffReport> export_diff(const HostDb&, uint64_t from, uint64_t to,
                               const std::filesystem::path& out_prefix);

//! Apply a diff to a database sitting at the diff's `from_block`.
//!
//! Refuses unless the database's head and state root are exactly the diff's
//! base: applying a diff to the wrong state silently produces a state that never
//! existed on any chain. A DiffSet that names its base's hash
//! (bal::DiffSet::from_block_hash, the Z6SD form) must also match the head hash.
//!
//! `warm_threads`: readers that touch the flat rows and trie paths the apply
//! will read, before it reads them, so the serial fold finds them in the page
//! cache. 0 picks a default from the core count; 1 disables the prefetch.
Result<DiffReport> apply_diff(HostDb&, const std::filesystem::path& in_prefix,
                              unsigned warm_threads = 0);

//! The same apply from a diff already in memory: the fold and the flat writes
//! that apply_diff runs after reading its files, and that bal::apply_diff
//! runs after decoding a .z6s. Same refusal rules; the DiffSet's chain_id,
//! from_block and from_state_root must be the database's.
Result<DiffReport> apply_diff_set(HostDb&, const bal::DiffSet&, unsigned warm_threads = 0);

}  // namespace zilkworm::host

#endif  // HOST_EXEC
