// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Resolving a key to its trie leaf by descending the path-keyed node store.
// See docs/host-exec/impl/17 §17.2: the leaf is meant to become the only copy of an
// account, so reading one has to work without consulting any flat table.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>

#include <evmc/evmc.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

struct TrieLookup {
    enum class Status : uint8_t {
        kFound,
        kAbsent,       //!< the trie proves no leaf for this key
        kMissingNode,  //!< a referenced row is not in the store: our data is incomplete
        kMalformed,    //!< a node did not decode, or a row's hash contradicted its parent
    };

    Status status{Status::kAbsent};

    //! Leaf value. Points into the mmap and is valid only for the transaction.
    ByteView value{};

    //! Path length of the last row read on the way down. This is the hint worth
    //! storing: a later read can start there instead of at the root. It is the
    //! *row's* depth, so for a leaf small enough to be embedded in its parent it
    //! names the parent -- which is still the right place to resume from.
    uint8_t row_depth{0};

    //! Rows read. 1 means the leaf's own row answered it.
    uint8_t reads{0};

    //! On kMissingNode, the reference that could not be resolved. Lets a caller
    //! ask the hash-keyed table whether the node exists at all, which separates
    //! "the store never had it" from "the path-keyed import skipped it".
    evmc::bytes32 missing_ref{};
};

//! Descend from `owner`'s root to the leaf for `key`.
//!
//! `expected_root` is checked against the root row's stored hash when non-zero;
//! that is the one place this walk can confirm it is reading the trie the caller
//! meant, since below the root every row is checked against the reference its
//! parent held.
TrieLookup lookup_trie(const HostDb&, const HostDb::Txn&, const evmc::bytes32& owner,
                       const evmc::bytes32& expected_root, const evmc::bytes32& key);

}  // namespace zilkworm::host

#endif  // HOST_EXEC
