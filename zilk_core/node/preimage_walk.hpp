// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Preimages in keccak order, straight from the stub rows of a trie.
//
// A stub leaf row (leaf_stub.hpp) holds `fp | 0x01 | address` or `fp | 0x02 | slot`: the key's preimage is the row. An in-order walk of
// the path-keyed trie visits leaves in keccak order (checkpoint.hpp), so paging "the preimages from hash h" is read_range's descent minus the
// proof, the leaf RLP and the flat-row read behind each stub: one row read per node, one keccak per record, nothing synthesized.
//
// A leaf without a stub (embedded in its parent, or written in full for want of a preimage) has no preimage here; it is counted and its key
// reported, so a client can tell a page of a store with full leaves from the whole truth.

#pragma once

#ifdef HOST_EXEC

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

struct PreimageRecord {
    evmc::bytes32 keccak{};               //!< keccak(preimage): the leaf's key
    std::array<uint8_t, 32> preimage{};   //!< address (20 bytes) or slot (32)
    uint8_t preimage_len{0};
};

struct PreimagePage {
    std::vector<PreimageRecord> records;  //!< strictly ascending by keccak
    //! Where the next page starts: the key after the last leaf visited (with
    //! or without a preimage), or after the subtree a stop made unreachable.
    //! Meaningless when `complete`.
    evmc::bytes32 next{};
    bool complete{false};  //!< the page reaches the end of the trie
    //! Leaves visited on this page that have no stub: embedded leaves and
    //! leaves written in full. They count toward `limit` like records do, so
    //! a page over a store of full leaves is still bounded work.
    uint64_t no_preimage{0};
    std::vector<evmc::bytes32> no_preimage_keys;  //!< their keys, in order
    //! Why the walk ended before the trie's end when `limit` was not the
    //! reason: a row the walk could not resolve (missing, malformed, or not
    //! the node its parent names). Empty otherwise.
    std::string stopped_at;
};

//! Walks one trie from the first leaf with key >= `from`, visiting at most `limit` leaves. `owner` zero is the account trie, otherwise
//! keccak(address). A trie with no root row is an empty, complete page, as for read_range. Per node: one get_node_row_raw, a fingerprint compare
//! against the parent's reference, and for a stub one keccak of its payload.
Result<PreimagePage> walk_preimages(const HostDb&, const HostDb::Txn&, const evmc::bytes32& owner,
                                    const evmc::bytes32& from, size_t limit);

}  // namespace zilkworm::host

#endif  // HOST_EXEC
