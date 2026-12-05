// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Write side of the GridMPT node boundary. The read side goes through
// DirectState::find_node_rlp, which already exists; this is its counterpart for
// folds. See docs/host-exec/impl/04-trie-node-sink.md.

#pragma once

#ifdef HOST_EXEC

#include <memory>
#include <span>

#include <evmc/evmc.hpp>
#include <zilk_core/core/common/bytes.hpp>

namespace zilkworm {

using ::silkworm::ByteView;

struct NodeSink {
    virtual ~NodeSink() = default;

    //! A node this fold produced. Emitted for every encoding >= 32 bytes and
    //! only those -- shorter nodes are embedded in their parent and must never
    //! reach the store, or the refcounts reference rows that do not exist
    //! (unit 04 I-9).
    //!
    //! Implementations MUST copy: encode_line returns a reference to a shared
    //! static buffer that the next fold overwrites (trie_zz/rlp_sw.hpp:87,166).
    //! `owner` is zero for the account trie and the account's keccak(address)
    //! for a storage trie; `path` is the node's nibble position from the root of
    //! that trie. Together they are the row's identity under unit 17 -- the hash
    //! stays in the value as the integrity check.
    virtual void put(const evmc::bytes32& owner, std::span<const uint8_t> path,
                     const evmc::bytes32& hash, ByteView rlp) = 0;

    //! The 32-byte child reference this write replaced. Structural rewrites
    //! (cascade delete, branch->extension absorption, extension merging) drop
    //! subtrees without visiting their interiors, so those nodes are never
    //! unlinked and leak -- an accounted space cost, never a correctness one
    //! (unit 02 §2.4, unit 04 I-10).
    virtual void unlink(const evmc::bytes32& old_hash) = 0;

    //! --fold-parts: the fold of one run has made the rows the serial walk makes before the next run
    //! (GridMPT::set_part_mark); the rest are the closing loop's.
    virtual void mark() {}

    //! For a fold that runs on another thread (RootChecker, --parallel-folds): a sink
    //! of the same kind that collects privately, or null when this kind cannot, and
    //! the fold then stays on the calling thread. A fork is used by one thread at a
    //! time and is never shared.
    virtual std::unique_ptr<NodeSink> fork() { return nullptr; }

    //! The thread that used a fork is finished with it. Called on that thread, before
    //! join(), so that what only the use needed is released there and not by whoever
    //! joins.
    virtual void seal() {}

    //! Takes over everything `part` (a sealed fork of this sink) collected, as if its
    //! put() and unlink() calls had been made on this sink, in order, now. `part` is
    //! left empty. Only ever called with the forks of one sink, in the order the folds
    //! would have run.
    virtual void join(NodeSink& part) { (void)part; }
};

}  // namespace zilkworm

#endif  // HOST_EXEC
