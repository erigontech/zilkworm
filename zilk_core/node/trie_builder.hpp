// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Bulk trie construction straight into the path-keyed node store.
// See docs/host-exec/impl/09 §9.4 and docs/host-exec/impl/17 §17.3.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <functional>
#include <span>

#include <evmc/evmc.hpp>
#include <zilk_core/core/trie/hash_builder.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

//! Builds one trie from leaves supplied in strictly ascending hashed-key order,
//! writing each emitted node at its own trie position.
//!
//! Streaming, O(depth) memory: HashBuilder emits a node as soon as its subtree
//! is complete, and the path-keyed row can be written immediately because the
//! position is known at that moment. This is why path-keying removes §9.4's
//! mandatory global sort of nodes -- with hash keys the emission order is random
//! in key order and ~2.2 B rows had to be sorted before loading; here a node and
//! its children share a long key prefix, so the writes are already clustered.
//!
//! Writes are UPSERT, not APPEND: emission is bottom-up, so a parent is written
//! after its children and the order is not strictly ascending. Clustered, but
//! not sorted.
class BulkTrieBuilder {
  public:
    //! Where rows go. Indirected rather than holding a Txn&, because a mainnet
    //! build writes billions of rows and cannot run in one mdbx transaction --
    //! the caller has to be free to commit and reopen underneath us, which it
    //! cannot do while we hold a reference to the transaction.
    using RowWriter =
        std::function<bool(const evmc::bytes32& owner, std::span<const uint8_t> path,
                           const evmc::bytes32& hash, ByteView rlp)>;

    BulkTrieBuilder(RowWriter w, const evmc::bytes32& owner);

    //! Convenience for tests and small tries: writes through one transaction.
    BulkTrieBuilder(HostDb& db, HostDb::Txn& txn, const evmc::bytes32& owner);

    //! Keys must ascend strictly; HashBuilder requires it and does not check.
    //! `value_rlp` is copied: the caller may reuse its buffer for the next leaf.
    void add_leaf(const evmc::bytes32& hashed_key, ByteView value_rlp);

    //! Root hash. Fails if no row landed at the empty path, which would leave
    //! the trie unreadable by descent even though the root hash is correct.
    Result<evmc::bytes32> finish();

    size_t rows_written() const noexcept { return rows_; }
    size_t leaves_added() const noexcept { return leaves_; }

    //! Reuse for the next trie without reallocating. Storage tries are built
    //! one per account, 412 M times.
    void reset(const evmc::bytes32& owner);

  private:
    void install_collector_();

    RowWriter write_;
    evmc::bytes32 owner_;
    ::silkworm::trie::HashBuilder hb_;
    //! HashBuilder borrows a leaf's value until the next add_*/root_hash (zilkworm #178), and the callers
    //! here encode every leaf into one reused buffer: the builder keeps the values alive itself. Two, as
    //! the next add_leaf still reads the previous leaf's value while it is given its own.
    Bytes held_[2];
    unsigned held_next_{0};
    size_t rows_{0};
    size_t leaves_{0};
    bool root_row_{false};
    bool write_failed_{false};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
