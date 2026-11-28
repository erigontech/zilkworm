// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "trie_builder.hpp"

#ifdef HOST_EXEC

#include <bit>

#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/trie/nibbles.hpp>

namespace zilkworm::host {

BulkTrieBuilder::BulkTrieBuilder(RowWriter w, const evmc::bytes32& owner)
    : write_{std::move(w)}, owner_{owner} {
    install_collector_();
}

BulkTrieBuilder::BulkTrieBuilder(HostDb& db, HostDb::Txn& txn, const evmc::bytes32& owner)
    : write_{[&db, &txn](const evmc::bytes32& o, std::span<const uint8_t> p,
                         const evmc::bytes32& h, ByteView rlp) {
          return db.put_node_at(txn, o, p, h, rlp).has_value();
      }},
      owner_{owner} {
    install_collector_();
}

void BulkTrieBuilder::install_collector_() {
    hb_.rlp_hash_collector = [this](ByteView path, ByteView node_rlp, const evmc::bytes32& h) {
        if (write_failed_) return;
        if (!write_(owner_, path, h, node_rlp)) {
            write_failed_ = true;
            return;
        }
        ++rows_;
        if (path.empty()) root_row_ = true;
    };
}

void BulkTrieBuilder::reset(const evmc::bytes32& owner) {
    owner_ = owner;
    hb_.reset();
    leaves_ = 0;
    root_row_ = false;
    // rows_ deliberately NOT cleared: it counts rows this builder has written,
    // which the caller uses as a running total across every trie it builds.
}

void BulkTrieBuilder::add_leaf(const evmc::bytes32& hashed_key, ByteView value_rlp) {
    // Not the buffer hb_ holds the previous leaf's value in: that one is read by this call.
    Bytes& held = held_[held_next_];
    held_next_ ^= 1u;
    held.assign(value_rlp.begin(), value_rlp.end());
    hb_.add_leaf(::silkworm::trie::unpack_nibbles(ByteView{hashed_key.bytes, 32}), ByteView{held});
    ++leaves_;
}

Result<evmc::bytes32> BulkTrieBuilder::finish() {
    if (leaves_ == 0) return ::silkworm::kEmptyRoot;
    const auto root = hb_.root_hash();
    if (write_failed_) return std::unexpected(Error::kDbIo);
    // Every node of a 64-nibble-keyed trie encodes to at least 32 bytes -- a full
    // path alone HP-encodes to 33 -- so the root always has its own row. If it
    // does not, something upstream changed and a descent would fail at step one;
    // better to say so here than to return a root nothing can read.
    if (!root_row_) return std::unexpected(Error::kBadSnapshot);
    return root;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
