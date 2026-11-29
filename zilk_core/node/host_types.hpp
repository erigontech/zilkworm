// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Cross-unit value types for the host-execution node. See
// docs/host-exec/impl/00-interfaces.md -- if a type is not here, it is private to its
// unit.

#pragma once

#include <cstdint>
#include <expected>
#include <optional>
#include <string>
#include <array>
#include <vector>

#include <evmc/evmc.hpp>
#include <intx/intx.hpp>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types_zz/account.hpp>

namespace zilkworm::host {

using ::silkworm::BlockHeader;
using ::silkworm::ByteView;
using ::silkworm::Bytes;

enum class Error {
    kDbIo,
    kDbCorrupt,
    kDbFull,
    kMapFull,
    kNotFound,
    kBadSnapshot,
    kRootMismatch,
    kWitnessIncomplete,
    //! A trie node hash a parent referenced is absent from the database (the
    //! state_diff.cpp folds; a store a crash left inconsistent). Kept apart
    //! from kWitnessIncomplete, which names a witness problem: this one is a
    //! database fault, and a message that says so saves the diagnosis.
    kTrieNodeMissing,
    //! A code entry of the assembled witness does not hash to its key: the one
    //! failure mode the stateless sanitize the guest runs rejects a witness
    //! for. Never seen from a correct run; the pipeline re-runs the block
    //! without reuse when it happens (block_pipeline.cpp).
    kWitnessCodeMismatch,
    //! The no-commit mode's guard (HostDb::Options::never_commit,
    //! --catchup-commit-batch 0): a write was refused because the process
    //! promised the store it would never write.
    kDbNoWrite,
    //! The overlay's memory bound (--catchup-commit-mem-gb) is reached and
    //! the mode cannot flush (no-commit): a new block is refused rather than
    //! letting the overlay grow without a bound.
    kOverlayFull,
    kBadRlp,
    kBadPayload,
    kUnauthorized,
    kUpstream,
    //! The CL's answer is a shape this read cannot take a payload from -- a
    //! Gloas+ beacon block, whose execution payload rides the payload envelope
    //! endpoint the catch-up does not fetch (cl_fetch.cpp). Distinct from
    //! kUpstream so the catch-up names the refusal instead of diagnosing the
    //! CL's HTTP status.
    kGloasNotSupported,
};

const char* to_string(Error) noexcept;

template <typename T>
using Result = std::expected<T, Error>;

//! A row in the flat accounts table.
//!
//! Deliberately not zilkworm::Account: that POD is 256 bytes wide and carries
//! execution scratch (deleted, modified, acc_rlp_buf) that has no meaning at
//! rest. AccountRow is what is stored; Account is what executes.
struct AccountRow {
    uint64_t nonce{0};
    intx::uint256 balance{0};
    evmc::bytes32 code_hash{::silkworm::kEmptyHash};
    evmc::bytes32 storage_root{::silkworm::kEmptyRoot};

    bool is_eoa() const noexcept { return code_hash == ::silkworm::kEmptyHash; }

    //! DB row -> executable POD. The single place an Account is constructed
    //! from storage, and the single place acc_rlp_buf is stamped with the
    //! PRE-block leaf RLP -- which is what makes the initial-aware branch in
    //! RootChecker (unit 05 §5.3a) a three-line change rather than a rewrite.
    //! Mirrors what DirectState::sanitize() does for witness-blob accounts.
    ::zilkworm::Account to_pod(const evmc::address&) const noexcept;

    static AccountRow from_pod(const ::zilkworm::Account&) noexcept;

    friend bool operator==(const AccountRow&, const AccountRow&) noexcept = default;
};

//! Worst-case encoded size. Note the two length prefixes: nonce and balance are
//! each written as [len][bytes], so the bound is not 1+8+32+32+32. Getting this
//! wrong overflows every caller's stack buffer.
//!   bitmap(1) + nonce(1+8) + balance(1+32) + code_hash(32) + storage_root(32)
inline constexpr size_t kAccountRowMaxEncoded = 1 + (1 + 8) + (1 + 32) + 32 + 32;
static_assert(kAccountRowMaxEncoded == 107);

//! Presence-bitmap encoding. An EOA with a small balance costs ~8 bytes rather
//! than a fixed 104; empty code_hash / storage_root are implied by absence.
//!   bit0 nonce, bit1 balance, bit2 code_hash, bit3 storage_root
//! Zero-valued fields are omitted, so the encoding is canonical: the same
//! logical account always produces the same bytes. Unit 01 I-1/I-2 depend on it.
size_t encode(const AccountRow&, uint8_t* out /* >= kAccountRowMaxEncoded */) noexcept;
Result<AccountRow> decode_account_row(ByteView) noexcept;

//! Trim leading zero bytes; a stored storage value is never zero-padded, so two
//! writes of the same value produce byte-identical rows (unit 01 I-2).
ByteView trim_left(ByteView) noexcept;
evmc::bytes32 pad_left32(ByteView) noexcept;

//! Pre-images for one block, enough to restore the flat state on a reorg.
//! A projection of the witness read set: writing a key requires reading it.
struct UndoRecord {
    std::vector<std::pair<evmc::address, std::optional<AccountRow>>> accounts;
    std::vector<std::tuple<evmc::address, evmc::bytes32, evmc::bytes32>> storage;

    //! What a trie position held before this block overwrote it.
    //!
    //! Path-keyed rows are updated in place, so the superseded node is gone the
    //! moment it is written -- and an unwind rebuilds the trie from nodes that
    //! must still exist. The hash-keyed table used to provide that history as a
    //! side effect of refcounting; this replaces it with one sequential append
    //! per block instead of a read-modify-write per node (unit 17 §17.8).
    struct NodeUndo {
        evmc::bytes32 owner{};
        uint8_t path_len{0};
        std::array<uint8_t, 64> path{};
        bool present{false};  //!< false = the position was empty; unwind deletes
        //! The row as stored, fp(8) ‖ payload (node_key.hpp): a stub is
        //! journaled and restored verbatim, never synthesized.
        Bytes raw;
    };
    std::vector<NodeUndo> nodes;

    //! Whether this record carries a node section at all.
    //!
    //! Records written before node journaling existed simply end after storage,
    //! and are indistinguishable from a record with zero node writes unless the
    //! difference is kept. It matters: unwinding one restores flat state and
    //! leaves the trie on the newer branch, which is a database matching neither
    //! chain and fails as missing nodes several blocks later.
    bool has_node_journal{true};
};

//! Everything one block produces, handed to HostDb::commit_block in a single
//! mdbx transaction so the flat state and the trie can never disagree by a
//! partial write. Built once, consumed once.
struct BlockWriteSet {
    uint64_t number{0};
    evmc::bytes32 block_hash{};
    evmc::bytes32 state_root{};
    BlockHeader header{};

    std::vector<std::pair<evmc::address, std::optional<AccountRow>>> accounts;  // nullopt = delete
    std::vector<std::tuple<evmc::address, evmc::bytes32, evmc::bytes32>> storage;  // zero = delete
    std::vector<std::pair<evmc::bytes32, Bytes>> code;

    //! A trie node written by this block, with the position it occupies.
    //!
    //! The position is the row identity under unit 17. Carrying only (hash, rlp)
    //! here was why the block write path could not place path-keyed rows: it had
    //! no idea where the node went.
    struct NodePut {
        evmc::bytes32 owner{};
        evmc::bytes32 hash{};
        Bytes rlp;
        uint8_t path_len{0};
        std::array<uint8_t, 64> path{};
    };
    std::vector<NodePut> nodes_put;
    std::vector<evmc::bytes32> nodes_unlink;

    UndoRecord undo;
    Bytes witness;  // assembled MFBD; empty when over budget (unit 06 §6.5)
    //! The block's EIP-7928 access list as recorded during execution, in the
    //! `bal` table's row layout (bal.hpp: hash_tree_root[32] ‖ SSZ). Empty
    //! when nothing was recorded (an imported block, recording off): no row.
    Bytes bal;
    //! The block body (transactions, ommers, withdrawals) as RLP, kept for
    //! the retention window so the consensus client can reconstruct the
    //! execution payloads it has pruned (engine_getPayloadBodiesBy*).
    Bytes body_rlp;
};

//! Chain pointers, kept in the `meta` table.
struct Meta {
    uint64_t head{0};
    evmc::bytes32 head_hash{};
    evmc::bytes32 state_root{};
    evmc::bytes32 safe_hash{};
    evmc::bytes32 finalized_hash{};
    uint64_t chain_id{0};
    uint32_t schema_version{0};
    //! Next owner id to allocate (node_key.hpp); 1 on a fresh store, 0 = the
    //! account trie. Ids are never reused: an address keeps its id for good.
    uint64_t next_owner_id{1};
    //! Extent region (extent_store.hpp): the prefix depth k the account trie
    //! is split at, 0 when the whole trie is in nodes_p; and the sequence of
    //! the last region batch this store's commit covered, which recovery
    //! redoes up to and undoes beyond.
    uint8_t extent_k{0};
    uint64_t extent_seq{0};
};

}  // namespace zilkworm::host
