// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// State diffs as EIP-7928 block-level access lists, in a .z6s container
// (z6s.hpp, magic "Z6SD"). See docs/host-exec/design-state-checkpoint-format.md §3.
//
// Two section kinds:
//   BALX   one BlockAccessList for the whole range (from, to]: every address
//          and slot the range touched, with its value at `to`. One SSZ blob,
//          not framed. The catch-up form: one fold, no undo.
//   BAL    one record per block in (from, to], framed by z6s::put_record as
//          u64 block ‖ SSZ BlockAccessList. The replay form.
// plus CODE (new bytecodes, z6s v1 layout) and HDRS (headers from+1..to).
//
// The SSZ types are the EIP-7928 draft's SSZ design (u16 index, u128
// balance, the MAX_* bounds), encoded faithfully (fixed fields inline, 4-byte
// offsets for variable-size fields, lists of variable-size items as an offset
// table). The EIP as it stands (Last Call, 2026) carries the list as RLP and
// hashes it with keccak -- encode_rlp / rlp_hash below are that form; the
// SSZ form is this store's own, with its hash_tree_root beside it.
//
// Two sources of a block's list (block_access_list, ListSource):
//   stored   recorded during execution (bal_recorder.hpp) and kept in the
//            `bal` table for the retention window: every address touched,
//            the slots read, every change attributed to its transaction with
//            the value the transaction left;
//   journal  derived from the undo journal when no row exists (an older
//            store, an imported block): writes only, index 0 everywhere,
//            `storage_reads` empty, same-value writes dropped.
//
// The journal holds PRE-values; a BAL holds POST-values. The post-value of a
// key at block n is the pre-value the next journal entry after n that touches
// the key recorded, or the current value when no later entry does.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <span>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/state_diff.hpp>

namespace zilkworm::host::bal {

using Bytes = silkworm::Bytes;

// ---- EIP-7928 containers, as the SSZ they encode to ----------------------

constexpr uint64_t kMaxTxs = 30'000;
constexpr uint64_t kMaxSlots = 300'000;
constexpr uint64_t kMaxAccounts = 300'000;
constexpr uint64_t kMaxCodeSize = 24'576;
constexpr uint64_t kMaxCodeChanges = 1;

struct StorageChange {
    uint16_t block_access_index{0};
    evmc::bytes32 new_value{};
};
struct SlotChanges {
    evmc::bytes32 slot{};
    std::vector<StorageChange> changes;
};
struct BalanceChange {
    uint16_t block_access_index{0};
    intx::uint128 post_balance{0};
};
struct NonceChange {
    uint16_t block_access_index{0};
    uint64_t new_nonce{0};
};
struct CodeChange {
    uint16_t block_access_index{0};
    Bytes new_code;
};
struct AccountChanges {
    evmc::address address{};
    std::vector<SlotChanges> storage_changes;
    std::vector<evmc::bytes32> storage_reads;
    std::vector<BalanceChange> balance_changes;
    std::vector<NonceChange> nonce_changes;
    std::vector<CodeChange> code_changes;
};
//! BlockAccessList = List[AccountChanges, MAX_ACCOUNTS], sorted by address.
using BlockAccessList = std::vector<AccountChanges>;

//! SSZ encode / decode of a BlockAccessList. decode returns nullopt on any
//! malformed offset, out-of-order or over-limit list.
Bytes encode_ssz(const BlockAccessList&);
std::optional<BlockAccessList> decode_ssz(std::span<const uint8_t>);
//! The same decode with the EIP's MAX_ACCOUNTS / MAX_SLOTS bounds lifted (the
//! per-key bounds stay): a collapsed list over a range names every key the
//! range touched, which outgrows a block's bounds by design. For BALX only.
std::optional<BlockAccessList> decode_ssz_collapsed(std::span<const uint8_t>);

//! Index conventions: 0 is the pre-execution system work, tx i is i + 1, and
//! a collapsed (BALX) list uses 0 for everything. A per-block list built from
//! the undo journal has no per-transaction attribution either (the journal
//! is per block), so it uses 0 as well; stated in the design doc.
constexpr uint16_t kIndexCollapsed = 0;

//! SSZ hash_tree_root of a list, per the SSZ spec over the containers above
//! with the bounds above: basic fields one chunk each, a Container the
//! merkleization of its field roots, a List merkleized to its bound's depth
//! (MAX_ACCOUNTS and MAX_SLOTS 19, MAX_TXS 15, ByteList[MAX_CODE_SIZE] 10,
//! MAX_CODE_CHANGES 0) and mixed with its length. The empty list's root is
//! mix_in_length(zero_hash[19], 0).
evmc::bytes32 hash_tree_root(const BlockAccessList&);

//! The list in the RLP form of the EIP as it stands: AccountChanges =
//! [address, [[slot, [[index, value]...]]...], [slot...], [[index, balance]...],
//! [[index, nonce]...], [[index, code]...]], integers as RLP integers (the
//! EIP's uint32 index and uint256 balance widen without a change of bytes),
//! and keccak of it: the header's block_access_list_hash. The empty list is
//! 0xc0, whose keccak is kEmptyListHash.
Bytes encode_rlp(const BlockAccessList&);
evmc::bytes32 rlp_hash(const BlockAccessList&);

//! The `bal` table's row for a list: "BAL" ‖ version(1) ‖ hash(32) ‖ SSZ,
//! the hash read without decoding. Version 1's hash is rlp_hash: the EIP's
//! block_access_list_hash, one keccak over the RLP form. (The first rows
//! had no prefix and carried the SSZ hash_tree_root, which cost ~0.5-1 M
//! sha256 per mainnet block; decode_stored_row still reads them as version
//! 0, with the hash they hold.) decode_stored_row splits a row.
constexpr uint8_t kStoredRowVersion = 1;
Bytes stored_row(const BlockAccessList&);
struct StoredRow {
    uint8_t version{0};    //!< 0: a prefix-less row, `hash` is the SSZ root; 1: `hash` is rlp_hash
    evmc::bytes32 hash{};
    std::span<const uint8_t> ssz;
};
std::optional<StoredRow> decode_stored_row(std::span<const uint8_t> row);

//! The EIP's hash of block n's stored list -- keccak of its RLP form -- when
//! the store has a row for it (the block was executed here, inside retention,
//! not unwound): the stored hash of a version-1 row, computed from the SSZ of
//! a version-0 one.
std::optional<evmc::bytes32> stored_bal_hash(const HostDb&, const HostDb::Txn&, uint64_t n);
//! The SSZ hash_tree_root of block n's stored list, computed from the row's
//! SSZ on demand (a decode and the merkleization: not cheap, not cached).
std::optional<evmc::bytes32> stored_bal_htr(const HostDb&, const HostDb::Txn&, uint64_t n);
//! The stored row's SSZ, likewise.
std::optional<Bytes> stored_bal_ssz(const HostDb&, const HostDb::Txn&, uint64_t n);

//! Where block_access_list found a block's list.
enum class ListSource : uint8_t {
    kStored,   //!< the `bal` row: reads, per-transaction indices, post-values
    kJournal,  //!< derived from the undo journal: writes only, index 0
};

// ---- the diff in memory ----------------------------------------------------

//! What apply needs: the net change over (from, to] with post-values at `to`.
//! An account mapped to nullopt was deleted; a slot mapped to zero was cleared.
//! A row whose code_hash is all zero keeps the receiver's code hash (the range
//! did not change the code, so the list does not carry it; a zero hash is
//! never a real one). storage_root is not carried: the fold recomputes it.
struct DiffSet {
    uint64_t chain_id{0};
    uint64_t from_block{0};
    uint64_t to_block{0};
    evmc::bytes32 from_state_root{};
    evmc::bytes32 to_state_root{};
    std::map<evmc::address, std::optional<AccountRow>> accounts;
    std::map<std::pair<evmc::address, evmc::bytes32>, evmc::bytes32> slots;
    std::map<evmc::bytes32, Bytes> codes;  //!< by code hash: codes the range introduced
    std::vector<std::pair<uint64_t, Bytes>> headers;  //!< (number, header RLP), from+1..to
    //! The hash of block `from`: HDRS[from+1].parent_hash, which read_diff
    //! fills after checking the headers chain. apply_diff_set requires the
    //! receiver's head hash to be this when it is set; the prefix-form reader
    //! (state_diff.cpp) leaves it unset, as its fixtures carry no chain.
    std::optional<evmc::bytes32> from_block_hash;
};

//! Collect the net change over (from, to] from the undo journal and the
//! database, with post-values at `to` (current values when `to` is the head,
//! otherwise the next journal entry's pre-values). Fails with kNotFound when
//! any block of the range is outside the retention window.
Result<DiffSet> collect_diff(const HostDb&, const HostDb::Txn&, uint64_t from, uint64_t to);

//! The collapsed list for a DiffSet (BALX), and back. decode fills accounts,
//! slots and codes; the caller supplies the range and roots from the header.
BlockAccessList to_collapsed(const DiffSet&);
Result<void> from_collapsed(const BlockAccessList&, DiffSet& out);

//! One block's list: the stored row when the store has one (ListSource::
//! kStored), else from its journal entry -- the keys block n touched with
//! their post-values at n (kJournal). Fails with kNotFound outside retention,
//! with kBadSnapshot on a row that does not decode.
Result<BlockAccessList> block_access_list(const HostDb&, const HostDb::Txn&, uint64_t n,
                                          ListSource* source = nullptr);

// ---- files ------------------------------------------------------------------

struct WriteOptions {
    std::filesystem::path out;
    uint64_t from{0};
    uint64_t to{0};
    //! Also write the BAL section: one list per block, the stored row's SSZ
    //! for a block that has one and the journal-derived list otherwise (the
    //! metadata counts both).
    bool per_block{false};
};

//! Write a Z6SD file for (from, to]: BALX always, BAL when per_block, CODE, HDRS.
Result<DiffReport> write_diff(const HostDb&, const WriteOptions&);

//! Read a Z6SD file's BALX, CODE and HDRS into a DiffSet after verifying the
//! section checksums, and that the headers are the chain the container header
//! claims: HDRS is exactly from+1..to, keccak(HDRS[to]) == header.block_hash,
//! HDRS[to].state_root == header.state_root, and each header's parent_hash
//! is the hash of the one before it. A failure is kBadSnapshot with a log
//! line naming the block and both hashes.
Result<DiffSet> read_diff(const std::filesystem::path&);

//! Apply a Z6SD file to a database at its from_block (the same refusal rules
//! as apply_diff in state_diff.hpp, which this shares its fold with).
Result<DiffReport> apply_diff(HostDb&, const std::filesystem::path&, unsigned warm_threads = 0);

}  // namespace zilkworm::host::bal

#endif  // HOST_EXEC
