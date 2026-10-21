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
// The SSZ types are EIP-7928's, encoded faithfully (fixed fields inline,
// 4-byte offsets for variable-size fields, lists of variable-size items as an
// offset table), so a list produced here is byte-compatible with what a block
// will carry from Amsterdam on. Two things a journal-derived list cannot be:
// (1) it names writes only -- the undo journal records what changed, not what
// was read, so `storage_reads` is always empty and the list never hashes to a
// header's block_access_list_hash; (2) before the fork no other producer
// exists to cross-check against. Both are stated in the design doc.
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

//! One block's list from its journal entry: the keys block n touched with
//! their post-values at n. Fails with kNotFound outside retention.
Result<BlockAccessList> block_access_list(const HostDb&, const HostDb::Txn&, uint64_t n);

// ---- files ------------------------------------------------------------------

struct WriteOptions {
    std::filesystem::path out;
    uint64_t from{0};
    uint64_t to{0};
    bool per_block{false};  //!< also write the BAL section (one list per block)
};

//! Write a Z6SD file for (from, to]: BALX always, BAL when per_block, CODE, HDRS.
Result<DiffReport> write_diff(const HostDb&, const WriteOptions&);

//! Read a Z6SD file's BALX, CODE and HDRS into a DiffSet after verifying the
//! section checksums.
Result<DiffSet> read_diff(const std::filesystem::path&);

//! Apply a Z6SD file to a database at its from_block (the same refusal rules
//! as apply_diff in state_diff.hpp, which this shares its fold with).
Result<DiffReport> apply_diff(HostDb&, const std::filesystem::path&, unsigned warm_threads = 0);

}  // namespace zilkworm::host::bal

#endif  // HOST_EXEC
