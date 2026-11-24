// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The state checkpoint: keccak-ordered account and storage ranges with
// boundary proofs, bytecodes, preimages and headers, in a .z6s container
// (z6s.hpp). See docs/host-exec/design-state-checkpoint-format.md §2.
//
// A range is what the snap protocol's AccountRange / StorageRanges messages
// carry, re-framed as one container record so that a range served over HTTP
// (diff_api.cpp) and a range read from a file are the same bytes:
//
//   ACCR record   u32 n ‖ n × { hashed_addr[32] ‖ u16 len ‖ account_rlp }
//                 ‖ u16 n_proof ‖ n_proof × { u16 len ‖ node_rlp } ‖ u8 complete
//   STRR record   hashed_owner[32] ‖ u32 n ‖ n × { hashed_slot[32] ‖ u8 len ‖ value_rlp }
//                 ‖ u16 n_proof ‖ n_proof × { u16 len ‖ node_rlp } ‖ u8 complete
//
// Leaves are in ascending key order. The proof is the trie rows on the path
// from the root to the first leaf and to the last one, plus the rows the walk
// read while descending along `from` (the requested start key: where it
// diverges from the first leaf's path, they show nothing lies between the
// two), deduplicated, root first -- what a snap peer sends for its origin
// and last keys; `complete` = 1 says the range runs to the end of the trie.
// A producer with no trie (a flat-only dump) writes no proof nodes and sets
// z6s::kFlagUnproven in the header.
//
// Ranges come from an in-order walk of the path-keyed trie (unit 17/18): the
// leaves of a trie in path order are in keccak order, which is what makes
// "the range starting at hash h" a descent and not a sort. Leaves a branch
// holds inline (RLP < 32 bytes, no row of their own) are walked like rows.
// A subtree the walk cannot reach (a missing or malformed row) ends the
// range early with `complete` = 0 and is reported, not fatal: the trie is
// exported as it is, and the importer's root check is the final word.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <filesystem>
#include <map>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host::checkpoint {

using Bytes = silkworm::Bytes;

//! snap's convention: a range body of about this many bytes of leaves.
constexpr size_t kDefaultRangeBytes = 512 * 1024;

struct Leaf {
    evmc::bytes32 key;  //!< keccak(address) or keccak(slot)
    Bytes rlp;          //!< the leaf's value: account RLP, or the slot's RLP-encoded value
};

struct Range {
    evmc::bytes32 owner{};         //!< zero for the account trie; keccak(address) for a storage trie
    std::vector<Leaf> leaves;      //!< ascending by key
    std::vector<Bytes> proof;      //!< trie node RLPs, root first; empty when unproven
    bool complete{false};          //!< the range reaches the end of the trie
    //! Why a range stopped before the trie's end when !complete and the byte
    //! budget was not the reason: a row the walk could not resolve.
    std::string stopped_at;
};

//! Walk one range of a trie, starting at the first leaf with key >= `from`,
//! until about `max_bytes` of leaves or the trie's end. `owner` zero means the
//! account trie. `expected_root` non-zero is checked against the root row.
Result<Range> read_range(const HostDb&, const HostDb::Txn&, const evmc::bytes32& owner,
                         const evmc::bytes32& expected_root, const evmc::bytes32& from,
                         size_t max_bytes = kDefaultRangeBytes);

//! Record encoding (above), the same for both tries.
void encode_range(const Range&, Bytes& out);
std::optional<Range> decode_range(std::span<const uint8_t> rec, bool storage);

struct ProofCheck {
    bool ok{false};
    std::string why;  //!< empty when ok
};

//! The cheap check, O(depth): the proof chains from a node hashing to `root`
//! down to the first leaf and to the last, every row hashing to the reference
//! its parent holds; the leaves are strictly ascending; the first and last
//! leaf are the ones the proof reaches. An unproven range (no proof nodes)
//! passes only when `allow_unproven`.
//!
//! This does NOT prove anything about the leaves between the boundaries, nor
//! that the trie ends where `complete` says: a dropped, altered or invented
//! interior leaf passes. verify_range is the check that proves those; this
//! one is for a consumer that will recompute the root anyway and wants to
//! reject a wrong page before buffering it.
ProofCheck check_range(const Range&, const evmc::bytes32& root, bool allow_unproven);

//! The full check, O(leaves): the range is rebuilt as geth's
//! trie.VerifyRangeProof rebuilds it. The proof nodes are followed from the
//! root along the first and the last leaf's keys; every sibling reference
//! left of the first path and right of the last path -- the subtrees OUTSIDE
//! the range, as 32-byte hashes or embedded nodes -- is kept, every leaf of
//! the range is inserted by its key, and the trie that results must hash to
//! `root`. Since every interior node is recomputed from the leaves, a leaf
//! missing, altered or invented anywhere inside the range changes the root.
//!
//! Proves, given `root`:
//!  - the leaves are exactly the trie's leaves with keys in [first, last];
//!  - with `complete`, that no key lies right of the last leaf (the last
//!    path's branches hold no child beyond it);
//!  - with `from` (the key the range was requested at, which the importer
//!    knows: 0, then the previous range's last key + 1), that no key lies in
//!    [from, first), and for an empty range that no key >= from exists at
//!    all -- the absence case, proven from the rows the walk read along
//!    `from`. Without `from` an empty range proves only which root it was
//!    read from, and a non-empty one says nothing about what precedes it.
//!
//! A range that is the whole trie needs no proof beyond the root: its leaves
//! alone must hash to `root`, and do. An unproven range (no proof nodes) is
//! rejected unless it is such a whole trie or the empty trie; the importer
//! decides for itself what to do with an unproven file (check_range).
//!
//! The reason for a rejection is in `why`, naming the leaf, depth or key.
ProofCheck verify_range(const Range&, const evmc::bytes32& root, const evmc::bytes32* from = nullptr);

//! Chunked export: files of about this many bytes, under GitHub's 2 GiB asset cap.
constexpr uint64_t kDefaultChunkBytes = (uint64_t{19} << 30) / 10;

struct ExportOptions {
    //! Single-file export: one .z6s holding every section.
    std::filesystem::path out;
    //! Chunked export (when non-empty, `out` is ignored): a directory of one-section
    //! files cut at record boundaries whenever the next record would pass
    //! `chunk_bytes` -- accounts-NNNN.z6s, storage-NNNN.z6s, code-NNNN.z6s,
    //! preimages-addr-NNNN.z6s, preimages-slot-NNNN.z6s, headers-0000.z6s -- plus
    //! manifest.json listing each file's kind, index, bytes, sha256, record count
    //! and first/last key. See design-state-checkpoint-format.md §2.
    std::filesystem::path out_dir;
    uint64_t chunk_bytes{kDefaultChunkBytes};
    size_t range_bytes{kDefaultRangeBytes};
    //! Bounded runs: stop after this many account ranges (0 = all), and
    //! export storage only for these owners (empty = every contract). A
    //! bounded file is marked in its metadata and refused by the importer.
    uint64_t max_account_ranges{0};
    std::vector<evmc::address> only_owners;
    bool preimages{true};
    uint32_t header_window{257};
    //! Non-zero: open the read transaction only at a head that is a multiple
    //! of this, polling every 250 ms until one is seen or `at_boundary_wait_s`
    //! has passed (kNotFound). The node writes its diff files for
    //! (k·n, (k+1)·n], so a published checkpoint sits exactly on a boundary for
    //! the diff chain to start at it; a head is held ~12 s, so a poll catches it.
    uint64_t at_boundary{0};
    uint64_t at_boundary_wait_s{4 * 3600};
    //! The account ranges from the flat `accounts` table -- keccak-sorted
    //! through the external sorter, each leaf's RLP rebuilt exactly as a stub
    //! read rebuilds it (leaf_stub.hpp synth_account_leaf) -- instead of the
    //! trie walk, and without proofs: the header carries z6s::kFlagUnproven
    //! and the importer verifies the account section by its recomputed root
    //! alone (check_range per range, verify_range for the storage ranges,
    //! which keep their proofs). The only snapshot-consistent source beside a
    //! running node whose account trie has an extent region
    //! (extent_store.hpp): the region is patched in place, not MVCC, so a
    //! pinned read transaction sees the crown of one block over the region of
    //! another and the walk stops at depth extent_k with "row hash
    //! contradicts its parent".
    bool accounts_from_flat{false};
    //! Threads of the storage walk. The owners are walked in parallel, each
    //! worker on its own read transaction of the same snapshot (every
    //! transaction must see the same head and mdbx txnid, or all are
    //! reopened), in blocks of `storage_block_ids` owner ids handed out from
    //! a counter; the main thread writes the blocks in id order, so the
    //! STRR and PRES sections are byte for byte what one thread writes.
    //! 0 = half the cores, at most 8; 1 = the single-threaded walk.
    unsigned storage_threads{0};
    //! Owner ids per block of the parallel walk, and the bytes a block may
    //! hold in memory before it continues in a spill file under the export's
    //! .tmp directory (one owner's records can run to 12 GB). Test hooks:
    //! small values on a small store exercise the reordering and the spill.
    uint64_t storage_block_ids{4096};
    //! A block's output stays in memory up to this many bytes, then continues
    //! in a spill file under the tmp dir that the writer streams back. Small,
    //! so the walk can run far ahead of the writer (below) without memory.
    size_t storage_spill_bytes{1u << 20};
    //! How many blocks the workers may claim ahead of the one the writer is
    //! on (0 = no limit). A block holding one huge contract takes a single
    //! worker tens of minutes; with a small window the other workers run out
    //! of claimable blocks and idle behind it (measured: 1 of 8 threads busy),
    //! so by default they continue through the whole id space onto disk and
    //! the writer catches up at sequential speed.
    uint64_t storage_window_blocks{0};
    //! An owner whose trie walk stops on a row it cannot resolve (the
    //! key-flipped rows of impl/18 §18.3: present under a wrong key, so no
    //! lookup finds them) is finished from its flat slots instead of being
    //! reported incomplete -- but only once the root rebuilt from every flat
    //! slot equals the account's storage_root, so the flat side is proven
    //! whole before a byte of it is written. The ranges walked before the
    //! stop keep their proofs; the rest carry none, which only an unproven
    //! export may hold (accounts_from_flat; the importer rebuilds the owner's
    //! root and binds it to the account either way). An owner whose flat
    //! root disagrees as well stays incomplete.
    bool storage_flat_fallback{true};
    //! Where an owner finished from flat sorts its slots by key: under the
    //! export's .tmp directory, with this much memory before the sort spills.
    size_t flat_fallback_sort_bytes{256u << 20};
};

struct ExportReport {
    uint64_t chain_id{0};
    uint64_t block_number{0};
    evmc::bytes32 block_hash{};
    evmc::bytes32 state_root{};
    uint64_t accounts{0}, account_ranges{0};
    uint64_t owners{0}, slots{0}, storage_ranges{0};
    uint64_t codes{0}, code_bytes{0};
    //! Accounts committing to code the store does not hold (bit-rot lineage);
    //! the export stands — the trie hashes the commitment, not the bytecode —
    //! and the count is surfaced in the manifest meta.
    uint64_t codes_missing{0};
    //! Flat account rows whose code hash the code table lacked but held with
    //! exactly one bit changed: the leaf was built with the held hash.
    uint64_t code_hashes_repaired{0};
    uint64_t preimages_addr{0}, preimages_slot{0};
    uint64_t headers{0};
    uint64_t proof_nodes{0};
    uint64_t files{0};  //!< chunk files written (1 for a single-file export)
    //! Owners whose walk stopped on an unresolvable row (the damaged tries of
    //! unit 18 §18.3 land here), with the position it stopped at.
    std::vector<std::pair<evmc::bytes32, std::string>> incomplete;
    //! Owners that stopped the same way but were finished from their flat
    //! slots (ExportOptions::storage_flat_fallback), root-checked.
    uint64_t owners_from_flat{0};
    //! Unresolvable positions whose subtree was rebuilt from the flat slots
    //! under it and matched its parent's reference (the walk went on past it).
    uint64_t holes_from_flat{0};
    uint64_t bytes{0};
    double seconds{0};
};

//! Write the checkpoint of the database at its head. Read-only; one read
//! transaction for the whole walk (plus one per storage-walk worker, all
//! checked to be the same snapshot), so the file is one state.
Result<ExportReport> export_checkpoint(const HostDb&, const ExportOptions&);

struct ImportOptions {
    //! Single-file checkpoint, or (when `in_dir` is set) the chunk directory
    //! written by ExportOptions::out_dir, read through its manifest.
    std::filesystem::path in;
    std::filesystem::path in_dir;
    std::filesystem::path tmp_dir;
    size_t sort_buffer_bytes{1ull << 30};
    size_t txn_batch_rows{2'000'000};
    //! Refuse a file whose ranges carry no proofs.
    bool require_proofs{false};
    //! Build the extent region for the account trie (extent_store.hpp) as
    //! the trie is rebuilt: rows at depth >= extent_k go to a region built
    //! in bulk under `extent_dir`, the crown above stays in nodes_p, and the
    //! meta records extent_k, exactly what `z6m_dbcopy --to-schema 3
    //! --extent-dir` produces. The HostDb must have been opened WITHOUT
    //! Options::extent_dir (it would route the same rows a second time,
    //! through the write-ahead log); the imported store is then opened with
    //! it. Empty: the whole trie goes to nodes_p.
    std::filesystem::path extent_dir;
    uint8_t extent_k{5};
    //! Threads that check the storage ranges (proofs, slot bindings) ahead
    //! of the trie build, beside the one thread that writes its rows. 0:
    //! half the cores, at most 8. 1: the checks run on the building thread.
    unsigned threads{0};
};

struct ImportReport {
    uint64_t chain_id{0};
    uint64_t block_number{0};
    evmc::bytes32 block_hash{};
    evmc::bytes32 expected_root{};
    evmc::bytes32 computed_root{};
    uint64_t accounts{0}, slots{0}, codes{0}, code_bytes{0}, headers{0};
    uint64_t ranges_checked{0};
    uint64_t preimages_addr{0}, preimages_slot{0};
    uint64_t node_rows{0};    //!< trie rows written, nodes_p and region together
    uint64_t extent_rows{0};  //!< of which went to the extent region
    bool root_ok{false};
    double seconds{0};
};

//! Load a checkpoint into an empty database: verify the section checksums and
//! every range by reconstruction (verify_range, each range at the key that
//! follows the previous one; check_range only for an unproven file the caller
//! allows), load codes and preimages, rebuild the flat tables and the whole
//! trie from the ranges, and refuse to finish unless the recomputed root is
//! the header's -- the per-range proofs cover each range, the recomputed
//! root covers their sum. Writes a schema-3 store with storage stubs, and
//! with ImportOptions::extent_dir the account trie's extent region too.
Result<ImportReport> import_checkpoint(HostDb&, const ImportOptions&);

}  // namespace zilkworm::host::checkpoint

#endif  // HOST_EXEC
