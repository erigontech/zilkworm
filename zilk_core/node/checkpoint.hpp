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
// from the root to the first leaf and to the last one (deduplicated, root
// first), exactly what a snap peer sends; `complete` = 1 says the range runs
// to the end of the trie. A producer with no trie (a flat-only dump) writes
// no proof nodes and sets z6s::kFlagUnproven in the header.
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

//! What the importer can check per range without rebuilding it: the proof
//! chains from a node hashing to `root` down to the first leaf and to the last,
//! every row hashing to the reference its parent holds; the leaves are strictly
//! ascending; the first and last leaf are the ones the proof reaches. An
//! unproven range (no proof nodes) passes only when `allow_unproven`.
//!
//! This does NOT prove the range has no gaps: completeness is what the root
//! recomputed after the import establishes (import_checkpoint), as it does for
//! a plain dump today. A full snap-style range reconstruction is a later item.
ProofCheck check_range(const Range&, const evmc::bytes32& root, bool allow_unproven);

struct ExportOptions {
    std::filesystem::path out;
    size_t range_bytes{kDefaultRangeBytes};
    //! Bounded runs: stop after this many account ranges (0 = all), and
    //! export storage only for these owners (empty = every contract). A
    //! bounded file is marked in its metadata and refused by the importer.
    uint64_t max_account_ranges{0};
    std::vector<evmc::address> only_owners;
    bool preimages{true};
    uint32_t header_window{257};
};

struct ExportReport {
    uint64_t chain_id{0};
    uint64_t block_number{0};
    evmc::bytes32 block_hash{};
    evmc::bytes32 state_root{};
    uint64_t accounts{0}, account_ranges{0};
    uint64_t owners{0}, slots{0}, storage_ranges{0};
    uint64_t codes{0}, code_bytes{0};
    uint64_t preimages_addr{0}, preimages_slot{0};
    uint64_t headers{0};
    uint64_t proof_nodes{0};
    //! Owners whose walk stopped on an unresolvable row (the damaged tries of
    //! unit 18 §18.3 land here), with the position it stopped at.
    std::vector<std::pair<evmc::bytes32, std::string>> incomplete;
    uint64_t bytes{0};
    double seconds{0};
};

//! Write the checkpoint of the database at its head. Read-only; one read
//! transaction for the whole walk, so the file is one state.
Result<ExportReport> export_checkpoint(const HostDb&, const ExportOptions&);

struct ImportOptions {
    std::filesystem::path in;
    std::filesystem::path tmp_dir;
    size_t sort_buffer_bytes{1ull << 30};
    size_t txn_batch_rows{2'000'000};
    //! Refuse a file whose ranges carry no proofs.
    bool require_proofs{false};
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
    uint64_t node_rows{0};
    bool root_ok{false};
    double seconds{0};
};

//! Load a checkpoint into an empty database: verify the section checksums and
//! every range's proof (check_range), load codes and preimages, rebuild the
//! flat tables and the whole trie from the ranges, and refuse to finish unless
//! the recomputed root is the header's. Writes a schema-3 store with storage
//! stubs; the region is not built here (z6m_dbcopy --extent-dir does that).
Result<ImportReport> import_checkpoint(HostDb&, const ImportOptions&);

}  // namespace zilkworm::host::checkpoint

#endif  // HOST_EXEC
