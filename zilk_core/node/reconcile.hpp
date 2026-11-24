// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Reconcile: bring a store to the head a directory of diff files reaches,
// from a checkpoint when the store does not exist yet. The offline
// counterpart of the node's own sync for a store that was never a node:
// import once, then apply diff-<from>-<to>.z6s files in order, each one
// checked against the store it lands on (base number, base hash, base root,
// recomputed end root: state_diff.hpp, bal.hpp). See impl/19 §19.7.
//
// The chaining rule is strict and decided before anything is written: the
// files that end above the head must start at the head and each must start
// where the previous one ends, up to --to when given. A gap anywhere in that
// chain refuses the whole run; nothing is applied first.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host::reconcile {

struct Options {
    std::filesystem::path db;
    //! A checkpoint to import when `db` does not exist yet: one file, or the
    //! chunk directory of an `export --out-dir` (read through its manifest).
    std::filesystem::path checkpoint;
    std::filesystem::path checkpoint_dir;
    //! The directory of diff-<from>-<to>.z6s files.
    std::filesystem::path diffs;
    //! Extent region (unit 18): built by the import when given, and the store
    //! is opened with it for the applies.
    std::filesystem::path extent_dir;
    uint8_t extent_k{5};
    std::filesystem::path tmp_dir;  //!< import sort spill; default <db>.tmp
    size_t sort_buffer_bytes{1ull << 30};
    //! The import's range-checking threads (checkpoint::ImportOptions::threads).
    unsigned import_threads{0};
    //! Stop after the file whose `to` is this; 0 = the last file that chains.
    uint64_t to{0};
    //! Print the plan and apply nothing.
    bool dry_run{false};
    //! A consensus client's beacon API (http://host:port) to compare the
    //! final head's hash and root against, after the applies.
    std::string beacon_url;
    unsigned warm_threads{0};
    //! Write new storage leaves as stubs (as z6m_node --stub-storage-leaves).
    //! Forced on for the run that imports the checkpoint, whose store holds
    //! every storage leaf as a stub.
    bool stub_storage_leaves{false};
    size_t dirty_pages_limit{0};
    uint64_t map_size{0};  //!< 0 = HostDb's default
    //! Where the JSON progress lines go; stdout when unset.
    std::function<void(std::string_view)> emit;
};

//! One file of the plan, as its name and header say.
struct DiffFile {
    std::filesystem::path path;
    uint64_t from{0};
    uint64_t to{0};
    uint64_t chain_id{0};
    evmc::bytes32 block_hash{};
    evmc::bytes32 state_root{};
};

struct Report {
    bool imported{false};
    uint64_t head_before{0};
    std::vector<DiffFile> plan;  //!< the files in apply order (after dropping those at or below the head)
    uint64_t applied{0};
    uint64_t head{0};
    evmc::bytes32 head_hash{};
    evmc::bytes32 state_root{};
    double seconds{0};
    //! The beacon comparison when asked for: nullopt when not run (no URL,
    //! or an earlier failure), else whether the hash and root both matched.
    std::optional<bool> beacon_ok;
    std::string error;  //!< why the run stopped, when it did
};

//! Exit codes of run(): 0 done (also for a dry run and for nothing to do),
//! 1 an import, open or apply failed (the store stays at the last good
//! block: each apply is one transaction), 2 the files do not chain.
constexpr int kDone = 0;
constexpr int kFailed = 1;
constexpr int kGap = 2;

//! Scan `dir` for diff-<from>-<to>.z6s, read each header (no body is read
//! or verified), sorted by `from`. A file whose header disagrees with its
//! name is an error.
Result<std::vector<DiffFile>> scan_diffs(const std::filesystem::path& dir);

//! The chain of `files` (sorted by from) from `head`, up to `to` when non-zero:
//! files ending at or below `head` are dropped; the first must start at
//! `head`, each next at the previous end; with `to` the chain ends at the
//! file ending exactly there. On a gap, `expected_from` is the block the
//! chain needed and `found` the next file's from (or 0 when none).
struct Chain {
    std::vector<DiffFile> files;
    bool ok{true};
    uint64_t expected_from{0};
    uint64_t found{0};
};
Chain chain_from(const std::vector<DiffFile>& files, uint64_t head, uint64_t to);

//! The whole run; the store is released before it returns.
int run(const Options&, Report* out = nullptr);

}  // namespace zilkworm::host::reconcile

#endif  // HOST_EXEC
