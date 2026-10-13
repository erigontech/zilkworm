// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The single writer: decode -> execute -> root check -> witness -> commit.
// See docs/host-exec/impl/08-block-pipeline.md.

#pragma once

#include <filesystem>
#include <memory>
#include <optional>
#include <vector>
#include <string>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/witness_recorder.hpp>
#include <zilk_core/node/witness_store.hpp>

namespace zilkworm::host {

using ::silkworm::Block;
using ::silkworm::ChainConfig;

class BlockPipeline {
  public:
    struct Outcome {
        enum class Status { kValid, kInvalid, kSyncing, kInternalError };
        Status status{Status::kInternalError};
        evmc::bytes32 latest_valid_hash{};
        evmc::bytes32 state_root{};
        std::string validation_error;   // populated for kInvalid
        Error internal{Error::kDbIo};   // populated for kInternalError
        size_t witness_bytes{0};
        unsigned missing_nodes{0};
        std::vector<evmc::bytes32> missing_node_hashes;
        //! Trie-node churn for this block: nodes the fold created, and 32-byte
        //! child refs it replaced. The difference is what a hash-keyed store
        //! grows by if every replaced ref is reclaimed.
        size_t nodes_put{0};
        size_t nodes_unlinked{0};
        //! Unit 17 stage 1: path-reconstruction cross-checks and failures.
        uint64_t path_checks{0};
        uint64_t path_bad{0};
        uint64_t consumed_drift{0};
        //! Where trie-node reads were served from (unit 17 stage 2).
        size_t node_path_hits{0};
        size_t node_hash_fallbacks{0};
        size_t node_path_bad{0};
        size_t nodes_imported_at{0};
        //! Unit 17 stage 3a: flat account row vs the same account read out of the
        //! trie. Any nonzero disagreement blocks making the leaf authoritative.
        size_t acc_trie_agree{0};
        size_t acc_trie_disagree{0};
        size_t acc_trie_unresolved{0};
        //! Rows a path-keyed store writes (one per position) vs distinct hashes.
        size_t node_positions{0};
    };

    struct Config {
        const ChainConfig* chain{nullptr};
        Block genesis{};
        std::string network{"Mainnet"};  // name in test::kNetworkConfig, for the bundle
        bool verify_witness{false};      // replay every assembled witness (§8.4)
        bool emit_witness{true};
        uint32_t ancestors{256};         // headers to preload for BLOCKHASH

        //! Accounts to touch before executing, so they join the root check as
        //! read-only proofs.
        //!
        //! Not a production setting. It exists for harnesses whose pre-state
        //! came from a *third-party* witness: that witness's node set covers
        //! the traversal of whoever produced it, which is only the same as ours
        //! when the update sets match (design §5.2). Preloading the witness's
        //! account set makes them match. A node with full state never needs it.
        std::vector<evmc::address> preload;

        //! Same purpose as `preload`, for storage slots: the storage-trie
        //! traversal diverges for exactly the same reason the account trie's
        //! does, so matching a third-party witness needs both.
        std::vector<std::pair<evmc::address, evmc::bytes32>> preload_storage;

        //! If set, the recorded (account, slot) read set is written here after
        //! execution. Diagnostic: it is what a third-party witness has to be
        //! topped up with before it can serve as a pre-state (see STATUS.md).
        std::string dump_reads_path;

        //! Keep this many recent witnesses in memory and dump them to disk every
        //! `keep_witness` blocks, instead of writing each one into the mdbx
        //! witness table on the per-block commit path. 0 keeps the old in-DB
        //! behaviour. See WitnessStore -- this is a latency lever, not a
        //! correctness one.
        size_t keep_witness{0};
        std::filesystem::path witness_dir;  //!< where the rolling dump lives
    };

    BlockPipeline(HostDb& db, Config cfg);

    //! Execute one block and, if it is valid, commit it. Called from one thread
    //! only. Never throws: anything escaping execution becomes
    //! kInternalError with the transaction rolled back, because a thrown
    //! exception must not take the node down.
    Outcome execute(Block&& block);

    struct HeadInfo {
        uint64_t number{0};
        evmc::bytes32 hash{};
        evmc::bytes32 state_root{};
    };
    HeadInfo head() const noexcept { return head_; }
    void refresh_head();

    //! The witness for `block`, when retained in memory (keep_witness > 0).
    //! Empty otherwise -- then witnesses live in the db's witness table.
    std::optional<Bytes> witness(uint64_t block) const;

    uint64_t witness_dumps() const noexcept { return witness_store_ ? witness_store_->dumps() : 0; }

  private:
    HostDb& db_;
    Config cfg_;
    HeadInfo head_{};
    WitnessRecorder recorder_;
    CollectingNodeSink sink_;
    std::unique_ptr<WitnessStore> witness_store_;  //!< set when keep_witness > 0
    Bytes pending_witness_;  //!< carries a block's witness across its commit, within execute()
};

}  // namespace zilkworm::host
