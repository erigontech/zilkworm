// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Engine API and the minimal eth namespace a consensus client pokes.
// See docs/host-exec/impl/11.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <filesystem>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

#include <nlohmann/json_fwd.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/state_diff.hpp>
#include <zilk_core/node/txpool.hpp>

namespace zilkworm::host {

//! Rebuild a block from an Engine API execution payload.
//!
//! `parent_beacon_block_root` and `requests_hash` arrive as separate call
//! parameters rather than inside the payload, so they are passed in.
//!
//! The returned block's recomputed hash is checked against the payload's own
//! `blockHash`: a payload whose stated hash does not match its contents is
//! invalid, and accepting one would let the CL name a block we did not execute.
//!
//! The json form takes a payload that is already parsed, so the Engine API path
//! passes params[0] of the request as parsed, without serializing it. The string
//! form parses and forwards. Its parameter is `const std::string&` rather than
//! `std::string_view`: beside the json form, a string_view parameter would make a
//! std::string argument ambiguous.
//!
//! That pair is a trap for what is not a std::string. A std::string_view
//! converts to json -- as a JSON string *value*, not as text to parse -- but only
//! explicitly to std::string, so a call with one would compile, take the json
//! form, find no object and answer every payload as malformed. A C string is
//! ambiguous between the two forms. The deleted overloads below make both a
//! compile error; write std::string{view} to parse text.
Result<Block> payload_to_block(const nlohmann::json& payload,
                               const std::optional<evmc::bytes32>& parent_beacon_block_root,
                               const std::optional<evmc::bytes32>& requests_hash,
                               evmc::bytes32& claimed_hash_out);
Result<Block> payload_to_block(const std::string& payload_json,
                               const std::optional<evmc::bytes32>& parent_beacon_block_root,
                               const std::optional<evmc::bytes32>& requests_hash,
                               evmc::bytes32& claimed_hash_out);
Result<Block> payload_to_block(std::string_view, const std::optional<evmc::bytes32>&,
                               const std::optional<evmc::bytes32>&, evmc::bytes32&) = delete;
Result<Block> payload_to_block(const char*, const std::optional<evmc::bytes32>&,
                               const std::optional<evmc::bytes32>&, evmc::bytes32&) = delete;

//! The serial pass's meter (Outcome::Micros::Serial) as the last members of the VALID line's "us"."parts" object: a
//! comma, then `"ser_block":N,"ser_loop":N,...` and nothing else; the caller closes the object. A function of its own
//! so that a test can parse what it makes.
std::string serial_parts_json(const BlockPipeline::Outcome& out);

//! The re-speculation's figures (Outcome::Micros::Respec) as members of the VALID line's "us"."parts" object, between the
//! speculative warming's and the serial pass's meter: a comma, then `"respec_mode":N,"respec_predicted":N,...` and nothing
//! else; the caller closes the object.
std::string respec_parts_json(const BlockPipeline::Outcome& out);

class EngineApi {
  public:
    EngineApi(BlockPipeline& pipe, HostDb& db, const ChainConfig& chain)
        : pipe_{pipe}, db_{db}, chain_{chain} {}

    //! Serve engine_getBlobs* by forwarding to another node's authrpc.
    //!
    //! z6m does not keep a transaction pool, so it has no blob sidecars to answer
    //! a CL's getBlobs with -- which is why Lighthouse logs a reconstruction
    //! error per blob block. The blobs it wants live in Erigon's txpool, and
    //! Erigon's authrpc already serves engine_getBlobsV1..V4 from it. So z6m
    //! mints a token with the shared secret and forwards the call. Best effort:
    //! a hash the pool does not have comes back null and the CL falls back to
    //! p2p, exactly as the spec intends -- but the call no longer fails.
    void set_blob_passthrough(std::string host, uint16_t port, Bytes jwt_secret) {
        blobs_host_ = std::move(host);
        blobs_port_ = port;
        blobs_jwt_ = std::move(jwt_secret);
    }

    //! The node's own transaction pool: engine_getBlobs is answered from its
    //! sidecars first (the passthrough, if any, covers what it lacks), and a
    //! VALID block removes what it included.
    void set_txpool(TxPool* pool) noexcept { pool_ = pool; }

    //! One JSON-RPC request body in, one response body out. Handles batches.
    //! Serialised internally: BlockPipeline is a single writer, and a CL will
    //! happily have a forkchoice call in flight while a payload is executing.
    std::string handle(std::string_view body);

    //! Execute a block under the same lock newPayload takes.
    //!
    //! BlockPipeline is a single writer, so a catch-up path that walks the chain
    //! forward from a peer must contend with the CL's payloads rather than run
    //! beside them. Exposing this is what keeps the lock in one place instead of
    //! having two owners of the same invariant.
    BlockPipeline::Outcome execute_locked(Block&& b);

    //! Head as of now, read under the lock.
    BlockPipeline::HeadInfo head_locked();

    //! Apply a range state diff (state_diff.hpp) under the pipeline lock, and
    //! refresh the pipeline's head from it.
    //!
    //! This is the catch-up fast path: no execution, one trie fold for the
    //! whole range. It holds the lock for minutes, so while it runs newPayload
    //! and forkchoiceUpdated answer SYNCING without waiting on it -- a
    //! consensus client times out an engine call in seconds and would
    //! otherwise mark us offline, which is wrong: we are syncing, loudly.
    Result<DiffReport> apply_diff_locked(const std::filesystem::path& prefix);

    //! The head the consensus client last asked for, and whether we are on it.
    //!
    //! forkchoiceUpdated cannot do the reorg itself: finding the fork point
    //! needs headers for the *other* branch, which means network fetches, and an
    //! FCU has to answer promptly. So it records the request and the catch-up
    //! thread -- which already has a header source -- reconciles.
    std::optional<evmc::bytes32> wanted_head();

    //! Roll back to `block`, so the branch the CL wants becomes reachable by
    //! ordinary forward execution. Taken under the pipeline lock.
    Result<void> unwind_locked(uint64_t block);

    //! Where trie node reads came from, accumulated over every block this
    //! process executed.
    //!
    //! This is the gate on dropping the hash-keyed write (unit 17 §17.12). A
    //! fallback means the path store did not have a position the fold asked for
    //! and the hash-keyed table answered instead -- so a run with fallbacks at
    //! zero over thousands of blocks is direct evidence that the path store is
    //! complete where execution actually goes, which sampling tries cannot give:
    //! the damage lives in a handful of busy tries out of 44.6 million.
    struct NodeReads {
        uint64_t path_hits{0};
        uint64_t path_bad{0};      //!< position held a different node
        uint64_t hash_fallbacks{0};
    };
    NodeReads node_reads() const noexcept {
        std::lock_guard lk{stats_mu_};
        return reads_;
    }

    uint64_t payloads_valid() const noexcept { return valid_; }
    uint64_t payloads_invalid() const noexcept { return invalid_; }
    uint64_t payloads_syncing() const noexcept { return syncing_; }
    uint64_t shallow_reorgs() const noexcept { return shallow_reorgs_; }

  private:
    //! The reorg the CL drives itself, done from cache. mu_ must be held.
    //!
    //! In a reorg the CL feeds the new branch from its fork point, so a
    //! newPayload arrives whose parent is not our head but IS a block we recently
    //! had canonical. If that parent is inside the unwind window, roll back to it
    //! so the block extends the head and can be executed forward -- no peer EL,
    //! no network. Returns false when the parent is not a recognised recent
    //! block, i.e. the divergence is deeper than the cache and belongs to the
    //! catch-up path.
    bool reorg_to_parent_nolock(const evmc::bytes32& parent_hash);

    //! unwind_locked's body, without taking mu_. For callers already holding it.
    Result<void> unwind_nolock(uint64_t block);

    //! Forward a getBlobs call to the configured authrpc, or return nulls.
    //! Takes no lock: it is a stateless passthrough and must not serialise with
    //! block execution. `method` is echoed so V1..V4 share one path.
    nlohmann::json get_blobs_passthrough(const nlohmann::json& id, const std::string& method,
                                         const nlohmann::json& params);

    BlockPipeline& pipe_;
    HostDb& db_;
    const ChainConfig& chain_;
    std::mutex mu_;
    uint64_t valid_{0}, invalid_{0}, syncing_{0}, shallow_reorgs_{0};
    //! Set for the duration of apply_diff_locked. Engine calls that would take
    //! mu_ answer SYNCING instead while it is set.
    std::atomic<bool> catching_up_{false};
    //! wanted_head_ has its own lock so forkchoiceUpdated can record the CL's
    //! target while mu_ is held by a range apply.
    mutable std::mutex wanted_mu_;
    std::optional<evmc::bytes32> wanted_head_{};
    mutable std::mutex stats_mu_;
    NodeReads reads_{};

    //! getBlobs passthrough target (empty host = disabled).
    std::string blobs_host_;
    TxPool* pool_{nullptr};
    uint16_t blobs_port_{0};
    Bytes blobs_jwt_;

    //! Fold one block's node-source counters into the running totals.
    void note_reads(const BlockPipeline::Outcome&);
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
