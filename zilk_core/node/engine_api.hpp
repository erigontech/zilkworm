// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Engine API and the minimal eth namespace a consensus client pokes.
// See docs/host-exec/impl/11.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <nlohmann/json_fwd.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/node/block_pipeline.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/rate_limit.hpp>
#include <zilk_core/node/side_chain.hpp>
#include <zilk_core/node/state_diff.hpp>
#include <zilk_core/node/txpool.hpp>

namespace zilkworm::host {

//! The newPayload version a fork's revision takes: the one whose payload
//! structure the handler passes for that fork (payload_to_block's `version`).
//! The catch-up rebuild derives it from the block's config; the ground-truth
//! tool from the mainnet config it checks against. Prague and Osaka take V4's
//! (Prague adds the requests; the V5 fields are Amsterdam's and later), Cancun
//! V3's, Shanghai V2's, and every earlier fork a pre-Cancun shape, which V1's
//! read of the payload alone rebuilds.
inline int payload_version_for(evmc_revision rev) noexcept {
    switch (rev) {
        case EVMC_AMSTERDAM: return 5;
        case EVMC_PRAGUE:
        case EVMC_OSAKA: return 4;
        case EVMC_CANCUN: return 3;
        case EVMC_SHANGHAI: return 2;
        default: return 1;
    }
}

//! Rebuild a block from an Engine API execution payload.
//!
//! `parent_beacon_block_root` and `requests_hash` arrive as separate call
//! parameters rather than inside the payload, so they are passed in.
//!
//! The returned block's recomputed hash is checked against the payload's own
//! `blockHash`: a payload whose stated hash does not match its contents is
//! invalid, and accepting one would let the CL name a block we did not execute.
//! `hash_ok` (when given) carries that verdict instead of a failed result, so the
//! Engine API can run its own -32602 answers first and judge the hash after
//! them; every caller that gets a block must treat a false `hash_ok` as the
//! same rejection the failed result used to be.
//!
//! `block_rlp_size` (when given) is the RLP length of the full block -- header,
//! transactions, ommers, withdrawals -- measured arithmetically from the
//! payload's raw transaction bytes (the ones the transactions root commits to),
//! without building the encoding: what the EIP-7934 size check needs, in both
//! the --front-overlap modes (with the pass on, the block carries no
//! transactions; the raw bytes do).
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
//! `version` is the newPayload version whose payload structure the JSON names
//! (the Engine API handler passes its own): Amsterdam's fields -- slotNumber
//! and blockAccessList -- are ExecutionPayloadV4's, so they are read for V5
//! only, and a V1-V4 payload carrying them is answered as their structure
//! says: the fields it does not define are ignored. No defaults past the
//! claimed hash: a C++ default argument cannot precede one it does not have
//! (version would follow the defaulted pointers), so every argument through
//! version is spelled -- what the version is, the caller's own answer (the CL
//! catch-up rebuild derives it from the fork the block rides, the tests name
//! the one they take), and nullptr/hash_ok/nullopt pass explicitly.
//!
//! `bal_rlp_ok` is the switch on the BAL's structural verdict: whether the
//! blockAccessList bytes are exactly one RLP list. The Engine API's handler
//! must judge that verdict after its own -32602 answers -- the request's
//! structure outranks the payload, and failing the decode here whole would
//! put a bad BAL ahead of a wrong structure -- so the handler passes a
//! pointer, gets the verdict on it and the block back, and answers the
//! malformed-payload INVALID itself, after the structure and before the hash
//! verdict. Every other caller passes nothing (the trailing default) and the
//! decode fails on a BAL that is not RLP, as it always did.
Result<Block> payload_to_block(const nlohmann::json& payload,
                               const std::optional<evmc::bytes32>& parent_beacon_block_root,
                               const std::optional<evmc::bytes32>& requests_hash,
                               evmc::bytes32& claimed_hash_out,
                               BlockPipeline* pipe, FrontPass* front, bool* hash_ok,
                               size_t* block_rlp_size, int version, bool* bal_rlp_ok = nullptr);
Result<Block> payload_to_block(const std::string& payload_json,
                               const std::optional<evmc::bytes32>& parent_beacon_block_root,
                               const std::optional<evmc::bytes32>& requests_hash,
                               evmc::bytes32& claimed_hash_out,
                               BlockPipeline* pipe, FrontPass* front, bool* hash_ok,
                               size_t* block_rlp_size, int version, bool* bal_rlp_ok = nullptr);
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

//! The previous block's commit thread's phases (Outcome::Micros::commit_*) as members of the VALID
//! line's "us"."parts" object, after the "commit_wait" that joined that thread: a comma, then
//! `"commit_begin_write":N,"commit_block":N,...` and nothing else.
std::string commit_parts_json(const BlockPipeline::Outcome& out);

//! The slow-block classifier as the VALID line's "io_stall" members: a comma, then
//! `"io_stall":N,"io_stall_prefetch":N,"io_stall_prewarm":N,"io_stall_commit":N` and nothing else.
//! 1 = stalled by that, 0 = clean; "io_stall" is the OR of the two it always was (prefetch and
//! prewarm over 100/150 ms, from the us stretches), and the third
//! figure is deliberately not in it (BlockPipeline::Outcome::Micros::commit_persist).
std::string io_stall_json(const BlockPipeline::Outcome& out);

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

    //! The pipeline the payloads run through: the CL catch-up reads its
    //! config's chain to derive the payload version its rebuild takes.
    BlockPipeline& pipe() noexcept { return pipe_; }

    //! The pipeline's witness store, which statelessInputBytes is answered
    //! from. The engine does not own it -- the pipeline makes and evicts it --
    //! so the node hands the pointer over once both exist, as it does the pool
    //! above. (The unwind reaches stores it does not own without the node, via
    //! the static WitnessStore::unwound_to.) Null when the node keeps no
    //! witnesses (--no-witness, or --keep-witness 0: in-db); the method then
    //! reports that rather than pretending the window is empty.
    void set_witness_store(WitnessStore* store) noexcept { witness_store_ = store; }

    //! One JSON-RPC request body in, one response body out. Handles batches.
    //! Serialised internally: BlockPipeline is a single writer, and a CL will
    //! happily have a forkchoice call in flight while a payload is executing.
    std::string handle(std::string_view body);

    //! Execute a block under the same lock newPayload takes.
    //!
    //! BlockPipeline is a single writer, so a catch-up path that walks the chain
    //! forward from a peer must contend with the CL's payloads rather than run
    //! beside them. Exposing this is what keeps the lock in one place instead of
    //! having two owners of the same invariant. `catchup` marks a block the
    //! catch-up pulled, which is what --catchup-commit-batch batches; a payload
    //! at the head takes the per-block commit (and, with a batch pending, has
    //! the batch land first -- execute()'s own sync).
    BlockPipeline::Outcome execute_locked(Block&& b, bool catchup = false);

    //! Lands a batched catch-up's pending blocks, under the lock, before
    //! anything acts on the database's state. The request handlers no longer
    //! call it: a payload or forkchoiceUpdated whose target is not our head
    //! is decided on the database as it is (a block the batch still holds is
    //! not found, and that answers SYNCING, which the CL retries), and the
    //! paths that act -- a payload that extends the head, a reorg's unwind --
    //! land the batch inside their own work (execute()'s and unwind_nolock's
    //! sync). What still calls it is EngineApi::flush_batch, and through it
    //! the catch-up's fork walk, which reads the canonical index and needs
    //! the database at the head before it walks. In no-commit mode: nothing,
    //! success. The caller must hold mu_ -- the name says so, and nothing
    //! here takes it.
    Result<void> flush_batch_locked();

    //! The same, taking mu_ itself: for a caller outside the request handlers
    //! (the catch-up's fork walk) that needs the database at its head without
    //! holding the engine's lock -- and that must not race a payload while it
    //! reads it. The flush runs under the lock; the walk happens after, with
    //! the lock gone, exactly as the catch-up always did.
    Result<void> flush_batch();

    //! The PARKED catch-up loop's landing of a batched catch-up: start the drain
    //! (BlockPipeline::arm_flush_batch) and return. mu_ is taken for the arming
    //! and released before this returns, so a newPayload or forkchoiceUpdated
    //! that arrives while the loop sleeps is answered beside the drain instead of
    //! behind it -- what the waiting call this replaces (flush_batch) did hold:
    //! the whole backlog's chunk commits, 114-221 s on a 1024-block batch on a
    //! slow store, with the engine's lock in hand.
    //!
    //! It also reaps a flush that had ALREADY failed: its error stands in the
    //! batch until someone takes it, and the taker is normally the next block's
    //! start -- a parked loop has no next block, so nothing else would ever
    //! surface it, and a batch that cannot land while its error is taken by
    //! nobody is the same permanent SYNCING this call exists to remove. The take
    //! abandons the batch and puts the head back to the database's
    //! (BlockPipeline::reap_batch_error), so the catch-up re-executes; that error
    //! is this call's only result. No-commit mode, and nothing pending: nothing,
    //! no error. mu_ is held for a take that finds an error, while the drop waits
    //! out a chunk already in flight -- as execute()'s own take does.
    std::optional<Error> arm_batch_landing();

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
    //!
    //! The canonical blocks above `block` leave the database with their hash index, body and undo record, so they are
    //! first read back and kept in the side chains (best effort: a block with no body is not kept, and the unwind goes on):
    //! a forkchoiceUpdated that names them again then needs no payload to be sent a second time.
    Result<void> unwind_locked(uint64_t block);

    enum class UnwindIf {
        kUnwound,       //!< the chain is at `target` now
        kHeadMoved,     //!< the head is not the one the caller decided on; nothing was touched
        kNotCanonical,  //!< `target` is not, or no longer, our canonical block inside the undo window; nothing was touched
        kFailed,        //!< the unwind itself failed (a block with no undo record, the database); the database is as it was
    };

    //! unwind_locked for a caller that decided on the unwind from a head it read earlier, with the lock released in
    //! between (the catch-up thread: it asks the consensus client for the fork point over HTTP, which no lock may be held
    //! for). The head, the target's hash and the undo window are checked again under the lock, so a payload that moved the
    //! head meanwhile is not undone by a decision made about the head before it.
    UnwindIf unwind_if_head_locked(const evmc::bytes32& expected_head, uint64_t target,
                                   const evmc::bytes32& target_hash);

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

    //! Test only: behave as while a range is being applied (apply_diff_locked), without one: newPayload and forkchoiceUpdated
    //! answer SYNCING without taking mu_.
    void set_catching_up_for_test(bool on) noexcept { catching_up_.store(on); }

    uint64_t payloads_valid() const noexcept { return valid_; }
    uint64_t payloads_invalid() const noexcept { return invalid_; }
    uint64_t payloads_syncing() const noexcept { return syncing_; }
    //! Payloads answered ACCEPTED: valid as to their hash, on a branch we are not on, kept for a forkchoiceUpdated.
    uint64_t payloads_accepted() const noexcept { return accepted_.load(std::memory_order_relaxed); }
    //! Reorgs a forkchoiceUpdated made (the head moved to another branch, or on along cached blocks).
    uint64_t shallow_reorgs() const noexcept { return shallow_reorgs_; }
    //! Requests the single-pass parse took (set_payload_sax on, and a body whose
    //! shape it read whole). A shape it gave up on stays uncounted: the DOM
    //! parsed that one.
    uint64_t payloads_sax_fast() const noexcept { return sax_fast_.load(std::memory_order_relaxed); }

    //! --payload-sax: parse an engine_newPayload body in one pass, taking only
    //! what the branch reads, and rebuild the request from that; any other
    //! shape falls back to the DOM parse, which answers as it always did.
    //! Default off: a parse the CL never sees the cost of.
    void set_payload_sax(bool on) noexcept { payload_sax_ = on; }

    //! The blocks kept for a forkchoiceUpdated (side_chain.hpp), and their bounds. The bounds are for tests and for a
    //! node with little memory; the defaults hold some 128 blocks.
    size_t side_chain_blocks() const { return side_.size(); }
    size_t side_chain_bytes() const { return side_.bytes(); }
    void set_side_chain_limits(size_t blocks, size_t bytes) { side_.set_limits(blocks, bytes); }
    //! How often a line of one kind (SYNCING, ACCEPTED, ...) may be logged; the lines left out in between are counted in
    //! the next one. Default 30 s, and one a second for the reorg lines. Setting it sets both (a test sets 0: every line).
    void set_log_interval(std::chrono::milliseconds interval) {
        limiter_.set_interval(interval);
        reorg_limiter_.set_interval(interval);
    }

  private:
    using BlockPtr = std::shared_ptr<const Block>;

    //! Where the ancestry of a block kept in the side chains meets the canonical chain (join_nolock).
    struct Join;

    //! The answer to a newPayload whose parent is not our head. mu_ held; `blk` is consumed.
    //!
    //! It NEVER moves the head. A payload that does not extend the canonical chain is not executed (the spec allows
    //! ACCEPTED for it, and one state cannot execute it anyway): it is kept, and a forkchoiceUpdated that names it
    //! executes it (forkchoice_to_nolock). A block that is already canonical is VALID and touches nothing; one whose
    //! ancestry we cannot see is SYNCING (and kept, in case the ancestry arrives).
    nlohmann::json side_payload_nolock(Block&& blk, const evmc::bytes32& claimed, const BlockPipeline::HeadInfo& head);

    //! The payloadStatus of a forkchoiceUpdated whose head is not ours. mu_ held.
    //!
    //! A canonical ancestor of ours: VALID, and the head stays (the spec lets a client skip such an update; a CL that is
    //! behind us sends them). A block of the side chains whose ancestry reaches our head or a canonical block inside the
    //! undo window: unwind to that block if it is behind the head, execute the kept blocks above it in order, VALID -- or,
    //! if one is invalid, INVALID with the latest valid hash above it, and the original chain put back. Anything else:
    //! SYNCING.
    nlohmann::json forkchoice_to_nolock(const evmc::bytes32& want, const BlockPipeline::HeadInfo& head);

    //! Walk the kept blocks from `tip` down to the block of the canonical chain they hang from (the head itself, or one of
    //! our canonical blocks behind it inside the undo window). Reads the database through `rt`.
    Join join_nolock(const HostDb::Txn& rt, const BlockPipeline::HeadInfo& head, const evmc::bytes32& tip) const;

    //! `hash` is our canonical block `number`, behind the head and inside the undo window (so an unwind can reach it).
    bool canonical_in_window(const HostDb::Txn& rt, const BlockPipeline::HeadInfo& head, const evmc::bytes32& hash,
                             uint64_t number) const;

    //! Put the canonical blocks above `target` into the side chains before an unwind takes them (best effort), and, with
    //! `pinned`, hand them back oldest first so that the caller's copy cannot be pushed out by what is kept later. Nothing
    //! is kept unless every one of them can be: a chain with a hole connects to nothing.
    void keep_canonical_nolock(uint64_t target, std::vector<BlockPtr>* pinned);

    //! One block of a reorg: the pool's senders stamped on it, executed, and the pool told if it was VALID. Not a payload:
    //! no VALID line, no counter (the lines the latency scripts read are of newPayload's).
    BlockPipeline::Outcome execute_side_nolock(Block&& blk);

    //! A reorg that failed half way: back to `original` (a canonical block above `anchor_number`, or the anchor itself).
    //! Unwinds what the new branch executed and executes `originals` again. False if it did not get there.
    bool restore_nolock(const BlockPipeline::HeadInfo& original, uint64_t anchor_number,
                        const std::vector<BlockPtr>& originals);

    //! One line to the log -- `{` `members` `}`, with `,"suppressed":N` added when N lines of this `kind` were left out --
    //! if the limiter (`limiter_`, or the one given) lets a line of `kind` through.
    void log_limited(std::string_view kind, const std::string& members, RateLimiter* limiter = nullptr);

    //! unwind_locked's body, without taking mu_. For callers already holding it. `unwound`: see keep_canonical_nolock.
    Result<void> unwind_nolock(uint64_t block, std::vector<BlockPtr>* unwound = nullptr);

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
    std::atomic<uint64_t> accepted_{0};
    //! --payload-sax (set_payload_sax), and the requests its fast parse took.
    bool payload_sax_{false};
    std::atomic<uint64_t> sax_fast_{0};
    //! Blocks that are not on the canonical chain (side_chain.hpp). Its own lock: a payload is kept while mu_ is held
    //! elsewhere (a range apply), and mu_ is taken before it, never after. Every path that keeps a payload goes
    //! through side_.put and is bounded by it -- 128 blocks and 256 MiB by default (set_side_chain_limits), with the
    //! remembered invalids capped at kMaxBad -- the V1/V2 methods' pre-Cancun payloads included: they answer through
    //! the same two keep-points (catching-up and side_payload_nolock), and the answers that drop a payload keep
    //! nothing at all.
    SideChains side_;
    //! The SYNCING and ACCEPTED lines, and the reorg lines (log_limited): a stuck node says so once in a while, and a
    //! reorg is one line, a second apart at the closest.
    RateLimiter limiter_{std::chrono::seconds{30}};
    RateLimiter reorg_limiter_{std::chrono::seconds{1}};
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
    //! The pipeline's witness store (set_witness_store): what statelessInputBytes is
    //! answered from, the same retention the diff port serves. Not owned.
    WitnessStore* witness_store_{nullptr};
    uint16_t blobs_port_{0};
    Bytes blobs_jwt_;

    //! Fold one block's node-source counters into the running totals.
    void note_reads(const BlockPipeline::Outcome&);
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
