// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Engine API and the minimal eth namespace a consensus client pokes.
// See docs/host-exec/impl/11.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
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

//! newPayload version a fork's revision takes (payload_to_block's `version`): Prague/Osaka V4, Cancun V3, Shanghai V2, earlier V1.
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

//! Rebuilds a block from an Engine API payload; parent_beacon_block_root and requests_hash are separate parameters.
//! - hash_ok (if given) receives the blockHash check instead of a failed result; a false value must be treated as a rejection.
//! - block_rlp_size (if given): full-block RLP length from the raw tx bytes, for the EIP-7934 size check.
//! - version: the newPayload version (slotNumber / blockAccessList are read for V5 only). No default arguments.
//! - bal_rlp_ok (if given): whether blockAccessList is one RLP list, instead of failing the decode.
//! The string form parses and forwards; the string_view / C-string overloads are deleted (json-string-value ambiguity).
Result<Block> payload_to_block(const nlohmann::json& payload,
                               const std::optional<evmc::bytes32>& parent_beacon_block_root,
                               const std::optional<evmc::bytes32>& requests_hash,
                               evmc::bytes32& claimed_hash_out,
                               BlockPipeline* pipe, FrontPass* front, bool* hash_ok,
                               size_t* block_rlp_size, int version, bool* bal_rlp_ok = nullptr,
                               std::vector<Bytes>* raw_in = nullptr);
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
//! Plan 4's clocks as "us"."parts" members (`,"xt_pre_us":N,...`), between "rwo_ws_unlink" and "commit".
std::string p4_parts_json(const BlockPipeline::Outcome& out);
//! `,"coldmiss_static":{...}` (--log-detail).
std::string coldmiss_static_json(const BlockPipeline::Outcome& out);
//! `,"refault":{...}` (--log-detail).
std::string refault_json(const BlockPipeline::Outcome& out);
//! `,"fa":{...}` (--log-detail, plan 4 item 7's fault attribution).
std::string fa_json(const BlockPipeline::Outcome& out);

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
    ~EngineApi();

    //! Serves engine_getBlobs* by forwarding to another node's authrpc (z6m keeps no blob sidecars) with a token minted from
    //! the shared secret. Best effort: a hash the other pool lacks comes back null and the CL falls back to p2p.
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

    //! The pipeline's witness store (statelessInputBytes is answered from it), handed over once both exist; not owned.
    //! Null when the node keeps no witnesses (--no-witness, --keep-witness 0): the method then says so.
    void set_witness_store(WitnessStore* store) noexcept { witness_store_ = store; }

    //! One JSON-RPC request body in, one response body out. Handles batches.
    //! Serialised internally: BlockPipeline is a single writer, and a CL will
    //! happily have a forkchoice call in flight while a payload is executing.
    std::string handle(std::string_view body);

    //! Executes a block under the lock newPayload takes (BlockPipeline is a single writer). `catchup` marks a block the
    //! catch-up pulled, which --catchup-commit-batch batches; a head payload takes the per-block commit (landing a pending batch first).
    BlockPipeline::Outcome execute_locked(Block&& b, bool catchup = false);

    //! Lands a batched catch-up's pending blocks under the lock. The request handlers no longer call it (a block the batch holds
    //! answers SYNCING; paths that act land the batch inside their own work); callers are flush_batch and the catch-up's fork walk.
    //! No-commit mode: nothing, success. The caller must hold mu_.
    Result<void> flush_batch_locked();

    //! The same, taking mu_ itself: for a caller outside the request handlers
    //! (the catch-up's fork walk) that needs the database at its head without
    //! holding the engine's lock -- and that must not race a payload while it
    //! reads it. The flush runs under the lock; the walk happens after, with
    //! the lock gone, exactly as the catch-up always did.
    Result<void> flush_batch();

    //! The parked catch-up loop's landing of a batch: arms the drain (BlockPipeline::arm_flush_batch) and returns; mu_ is held
    //! only for the arming, so payloads and forkchoiceUpdated are answered beside the drain (waiting held it for 114-221 s).
    //! Also reaps an already failed flush (nothing else would surface its error in a parked loop): abandons the batch and puts
    //! the head back to the database's (BlockPipeline::reap_batch_error); that error is the only result. No-commit / nothing
    //! pending: nothing. mu_ is held for a take that finds an error.
    std::optional<Error> arm_batch_landing();

    //! Head as of now, read under the lock.
    BlockPipeline::HeadInfo head_locked();

    //! Applies a range state diff (state_diff.hpp) under the pipeline lock and refreshes the pipeline's head: the catch-up fast
    //! path (no execution, one trie fold). It holds the lock for minutes; newPayload and forkchoiceUpdated answer SYNCING meanwhile.
    Result<DiffReport> apply_diff_locked(const std::filesystem::path& prefix);

    //! The head the CL last asked for. forkchoiceUpdated only records the request (finding the fork point needs network
    //! fetches); the catch-up thread, which has a header source, reconciles.
    std::optional<evmc::bytes32> wanted_head();

    //! Rolls back to `block` under the pipeline lock. The canonical blocks above it are first kept in the side chains (best
    //! effort), so a forkchoiceUpdated naming them again needs no new payload.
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

    //! Where trie node reads came from, accumulated over every block this process executed. A fallback means the path store
    //! lacked a position and the hash-keyed table answered; zero over thousands of blocks is the gate for dropping the hash-keyed write.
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
    //! --payload-scan: a strict one-pass scan of engine_newPayloadV3-V5 (np_scan.hpp) that streams the
    //! transactions to the front pass; any other body takes the parse it would without it.
    void set_payload_scan(bool on) noexcept { payload_scan_ = on; }
    //! --payload-scan random: each newPayload request draws scan or the parse (a hash of a request counter); the VALID
    //! line then carries scan 0/1. Needs set_payload_scan(true).
    void set_payload_scan_random(bool on) noexcept { payload_scan_random_ = on; }
    uint64_t payloads_scan_fast() const noexcept { return scan_fast_.load(std::memory_order_relaxed); }

    //! Called with each newPayload block's Outcome, on the engine thread, right after execute (a test or a runner's meter).
    void set_outcome_observer(std::function<void(const BlockPipeline::Outcome&)> f) { outcome_observer_ = std::move(f); }

    //! --note-after-reply: what the engine thread hands the note worker once the reply is out; the flag-off
    //! path runs the same through note_work() on the engine thread, before the reply.
    struct NoteJob {
        BlockPipeline::Outcome out;
        std::chrono::steady_clock::time_point t_recv{}, t_arrive{}, t_note{}, t_pipe_in{}, t_payload_end{},
                                               t_exec_ret{}, t_first_byte{};
        // The CL-side legs (cl_stamps.hpp), and the reply leg of the block the
        // previous request on this worker wrote.
        uint32_t cl_read_us{0}, cl_jwt_us{0}, cl_reply_us{0};
        uint64_t cl_reply_block{0};
        // --engine-pin-first-byte: the request's arm (0/1; 2 = not drawn) and the server's pin cost.
        uint8_t pin_fb{2};
        uint32_t cl_pin_us{0};
        // --prewake (prewake.hpp): the node's mode, the request's arm, the threads it
        // nudged, and its two legs: first byte -> wake, wake -> this handler's entry.
        uint8_t prewake_mode{0}, prewake{0};
        uint16_t prewake_woken{0};
        uint32_t prewake_wake_us{0}, prewake_lead_us{0};
        uint64_t head_number{0}, block_ts{0}, gas_used{0};
        long long arrival_lag_ms{0};
        size_t pool_hits{0}, pool_warmed{0}, tx_count{0};
        std::vector<evmc::bytes32> pool_included;
        BlockPipeline::SharedNodesIo sload{};
        bool detail{false}, sax{false}, scanned{false}, fast{false}, scan_random{false};
        bool valid{false};    //!< kValid: the tail (the pool's marks, the VALID line) runs too
        bool posted{false};   //!< handed to the note worker (its stretches are its own)
        std::function<void(const BlockPipeline::Outcome&)> observer;
    };
    //! Runs `job` on the note worker, after the reply that handed it over.
    void post_note_job(NoteJob&& job);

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

    //! Answer to a newPayload whose parent is not our head; mu_ held, `blk` consumed. Never moves the head: such a payload is kept,
    //! and a forkchoiceUpdated naming it executes it. Already canonical: VALID; ancestry unseen: SYNCING (kept).
    nlohmann::json side_payload_nolock(Block&& blk, const evmc::bytes32& claimed, const BlockPipeline::HeadInfo& head);

    //! payloadStatus of a forkchoiceUpdated whose head is not ours; mu_ held. Canonical ancestor: VALID, head stays. Side-chain block
    //! reaching our head or the undo window: unwind, execute the kept blocks in order, VALID (or INVALID with the latest valid hash
    //! and the original chain put back). Anything else: SYNCING.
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
    std::function<void(const BlockPipeline::Outcome&)> outcome_observer_;
    std::atomic<uint64_t> sax_fast_{0};
    bool payload_scan_{false};
    bool payload_scan_random_{false};
    std::atomic<uint64_t> scan_draws_{0};
    std::atomic<uint64_t> scan_fast_{0};
    //! Non-canonical blocks (side_chain.hpp). Own lock: taken after mu_, never before. Every keeping path goes through side_.put,
    //! bounded by 128 blocks / 256 MiB (set_side_chain_limits) with remembered invalids capped at kMaxBad.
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

    //! The post-execute bookkeeping, note worker's view: the probe and the notes, then, on a
    //! VALID block, the pool's settled mark and the VALID line. The flag-off path runs the
    //! same two in place (note_head before the switch, note_valid_tail in the kValid case).
    void note_work(NoteJob& job);
    //! The probe (one cgroup reading, --log-detail) and the note counters; post_us the
    //! stretch from `from` (the engine thread: execute()'s return; the worker: its entry).
    void note_head(BlockPipeline::Outcome& o, bool detail,
                   std::chrono::steady_clock::time_point from,
                   const std::function<void(const BlockPipeline::Outcome&)>& observer, uint32_t& post_us);
    //! A VALID block's tail: the pool's marks for its included transactions, the settled
    //! head, the VALID line (the last sys_println).
    void note_valid_tail(NoteJob& job);
    //! The VALID line, from the job (note_valid_tail's last print, on whichever thread ran it).
    void print_valid_line(const NoteJob& job);

    //! --note-after-reply: one worker for the jobs the engine thread posts once the reply is out.
    void note_loop();
    std::thread note_worker_;
    std::mutex note_mu_;
    std::condition_variable note_cv_;
    std::deque<NoteJob> note_jobs_;
    bool note_stop_{false};
    bool note_started_{false};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
