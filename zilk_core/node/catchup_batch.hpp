// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --catchup-commit-batch: execute catch-up blocks back to back on top of an
// in-memory overlay of the not-yet-committed blocks' writes, and land them in
// batches of N blocks (or when the overlay reaches its memory bound), on a
// thread of its own, asynchronously.
//
// The pieces, and who touches what:
//
//   append()      the engine thread, once per valid block, after execute()
//                 has released every reader it started. Moves the block's
//                 write set into `pending`, copies its rows into the overlay
//                 maps, and wakes the flush thread on a trigger.
//   the overlay   read by the next block's own readers -- the serial pass, the
//                 speculative workers, the folds, the key prefetch, the pool's
//                 between-blocks round -- whose transactions captured it at
//                 begin_read_overlay (host_db.hpp). Sharded maps under
//                 per-shard mutexes, values shared_ptr-backed, so a reader
//                 either takes the shard lock and copies, or sees a state a
//                 step older or newer -- which only that round can be, and
//                 only its own speculation is. Everyone else -- a write
//                 transaction, the diff and unwind paths, the RPC readers --
//                 reads the database and never sees it.
//   flush_loop_   one thread, started when the batch begins (never in
//                 no-commit mode). Commits `pending` in chunks of 64 blocks,
//                 one write transaction each, calling HostDb::commit_block per
//                 block in order -- the identical calls, in the identical
//                 order, the per-block commit made, only with fewer
//                 transaction boundaries. On success the chunk's blocks leave
//                 `pending` (their rows stay in the overlay maps until the
//                 engine thread, between blocks, reclaims them; a map answer
//                 is then the same bytes the database holds -- and a reader
//                 whose snapshot predates the landing keeps getting those
//                 answers: its snapshot does not hold the rows, so the maps
//                 must not drop them while it lives). On failure the batch is
//                 abandoned: the overlay and pending are dropped, the caches
//                 are invalidated, the head goes back to the database's, and
//                 the catch-up re-executes the lost blocks -- a failed commit
//                 aborts its transaction and the database is as it was.
//   witness_loop_ one thread, started when the batch begins with a witness
//                 store. Persists each staged witness in block order, at the
//                 pace of staging, so a witness never waits for its batch (a
//                 store holding keep in memory would evict one a deep batch
//                 staged long ago before the flush could persist it). A
//                 witness persisted for a block the database does not hold yet
//                 is the hole the per-block path already has between staging
//                 and its commit, at a bounded lag of a block or two; a flush
//                 failure erases the range it staged (WitnessStore::erase
//                 tombstones the log).
//
// --catchup-commit-batch 0 is the no-commit mode: every block joins the
// overlay and nothing is ever committed -- not by the flush (none is started),
// not by sync() (which becomes a no-op), not on exit (the destructor drops
// what is pending). The node says loudly at startup that it runs in no-commit
// mode; a crash or a kill leaves the database exactly as it was, which is what
// makes an A/B rig of the same payloads without a rewind: kill, swap images,
// run again. No side channel is written either -- no witness persist (the
// store is not opened), no cache-persist dump (the node skips it at exit), no
// diff file (--save-diff's notify fires at the append now, but every write it
// would make reads a range whose undo rows do not exist, so it skips with a
// journal gap and writes nothing); and the store itself refuses writes
// outright (Options::never_commit, kDbNoWrite). The pool's timing path is
// kept whole: the append stamps the last-commit time and fires after_commit
// (the sweep), as a landing would (on_append).
//
// Crash safety of the batching itself: the flush lands complete blocks in
// order, each one through HostDb::commit_block, which writes the meta head in
// the same transaction as the block's rows (a torn read sees the old head).
// A batch cut by a crash leaves a prefix: the node restarts at the last
// landed chunk's head and re-executes the rest from the consensus client.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>

#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/node_key.hpp>

namespace zilkworm::host {

class WitnessStore;

//! Hashes bytes the way the overlay's keys do (every byte into every bit, so
//! a slot key whose only varying byte is its last does not pile into one
//! shard). Local to this header: the overlay is the only reader.
template <typename T>
struct MemHash {
    size_t operator()(const T& v) const noexcept { return std::hash<std::string_view>{}(std::string_view{reinterpret_cast<const char*>(v.bytes), sizeof v.bytes}); }
};
struct SvHash {
    using is_transparent = void;
    size_t operator()(std::string_view s) const noexcept { return std::hash<std::string_view>{}(s); }
    size_t operator()(const std::string& s) const noexcept { return std::hash<std::string_view>{}(std::string_view{s}); }
};
struct SvEq {
    using is_transparent = void;
    bool operator()(std::string_view a, std::string_view b) const noexcept { return a == b; }
};

//! How many blocks one flush transaction may carry. mdbx holds a write
//! transaction's dirty pages in memory; the node raises its limit for a
//! catch-up with batching (z6m_node.cpp) to cover this many blocks' writes,
//! and each chunk is one transaction, so the bound is kept small: it bounds
//! how long a flush holds the database and how far back a crash lands.
inline constexpr uint64_t kBatchChunkBlocks = 64;

//! Auto mode's block cap (--catchup-commit-batch auto): the memory bound is
//! the real limit; this only bounds how far the batch may run ahead of the
//! database when memory never binds -- a crash replays at most this many
//! blocks, and a batched head that far above the database stays within the
//! store's undo/witness reach. The chunk (one transaction) stays 64 blocks:
//! the cap shapes when the flush thread starts, the chunks shape each
//! transaction.
inline constexpr uint32_t kAutoBatchBlocks = 1024;

//! The CLI's catch-up-commit resolution (z6m_node.cpp): what the two flags
//! mean together. Pure, so the default matrix is testable
//! (catchup_batch_test.cpp). The inputs are the parsed flags -- `_given` true
//! when the flag was on the command line at all, `_auto` true when its LAST
//! value was 'auto' (a repeated flag's last value wins; a number after
//! 'auto' cleared the _auto flag in the parse). The rules:
//! - a bare command line is the auto shape: the batch is the auto cap, the
//!   bound follows the machine;
//! - --catchup-commit-mem-gb auto ALONE (no --catchup-commit-batch on the
//!   line) turns batching on at the auto cap too -- the bound only matters
//!   when something pends, and this is the batching default's shape;
//! - an explicit batch keeps its value: 0 stays no-commit, 1 per-block,
//!   N batches of N with the fixed bound it always had (an explicit mem-gb
//!   number with an auto batch is the fixed-bound mix);
//! - --verify-account-trie demotes the DEFAULTED auto batch to per-block --
//!   the cross-check needs the database's root under every block, and only
//!   the node's own default is demoted (the caller refuses an explicit one).
//!   The auto bound goes with the demote: with per-block commits nothing
//!   pends.
struct CatchupCommitChoice {
    uint32_t batch{1};     //!< the batch value the run gets
    bool mem_auto{false};  //!< the bound follows the machine
    bool demoted{false};   //!< --verify-account-trie demoted the auto batch
    //! The batch's SHAPE: the auto shape is the node's own choice (a bare line, an 'auto' on the
    //! batch flag, or the auto bound alone), and it is the one that holds the block-cap promise at
    //! every block start (CatchupBatch::Limits::auto_batch, over_block_cap/flush_to_cap). An
    //! explicit number is the flag's own shape: batches of N with the flush overlapping, no wait.
    //! z6m_node.cpp wires this straight to Config::catchup_commit_batch_auto; it lives here so the
    //! matrix test below pins the whole shape and not only the number.
    bool batch_auto{false};
};
inline CatchupCommitChoice resolve_catchup_commit(uint32_t batch, bool batch_auto, bool batch_given,
                                                  bool mem_auto, bool mem_given,
                                                  bool verify_account_trie) {
    const bool batch_auto_given = batch_auto;  // the flag's own value, before the default below
    if (!batch_given && !mem_given && !batch_auto && !mem_auto) {
        batch_auto = true;  // the node's default
    }
    if (batch_auto) {
        batch = kAutoBatchBlocks;
        if (!mem_auto && !mem_given) mem_auto = true;  // the bound auto-derives with the cap
    } else if (mem_auto && !batch_given) {
        batch = kAutoBatchBlocks;  // a bound alone is the batching shape
    }
    bool demoted = false;
    if (verify_account_trie && batch != 1 && !batch_given) {
        batch = 1;
        mem_auto = false;
        demoted = true;
    }
    // The shape is what the CALLER asked for, not what the default above filled in: no batch flag
    // on the line means the node chose the shape (the bare line, or the bound alone at the auto
    // cap), and an 'auto' on the batch flag says so directly. A demoted batch is per-block, where
    // the shape cannot be seen at all (the batch never runs), so leaving it set costs nothing.
    return CatchupCommitChoice{batch, mem_auto, demoted, !batch_given || batch_auto_given};
}

class CatchupBatch final : public HostDb::Overlay {
  public:
    //! What the flush needs from the pipeline. `after_commit` is the same
    //! hook the per-block commit called (the diff saver's notify, the txpool's
    //! sweep): it fires on the flush thread, once per landed block, in block
    //! order. `on_reset` runs when a flush failed: the pipeline puts its head
    //! and caches back to the database. `on_landed` hands the flush's own
    //! figures to the pipeline, which publishes them into the last-commit
    //! phase slots the per-block commit_now fills (block_pipeline.hpp) -- the
    //! next payload's VALID line then says what the landing took, as the
    //! per-block line's prev_commit did; blocks is the count of this flush so
    //! far. The phases: the chunk's begin_write, its commit_block loop, the
    //! transaction commit and the after_commit calls. The caches' slots stay
    //! 0: in batch mode they are applied per block on the engine thread.
    struct LandedPhases {
        uint32_t begin_write{0}, block{0}, txn{0}, after{0};
        //! The steady point the chunk's commit made (Options::sync_every, the
        //! sync in HostDb::Txn::commit), when it made one: syncs 0 or 1,
        //! sync_us what it took. A chunk of kBatchChunkBlocks blocks carries
        //! one transaction, so with the default sync_every == chunk size
        //! every chunk lands one. sync_fails is the store's consecutive
        //! failed syncs as the chunk's commit left them (0 = healthy).
        //! sync_us is uint64: a hung fsync is minutes, uint32 would wrap.
        uint32_t syncs{0}, sync_fails{0};
        uint64_t sync_us{0};
    };
    struct Deps {
        HostDb* db{nullptr};
        WitnessStore* witness_store{nullptr};
        std::function<void(uint64_t)> after_commit;
        //! What the pipeline does when a block's write set LANDS, done here
        //! when a block joins the overlay in no-commit mode instead (nothing
        //! ever lands there): the last-commit stamp the pool's prewarm window
        //! opens on, and the pool kick. Engine thread, at append.
        std::function<void(uint64_t, const BlockHeader&)> on_append;
        std::function<void()> on_reset;
        std::function<void(uint64_t blocks, uint32_t commit_ms, const LandedPhases& phases)> on_landed;
        //! Where the per-batch progress line goes (default stderr, like the
        //! catch-up's). A test captures it.
        std::function<void(const std::string&)> log;
    };

    struct Limits {
        //! Blocks between commits in catch-up mode. 1: the per-block commit
        //! (this class is not engaged). 0: never commit -- every block joins
        //! the overlay and stays there until exit or a crash. >= 2: batches.
        uint32_t max_blocks{1};
        //! The overlay's accounted bytes that force a commit. 0: unbounded
        //! (the block count is then the only bound -- and in no-commit mode
        //! neither applies).
        size_t max_bytes{0};
        //! The bound is the machine's live memory, re-derived as the catch-up
        //! runs (memory_budget.hpp) -- the startup banner says so. The value
        //! in max_bytes is the first derivation; set_max_bytes replaces it.
        bool auto_mem{false};
        //! The run's batch is the auto shape: the NODE chose the cap (the
        //! bare line, `--catchup-commit-batch auto`, or `auto` on the mem-gb
        //! flag alone), not the user. Only the auto shape holds the block cap
        //! as a hard promise at every block start (over_block_cap); an
        //! explicit N is a trigger as it always was, and its overlap with the
        //! flush is what the flag's usage text promises.
        bool auto_batch{false};
    };

    CatchupBatch() = default;  //!< idle: not started, the overlay answers nothing
    ~CatchupBatch() override;

    CatchupBatch(const CatchupBatch&) = delete;
    CatchupBatch& operator=(const CatchupBatch&) = delete;

    //! Arms the batch with `deps` and its limits, then starts its threads (the
    //! Deps must be in place first: the flush thread reads them). With
    //! max_blocks 1 nothing changes (the pipeline never calls append); with 0
    //! no thread is started -- the batch is a pure overlay until the object
    //! dies.
    void start(Deps deps, const Limits& limits);

    //! Stops the flush and witness threads and joins them: stop_ is set under
    //! the state's mutex before the notify (a thread can be mid-wait on it),
    //! and the witness queue's landed blocks are persisted before the threads
    //! go -- what the flush COMMITTED but the witness thread had not yet
    //! written survives the stop (the watermark, committed_to_: a chunk still
    //! in flight at stop is out of pending_ but not landed until its
    //! transaction commits, and one that failed is back in pending_), while
    //! the unlanded blocks' staged witnesses go with the batch, as they must
    //! (they describe a branch that is being lost).
    //! Idempotent; what the destructor would do, done early enough that
    //! nothing the threads read (d_.db, d_.witness_store, d_.after_commit)
    //! can die before they are joined.
    void stop();
    //! True from start() until stop(); the pipeline checks it to route a
    //! block's write set here instead of to the commit thread.
    bool active() const noexcept { return started_.load(std::memory_order_acquire); }
    //! No-commit mode: nothing is ever written, whatever asks.
    bool never_commit() const noexcept { return active() && never_.load(std::memory_order_relaxed); }

    //! The overlay's accounted bytes are at --catchup-commit-mem-gb (when one
    //! is set): the block about to execute must not open its snapshot before
    //! the batch has landed what it can. The bound applies in both modes; in
    //! no-commit mode nothing can land, and the caller refuses instead.
    bool over_mem_bound() const {
        if (!active() || lim_.max_bytes == 0) return false;
        return pending_bytes() >= lim_.max_bytes;
    }

    //! How many blocks the database does not hold yet: pending, plus a chunk
    //! that is landing right now (out of pending between the drain's pop and
    //! its transaction's commit -- catchup_batch.hpp inflight_). A crash
    //! loses exactly this many blocks; the cap promises a bound on it.
    size_t unlanded_blocks() const {
        std::lock_guard lk{mu_};
        return pending_.size() + inflight_.size();
    }

    //! The block cap as a cap, not only a trigger -- but for the AUTO shape
    //! only (Limits::auto_batch): the catch-up may not run more than
    //! max_blocks ahead of the database -- a crash replays at most max_blocks
    //! blocks, which is the promise the auto cap makes (kAutoBatchBlocks).
    //! The append trigger alone let the flush's lag carry pending past it.
    //! An EXPLICIT N keeps the base's shape (zilkworm-port 672b7dc8): the cap
    //! is the append trigger, the flush lags execution freely and the chunk's
    //! transaction overlaps the next blocks -- the wait here would hold the
    //! engine at every (N+1)th block start for the previous chunk's commit,
    //! which on a store whose commits are slow is most of the catch-up's
    //! time. There the byte bound (over_mem_bound) is what keeps the overlay
    //! bounded, as it always was. False in no-commit mode (nothing can land;
    //! the byte bound is the caller's refusal there) and on the per-block
    //! path. Engine thread only.
    bool over_block_cap() const {
        if (!active() || never_commit()) return false;
        if (lim_.max_blocks <= 1) return false;
        if (!lim_.auto_batch) return false;  // an explicit N: the cap is the trigger, not a block-start wait
        return unlanded_blocks() >= lim_.max_blocks;
    }

    //! Auto memory mode: the pipeline re-derives the bound from the machine's
    //! live memory as the catch-up runs (memory_budget.hpp) and replaces it
    //! here, on the engine thread, before the block-start check. The engine
    //! thread is the only reader of `lim` (over_mem_bound, the append
    //! trigger), so no lock is needed; 0 keeps unbounded.
    void set_max_bytes(size_t bytes) noexcept { lim_.max_bytes = bytes; }
    //! Test only: the bound the last set_max_bytes (or start) installed.
    size_t max_bytes() const noexcept { return lim_.max_bytes; }

    //! The write set of one valid block joins the batch. `witness_staged`
    //! says a witness was staged for it (WitnessStore::stage), which the
    //! witness thread then persists in block order.
    void append(BlockWriteSet&& ws, bool witness_staged);

    //! How many blocks are uncommitted, and the overlay's accounted bytes.
    size_t pending_blocks() const;
    size_t pending_bytes() const;

    //! Commit everything pending, on the calling thread's time (the work runs
    //! on the flush thread, which may still be at it; this waits for it to
    //! drain). In no-commit mode: nothing, success. What sync() and the paths
    //! that move the head call.
    Result<void> flush_pending();

    //! The byte bound as backpressure, not a full drain: arm the flush and
    //! wait only until the overlay's accounted bytes are under the bound
    //! again -- the flush thread notifies on every chunk it lands, and
    //! nothing here waits for pending to be empty. A budget that falls below
    //! what is pending (auto mode re-derives it at every block start) arms
    //! the flush and lets the catch-up resume the moment the drain has
    //! caught up with the bound: waiting for the whole backlog on the engine
    //! thread held EngineApi::mu_ with it, and every newPayload, forkchoice
    //! and SIGTERM queued behind minutes of chunk commits (the 114 s stall
    //! of the review round). The flush thread goes on draining after the
    //! wait -- a falling budget arms the flush, it does not size the wait.
    //! The failure of a chunk while waiting is this call's error (the caller
    //! abandons, as sync() does). No-commit mode: nothing, success (the
    //! caller refuses at the bound instead). Engine thread, between blocks;
    //! a test holding the flush (paused_) also holds this wait -- the engine
    //! proceeds, since production never sets the pause.
    Result<void> flush_to_bound();

    //! The block cap as backpressure, the count twin of flush_to_bound: arm
    //! the flush and wait until fewer than max_blocks blocks are unlanded
    //! (pending plus the chunk in flight) -- the cap promise (a crash replays
    //! at most max_blocks) is then true at every block start, not only when
    //! the flush happens to keep up. The AUTO shape's wait: over_block_cap
    //! is its only caller, and an explicit N never asks (the base's overlap
    //! is what that flag means). The flush thread notifies when a chunk
    //! commits; a chunk's POP does not release this wait, because the popped
    //! chunk is not in the database until its transaction commits. Errors:
    //! the flush's failure while waiting. Never called in no-commit mode
    //! (over_block_cap is false there: nothing can land, and the wait would
    //! never end). Engine thread, between blocks; a test holding the flush
    //! (paused_) also holds this wait -- the engine proceeds, since
    //! production never sets the pause.
    Result<void> flush_to_cap();

    //! Arm the drain and go: the flush thread commits everything pending, chunk
    //! after chunk, and this returns without waiting for any of it. What a
    //! PARKED catch-up loop calls, because a parked loop is the only thing that
    //! can still land a batch that stayed under the cap: the append trigger and
    //! the byte bound both need another block, and the request handlers no
    //! longer land it for the asking (engine_api.cpp) -- left alone, a batch
    //! that size hangs over the node for as long as the loop is parked, and a
    //! payload or forkchoiceUpdated naming a block inside it is answered
    //! SYNCING. Waiting for the drain here instead is what the callers used to
    //! do, and it is the other half of the finding: they took EngineApi::mu_ to
    //! call it, so every newPayload and forkchoiceUpdated queued behind the
    //! whole backlog's chunk commits (114-221 s on bench2). An armed drain needs
    //! no waiter, so this holds the batch's own lock for one flag.
    //! A drain that fails is NOT this call's error: it stands in err_ for
    //! take_error(), and the parked loop reaps it there (EngineApi::arm_batch_landing).
    //! No-op in no-commit mode and with nothing pending.
    void arm_flush();

    //! The error of the flush that failed, once, and the abandoning that goes
    //! with it: pending, the overlay maps and the staged witnesses of
    //! everything uncommitted are dropped here, on the calling thread. What
    //! execute() calls at its start -- the flush thread must not reset while a
    //! block is still executing on the overlay, and only the engine thread
    //! knows none is. The take clears err_ before the abandon runs (the flush
    //! thread is already asleep on its failure and is halted before it could
    //! look again -- see abandon_uncommitted), so nothing else can observe the
    //! error twice.
    //! flush_due_ is cleared here ONLY when an error is taken: a take means an
    //! abandon is about to run on this same thread, and a chunk committing in
    //! between would land blocks the abandon is dropping -- and erase the
    //! staged witnesses of blocks the database then holds. The window is
    //! otherwise real: appends between the failure and the take may re-arm the
    //! trigger (the flush thread cannot consume it while err_ stands -- its
    //! wait requires no error), and the moment the take clears err_ the armed
    //! trigger becomes consumable, in the microseconds between this unlock and
    //! abandon_uncommitted's halt. A take WITHOUT an error -- every block's
    //! start -- touches nothing: clearing the trigger there raced the flush
    //! thread's cv wait (the engine reaches the next block's start before the
    //! woken thread gets the lock, the wait then finds the predicate false and
    //! the catch-up never flushed until the run's end), which is what the
    //! trigger fix removed.
    std::optional<Error> take_error() {
        std::optional<Error> e;
        {
            std::lock_guard lk{mu_};
            e = std::move(err_);
            err_.reset();
            if (e) flush_due_ = false;
        }
        if (e) abandon_uncommitted();
        return e;
    }

    //! The engine thread, between blocks: when everything appended has landed
    //! (pending empty, no chunk in flight), the maps hold only rows the
    //! database now holds -- drop them. This is the only place the maps may
    //! shrink: no block is executing, so no reader can hold a snapshot older
    //! than a commit whose rows are still in the maps. A clear beside such a
    //! reader (the flush's own, after a drained batch, was exactly that) makes
    //! its later reads fall through to mdbx and see the pre-landing state.
    //! Never in no-commit mode: its pending is dropped at append (nothing can
    //! land), and the maps are the only state there is. Returns whether it
    //! cleared.
    bool reclaim() {
        if (!nonempty_.load(std::memory_order_relaxed)) return false;
        if (never_commit()) return false;
        std::lock_guard lk{mu_};
        if (!pending_.empty() || flushing_.load(std::memory_order_relaxed)) return false;
        gas_ = 0;
        window_start_ = std::chrono::steady_clock::time_point{};
        clear_maps_();  // holds mu_: an append must not join the maps mid-swap
        return true;
    }

    //! Drops everything uncommitted: pending, the overlay maps, the staged
    //! witnesses of the range (tombstoned from the log too), and runs on_reset
    //! (the head and the caches go back to the database's). Engine thread
    //! only: no block may be executing on the overlay. The flush thread is
    //! halted first and a chunk in flight is waited out at its transaction
    //! boundary, so nothing commits beside or after the drop -- the chunks the
    //! abandon drops must not land behind its back. Called by take_error(),
    //! by sync()/flush_batch() when a flush failed in front of a caller that
    //! needs the database at its head, and by execute() when a per-block
    //! commit failed and the batch's pending must go with it.
    void abandon_uncommitted();

    //! Test only: everything appended is gone, the database untouched.
    void abandon_for_test() { abandon(); }

    //! Test only: the flush fails with this error at its next chunk (and every
    //! one after, until disarm): nothing lands, err_ is set, and the whole
    //! failure path -- fail_, the waiters, take_error's halt and abandon --
    //! runs exactly as a real failure's would.
    void fail_flush_for_test(Error e) {
        std::lock_guard lk{mu_};
        fail_flush_with_ = e;
        cv_.notify_all();
    }
    void disarm_fail_for_test() {
        std::lock_guard lk{mu_};
        fail_flush_with_.reset();
    }

    //! Test only: holds the flush thread (it stops taking chunks; one already
    //! in flight finishes at its transaction boundary). The kill-a-node-mid-
    //! batch case without the kill: whatever is pending when the batch is
    //! dropped is what a crash would have lost. The pause is set under the
    //! state's mutex, so a thread asleep on the cv cannot miss it.
    void pause_flush_for_test(bool pause) {
        {
            std::lock_guard lk{mu_};
            paused_.store(pause, std::memory_order_relaxed);
        }
        cv_.notify_all();
    }

    // ---- HostDb::Overlay (the read side) ------------------------------------
    // Each lookup takes its shard's lock, copies or shares, and releases: safe
    // beside append() and beside the reclaims (reclaim(), abandon()), which
    // run only where no reader can hold a snapshot the maps' rows answer for.
    Hit account(const evmc::address&, AccountRow& out) const noexcept override;
    Hit storage(const evmc::address&, const evmc::bytes32&, evmc::bytes32& out) const noexcept override;
    std::shared_ptr<const Bytes> code(const evmc::bytes32&) const noexcept override;
    std::shared_ptr<const Bytes> node(const evmc::bytes32&) const noexcept override;
    NodeAt node_at(const evmc::bytes32& owner, std::span<const uint8_t> path) const noexcept override;
    std::shared_ptr<const Bytes> body(const evmc::bytes32&) const noexcept override;
    std::optional<uint64_t> number_by_hash(const evmc::bytes32&) const noexcept override;

  private:
    //! The per-account entry: its row as the batch leaves it, whether a
    //! pending block deleted it (its slots are gone from the database too,
    //! even ones this overlay never saw), and the storage the batch wrote.
    struct AccountState {
        std::optional<AccountRow> row;  //!< nullopt: covered, absent
        bool deleted{false};
        //! nullopt values are covered absences (put_storage of a zero).
        std::unordered_map<evmc::bytes32, std::optional<evmc::bytes32>, MemHash<evmc::bytes32>> slots;
    };
    struct PathNode {
        evmc::bytes32 hash{};
        std::shared_ptr<const Bytes> rlp;
    };

    //! The maps, sharded so that the block's readers and the engine thread's
    //! appends never serialise on one line. One shard holds every table keyed
    //! by the same bytes, behind one mutex: a lookup locks once, whichever
    //! table it reads.
    static constexpr size_t kShards = 64;
    struct Shard {
        mutable std::mutex mu;
        std::unordered_map<evmc::address, AccountState, MemHash<evmc::address>> accounts;
        std::unordered_map<evmc::bytes32, std::shared_ptr<const Bytes>, MemHash<evmc::bytes32>> codes;
        std::unordered_map<std::string, PathNode, SvHash, SvEq> nodes_path;
        std::unordered_map<evmc::bytes32, std::shared_ptr<const Bytes>, MemHash<evmc::bytes32>> nodes_hash;
        std::unordered_map<evmc::bytes32, std::shared_ptr<const Bytes>, MemHash<evmc::bytes32>> bodies;
        std::unordered_map<evmc::bytes32, uint64_t, MemHash<evmc::bytes32>> hash2num;
    };

    //! One block's rows into the maps, in write-set order (a later block's
    //! append overwrites an earlier one's entry: last write wins, as the
    //! commits do). Also adds the block's accounted bytes to `bytes_`.
    void apply_(const BlockWriteSet& ws);
    //! Empties the maps: the entries are swapped out under the shard locks and
    //! freed by a thread of their own (a full batch's maps take ~100 ms to
    //! free, and this runs between blocks). The held husk outlives every
    //! reader's copy: lookups hand out shared_ptrs and plain values.
    void clear_maps_();
    //! The flush thread's run: one trigger to one drained batch.
    void flush_run_();
    //! Commits the whole of `pending` in chunk transactions. False on the
    //! first failure, with the batch reset and `err_` set.
    bool commit_pending_();
    //! The flush's failure: the batch is abandoned (pending, maps, the staged
    //! witnesses of everything uncommitted), `err_` records the error, and
    //! `on_reset` puts the pipeline's head and caches back to the database.
    bool fail_(std::vector<BlockWriteSet>& chunk, Error e);
    //! Drops everything uncommitted: pending, the overlay maps, the staged
    //! witnesses of the range (tombstoned from the log too). Engine thread
    //! only, via take_error() / abandon_uncommitted().
    void abandon();
    //! The witness thread's run: persist what is staged, in block order.
    void witness_run_();

    //! The shard a key lives in. Reads take it through the const form; the
    //! append and the clear take the same shard through shard_w_.
    const Shard& shard_(const void* bytes, size_t n) const noexcept {
        const size_t h = std::hash<std::string_view>{}(std::string_view{static_cast<const char*>(bytes), n});
        return shards_[h % kShards];
    }
    Shard& shard_w_(const void* bytes, size_t n) const noexcept {
        return const_cast<Shard&>(shard_(bytes, n));
    }

    Deps d_;
    Limits lim_{};
    std::atomic<bool> started_{false};
    std::atomic<bool> never_{false};
    std::atomic<bool> stop_{false};
    std::atomic<bool> paused_{false};  //!< test only: the flush thread holds
    std::atomic<bool> halted_{false};  //!< between take_error() and abandon_uncommitted():
                                       //!< the flush thread sleeps, so it cannot commit
                                       //!< the chunks the abandon is dropping

    //! Guards the pending queue, the accounting and the witness queue; the
    //! overlay maps have their shard locks.
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::deque<BlockWriteSet> pending_;
    size_t bytes_{0};
    uint64_t gas_{0};
    std::chrono::steady_clock::time_point window_start_{};
    std::deque<uint64_t> witness_q_;  //!< staged witnesses to persist, block order
    //! The block numbers of the chunk that is landing right now: out of
    //! `pending_` between the drain's pop and its transaction's commit, which
    //! is exactly the stretch the witness thread could otherwise mistake for
    //! landed (they are back in pending_ when the chunk fails).
    std::vector<uint64_t> inflight_;
    //! The last block number a chunk transaction COMMITTED: the witness
    //! thread's stop path persists only numbers up to it (a witness the flush
    //! has landed belongs in the log; an unlanded one goes with the batch).
    uint64_t committed_to_{0};
    //! Set by stop() once the flush thread is joined: the witness thread's
    //! stop pass waits for it, so committed_to_ is final when it reads it.
    std::atomic<bool> flush_stopped_{false};
    //! Set once a flush trigger has been seen, so the flush thread drains
    //! everything that arrives while it works (a trigger per append would
    //! have it spin).
    bool flush_due_{false};
    std::atomic<bool> flushing_{false};  //!< a chunk transaction is in flight
    std::optional<Error> err_;           //!< the flush that failed, until execute() takes it
    std::optional<Error> fail_flush_with_;  //!< test only: the next chunk fails with this

    //! Fast path of the read side: false while the maps are empty, so the
    //! steady state -- a batch drained, nothing pending -- pays one relaxed
    //! load per read and no lock.
    std::atomic<bool> nonempty_{false};

    std::array<Shard, kShards> shards_;
    std::thread flush_;
    std::thread witness_;
    //! The last landed chunk's own figures, for the per-batch line and for the
    //! last_commit hand-over the per-block line reads.
    std::atomic<uint32_t> last_commit_ms_{0};
    //! Blocks the flush that is draining (or just drained) carried.
    std::atomic<uint64_t> landed_{0};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC