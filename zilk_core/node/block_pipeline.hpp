// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The single writer: decode -> execute -> root check -> witness -> commit.
// See docs/host-exec/impl/08-block-pipeline.md.

#pragma once

#include <atomic>
#include <condition_variable>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>
#include <string>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/dev/parallel_folds.hpp>
#include <zilk_core/node/ancestor_cache.hpp>
#include <zilk_core/node/bal_recorder.hpp>
#include <zilk_core/node/cache_persist.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/thread_pool.hpp>
#include <zilk_core/node/txpool.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/prefetch.hpp>
#include <zilk_core/node/reaper.hpp>
#include <zilk_core/node/witness_recorder.hpp>
#include <zilk_core/node/witness_store.hpp>
#include <zilk_core/node/write_coalescing.hpp>

namespace zilkworm::host {

using ::silkworm::Block;
using ::silkworm::ChainConfig;

//! How the speculative pass gives out a block's transactions (Config::spec_schedule; spec_chains.hpp).
enum class SpecSchedule : uint8_t {
    //! Fixed buckets: all of a sender's transactions go to the bucket its address hashes to, in index order, and a bucket
    //! holds whatever else hashed to it.
    kStatic,
    //! Sender chains, heaviest first (the sum of their gas limits), each claimed by whichever worker is free next.
    kChains,
    //! Chains on the blocks whose number has bit 1 set, static buckets on the others: to compare the two in one run, and
    //! composing with --warm-shared alternate, which splits on bit 0 (so all four pairs are seen).
    kAlternate,
};

//! Whether block `number` is speculated with sender chains under `s`.
constexpr bool spec_uses_chains(SpecSchedule s, uint64_t number) noexcept {
    return s == SpecSchedule::kChains || (s == SpecSchedule::kAlternate && (number & 2u) != 0);
}

//! The bits of the block number that the node's A/B flags alternate on, so that every pair of them is seen in one run:
//! --warm-shared and --warm-barrier bit 0, --spec-schedule bit 1, --respec bit 2, --parallel-account-fold bit 3,
//! --witness-overlap bit 4. The first two cannot alternate together: the barrier is a cap on the queue that --warm-shared
//! alternate withholds on half the blocks, so on one bit the treated arm would be a subset of the odd blocks and its
//! control would contain blocks that warmed nothing shared at all. The CLI refuses the pair.
//!
//! The two that decide how much reading the drive is asked to do alternate one block on, one block off; the ones that
//! decide no IO are free to alternate in runs. The drive's slow state is not a per-block property: it lasts some 60 s
//! and returns every 7 min or so (docs/host-exec/speed-loop.md, the queue-depth probe and the tail study), which is tens
//! of consecutive blocks. An arm that is on for 32 blocks at a time is then measured on a different drive from the arm
//! that is off for those same 32, and which of the two gets the slow stretch is decided by where the window happened to
//! start. One block at a time pairs each block with its neighbours, so a slow state that spans 40 of them is charged to
//! both arms. It is how the shared queue itself was settled (F3, --warm-shared alternate).
inline constexpr uint64_t kParallelAccountFoldBit = 8;
inline constexpr uint64_t kWitnessOverlapBit = 16;
inline constexpr uint64_t kWarmBarrierBit = 1;

//! Whether block `number` runs a feature set to `mode` (0 off, 1 on, 2 alternate: on for the blocks whose number has `bit` set).
constexpr bool ab_mode_on(uint8_t mode, uint64_t number, uint64_t bit) noexcept {
    return mode == 1 || (mode == 2 && (number & bit) != 0);
}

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
        //! The write-coalescing meter's latest reading (write_coalescing.hpp). It is of the last block whose commit has
        //! landed -- the previous one, unless the commit is synchronous -- and says which. valid = false when the meter
        //! is off, or nothing has landed since the start.
        CoalesceReport coalesce;
        //! Where the block's wall time went, in milliseconds. `commit_ms` is
        //! the PREVIOUS block's commit, which ran in the background while this
        //! block was waiting for its payload; this block's own commit is still
        //! running when the outcome is returned.
        uint32_t exec_ms{0}, prefetch_ms{0}, root_ms{0}, writeset_ms{0}, witness_ms{0},
                 commit_ms{0}, ancestors_ms{0}, senders_ms{0}, prewarm_ms{0},
                 root_storage_ms{0}, root_account_ms{0}, sync_ms{0}, setup_ms{0}, tail_ms{0},
                 pipeline_ms{0}, wit_codes_ms{0}, wit_blob_ms{0}, wit_nodes_ms{0}, wit_rest_ms{0},
                 undo_ms{0}, body_ms{0};
        //! The same stretches in microseconds, and the code between them. A *_ms
        //! field is cut to whole milliseconds, so the fourteen of them can fall
        //! several milliseconds short of pipeline_ms (the 8-10 ms "other" of the
        //! speed loop), and the destructors and a few calls between them had no
        //! timer at all. Each field here is one stretch of execute() with its own
        //! start and end, so none overlaps another and what no stretch covers is
        //! untimed(); a remainder that does not stay near zero is code that still
        //! needs a timer. On a block that fell back the stretches are the re-run's and
        //! pipeline covers both runs, so untimed() is mostly the first one.
        struct Micros {
            //! The stretches, in order. All but pool_note and teardown have an *_ms
            //! field of the same name (sync includes refresh_head, as sync_ms does).
            //! pool_note is the pool's sender bookkeeping before the speculative pass.
            //! teardown is what runs after the tail, up to the return: the destructors of what
            //! the block held (the reuse table, the node cache, the state, ...), which took ~4 ms
            //! and had no timer of their own. A block answered VALID hands them to the reaper
            //! (reaper.hpp) instead, so what is left here is the hand-over; on a block the reaper
            //! could not take (it was behind, or Config::reap_teardown is off) it is all of them.
            uint32_t sync{0}, setup{0}, ancestors{0}, senders{0}, pool_note{0}, prewarm{0}, exec{0},
                     prefetch{0}, cache_merge{0}, root{0}, writeset{0}, undo{0}, body{0}, witness{0},
                     tail{0}, teardown{0};
            uint32_t pipeline{0};  //!< all of execute(), from sync() to the last destructor
            //! The block access list's row (bal_recorder.hpp): build + SSZ + RLP + keccak. Not a stretch of the
            //! engine thread: it runs on a thread of its own beside the prefetch and the fold, started once the
            //! serial pass is done (where the witness overlap starts) and joined after the root check. Only when
            //! no thread could be made does it run on the engine thread, inside `prefetch`.
            uint32_t bal{0};
            //! Pieces of the stretches above, each inside the one named; none of
            //! them is added to the sum.
            uint32_t commit_wait{0}, refresh_head{0};  //!< sync: joining the last commit; reading the head
            //! The commit of the block before this one, from the inside: the same thread commit_wait
            //! joined, cut where its own work changes hands. Not a stretch of this block and in none
            //! of the sums, like "reap" below -- they are read from the atomics that thread left
            //! (last_commit_phases_), which is how commit_ms is got, and for the same reason: the
            //! commit of the block being answered is still running when its VALID goes back, so what
            //! execute() can report is the one that has finished. The first six are inside the
            //! commit_ms figure; the last two are outside it, which is the point of the whole set:
            //! last_commit_ms_ is stamped as soon as the database holds the block, and the witness
            //! is written to the log after that, so the synchronous ~8 MB write to the witness volume
            //! has never appeared in any figure -- it spends its time in the next block's commit_wait.
            //!   commit_begin_write  db_.begin_write(): waiting for the node's one writer
            //!   commit_block        db_.commit_block(): the write set put into the transaction
            //!   commit_txn          the transaction's commit: mdbx handing its pages over, and with
            //!                       --coalesce-meter the two txn_info loads taken just before it
            //!   commit_shared       shared_nodes_.apply: the trie nodes the block dirtied
            //!   commit_flat         ancestor_cache_.advance and flat_cache_.apply
            //!   commit_after        Config::after_commit
            //!   commit_persist      witness_store_->persist: the block's witness appended to the
            //!                       active segment, whose sync_file_range asks for WAIT_AFTER -- so
            //!                       this is the drive's time, and not a copy's
            //!   commit_flush        witness_store_->flush, the whole resident set dumped at once.
            //!                       Always 0 as the node runs: the incremental log the pipeline
            //!                       builds never reports a dump due, so only a store in dump mode
            //!                       (witness_store.hpp) ever spends time here
            uint32_t commit_begin_write{0}, commit_block{0}, commit_txn{0}, commit_shared{0}, commit_flat{0},
                     commit_after{0}, commit_persist{0}, commit_flush{0};
            //! setup: the read snapshot; the early key prefetch's start; resetting the recorder and
            //! the node sink (which frees the last block's); DbHostBackend and DirectState.
            uint32_t begin_read{0}, key_pf{0}, reset{0}, state{0};
            //! prewarm: limits, buckets, reuse table; creating the launcher thread; waiting for the workers.
            uint32_t spec_setup{0}, launch{0}, spec_wait{0};
            //! The speculative pass's schedule and how it went. In "parts" on the VALID line, in none of the sums; the only two
            //! figures there in milliseconds are the two named so.
            //!   spec_sched     1: the transactions were claimed as sender chains; 0: given out in fixed buckets
            //!                  (Config::spec_schedule); 0 too on a block that was not speculated
            //!   spec_chains    the block's sender chains (one per sender with a transaction offered to the pass),
            //!                  whichever way they were given out
            //!   spec_busy_ms   the time-integral of the number of workers executing, in worker-milliseconds: the sum, over
            //!                  the workers, of the time each spent inside the transactions it was given (an exact sum of
            //!                  intervals, not a sample). Over the workers and spec_last_ms, how full the pass was
            //!   spec_last_ms   from the end of the launcher's creation (where spec_wait begins) to the end of the last
            //!                  transaction any worker ran. With the serial pass released before every worker is done
            //!                  (exec_start_frac below 1, exec_start_cap_ms, pipeline_walk) it can exceed spec_wait; at 1.0
            //!                  it cannot
            //!   spec_left_out  chains left out of the pass, none of whose transactions has a capture: one whose gas limits
            //!                  together exceed what a worker may be given, or that no worker had room left for (buckets:
            //!                  the senders the cap left out, from the transaction that did not fit)
            uint32_t spec_sched{0}, spec_chains{0}, spec_busy_ms{0}, spec_last_ms{0}, spec_left_out{0};
            //! When half (spec_t50_us) and nine tenths (spec_t90_us) of the speculated transactions had published their
            //! capture, from where spec_last_ms is counted; 0 when none were speculated. The shape of the pass's tail: how
            //! much an early start of the serial pass could take off it (docs/host-exec/sub20-newpayload.md).
            uint32_t spec_t50_us{0}, spec_t90_us{0};
            //! What the pass had to work through, and where its tail comes from. spec_max_chain_txs and spec_max_chain_gas:
            //! the heaviest chain a worker could take (the most transactions in one, and the sum of its gas limits); a chain
            //! of many small transactions is claimed late and run back to back, and its gas says what its time is bounded
            //! by. spec_max_tx_gas: the heaviest single transaction any worker ran. spec_straggler_ms: the busiest
            //! worker's own time inside its transactions -- the wall time the barrier waits for when one of them is slow.
            //! spec_last_index: the index of the last transaction any worker published (the tail is often the block's last
            //! transactions when it is not). spec_exec_missing: transactions the serial pass executed because no capture
            //! was in the table when it got there. spec_await1_us: of the serial pass's time, what it spent waiting for a
            //! capture that was still being made (--spec-race) within the block's race budget; the race's other
            //! waits (--spec-race-reexec-max-gas) are counted beside it: spec_race_run_n of them on a capture a
            //! worker was making, for spec_race_run_us (never in the budget -- the time is the worker's execution,
            //! which the pass would otherwise repeat), spec_race_queued_n on a queued one too heavy to execute at
            //! once, spec_race_fallback_n of all of them that ended with no capture (the pass executed the
            //! transaction), and spec_race_run_caps ended by the safety cap (a mark that outlived its worker: a
            //! bug). All 0 until a mode has the pass wait.
            uint32_t spec_max_chain_txs{0}, spec_max_chain_gas{0}, spec_max_tx_gas{0}, spec_straggler_ms{0};
            uint32_t spec_last_index{0}, spec_exec_missing{0}, spec_await1_us{0};
            uint32_t spec_race_run_n{0}, spec_race_queued_n{0}, spec_race_fallback_n{0}, spec_race_run_caps{0};
            uint32_t spec_race_run_us{0};
            //! exec: waiting on database reads (DirectState dedups, so only the keys the serial pass fetched).
            uint32_t db_account{0}, db_slot{0}, db_code{0};
            //! prefetch: joining the launcher; building the job list (a keccak per account and slot); warming it.
            uint32_t pf_join{0}, pf_jobs{0}, pf_warm{0};
            //! Config::prefetch_skip_warmed: the paths the prefetch left out because the speculative warming had walked them
            //! into the node cache already (0 when off, or when the warming did not drain every path it was given).
            uint32_t pf_skip{0};
            //! The speculative workers' trie-path warming over the whole pass (warm_queue.hpp), in "parts" on the
            //! VALID line and in none of the sums. warm_jobs: paths the workers published, repeats included
            //! (prewarm_keys); warm_distinct: how many of them differ; warm_done: warm calls made (the distinct
            //! ones with warm_shared, every one without); warm_threads: threads that made one; warm_max and
            //! warm_mean: the busiest thread's time inside warm calls and the mean over the threads that warmed;
            //! warm_span: from the pass's start to the end of the last warm anywhere (the critical path of the
            //! warming); warm_tail: from the last worker's last transaction to the end of the last warm, 0 if that
            //! came first (what the join before the fold can have to wait for); warm_mode: 1 for the shared queue,
            //! 0 for a list per worker; warm_width: Config::warm_width when shared (0: none, or not shared); warm_peak:
            //! the most paths being warmed at the same moment (each one has a read on the drive at most: the queue
            //! depth the warming added).
            uint32_t warm_jobs{0}, warm_distinct{0}, warm_done{0}, warm_threads{0};
            uint32_t warm_max{0}, warm_mean{0}, warm_span{0}, warm_tail{0}, warm_mode{0}, warm_width{0}, warm_peak{0};
            //! What the shared queue held the drain to while the speculative barrier waited (Config::warm_barrier,
            //! --warm-barrier): the limit the queue was actually running at, its own min of the cap and the width, and so
            //! the number that says which arm this block was. Not the flag, for two reasons the A/B cannot do without. It
            //! is the only thing on the line that distinguishes the arms once the run is over -- the block number's bit
            //! only says what was asked for, and a block that had no shared queue at all asked for nothing. And it says
            //! whether the cap bound: a cap at or above --warm-width narrows nothing, and the arm that was supposed to be
            //! treated then reads the same as its own control, which looks like a null result and is not one. It is also
            //! the divisor a take()'s chunk is cut by (remaining / (2 * limit)), so the size of the reads the two arms
            //! issued can be worked out rather than argued about. 0 says nothing was limited, which has two causes the
            //! line tells apart by "warm_mode": no shared queue this block (0), or a queue with no width to narrow -- a
            //! --warm-width at or above the threads that drain is no width at all (WarmQueue's constructor), and a cap of
            //! none on top of that is no limit either.
            uint32_t warm_barrier{0};
            //! The re-speculation of the transactions the serial pass would find stale (Config::respec_mode, respec.hpp): "respec_*"
            //! in "parts" on the VALID line, after the warming's figures and before the serial pass's meter, in none of the
            //! sums. mode: 0 off for this block, 1 on, 2 on but not started (a first capture not published when the serial
            //! pass was to start, the pipelined walk, general deltas off); chain: 1 if a transaction that reads what a predicted
            //! conflict wrote waits for that writer's second capture (Config::respec_chain), 0 if it is left to the serial
            //! pass; predicted: transactions whose first capture the version map said would fail its check; queued: of them,
            //! those that were to be run again; run: second captures made; held: second captures the serial pass applied (in
            //! shadow mode: that held, and were compared with a real execution); failed: second captures it checked that
            //! failed; missed: first captures that failed their check though the prediction had not marked them; false_pred:
            //! first captures that held though it had, with no second capture that did; stolen: queued transactions that no thread
            //! had started when the serial pass reached them (it executed them); late: second captures that a thread was still
            //! making after the serial pass had waited for them (it executed those too); fed: executions of the serial pass
            //! that it reported to the transactions waiting for them (chain); dead: queued transactions that were not run
            //! because a writer they read from made no second capture, or the serial pass was past them; map_us: the
            //! sweep (map and prediction) before the serial pass starts; wait_us: the serial pass waiting for second
            //! captures that threads were making (kept with the serial meter off, too); check_us: its checks of the second
            //! captures it was given (the serial meter's: 0 with the meter off).
            struct Respec {
                uint32_t mode{0}, chain{0}, predicted{0}, queued{0}, run{0}, held{0}, failed{0}, missed{0}, false_pred{0}, stolen{0},
                         late{0}, fed{0}, dead{0}, map_us{0}, wait_us{0}, check_us{0};
                //! The third round (--respec-rounds 3, respec.hpp), beside the second's figures: the serial pass checks a
                //! third capture only where the second one failed its check. r3: 1 when the block ran one. r3_predicted:
                //! second captures the twice-updated map says will fail their check (the candidates it was asked about);
                //! r3_clean: ones it says will hold, which no third capture was made for -- a later supersede can wake
                //! such a candidate and have it asked again, so a transaction can be counted here and in r3_queued;
                //! r3_queued: of the predicted, those run again; r3_run: third captures made; r3_held: third captures
                //! the serial pass checked and that held (in shadow mode: that held, and were compared with a real
                //! execution); r3_applied: third captures applied (0 in shadow mode, where nothing is); r3_failed: third
                //! captures it checked that failed; r3_stolen: candidates nobody had begun when the serial pass got
                //! there (it executed those transactions); r3_late: third captures still being made after the serial
                //! pass had waited for them; r3_missed: second captures that failed although the map had said they would
                //! hold; r3_skipped: candidates not run for another reason -- the prediction would not admit them
                //! (unmodelled, too much gas), the state refused the run, the serial pass was past them, or nobody ran
                //! them before the block ended; r3_wait_us: the serial pass waiting for third captures (inside wait_us
                //! as well: the two rounds' waits spend one budget); r3_check_us: its checks of the third captures it
                //! was given (the serial meter's: 0 without it).
                uint32_t r3{0}, r3_predicted{0}, r3_clean{0}, r3_queued{0}, r3_run{0}, r3_held{0}, r3_applied{0},
                         r3_failed{0}, r3_stolen{0}, r3_late{0}, r3_missed{0}, r3_skipped{0}, r3_wait_us{0},
                         r3_check_us{0};
            } respec;
            uint32_t wit_encode{0}, wit_assemble{0};  //!< witness: the genesis and block RLP; the assembler
            //! The assembler's own phases, copied from the AssemblyTiming microsecond fields
            //! (bundle_assembler.hpp) once the block's assembly is done: in "parts" on the VALID
            //! line right after "wit_assemble" and in none of the sums. wit_nodes_us: the node
            //! store (the trie nodes listed, ordered and hashed into their MPHF store), which the
            //! engine thread builds; wit_chain_us: the helper's whole run (the code store's MPHF,
            //! the pre-state blob, the ancestors RLP); wit_wait_us: the engine thread blocked on
            //! that helper; wit_tail_us: the envelope, written once. The node store and the
            //! helper's work run side by side, so wit_nodes_us and wit_chain_us overlap and their
            //! sum says nothing; wit_assemble is the wall time over all of it.
            uint32_t wit_nodes_us{0}, wit_chain_us{0}, wit_wait_us{0}, wit_tail_us{0};
            //! The account trie's fold on the helper pool (Config::parallel_account_fold; dev/parallel_folds.hpp), in "parts"
            //! on the VALID line after "wit_assemble" and in none of the sums. acct_fold_mode: 0 off for this block, 1 on and
            //! the fold ran on the workers, 2 on and it ran on the engine thread (a block with too few account updates, an
            //! account deleted, a root that is not a branch, no --parallel-folds, or a part that failed and was folded again),
            //! 3 on and the workers' root was not the block's own, so the serial fold ran (never to be seen on a valid block:
            //! the split was wrong; the block is answered by the serial fold all the same);
            //! acct_fold_parts: the subtries of the root folded by workers (up to 16), 0 when the fold ran on the engine thread.
            uint32_t acct_fold_mode{0}, acct_fold_parts{0};
            //! The first half of the witness beside the fold (Config::witness_overlap; bundle_assembler.hpp PendingWitness).
            //! wit_overlap_mode: 0 off for this block, 1 on and a helper thread built it, 2 on and it was built in the
            //! witness stage (no thread could be made, or the recorder's read set had grown since the helper began);
            //! wit_overlap_us: how long it took on the helper (the genesis and block RLP, the code store, the pre-state and the
            //! ancestors), 0 when no helper ran. It is inside the root stretch, not added to any sum: what is left in
            //! "witness" is the node store and the envelope.
            uint32_t wit_overlap_mode{0}, wit_overlap_us{0};
            //! The witness built after VALID, on the commit thread (Config::witness_defer). wit_defer: 1 when this block's
            //! witness was deferred, 0 when it was built before the reply. wit_defer_mode, wit_defer_us and wit_defer_bytes
            //! are the previous block's, read once sync() joined its commit thread, as commit_* are: 0 not deferred, 1 built
            //! and stored, 3 assembly failed (the block stays VALID -- its root was checked -- and has no witness); what the
            //! assembly took on that thread; and the witness's size.
            uint32_t wit_defer{0}, wit_defer_mode{0}, wit_defer_us{0}, wit_defer_bytes{0};
            //! tail: releasing the snapshot; the head and the staged witness; starting the commit thread.
            uint32_t release{0}, stage{0}, commit{0};
            uint32_t probe{0};  //!< the major-fault samples themselves, inside the stretches around them
            //! The reaper's side, neither stretches of this block nor part of the sum: the time its
            //! thread took over the last block it had finished when this one began (the previous block's,
            //! unless it is still at that one; 0: none yet, or no reaper), and 1 if this block's own
            //! objects were freed on the spot although there is a reaper, because it was still busy with
            //! two blocks' worth (that block's teardown is then the old cost).
            uint32_t reap{0}, reap_inline{0};
            //! The serial pass's meter (ReuseTable::ser, see SerialStats), which says where the time of "exec" went: the
            //! transaction loop, cut into laps, and what each lap asked of the host backend. Microseconds, and counts
            //! where the name says (*_keys, *_first, *_mdbx, *_n). Not part of the sum of stretches. All 0 for a block
            //! with no reuse table (fewer than 4 transactions, no speculation, reuse off) or with the meter off; on a
            //! block that fell back, the first run's, the one that had the table, as the "reuse" figures are.
            //!   block, loop   execute_block, and its transaction loop; the laps tile the loop
            //!   validate      protocol::validate_transaction, which reads the sender
            //!   wait          finding the capture (in a pipelined pass, waiting for it)
            //!   acc/slot/code the capture's read-set check: account loop, slot loop, replay of the code reads
            //!   rebase        rebased_diff: the diff copied and moved onto the current balances
            //!   receipt       the capture's receipt moved into the block's; apply  apply_state_diff of the diff
            //!   drop          the rebased diff's destruction
            //!   reexec        a transaction whose capture failed its check, executed (with the conflict's bookkeeping)
            //!   nocap         a transaction with no capture, executed;  shadow  shadow mode: executed and compared
            //! `*_db` is the part of a lap spent inside the host backend's reads, `*_first` the reads that reached the
            //! backend (the first touch of an account, slot or code by the serial state, which holds every key it has
            //! seen), `*_mdbx` those of them the database answered (the flat cache missed or is off), `*_keys` the keys
            //! the checks asked the state for (a failing check's up to the observation that failed).
            struct Serial {
                uint32_t block{0}, loop{0};
                uint32_t validate{0}, wait{0}, acc{0}, slot{0}, code{0}, rebase{0}, receipt{0}, apply{0}, drop{0},
                         reexec{0}, shadow{0}, nocap{0};
                uint32_t validate_db{0}, acc_db{0}, slot_db{0}, code_db{0}, reexec_db{0}, nocap_db{0};
                uint32_t acc_keys{0}, acc_first{0}, acc_mdbx{0};
                uint32_t slot_keys{0}, slot_first{0}, slot_mdbx{0};
                uint32_t code_keys{0}, code_first{0}, code_mdbx{0};
                uint32_t validate_first{0}, validate_mdbx{0};
                uint32_t reexec_n{0}, reexec_first{0}, reexec_mdbx{0};
                uint32_t nocap_n{0}, nocap_first{0}, nocap_mdbx{0};
                //! The meter's own cost: laps marked, and what one mark costs on this machine in nanoseconds (measured once,
                //! when the pipeline is made: a clock read, the probe and the charge). Each lap holds about one mark's
                //! worth of it, which is all a lap as short as `wait` or `receipt` is.
                uint32_t marks{0}, mark_ns{0};
            } ser;

            uint64_t phases() const noexcept {
                return uint64_t{sync} + setup + ancestors + senders + pool_note + prewarm + exec + prefetch +
                       cache_merge + root + writeset + undo + body + witness + tail + teardown;
            }
            //! What no stretch covers. Signed on purpose: a negative one means two overlap.
            int64_t untimed() const noexcept { return int64_t{pipeline} - static_cast<int64_t>(phases()); }
        } us;
        //! Major page faults (ru_majflt) of the whole process during each stretch of
        //! execute(). The database is read through mmap, so a read that misses the page
        //! cache is one, and so is a page the kernel evicted and mdbx touches again:
        //! they are the cold reads that stall a block. (A swapped-out page or one of the
        //! binary waits for the disk the same way and is counted too.) Process-wide, so a
        //! stretch also holds what other threads fault meanwhile: the speculative
        //! workers' path warming runs beside the serial pass and is joined in `prefetch`,
        //! and the last commit (joined inside sync()) lands in `rest`. One fault is one
        //! synchronous read, however many pages the kernel brought in with it.
        struct MajFlt {
            //! All of execute(), closed when the commit thread is about to start: its page
            //! reads are not this block's (a block that falls back is closed at its end).
            uint32_t total{0};
            uint32_t spec{0};   //!< from the speculative pass's start until the serial pass starts
            uint32_t serial{0}, prefetch{0}, fold{0}, witness{0};
            //! The engine thread's own, over all of execute(): the part of `total` that
            //! stalls the serial pass and the fold directly, not a worker.
            uint32_t engine{0};
            //! Outside the five stretches: setup, ancestors, senders, the write set and the tail.
            int64_t rest() const noexcept {
                return int64_t{total} - (int64_t{spec} + serial + prefetch + fold + witness);
            }
        } majflt;
        size_t prewarm_keys{0};  //!< trie paths the speculative pass produced
        //! Speculated transactions not yet run when the serial execution was
        //! released (0 = it waited for all of them).
        size_t spec_left{0};
        //! Reuse of the speculative pass (ReuseTable::Stats); used = a table existed
        //! -- or, after a fallback, did: the re-run has none of its own, so it
        //! carries the first run's figures and both flags.
        bool reuse_used{false};
        bool reuse_fallback{false};  //!< reuse failed a check; the block was re-run without it
        //! The witness the run assembled had a code entry whose bytes did not hash to its
        //! key, and the block was re-run without reuse for it (block_pipeline.cpp). One
        //! per block; the field sits next to reuse_fallback, which the same fallback sets.
        uint32_t witness_code_fallbacks{0};
        uint32_t reuse_ready{0}, reuse_valid{0}, reuse_conflict{0}, reuse_mismatch{0}, reuse_applied{0};
        uint32_t reuse_wait_ms{0};  //!< pipelined: time the serial pass waited for captures
        //! Shared code-analysis cache, during this block (all threads).
        uint64_t code_hits{0}, code_misses{0};
        std::string reuse_first_mismatch;
        std::string reuse_top_conflicts;  //!< the most frequent failed observations
        size_t prefetched{0};  //!< trie positions the prefetch touched
        //! Early key prefetch (block_pipeline.cpp, KeyPrefetch): flat-state reads
        //! it issued, trie positions it warmed, and the milliseconds the join
        //! waited for its readers at the end of the block.
        size_t key_prefetched{0}, key_prefetch_positions{0};
        uint32_t key_prefetch_join_ms{0};
        size_t node_cache_size{0}, node_cache_hits{0}, node_cache_misses{0};
        //! The cross-block node cache (SharedNodeCache) during this block: the
        //! warming threads' hits and misses, then what it holds after the block;
        //! and the entries it evicted for room while the block ran (the clock's
        //! second pass over an entry; the flat cache's own count is flat_evictions).
        size_t shared_node_hits{0}, shared_node_misses{0};
        size_t shared_node_entries{0}, shared_node_bytes{0};
        size_t shared_node_evict{0};
        //! The flat-state cache (FlatCache) during this block, all threads: rows it
        //! answered (hits) and rows that went to mdbx and were offered back (misses),
        //! per kind; the hits of the serial pass alone; and what it holds.
        size_t flat_acc_hits{0}, flat_acc_misses{0}, flat_slot_hits{0}, flat_slot_misses{0};
        size_t flat_code_hits{0}, flat_code_misses{0};
        size_t flat_main_acc_hits{0}, flat_main_slot_hits{0}, flat_main_code_hits{0};
        size_t flat_entries{0}, flat_bytes{0};
        //! Rows evicted for room during the block; and, over the process's life, the scans
        //! of the slot table that a deleted account made necessary, and the times the whole
        //! cache was dropped (a reorg, a diff, a failed block).
        size_t flat_evictions{0};
        uint64_t flat_wipes{0}, flat_clears{0};
        uint32_t cache_merge_ms{0};
        //! Database reads execution issued (unique keys, DirectState dedups)
        //! and the milliseconds spent waiting for them. With the flat cache on,
        //! the reads it answered are not database reads: only the misses count.
        size_t db_accounts{0}, db_slots{0}, db_codes{0};
        uint32_t db_account_ms{0}, db_slot_ms{0}, db_code_ms{0};
    };

    struct Config {
        const ChainConfig* chain{nullptr};
        Block genesis{};
        std::string network{"Mainnet"};  // name in test::kNetworkConfig, for the bundle
        bool verify_witness{false};      // replay every assembled witness (§8.4)
        bool emit_witness{true};
        //! Record each block's EIP-7928 access list as it runs (bal_recorder.hpp) and store it with the
        //! block (HostDb `bal`, the undo journal's retention). Cheap: appends on the serial pass, one sort at
        //! the end.
        bool record_bal{true};
        uint32_t ancestors{256};         // headers to preload for BLOCKHASH
        //! Keep the decoded ancestors and their hashes from one block to the next (ancestor_cache.hpp):
        //! a block whose parent is the head the cache holds does not read, decode and hash 256 headers
        //! (~0.8 ms on the engine thread). A block that would be answered INVALID (or fail) on the
        //! strength of a kept set is first run again with the ancestors read from the database, and that
        //! run's answer stands. On by default; false (an A/B run, a test) reads the ancestors from the
        //! database for every block and keeps nothing. Either way each header is hashed once, not twice,
        //! and the speculative workers take the hashes as they are (insert_block_hashes) instead of
        //! hashing all 256 each.
        bool ancestor_cache{true};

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
        //! Where a block that fails its root check leaves its write set (root_mismatch.hpp). Empty: nowhere.
        std::filesystem::path mismatch_dir;

        //! Readers that pull the trie paths of the block's touched keys into
        //! the page cache, in parallel, between execution and the root fold.
        //! 0 or 1 = no prefetch.
        //!
        //! With prewarm_threads, key_prefetch_threads and pool_prewarm_threads
        //! this is cut at construction if the pool threads and these readers
        //! could not hold a slot each in the database's reader table (the
        //! pool's threads keep one for life): see fit_reader_budget.
        unsigned prefetch_threads{16};
        //! Speculatively execute the block's transactions on this many threads
        //! against the parent state before the real, serial execution, purely
        //! to pull their read set (flat rows and code) into the page cache and
        //! to learn the trie paths to prefetch while the real execution runs.
        //! Results are discarded. 0 or 1 = off. Only a block that can still be
        //! valid is speculated, and no thread is given more transactions than
        //! the block's gas limit could hold (SpecLimits, block_pipeline.cpp).
        unsigned prewarm_threads{16};
        //! How the speculative workers warm the trie paths of what they touched (warm_queue.hpp). On: a worker
        //! publishes the paths each transaction touched as soon as it has run it, a path that two workers touched is
        //! warmed once, and every thread that has run its transactions (or was given none) warms from the one queue
        //! until it is empty and every worker has finished publishing, so a worker with many cold keys is no longer
        //! left to warm them alone. Off: each worker warms its own list, one path after another, after its last
        //! transaction, as it always did.
        bool warm_shared{true};
        //! The trie-path prefetch after the speculative pass walks only the paths the shared warming did not walk
        //! (--prefetch-skip-warmed): it re-walked ~3,000 of ~3,600 per block, every one a node-cache hit. Only when the
        //! warming drained every path it was given; otherwise the whole list, as before. Warming only: no answer changes.
        bool prefetch_skip_warmed{false};
        //! With warm_shared: share the warming on odd-numbered blocks only, and warm per worker on even ones, so that
        //! one run measures both ways under the same drive (its slow states last ~5 blocks); warm_mode on the VALID
        //! line says which a block got.
        bool warm_alternate{false};
        //! With warm_shared: the most threads that warm trie paths at the same moment; the others that are done wait
        //! for a place (no CPU, no read), and a thread that has a place keeps it from one chunk of paths to the next.
        //! A thread in a cold path has a read on the drive, so this is the queue depth the warming adds, beside the
        //! speculative pass's own (some 12 at the start): the drive answers at its usual latency up to 16-32 reads in
        //! flight and slower past that, and two of the three slow states the probe saw began inside its 64-deep bursts
        //! (docs/host-exec/speed-loop.md, "Drive queue-depth probe"). 0: no limit, every thread that is done warms.
        unsigned warm_width{24};
        //! With warm_shared: this many more threads in the helper pool that run no transaction and only warm from the
        //! queue, from the first path published. They wait in page faults rather than compute, but each holds a
        //! database reader slot for life (fit_reader_budget) and puts more reads on the drive at once, which the early
        //! key prefetch showed the QLC drive does not always repay: 0 until measured. They count in warm_width, which
        //! they only help to reach sooner: with fewer workers done than the width, they are the threads that warm.
        unsigned warm_io_threads{0};
        //! Narrow the shared warm queue's drain while the speculative barrier still waits, and hand the width back when it
        //! opens (warm_queue.hpp's set_cap; --warm-barrier): 0 off, 1 on, 2 alternate: on for the blocks whose number has
        //! bit 0 set (see kWarmBarrierBit: one block on, one off, because the drive's slow states span tens of blocks and a
        //! run of them would land inside one arm), so that one run measures both under the same drive. The barrier is the
        //! engine thread waiting for the last speculated transaction of the block to publish what it read (ms.prewarm, the
        //! wait the IO-stalled blocks -- 25-34 percent of them -- are made of), and the warmers are still 32 deep through
        //! it: a thread that has taken a chunk spends a median 15 ms, p90 90 ms, of that wait on the drive, competing with
        //! the few workers that are still executing. On, only warm_barrier_width threads warm until the barrier opens.
        //! This narrows the drain, which is the direction the loop has been hurt by before (docs/host-exec/speed-loop.md
        //! rows 46-48: a width of 24 cost pf_join p90 45 ms and 48 percent stalled blocks where 32 gave 4 ms and 37), so it
        //! is measured and not believed. What it is judged on is the block's own time, gas matched: exec_ms and us.pipeline
        //! p50/p90, with spec_last_ms p50/p90 as the mechanism it claims to move. What it is not judged on is pf_join,
        //! warm_tail and io_stall, which the change moves by definition -- deferring three quarters of the barrier's
        //! warming into the window after it is exactly what pf_join (the join that wait is) and warm_tail (the warming that
        //! ended after the last transaction) measure, and prewarm_ms > 150 is one of io_stall's two terms: read as revert
        //! lines they undo the change on the arm where it works. They are budgets to state, not tripwires. What can move
        //! only if something else changed too is the serial pass losing the drive to the deferred drain: majflt.serial,
        //! us.exec, us.db_slot, ser_reexec and io_stall_commit.
        uint8_t warm_barrier{0};
        //! With it: the threads that may hold a chunk of paths while the barrier waits; 0: off. The lift back at the end
        //! of the barrier is a cap of none rather than this number, so the whole --warm-width is available the moment the
        //! barrier opens. It has to be few enough that the drive is free for the transactions still running and many
        //! enough that the paths left to warm are not handed to a single thread.
        unsigned warm_barrier_width{0};
        //! Re-speculation (respec.hpp). 0 = off, 1 = on, 2 = alternate: on for the blocks whose number has bit 2 set, so
        //! that one run measures both under the same drive (it composes with warm_alternate's bit 0). Needs a speculative
        //! pass with reuse (reuse_mode), general deltas, and the serial pass started only once every worker has run
        //! (exec_start_frac 1.0, no pipelined walk): else the block gets respec_mode 2 on the VALID line and runs as if off.
        //! The transactions whose first capture the version map says will fail its check are run again on `respec_threads`
        //! threads of their own, against the state the earlier ones are predicted to leave, and the serial pass tries that
        //! second capture first. Every observation of it is validated like a first one's: what is applied does not depend on
        //! the prediction, which can only be wrong in the way of costing a run.
        uint8_t respec_mode{0};
        //! Threads for it, kept for life and each holding a database reader slot (fit_reader_budget). They run only while
        //! the serial pass does, beside the speculative workers' trie-path warming, which takes no CPU while it waits for the
        //! drive. 0 = off.
        unsigned respec_threads{8};
        //! The stronger mode (respec.hpp): a transaction that reads what another predicted conflict wrote waits for that
        //! one's second capture and runs on it, link by link along a chain of conflicts (a swap through the pool the last one
        //! went through, a transfer to the balance the last one paid into), and the serial pass tells the others what it does
        //! when it executes one of the chain itself. Off, such a transaction is left to the serial pass: the first link of a
        //! chain is resolved and no other.
        bool respec_chain{true};
        //! The serial pass waits for a second capture that a thread is making at most this long (microseconds), and at most
        //! `respec_wait_budget_us` in all in a block, and then executes the transaction itself (a transaction no thread has
        //! started is not waited for: the pass takes it off the queue and executes it), so that a run that is behind can never
        //! stall the block. A wait is worth it because what is left of a run that has begun is never more than the execution
        //! it saves; the budget is for a thread that is not getting the CPU.
        uint32_t respec_wait_limit_us{1000};
        uint32_t respec_wait_budget_us{6000};
        //! How many rounds the re-speculation runs (respec.hpp). 2 (the default): the predicted conflicts are run once
        //! more, against the state the first captures are predicted to leave, and the serial pass tries those second
        //! captures first -- what it has always done. 3: the second captures that the serial pass will find stale are
        //! run again too, against the state the second captures leave -- the twice-updated overlay -- and the serial
        //! pass tries that third capture where the second one failed, before it falls back to executing the
        //! transaction. The third round runs on the same threads as the second, once they have drained it, and its
        //! waits share the second's budget (`respec_wait_budget_us`), so that all of the re-speculation's waits for a
        //! block stay inside it and nothing here can stretch the payload beyond that. A third capture is checked like
        //! any other: whatever it says, the serial pass falls back the way it does without the third round.
        uint8_t respec_rounds{2};
        //! Test only: called on a respec thread before each transaction it runs again, with its index.
        std::function<void(uint32_t)> respec_probe_for_test;
        //! Test only: called with each path the speculative warming is about to warm, on the thread that warms it (the
        //! second pass, over the serial pass's keys, is not hooked). A test makes it slow to stand in for a cold read.
        std::function<void(const prefetch::PathJob&)> warm_probe_for_test;
        //! How the speculative workers are given the block's transactions (SpecSchedule; spec_chains.hpp). Static: before they
        //! start, all of a sender's go to the bucket its address hashes to, so one worker holds the heaviest sender and
        //! whatever else hashed to it, and the engine thread waits for it. Chains: a sender's transactions are one chain, the
        //! chains are sorted heaviest first (the sum of their gas limits, ties by the first index), and every worker takes the
        //! next one that fits what is left of its cap as soon as it has run the last, until none is left: the slowest worker
        //! ends about when the heaviest chain does. Either way a sender's transactions run on one worker, in order, and a
        //! worker is given at most the block's gas limit of gas limits in all. A worker runs the chains it takes one after
        //! another on its one state, in the order it took them, so a capture may have seen the writes of a transaction that
        //! comes later in the block (a capture that does not hold is run again by the serial pass). The serial pass wants the
        //! captures in index order, so with it released before every worker is done (exec_start_frac, exec_start_cap_ms,
        //! pipeline_walk) static fits better: chains are claimed by weight, whatever their index.
        //! The default is alternate (chains on the blocks whose number has bit 1 set, buckets on the others; "spec_sched" on
        //! the VALID line tells which). Chains were measured on models of the drive only, and what they gain depends on how
        //! many reads it serves at once (docs/host-exec/speed-loop.md, "Drive queue-depth probe"): where it keeps up with
        //! every worker they shorten the pass by a fifth at the median and a third at p90; in its slow state (some 23 at a
        //! time) by 4 % and a fifth at p90; in its degraded one (some 5) by nothing at the median and 6 % at p90. They add a
        //! few percent to the captures the serial pass must run again, and a block whose trie-path warming outlasts the pass,
        //! as the slow ones do, ends when the warming does, however short the pass was. Until one node has run both on the
        //! same blocks (the drive's state drifts, so a before and after proves nothing) neither is taken for granted.
        SpecSchedule spec_schedule{SpecSchedule::kAlternate};
        //! --spec-chain-order weighted: the chains are claimed by the heavier of the sum of their gas limits and
        //! 300,000 a transaction (spec_chains.hpp), not by the gas limits alone, so that a chain of many small
        //! transactions -- whose gas says little of what running it costs -- is claimed in the first wave instead of
        //! last. It only matters while the chains are claimed (spec_schedule chains or alternate); the buckets are
        //! given out before the pass starts.
        bool spec_chain_weighted{false};
        //! Test only: called with the index of each transaction a speculative worker is about to run, on the thread that
        //! runs it. A test makes it slow to stand in for what the transaction costs, and counts what ran.
        std::function<void(size_t)> spec_run_probe_for_test;
        //! Test only: called by a speculative worker before every read its state sends to the database -- (0: an account,
        //! 1: a slot, 2: code; the address, and the slot or the code hash) -- and by nothing else (not the serial pass, not
        //! the pool's rounds). A test or a harness makes it slow to stand in for a cold read (a drive in a slow state). It
        //! must not throw: it is called from the backend's noexcept reads.
        std::function<void(unsigned, const evmc::address&, const evmc::bytes32&)> spec_read_probe_for_test;
        //! Trie nodes kept across blocks, in accounted bytes (SharedNodeCache).
        //! The warming threads read them before mdbx and fill them from mdbx.
        //! 0 (the default) turns the cache off and leaves every read as it was.
        size_t shared_node_cache_bytes{0};
        //! Flat state (accounts, storage slots, code) kept across blocks, in accounted
        //! bytes (FlatCache). Every read of a row that would go to mdbx -- the
        //! speculative workers', the serial pass's, the pool rounds' and the key
        //! prefetch's -- asks it first and offers it what mdbx answers, and each
        //! commit updates it from the block's write set. 0 (the default) turns it off
        //! and leaves every read as it was.
        size_t flat_cache_bytes{0};
        //! Readers that pull the flat state a block is certain to touch into the
        //! page cache from the moment it is decoded: each transaction's recipient
        //! and its code, the coinbase, withdrawal recipients, access-list entries,
        //! the block-start system contracts' slots, and then every sender once
        //! recovered. Pure page-cache warming -- no DirectState, no witness
        //! recorder, no write. 0 = off.
        unsigned key_prefetch_threads{0};
        //! With key_prefetch_threads: also walk each key's trie path after its
        //! flat reads. Off by default: every speculative worker already walks the
        //! paths of the keys it reads, and the fold prefetch walks them again, so
        //! this only adds IO while the workers are waiting on the drive.
        bool key_prefetch_trie{false};
        //! Release the serial execution once this fraction of the speculated
        //! transactions has run, instead of waiting for the slowest worker;
        //! the rest keep running alongside it. 1.0 = wait for all.
        double exec_start_frac{1.0};
        //! ...or once the speculative pass has run this long (0 = no cap).
        uint32_t exec_start_cap_ms{0};
        //! Keep what the speculative pass produced per transaction and let the
        //! serial pass check it: 0 = off, 1 = shadow (validate, execute anyway
        //! and compare; changes nothing), 2 = apply (a capture whose every
        //! observation still holds is applied instead of executed).
        uint8_t reuse_mode{0};
        //! With reuse on: start the serial pass at once and let it wait for
        //! each capture as the workers publish it, instead of waiting for
        //! every worker first.
        bool pipeline_walk{false};
        //! With reuse on (--reuse-speculation on): release the serial pass at the barrier's cap (exec_start_cap_ms,
        //! 4 ms when it is unset) instead of waiting for every worker, and let it run beside the workers still
        //! going: it takes each capture as it is published, waits -- at most spec_race_wait_us, and
        //! spec_race_budget_us in all for a block -- for one that is still being made (ReuseTable::capture_for_serial),
        //! and executes what no worker has begun. What the workers go on to publish behind it is never read. The
        //! re-speculation plans on the captures that have published; the runs it starts for the rest are wasted,
        //! never wrong. Off with pipeline_walk, which already starts the pass at once and waits for every capture.
        bool spec_race{false};
        //! The longest the serial pass waits for one capture that a worker is making (microseconds), and at most
        //! spec_race_budget_us in all for a block, then it executes the transaction itself.
        uint32_t spec_race_wait_us{2000};
        uint32_t spec_race_budget_us{6000};
        //! With the race on: from this gas limit up, a transaction nobody has begun is waited for too, and a
        //! capture a worker is making is waited for with no limit but the safety cap, none of it charged to the
        //! block's budget (--spec-race-reexec-max-gas). 0 = today's bounds: the measured cost of the race was
        //! the pass's re-execution of transactions the workers were running or about to run -- monsters among
        //! them, which it redid in full while reading cold what the worker was reading. Below the limit a
        //! transaction nobody has begun is still executed at once (mean reexec 284 us: cheaper than the wait).
        uint64_t spec_race_reexec_max_gas{0};
        //! The safety cap (microseconds) on a wait for a capture being made: a worker's every exit clears the
        //! mark it left, so the wait is finite without it -- the cap is for a bug, and how often it fires is
        //! counted on the VALID line (spec_race_run_caps).
        uint32_t spec_race_run_cap_us{200'000};
        //! With reuse on: every account's balance and nonce are rebased as
        //! deltas unless the transaction observed them (evmone reports which
        //! balances it read); off: only the block beneficiary's.
        bool reuse_general_deltas{false};
        //! Test only: treat every Nth block whose execution applied captures
        //! (or used the node cache) as failed after the fold, so the re-run
        //! path is exercised on real blocks. 0 = never.
        uint32_t reuse_fallback_every{0};
        //! Nice value for the shared pool threads (speculation, prefetch,
        //! senders), so that the serial pass on the engine thread is never
        //! the one starved when the two overlap. 0 = unchanged.
        int pool_nice{0};
        //! Pin the thread that executes blocks to this CPU (-1 = no pinning)
        //! while it executes one, and keep the shared pool threads on
        //! `pool_cpus` (a list such as "2-15"; empty = anywhere): the serial
        //! pass gets a core of its own while the speculative workers run beside
        //! it. The threads it starts leave the pin (commit, speculation).
        int engine_cpu{-1};
        std::string pool_cpus;
        //! Threads for the between-blocks pool pre-execution. Fewer than the
        //! per-block pass: it runs while the node idles and must leave the
        //! drive to the commit thread and to the next payload.
        unsigned pool_prewarm_threads{4};
        //! The between-blocks window runs from the last commit for this long,
        //! or until a payload starts executing, whichever comes first. The next
        //! payload arrives about 11.8 s after a commit (median), so the payload
        //! normally ends the window before this bound.
        uint32_t pool_prewarm_window_ms{12000};
        //! Poll interval while the window is open (see pool_loop_). Each poll is
        //! one to_warm pass over the pool (milliseconds at the cap); 100 ms leaves
        //! only the last ~100 ms of arrivals (about one or two per block) unwarmed.
        unsigned pool_prewarm_idle_ms{100};
        //! Entries pre-executed per head, across rounds: bounds the page-cache
        //! reads the pool adds between blocks. About what the 7 s / 2 s schedule
        //! already spends (4 rounds of 256).
        size_t pool_prewarm_budget{1024};
        //! Called on the committing thread once a block has landed, with its
        //! number. The pool's stale sweep hangs off it.
        std::function<void(uint64_t)> after_commit;
        //! Cross-check every account read against the trie (unit 17 stage 3a).
        //! Diagnostic; costs ~7 random reads per account read. Default off.
        bool verify_account_trie{false};
        //! Commit the block's write set on a background thread after VALID is
        //! answered, so the payload's latency is execution and the fold, not
        //! the disk. The next block waits for it (mdbx has one writer).
        bool async_commit{true};
        //! Meter, for every block that lands, how many of its trie-node, account and slot row writes the 8 and the 32
        //! blocks before it also made: the share a node that commits every K blocks would not have to write
        //! (write_coalescing.hpp). Runs on the commit thread once the commit has landed: about 1 ms and 10-20 MB. The
        //! figures ride the next VALID line. The next block's execute() joins that thread, so with blocks back to back
        //! (a catch-up) the ms is on the way, which is why it is off unless asked for.
        bool coalesce_meter{false};
        //! Free what a block held (its state, its node cache, its reuse table, ...) on a background
        //! thread once the block has been answered VALID, instead of before execute() returns
        //! (reaper.hpp; ~4 ms of every block on mainnet). A block that is not answered VALID, one that
        //! fell back, and one that finds the thread still busy with two blocks' worth free theirs on the
        //! spot, as before. false: always on the spot.
        bool reap_teardown{true};
        //! Meter the serial pass (ReuseTable::ser): per block, nanosecond totals of its laps and counts of the keys it
        //! reads, which ride the VALID line as "ser_*" in "us"."parts". A handful of clock reads per transaction (the
        //! line says what a mark costs: ser_mark_ns), on by default; off, the serial pass reads no clock for it.
        bool serial_meter{true};
        //! The account trie's fold on the helper pool, split over the root's children (--parallel-account-fold; the argument
        //! is in dev/parallel_folds.hpp): 0 off, 1 on, 2 alternate: on for the blocks whose number has bit 3 set, so that one
        //! run measures both under the same drive (bits 0, 1 and 2 are the warming's, the sender-chain schedule's and the
        //! re-speculation's). It rides the workers of --parallel-folds (parallel_folds_setting): without them it does nothing
        //! (acct_fold_mode 2 on the VALID line). The root, the rows and their order, the unlinks, the nodes the witness
        //! gets and every counter are the serial fold's; a block it cannot split that way (a deleted account, a root that
        //! is not a branch, too few updates) is folded on the engine thread as before.
        uint8_t parallel_account_fold{0};
        //! With it: fewer account updates than this in a block and its account fold stays on the engine thread (not a flag of
        //! the node; the tests set it to 0 so that small blocks are split too).
        size_t account_fold_min_updates{::silkworm::cmd::state_transition::kParallelAccountFoldMinUpdates};
        //! The witness's first half -- the code store, the pre-state, the ancestors and the two RLPs, which need no trie
        //! node -- on a helper thread from the end of the serial pass, beside the root check (--witness-overlap): 0 off, 1 on,
        //! 2 alternate: on for the blocks whose number has bit 4 set. The MFBD is the same bytes either way.
        uint8_t witness_overlap{0};
        //! The witness assembled after VALID instead of before it (--witness-defer): on the thread that commits the block,
        //! before the commit, from the recorder (which the next block resets only after sync() has joined that thread). It
        //! is servable once that thread has staged it, a few ms after the reply. A witness that cannot be assembled then
        //! cannot send the block to the re-run that the pre-reply path takes (the reply has gone): the block has no witness
        //! and the line says so (wit_defer_mode 3). Not with --witness-overlap, which keeps its own path.
        bool witness_defer{false};
    };

    BlockPipeline(HostDb& db, Config cfg);
    ~BlockPipeline();

    //! Test only: the ancestor cache, to look at it and to make it wrong.
    AncestorCache& ancestor_cache_for_test() noexcept { return ancestor_cache_; }
    //! Test only: the reaper (null with Config::reap_teardown off), to pause it and to count what it did.
    Reaper* reaper_for_test() noexcept { return reaper_.get(); }

    //! Hashes of transactions in the next block that the pool has already
    //! pre-executed on the current head; execute() leaves them out of its own
    //! speculative pass. Consumed by the next execute().
    void skip_prewarm(std::vector<evmc::bytes32> hashes) { skip_prewarm_ = std::move(hashes); }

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
    //! A consistent copy: the pool thread and the status thread read it while
    //! the engine thread (or an unwind) writes it.
    HeadInfo head() const noexcept {
        std::lock_guard lk{head_mu_};
        return head_;
    }
    void refresh_head();

    //! Drops every trie node the shared cache holds. Required before any write
    //! to the database that is not a block commit (unwind, apply_diff): the
    //! cache is only kept in step with commits. The next refresh_head() tags
    //! it with whatever head the database then has.
    void invalidate_shared_nodes() { shared_nodes_.invalidate(); }

    //! The shared node cache across a restart (--cache-persist; cache_persist.hpp).
    //! A dump is one file per head, tagged with the head the cache was built at;
    //! a load takes the file of the head this pipeline is at, and only if every
    //! part of the tag matches.
    using SharedNodesIo = cache_persist::Report;

    //! Loads <dir>'s dump of the shared node cache, if there is one for the head
    //! this pipeline is at. Startup only, before the engine can serve a payload:
    //! the entries go in while no other thread can read the cache, and a load
    //! that fails part-way leaves it as a cold start left it (empty, tagged).
    SharedNodesIo load_shared_nodes(const std::filesystem::path& dir);

    //! Streams the shared node cache into <dir>, tagged with the head it is at,
    //! and deletes the dumps of other heads. Shutdown only, after the engine has
    //! stopped serving: the shards are read while nothing can fill or move them.
    //! A background commit is joined first, so the tag the file carries is the
    //! head the entries are valid at.
    SharedNodesIo dump_shared_nodes(const std::filesystem::path& dir);

    //! What load_shared_nodes() did, for the VALID line and the log.
    const SharedNodesIo& shared_nodes_load() const noexcept { return shared_nodes_load_; }

    //! Drops every row the flat cache holds. Required before the same writes, from
    //! the same places, as invalidate_shared_nodes(): the cache follows block
    //! commits only. The next refresh_head() tags it with the head the database then
    //! has.
    void invalidate_flat_cache() { flat_cache_.invalidate(); }
    //! For tests and the status line.
    FlatCache& flat_cache() noexcept { return flat_cache_; }

    //! Wait for a background commit, if one is running. Anything that opens
    //! a write transaction on the database -- unwind, apply_diff -- must call
    //! this first, and anything reading the database that expects it to be at
    //! head(). Returns the commit's error if it failed; the pipeline's head is
    //! then re-read from the database (the block that failed to commit is not
    //! there, and the CL will send it again).
    Result<void> sync();

    //! The witness for `block`, when retained in memory (keep_witness > 0).
    //! Servable from VALID, before the block's commit lands, and dropped again
    //! if that commit fails. Empty otherwise -- then witnesses live in the db's
    //! witness table.
    std::optional<Bytes> witness(uint64_t block) const;

    //! The store behind witness(), when witnesses are emitted and kept out of
    //! the database (keep_witness > 0); null otherwise, which is also when
    //! witness() answers nothing. The node hands it to the engine
    //! (EngineApi::set_witness_store) so statelessInputBytes is answered from
    //! the same window the diff port's witness source reads.
    WitnessStore* witness_store() const { return witness_store_.get(); }

    uint64_t witness_dumps() const noexcept { return witness_store_ ? witness_store_->dumps() : 0; }

    //! Pre-execute the pool's pending transactions between blocks, on a
    //! background thread, so that a block's state is already in memory when
    //! its payload arrives. Kicked after every commit; stops the moment a
    //! payload comes in, between transactions (so a transaction is never run
    //! that could take long: one that declares more gas than the head's limit,
    //! or fails a block's stateless checks, is left out). Speculation only:
    //! nothing is written.
    void set_txpool(TxPool* pool);

    struct PoolPrewarmStats {
        uint64_t rounds{0}, txs{0}, positions{0}, ms{0}, interrupted{0};
    };
    PoolPrewarmStats pool_prewarm_stats() const noexcept {
        return PoolPrewarmStats{pool_stats_.rounds.load(std::memory_order_relaxed),
                                pool_stats_.txs.load(std::memory_order_relaxed),
                                pool_stats_.positions.load(std::memory_order_relaxed),
                                pool_stats_.ms.load(std::memory_order_relaxed),
                                pool_stats_.interrupted.load(std::memory_order_relaxed)};
    }

    //! Test only: the next execute() treats its witness as if the code-identity check had failed
    //! in it, which is otherwise reachable only through a corrupted run (flat_cache_test.cpp
    //! drives the fallback end to end through it). Consumed once, then false again.
    std::atomic<bool> witness_code_fault_for_test{false};

  private:
    HostDb& db_;
    Config cfg_;
    bool no_reuse_once_{false};  //!< set for the re-run after a failed reuse
    evmc::bytes32 mismatch_dumped_{};  //!< the block whose failed root is already in mismatch_dir
    //! The head block's base fee (low 64 bits, ample for mainnet), for the
    //! pool's estimate of what the next block can include.
    std::atomic<uint64_t> head_base_fee_lo_{0};
    //! Written by the engine thread and by unwind / apply_diff (refresh_head),
    //! one at a time under the engine's mutex; read by those, by the pool
    //! thread and by the status thread. head_mu_ makes a copy whole.
    mutable std::mutex head_mu_;
    HeadInfo head_{};
    void set_head_(uint64_t number, const evmc::bytes32& hash, const evmc::bytes32& state_root) {
        std::lock_guard lk{head_mu_};
        head_.number = number;
        head_.hash = hash;
        head_.state_root = state_root;
    }
    WitnessRecorder recorder_;
    bal::BlockRecorder bal_recorder_;  //!< the block access list of the block in hand (Config::record_bal)
    CollectingNodeSink sink_;
    std::unique_ptr<WitnessStore> witness_store_;  //!< set when keep_witness > 0
    //! Trie nodes that outlive a block (prefetch::SharedNodeCache). Written only
    //! by commit_now after a commit lands; tagged by refresh_head; read only by
    //! the warming threads of execute(), which run between the two.
    prefetch::SharedNodeCache shared_nodes_;
    //! What load_shared_nodes() did at startup, for the first VALID lines.
    SharedNodesIo shared_nodes_load_{};
    //! The ancestors of the block being executed (BLOCKHASH and the parent's header), kept from one
    //! block to the next. Read by the engine thread and the pool's pre-warm; carried forward by the
    //! commit once a block has landed.
    AncestorCache ancestor_cache_{cfg_.ancestors, cfg_.ancestor_cache};
    //! Flat rows that outlive a block (FlatCache). Updated only by commit_now after a
    //! commit lands, tagged by refresh_head, read and filled by every reader of
    //! flat state that execute() and the pool's rounds start.
    FlatCache flat_cache_;

    //! Background commit state. commit_ holds the thread for the block whose
    //! write set is being committed; commit_err_ its failure, if any;
    //! last_commit_ms_ how long the last one took.
    std::thread commit_;
    std::optional<Error> commit_err_;
    std::atomic<uint32_t> last_commit_ms_{0};
    //! What the phases of that last commit took, in microseconds (Outcome::Micros::commit_*): written
    //! by the thread that commits, read by the next block's engine thread, which reads them only once
    //! sync() has joined that thread (as it reads last_commit_ms_) -- so the atomics are the hand-over
    //! between the two threads and nothing waits on them.
    struct {
        std::atomic<uint32_t> begin_write{0}, block{0}, txn{0}, shared{0}, flat{0}, after{0}, persist{0}, flush{0};
    } last_commit_phases_;
    //! The deferred witness of the last block (Outcome::Micros::wit_defer_*), the same hand-over as last_commit_phases_.
    struct {
        std::atomic<uint32_t> mode{0}, us{0}, bytes{0};
    } last_wit_defer_;
    //! Assembles a deferred witness on the thread that commits `number` (Config::witness_defer) and stages it (or puts it
    //! in `ws` without a witness store), setting `staged` and `dump_due` as the pre-reply path would have.
    void build_deferred_witness(BlockWriteSet& ws, uint64_t number, const Bytes& block_rlp,
                                const std::vector<BlockHeader>& ancestors, bool& staged, bool& dump_due);
    //! A block whose witness was not deferred hands over zeros, so the next line does not repeat an older block's.
    void clear_deferred_witness() noexcept {
        last_wit_defer_.mode.store(0, std::memory_order_relaxed);
        last_wit_defer_.us.store(0, std::memory_order_relaxed);
        last_wit_defer_.bytes.store(0, std::memory_order_relaxed);
    }
    //! The write-coalescing meter's tables. Written by the thread that commits, after a commit has landed; read by
    //! execute() once it has joined that thread (the report is also under a lock of its own).
    WriteCoalescingMeter coalesce_;
    //! What one lap mark of the serial pass's meter costs here, measured when the pipeline is made (0: meter off).
    uint32_t serial_mark_ns_{0};

    //! Commit one write set in the calling thread; records timing.
    Result<void> commit_now(const BlockWriteSet& ws, uint64_t number);
    //! What settling a block's witness cost the thread that committed it: the witness appended to the
    //! log and the resident set dumped, both 0 when there was nothing to write -- a block that was
    //! never staged, or one that did not land and had its witness erased instead.
    struct WitnessSettle {
        uint32_t persist_us{0}, flush_us{0};
    };
    //! Settles the witness staged for a block once its commit has been tried:
    //! erased if the block did not land, and the dump written if one is due.
    WitnessSettle settle_witness(uint64_t number, bool staged, bool dump_due, bool landed);
    //! Hands what settle_witness measured to the figures of the next block's line. Only the caller
    //! whose block landed has anything to report: the others wrote no witness, and publishing zeros
    //! for them would say the last commit wrote none when it wrote one.
    void publish_witness_settle(const WitnessSettle& st) noexcept {
        last_commit_phases_.persist.store(st.persist_us, std::memory_order_relaxed);
        last_commit_phases_.flush.store(st.flush_us, std::memory_order_relaxed);
    }
    //! The last commit's phases, as the outcome's parts (Outcome::Micros::commit_*).
    void read_commit_phases(Outcome::Micros& us) const noexcept;

    void pool_loop_();
    TxPool* pool_{nullptr};
    std::thread pool_thread_;
    std::mutex pool_mu_;
    std::condition_variable pool_cv_;
    bool pool_kick_{false};
    std::atomic<bool> stop_{false};
    std::atomic<bool> executing_{false};
    //! Written by the pool thread, read by the status thread.
    struct {
        std::atomic<uint64_t> rounds{0}, txs{0}, positions{0}, ms{0}, interrupted{0};
    } pool_stats_;
    std::atomic<int64_t> last_commit_at_ms_{0};
    std::vector<evmc::bytes32> skip_prewarm_;
    //! Workers for the per-block parallel passes (senders, speculation,
    //! prefetch), kept across blocks.
    std::unique_ptr<ThreadPool> pool_threads_;
    std::thread prewarm_launcher_;
    //! The threads of the re-speculation (Config::respec_threads; null when it is off), and the thread that drives them
    //! for a block, which the engine thread starts and joins, as it does the speculative workers' launcher: the
    //! pool runs one batch at a time and the engine thread must not be the one to wait for it.
    std::unique_ptr<ThreadPool> respec_pool_;
    std::thread respec_launcher_;
    //! Frees what a block held, after its VALID (Config::reap_teardown). Null when that is off or there
    //! is no thread for it. The destructor drains and joins it (after the commit thread), before anything
    //! its items may refer to goes.
    std::unique_ptr<Reaper> reaper_;
};

}  // namespace zilkworm::host
