// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! How one block went, as execute() reports it to the engine API and the VALID line prints it
//! (engine_api.cpp): the status and its evidence, the timing (Micros) and the major page faults
//! (MajFlt) of each stretch. Moved out of block_pipeline.hpp so the outcome has a file of its own.

#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <optional>
#include <vector>

#include <evmc/evmc.hpp>

#include <zilk_core/core/execution/tx_capture.hpp>  // NocapTx
#include <zilk_core/dev/parallel_folds.hpp>  // RootUs
#include <zilk_core/node/read_meter.hpp>  // the device inflight meter's buckets
#include <zilk_core/node/host_types.hpp>  // Error
#include <zilk_core/node/write_coalescing.hpp>  // CoalesceReport

namespace zilkworm::host {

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
    //! Where the block's wall time went, in microseconds: Outcome::Micros,
    //! the stretches execute() is cut into, printed as the VALID line's "us".
    struct Micros {
        //! The stretches, in order (sync includes refresh_head); the glossary for
        //! every member, in the line's order: docs/host-exec/valid-line.md.
        uint32_t sync{0}, setup{0}, ancestors{0}, senders{0}, pool_note{0}, prewarm{0}, exec{0},
                 prefetch{0}, cache_merge{0}, root{0}, writeset{0}, undo{0}, body{0}, witness{0},
                 tail{0}, teardown{0};
        uint32_t pipeline{0};  //!< all of execute(), from sync() to the last destructor
        //! --front-overlap, in none of the sums (parallel stretches, not the engine thread's):
        //!   front  the pass engine_newPayload dispatched at arrival, from its dispatch to its
        //!          last sender; with the flag off, 0. The engine thread's wait for it is
        //!          `senders` (and the stamp's share of `note` before that).
        //!   hdr    the speculation's header check: run beside the senders when the pass is on,
        //!          inline where the pass plans, when it is off -- measured either way.
        uint32_t front{0}, hdr{0};
        //! The block access list's row (bal_recorder.hpp): build + SSZ + RLP + keccak. Not a stretch of the
        //! engine thread: it runs on a thread of its own beside the prefetch and the fold, started once the
        //! serial pass is done and joined after the root check. Only when
        //! no thread could be made does it run on the engine thread, inside `prefetch`.
        uint32_t bal{0};
        //! Pieces of the stretches above, each inside the one named; none of
        //! them is added to the sum.
        uint32_t commit_wait{0}, refresh_head{0};  //!< sync: joining the last commit; reading the head
        //! The previous block's commit, from the inside (the first six end to end; the
        //! witness write is outside them). Glossary: docs/host-exec/valid-line.md.
        uint32_t commit_begin_write{0}, commit_block{0}, commit_txn{0}, commit_shared{0}, commit_flat{0},
                 commit_after{0}, commit_persist{0}, commit_flush{0},
                 //! The steady point (mdbx_env_sync, Options::sync_every) that commit ran, when
                 //! it ran one: commit_syncs 0 or 1, commit_sync_us what it took (uint64: a
                 //! hung fsync is minutes, uint32 would wrap at ~71.6 min). Both zero
                 //! when that commit made no steady point; the line prints them only then.
                 commit_syncs{0};
        uint64_t commit_sync_us{0};
        //! The store's consecutive failed steady syncs as that commit left them
        //! (0 = healthy): the line prints it only while the streak is live.
        uint32_t commit_sync_fails{0};
        //! The commit thread's own major faults over its commit, and the block's dirty
        //! bytes (mdbx txn_space_dirty) -- both the previous block's, as commit_* are.
        uint32_t commit_majflt{0};
        uint64_t commit_bytes{0};
        //! setup: the read snapshot; resetting the recorder and
        //! the node sink (which frees the last block's); DbHostBackend and DirectState.
        uint32_t begin_read{0}, reset{0}, state{0};
        //! prewarm: limits, the chains' plan, reuse table; creating the launcher thread; waiting for the workers.
        uint32_t spec_setup{0}, launch{0}, spec_wait{0};
        //! The speculative pass and how it went; the only two figures in milliseconds are
        //! the two named so. Glossary: docs/host-exec/valid-line.md.
        uint32_t spec_chains{0}, spec_busy_ms{0}, spec_last_ms{0}, spec_left_out{0};
        //! spec_left_out split (plan 6 idea 0): chains over a worker's cap, and claimable ones no worker took.
        uint32_t spec_left_out_over_cap{0}, spec_left_out_unclaimed{0};
        //! --overcap-chains: the chains admitted with their declared gas over the cap, and the transactions of them the pass ran.
        uint32_t overcap_chains{0}, overcap_txs_run{0};
        //! --chain-warm: warm-only runs started, their reads that reached mdbx (the cache fills), their summed wall (us).
        uint32_t chain_warm_txs{0}, chain_warm_reads{0}, chain_warm_us{0};
        //! --nocap-ahead: transactions walked (of them before the pass arrived), frames run, calls over a cap, reads
        //! that reached mdbx, summed wall (us).
        uint32_t nocap_ahead_txs{0}, nocap_ahead_early{0}, nocap_ahead_jobs{0}, nocap_ahead_drop{0};
        uint32_t nocap_ahead_reads{0}, nocap_ahead_us{0};
        //! --nocap-ahead: the workers' CPU inside walks (us), and what the pass's end waited for them (us).
        uint32_t nocap_ahead_cpu_us{0}, nocap_ahead_stop_us{0};
        //! --precompile-cache: the block's share of calls answered from the cache, their gas, results stored.
        uint32_t pcache_hits{0}, pcache_hit_gas{0}, pcache_stores{0};
        //! --nocap-ahead: walks that went wide (a call loop), and walks dropped narrow.
        uint32_t nocap_ahead_wide{0}, nocap_ahead_cut{0};
        //! --nocap-ahead-adapt: uncaptured txs of a kind known not to be worth a walk; the walkers' read latency (EWMA, us).
        uint32_t nocap_ahead_skip{0}, nocap_ahead_lat_us{0};
        //! --pool-senders: the senders the pool gave the front pass, and the 1/64 recomputes that disagreed (0 expected).
        uint32_t pool_sender_hits{0}, pool_sender_bad{0};
        //! The pass's tail: when half and nine tenths of the captures had published (spec_t50_us/spec_t90_us).
        uint32_t spec_t50_us{0}, spec_t90_us{0};
        //! What the pass had to work through, its tail, the misses and the race's waits
        //! (--spec-race, --spec-race-reexec-max-gas). Glossary: docs/host-exec/valid-line.md.
        uint32_t spec_max_chain_txs{0}, spec_max_chain_gas{0}, spec_max_tx_gas{0}, spec_straggler_ms{0};
        uint32_t spec_last_index{0}, spec_exec_missing{0}, spec_await1_us{0};
        uint32_t spec_race_run_n{0}, spec_race_queued_n{0}, spec_race_fallback_n{0}, spec_race_run_caps{0};
        uint32_t spec_race_run_us{0};
        //! exec: waiting on database reads (DirectState dedups, so only the keys the serial
        //! pass fetched), and only the reads mdbx answered: the pair of db.accounts/db_slots/
        //! db.codes, so one divided by the other is that kind's read latency.
        uint32_t db_account{0}, db_slot{0}, db_code{0};
        //! prefetch: joining the launcher; building the job list (a keccak per account and slot); warming it.
        uint32_t pf_join{0}, pf_jobs{0}, pf_warm{0};
        //! --log-detail: us from the join's stop to the last worker's chain_warm + drain end (pf_join's warming share).
        uint32_t pf_join_warm{0};
        //! --warm-join-meter (blocks with pf_join >= 0.3 ms): the warm items in hand at the pre-root join -- count,
        //! us summed past the stop, and the part in items no fold/root read used, the join's warm wall, its no-use
        //! part, and tail_us (the wall after the last used item's end: what a detach saves) -- and the four longest:
        //! kind (1 chain_warm tx, 2 written drain key, 3 read-only drain key), gas, us past the stop, cache hits on
        //! their post-stop fills, used 0/1.
        uint32_t wjm_n{0}, wjm_us{0}, wjm_free_us{0}, wjm_free_n{0};
        uint32_t wjm_wall_us{0}, wjm_wall_free_us{0}, wjm_tail_us{0};
        std::array<uint32_t, 4> wjm_k{}, wjm_u{}, wjm_c{}, wjm_s{};
        std::array<uint64_t, 4> wjm_g{};
        //! Config::prefetch_skip_warmed: the paths the prefetch left out because the speculative warming had walked them
        //! into the node cache already (0 when off; paths the join's stop left are warmed; 0 when a throw lost paths).
        uint32_t pf_skip{0};
        //! The speculative workers' trie-path warming over the whole pass (warm_queue.hpp),
        //! in none of the sums. Glossary: docs/host-exec/valid-line.md.
        uint32_t warm_jobs{0}, warm_distinct{0}, warm_done{0}, warm_threads{0};
        uint32_t warm_max{0}, warm_mean{0}, warm_span{0}, warm_tail{0}, warm_width{0}, warm_peak{0};
        //! --warm-yield: the drains' time in the switch's way, the paths it left unwarmed, and the paths warmed after
        //! it went on (the reads in flight). 0 with the flag off.
        uint32_t warm_yield_us{0}, warm_yield_jobs{0}, warm_yield_bypass{0};
        //! --warm-reads: the paths of each class (written in the block / read-only) and the warming threads' own major
        //! faults over each class's pre-reply drain. A key a later transaction writes is in the written class.
        uint32_t warm_ro_keys{0}, warm_wr_keys{0}, warm_ro_mf{0}, warm_wr_mf{0};
        //! --read-meter with --log-detail: the store device's inflight reads at one in sixteen of the engine's
        //! database lookups, by bucket: 0, 1-2, 3-4, 5-8, 9-16, 17-32, 33-64, 65+.
        bool crit_meter{false};
        uint32_t crit_samples{0};
        std::array<uint32_t, ReadMeter::kBuckets> crit_inflight{};
        //! The re-speculation of the transactions the serial pass would find stale
        //! (Config::respec, respec.hpp), in none of the sums.
        //! Glossary: docs/host-exec/valid-line.md.
        struct Respec {
            uint32_t mode{0}, predicted{0}, queued{0}, run{0}, held{0}, failed{0}, missed{0}, false_pred{0}, stolen{0},
                     late{0}, fed{0}, dead{0}, unmodelled{0}, gas_out{0}, gas_in{0}, heavy{0}, stop_us{0}, map_us{0},
                     begin_us{0}, wait_us{0}, check_us{0};
            //! The grace (--respec-claim-grace-us), beside `stolen`: queued second captures the serial pass gave the
            //! threads a moment to claim (grace_n), of which a thread took within it (grace_claimed -- the pass then
            //! waits for the run instead of executing the transaction), and the time those waits took (grace_us,
            //! inside wait_us as well: the waits spend one budget).
            uint32_t grace_n{0}, grace_claimed{0}, grace_us{0};
            //! The late sweep (--respec-late-sweep), beside `predicted`/`queued`: first captures that published after
            //! the cap and were predicted by the sweep kept going (late_txs -- ones the serial pass had already
            //! passed among them: their versions go into the maps, no job is queued), of which those queued to
            //! be run again (late_queued), and the time the sweeping took beside the pass (late_us, in none of
            //! the sums).
            uint32_t late_txs{0}, late_queued{0}, late_us{0};
            //! --sweep-meter, beside map_us: 1 when the plan's sweep was metered for this block, and its split -- the
            //! read checks (predict_body), the map's inserts (add_versions in predict_add), the queue's dependency
            //! scan, and queueing (jobs_, deps_): all inside map_us minus begin_us, and their sum at most that.
            uint32_t sw{0}, sw_pred_us{0}, sw_add_us{0}, sw_deps_us{0}, sw_jobs_us{0};
            //! --sweep-in-wait, beside them: the first captures whose writes were prepared in the barrier's wait, and
            //! the preparing's wall there (its own span, not inside respec_map_us; the sweep's steps then apply them).
            uint32_t sw_wait_txs{0}, sw_wait_us{0};
            //! The third round (--respec-rounds 3), beside the second's figures: the serial
            //! pass checks a third capture only where the second one failed its check.
            //! Glossary: docs/host-exec/valid-line.md.
            uint32_t r3{0}, r3_predicted{0}, r3_clean{0}, r3_queued{0}, r3_run{0}, r3_held{0}, r3_applied{0},
                     r3_failed{0}, r3_stolen{0}, r3_late{0}, r3_missed{0}, r3_skipped{0}, r3_wait_us{0},
                     r3_check_us{0};
        } respec;
        uint32_t wit_encode{0}, wit_assemble{0};  //!< witness: the genesis and block RLP; the assembler
        //! The assembler's own phases, copied from the AssemblyTiming microsecond fields
        //! (bundle_assembler.hpp): the node store, the helper's run, the wait on it, the
        //! envelope. The first two run side by side; wit_assemble is the wall time over all of it.
        uint32_t wit_nodes_us{0}, wit_chain_us{0}, wit_wait_us{0}, wit_tail_us{0};
        //! The account trie's fold on the helper pool (Config::parallel_account_fold;
        //! dev/parallel_folds.hpp), in none of the sums: mode 0 off / 1 workers / 2 engine
        //! thread / 3 the serial fold ran (a wrong split, never on a valid block);
        //! parts the subtries the workers folded.
        uint32_t acct_fold_mode{0}, acct_fold_parts{0};
        //! Root and note meters (docs/host-exec/valid-line.md), in none of the sums.
        ::silkworm::cmd::state_transition::RootUs root_us;
        uint32_t note_pre_us{0}, note_probe_us{0};
        //! --note-after-reply: 1 when this block's note work ran on the worker, after the reply.
        uint32_t note_after{0};
        //! The post-execute note work's own cuts (engine_api.cpp, the reply path): post the
        //! probe and the notes, pool the pool's marks, line the VALID line's build and
        //! print, reply the reply object's build. reply runs before the others on the
        //! --note-after-reply arm (the reply goes first; the rest is the worker's, and its
        //! whole wall is note_after_us).
        uint32_t note_post_us{0}, note_pool_us{0}, note_line_us{0}, note_reply_us{0}, note_after_us{0};
        //! --early-storage-fold, printed only when on; the members are in docs/host-exec/valid-line.md.
        uint32_t early_fold_mode{0}, early_fold_started{0}, early_fold_used{0}, early_fold_redone{0}, early_fold_late{0},
            early_fold_hook_us{0}, early_fold_snap_us{0}, early_fold_work_us{0}, early_fold_wait_us{0},
            early_fold_writers{0}, early_fold_unknown{0}, early_fold_unknown_begin{0}, early_fold_pf_skip{0},
            //! The waits inside early_fold_wait_us (EarlyFolds::take on a fold still running): awaited how many
            //! took that, await_slots the largest awaited fold's slots, await_work_us that fold's own wall,
            //! await_busy the fold threads busy at the first wait. Plan 6 idea 0: of that fold's slots, the
            //! writes by captured (await_slots_cap) and no-capture (await_slots_nocap) transactions.
            early_fold_awaited{0}, early_fold_await_slots{0}, early_fold_await_work_us{0}, early_fold_await_busy{0},
            early_fold_await_slots_cap{0}, early_fold_await_slots_nocap{0},
            //! --fold-parts: parts run, ...by the engine thread, and plan 6 §3's counter: folds the check had
            //! to redo itself in a parts block.
            fold_parts_n{0}, fold_parts_engine{0}, early_fold_parts_unclean{0},
            fold_warm_slots{0};  //!< --fold-warm: a started-not-done fold's slots the prefetch warmed like any other
        //! The storage folds of this check (dev/parallel_folds.hpp FoldStats), in none
        //! of the sums: parallel the folds a worker ran whose result was used, redo
        //! the ones a worker ran that were thrown away and folded again on the engine
        //! thread. A redo is never a wrong answer -- a worker's fold is used only when
        //! clean (every node found by position as its parent named it) -- but it is
        //! the parallelism lost, and the one trace a reader that saw the wrong state
        //! leaves (an mdbx read behind the block's overlay, say). Not printed: the
        //! VALID line is byte-stable; tests and analysis read the Outcome.
        uint32_t folds_parallel{0}, folds_redo{0};
        //! AccountFoldWhy (dev/parallel_folds.hpp) when the account fold ran on the
        //! engine thread; 0 when it ran on the workers or was not asked for.
        uint32_t acct_fold_why{0};
        uint32_t acct_fold_dels{0};  //!< --acct-fold-deletes: deletes in an account fold split on workers
        //! The witness built after VALID, on the commit thread (Config::witness_defer):
        //! wit_defer 1 for this block's; wit_defer_mode/us/bytes the previous block's
        //! deferred assembly (mode 3 = it failed; the block stays VALID without a witness).
        uint32_t wit_defer{0}, wit_defer_mode{0}, wit_defer_us{0}, wit_defer_bytes{0};
        //! --root-writes-only: this block's pre-reply fold on the written keys' paths
        //! (rwo, rwo_nodes_before), then the previous block's after-reply check (read once
        //! sync() joined its commit thread, as wit_defer_* are).
        //! Glossary: docs/host-exec/valid-line.md.
        uint32_t rwo{0}, rwo_nodes_before{0}, rwo_late_us{0}, rwo_nodes_after{0}, rwo_wit_nodes{0}, rwo_root_bad{0},
                 rwo_ws_us{0}, rwo_undo_us{0}, rwo_body_us{0}, rwo_ws_put{0}, rwo_ws_unlink{0};
        //! --warm-reads late: the previous block's read-only paths warmed after its reply, before the check above
        //! (keys warmed, us).
        uint32_t warm_late_keys{0}, warm_late_us{0};
        //! tail: releasing the snapshot; the head and the staged witness; starting the commit thread.
        uint32_t release{0}, stage{0}, commit{0};
        uint32_t probe{0};  //!< the major-fault samples themselves, inside the stretches around them
        //! The reaper's side, neither stretches of this block nor part of the sum:
        //! its time over the last block it had finished when this one began, and 1 if
        //! this block's own had to be freed on the spot (the reaper was still busy).
        uint32_t reap{0}, reap_inline{0};
        //! The serial pass's meter (ReuseTable::ser, see SerialStats): where the time of
        //! "exec" went, lap by lap, and what each lap asked of the host backend. Not part
        //! of the sum of stretches. Glossary: docs/host-exec/valid-line.md.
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
            //! The rebase lap's split (--log-detail): the recorder's slot notes and the first-touched code bodies
            //! copied twice (the recorder's and the state's intern), and how many each covered.
            uint32_t slot_note{0}, slot_notes{0}, code_copy{0}, code_copies{0};
            //! Plan 6 idea 0: the block's three costliest no-capture executions (Silkworm::NocapTx,
            //! by db_us + evm_us with --log-detail, db_us alone without), nocap_top_n of them. "ser_nocap_top" on the line.
            ::silkworm::NocapTx nocap_top[::silkworm::SerialStats::kTopNocap];
            uint32_t nocap_top_n{0};
            //! The meter's own cost: laps marked, and what one mark costs (measured once,
            //! when the pipeline is made).
            uint32_t marks{0}, mark_ns{0};
            //! Why each re-execution happened (counters; the classes of M2): L a capture the
            //! pass had waited for that published late, gap1 the failed observation is the
            //! sender's nonce (a chain gap), R any other failed check. "none" (no capture) is
            //! spec_exec_missing.
            uint32_t reexec_l{0}, reexec_gap1{0}, reexec_r{0};
            //! --log-detail: ser_reexec_notqueued split by why no second capture was checked: never queued
            //! (predicted, no job), skipped (queued, then given up), late (running, not published in time).
            uint32_t reexec_nq_never{0}, reexec_nq_skipped{0}, reexec_nq_late{0};
            //! Re-execs by round-two class (ReuseTable::Stats::Rx order): count, wall us, gas, us inside transition().
            struct Rx {
                uint32_t n{0}, us{0}, gas{0}, evm_us{0};
            } rx[4];
        } ser;
        //! Plan 4 clocks: the exec stretch's tail (pre = t_run..insert_block, insert = insert_block's wall,
        //! respec = early-fold loop end + respec stop/joins, rest = to exec's end); fin_defer = the root check's
        //! finish_deferred join; execute() entry (pin, fault samples) and exit (stats dtors, guards + unpin).
        uint32_t xt_pre_us{0}, xt_insert_us{0}, xt_respec_us{0}, xt_rest_us{0}, fin_defer_us{0};
        uint32_t ent_pin_us{0}, ent_fault_us{0}, exit_stats_us{0}, exit_pin_us{0};
        //! --p4-double-read: serial-pass flat-cache hits, the first read's wall and an immediate second lookup's.
        uint32_t dbl_n{0}, dbl_first_us{0}, dbl_second_us{0};
        //! --p4-certain: the certain keys the reader pool issued, of them already held in the flat cache, and
        //! its read time (beside execution: in none of the sums).
        uint32_t certain_n{0}, certain_hit{0}, certain_us{0};
        //! --spec-scout: scout runs, distinct keys queued to the readers, queued keys the run that queued them
        //! read again, scout runs discarded, the scout runs' wall (workers; in no sum), auto's us/fault EWMA;
        //! --scout-miss-budget: the block's budget, and the flat misses read for real under it.
        uint32_t scout_runs{0}, scout_keys{0}, scout_hit{0}, scout_discard{0}, scout_us{0}, scout_ewma_us{0};
        uint32_t scout_budget{0}, scout_budget_reads{0};
        //! --code-readahead: the advises HostDb::get_code issued (values crossing a page) and the pages
        //! they covered, none of the sums.
        uint32_t code_ra_n{0}, code_ra_pages{0};
        //! --extent-prefault: the region lookups that found an extent and the KiB their advises named.
        uint32_t ext_lookups{0}, ext_willneed_kib{0};

        uint64_t phases() const noexcept {
            return uint64_t{sync} + setup + ancestors + senders + pool_note + prewarm + exec + prefetch +
                   cache_merge + root + writeset + undo + body + witness + tail + teardown;
        }
        //! What no stretch covers. Signed on purpose: a negative one means two overlap.
        int64_t untimed() const noexcept { return int64_t{pipeline} - static_cast<int64_t>(phases()); }
    } us;
    //! Major page faults (ru_majflt) of the whole process during each stretch of
    //! execute(): the cold reads of the mmap'd database. Process-wide, so a stretch
    //! also holds what other threads fault meanwhile. Glossary: docs/host-exec/valid-line.md.
    struct MajFlt {
        //! All of execute(), closed when the commit thread is about to start.
        uint32_t total{0};
        uint32_t spec{0};   //!< from the speculative pass's start until the serial pass starts
        uint32_t serial{0}, prefetch{0}, fold{0}, witness{0};
        //! The engine thread's own, over all of execute().
        uint32_t engine{0};
        //! Outside the five stretches (setup, ancestors, senders, write set, tail).
        int64_t rest() const noexcept {
            return int64_t{total} - (int64_t{spec} + serial + prefetch + fold + witness);
        }
    } majflt;
    //! Storage bytes the process read (/proc/self/io read_bytes) over majflt.total's window; !ok without /proc.
    struct Io {
        bool ok{false};
        uint64_t rbytes{0};
    } io;
    //! --log-detail (redesign-r2-io.md §1.7.1): the same faults and the off-CPU time
    //! (wall minus CLOCK_THREAD_CPUTIME_ID) of each thread class's own threads, per
    //! block, one sample pair per task boundary, summed into per-class atomics. The
    //! classes: the executing workers' first run, the re-speculation and the race
    //! (worker runs begun beside the serial pass), the warming, the fold's workers,
    //! and the engine thread (its faults are majflt.engine above). 0 with the flag
    //! off: nothing is sampled. Glossary: docs/host-exec/valid-line.md.
    struct Attrib {
        uint32_t spec_mf{0}, spec_off_us{0};
        uint32_t respec_mf{0}, respec_off_us{0};
        uint32_t race_mf{0}, race_off_us{0};
        uint32_t warm_mf{0}, warm_off_us{0};
        uint32_t fold_mf{0}, fold_off_us{0};
        uint32_t engine_off_us{0};
    } attrib;
    //! --log-detail (redesign-r2-io.md §1.7.2): what each awaited capture's own run cost,
    //! summed over the block's race waits (the wall and the database wait also maxed):
    //! the transaction the serial pass waited for, its wall, its thread CPU, its own
    //! major faults, and the reads that reached mdbx for it and what they waited. Zero
    //! with the flag off. Glossary: docs/host-exec/valid-line.md.
    struct RaceTx {
        uint32_t n{0};        //!< waits that ended with a capture
        uint32_t stamped{0};  //!< of them, the ones the transaction pool had stamped
        uint32_t wall_us{0}, wall_max_us{0};
        uint32_t cpu_us{0};
        uint32_t majflt{0};
        uint32_t db_n{0};
        uint32_t db_us{0}, db_us_max{0};
        //! The last awaited transaction's worker began this long after execute() began
        //! (microseconds): how late the awaited tx starts. 0 when nothing was awaited.
        uint32_t start_us{0};
        //! The last awaited tx's gas limit, and what its capture's run used. 0 when nothing was awaited.
        uint64_t gas{0}, gas_used{0};
    } race_tx;
    //! --log-detail: per tx index, its first capture's publish time in us after the workers' launch; nullopt: none.
    std::vector<std::optional<uint32_t>> pub_us;
    //! --log-detail: one row per serial re-execution (ReuseTable::Stats::RxTx): tx index, class, gas, arrival us
    //! after the barrier release.
    std::vector<silkworm::ReuseTable::Stats::RxTx> reexec_tx;
    //! --never-meter: the never rows above carry w, ld, ru (why 0: the plan had not decided at the arrival).
    bool never_meter{false};
    //! --log-detail race / no-capture meter: one row per transaction the serial pass ran with no capture or
    //! waited for (ReuseTable::Stats::RaceRow).
    std::vector<silkworm::ReuseTable::Stats::RaceRow> race_rows;
    //! --spec-race-serial: one row per raced transaction (cls 2, to and sel set).
    std::vector<silkworm::ReuseTable::Stats::RaceRow> raced_rows;
    //! --log-detail chain meter: the respec plan's predicted-conflict graph (RespecRun::ChainGraph) joined with
    //! reexec_tx. *_us by Rx class: a row's gas at its class's us/gas. in_*: rows in a component; uin_*: in a ucomp.
    struct ChainPlan {
        uint32_t pred{0}, unpub{0}, comps{0}, members{0}, max{0}, ucomps{0}, umembers{0};
        uint32_t rx_n{0}, in_n{0}, uin_n{0};
        uint32_t rx_us[4]{}, in_us[4]{}, uin_us[4]{};
        std::vector<uint32_t> comp, ucomp;  //!< per tx: 1 + component id, 0 none
    };
    std::optional<ChainPlan> chain_plan;
    //! --log-detail (redesign-r2-io.md §1.7.3): the block's cold reads that reached
    //! mdbx, by table (accounts, storage, code, nodes): how many, what they waited,
    //! and the histogram of the major faults one read took (0, 1, 2, 3 or more) --
    //! the drive's latency under the node's real queue depth, and which tables
    //! fault. Zero with the flag off. Glossary: docs/host-exec/valid-line.md.
    struct ColdMiss {
        uint32_t n{0};
        uint32_t ns_us{0};
        uint32_t fns_us{0};  //!< of ns_us, the reads that took a major fault
        uint32_t h0{0}, h1{0}, h2{0}, h3{0};
    };
    struct ColdMissFig {
        ColdMiss acc, slot, code, node;
    } coldmiss;
    //! Of coldmiss.acc, the reads of a block tx's sender or `to` (bloom, ~2% false positives); of coldmiss.code,
    //! the codes of such accounts read cold on the same thread.
    struct ColdMissStatic {
        uint32_t acc{0}, of_acc{0}, code{0}, of_code{0};
    } coldmiss_static;
    //! --log-detail (§1.7.5): the block's transactions split by whether the pool had
    //! pre-executed them on this head (the warmed marks EngineApi stamps), and what
    //! their speculative runs cost: the transactions in each class (`*_n`), of them
    //! the ones a speculative worker ran (`*_ran`), those runs' own major faults and
    //! what the reads that reached mdbx for them waited (the same reads coldmiss
    //! counts). mf and cold_us are sums over `*_ran`, so 0 there is a sum and never
    //! "not measured": without a ReuseTable the object is not set at all.
    //! Glossary: docs/host-exec/valid-line.md.
    struct PoolSplit {
        bool valid{false};
        uint32_t pool_n{0}, pool_ran{0}, pool_mf{0}, pool_cold_us{0}, pool_db_n{0};
        uint32_t np_n{0}, np_ran{0}, np_mf{0}, np_cold_us{0}, np_db_n{0};
    } poolsplit;
    //! --log-detail: what the pool rounds' flat-cache fills came to since the previous VALID line, by table
    //! (account, slot, code): landed, dropped by the epoch check, kept past an epoch move (--pool-fill-keep), refused
    //! past one, already held; and `hit`, the pool-filled entries a block read for the first time (reads saved).
    //! Docs: docs/host-exec/valid-line.md.
    struct PoolFill {
        bool valid{false};
        struct Kind {
            uint64_t land{0}, drop{0}, kept{0}, rej{0}, held{0}, hit{0};
        } k[3];
    } poolfill;
    //! --log-detail (redesign-r2-io.md §1.7.4): the container's own cgroup counters,
    //! read after the reply, as deltas against the previous block's reading: the
    //! working-set refaults, the pages reclaimed from this cgroup, the change in its
    //! file cache, its major faults, and the "some" I/O stall microseconds of
    //! io.pressure. Nothing when the files cannot be read, and nothing on the first
    //! block (no previous reading). Glossary: docs/host-exec/valid-line.md.
    struct Refault {
        bool valid{false};
        int64_t workingset_refault_file{0}, pgsteal{0}, file{0}, pgmajfault{0}, io_some_us{0};
        //! The pressure files' remaining stall sums, the same deltas: io.pressure's "full",
        //! memory.pressure's "some" and "full" (memory.pressure is a v2 file: 0 on v1).
        int64_t io_full_us{0}, mem_some_us{0}, mem_full_us{0};
        //! io.stat reads and bytes (all devices); schedstat run delay summed over the engine + worker threads.
        int64_t rios{0}, rbytes{0}, run_delay_us{0};
    } refault;
    //! --log-detail (plan 4 item 7, plan 5 idea 0): what the block's faults held. The worker pool's
    //! run-queue wait (schedstat) and, over the block, the cgroup's io.stat reads, memory.stat
    //! reclaim and memory.pressure "some" stall time, and the store device's disk statistics.
    //! valid with the flag on once the outermost execute()'s window ran; cgroup/dev mark whether
    //! those files opened at all (the line prints their members only then). dev_ep is dev_r_us
    //! at or over Config::fa_episode_us. Glossary: docs/host-exec/valid-line.md.
    struct FaultAttrib {
        bool valid{false};
        bool cgroup{false};
        bool dev{false};
        uint64_t rq_us{0};
        uint64_t rios{0}, rbytes{0};
        uint64_t steal{0}, scan{0}, psi_some_us{0};
        uint64_t dev_r{0}, dev_r_us{0}, dev_w_mib{0}, dev_flush{0};
        bool dev_ep{false};
    } fa;
    //! --log-detail (M2): the flat-cache misses whose lookup found no row -- the reads an
    //! absence filter (plan item 5) would skip -- split by who read: `engine` the engine
    //! thread's backend (the serial pass's and the check's), `awaited` the awaited workers'
    //! runs, `other` the rest of the block's metered readers. Zero with the flag off.
    //! Glossary: docs/host-exec/valid-line.md.
    struct FlatMissAbsent {
        bool valid{false};
        struct Kind {
            uint32_t engine{0}, awaited{0}, other{0}, total{0};
        };
        Kind acc, slot;
    } flat_miss_absent;
    //! --log-detail: the container's absolute memory levels (MiB; max_mib -1 = no limit)
    //! and memory.events deltas since the previous reading (0 on the first), plus the flat
    //! cache's own size. Nothing when the cgroup cannot be read.
    struct Mem {
        bool valid{false};
        int64_t max_mib{0}, cur_mib{0}, anon_mib{0}, file_mib{0}, file_mapped_mib{0}, pagetables_mib{0};
        int64_t high_ev{0}, max_ev{0}, oom_kill{0}, flat_mib{0};
    } mem;
    size_t prewarm_keys{0};  //!< trie paths the speculative pass produced
    //! Speculated transactions not yet run when the serial execution was
    //! released (0 = it waited for all of them).
    size_t spec_left{0};
    //! The release cap asked for by --exec-start-cap-us(-choices) for this block; unset when neither is given.
    //! Under --exec-start-cap random|adapt: the level drawn or learned instead.
    std::optional<uint32_t> exec_cap_us;
    //! --exec-start-cap random|adapt: the arm (1 random, 2 adapt), the level's index (0..3) and the block's gas
    //! bucket (0..7); unset under the fixed mode.
    std::optional<uint8_t> cap_arm, cap_level, cap_bucket;
    //! The width --io-width-choices drew for this block (the cap on its prefetch readers and warm threads); unset
    //! without the flag.
    std::optional<unsigned> io_w;
    //! --warm-stream (flag on or random, speculated block): the arm and its counters; unset otherwise.
    struct WarmStream {
        bool arm{false};
        uint32_t pub{0};   //!< paths a worker queued inside a run (the cancel flush included)
        uint32_t fl{0};    //!< in-run flushes that queued a path
        uint32_t cap{0};   //!< runs that reached the per-run cap
        uint32_t ring{0};  //!< the pass's keys the stream thread took off the ring
        uint32_t drop{0};  //!< the pass's keys dropped at a full ring
    };
    std::optional<WarmStream> ws;
    //! The block's late-sweep arm under --respec-late-sweep random; unset otherwise.
    std::optional<bool> late_sweep_arm;
    //! The block's --read-memo random arm; unset otherwise.
    std::optional<bool> read_memo_arm;
    //! --read-memo: the engine's reads the block memo answered; the workers' entries in it.
    uint32_t memo_hits{0}, memo_puts{0};
    //! The block's --spec-race-serial random arm; unset otherwise.
    std::optional<bool> srace_arm;
    //! The block's --map3-async random arm; unset otherwise.
    std::optional<bool> map3_async_arm;
    //! The block's --fed-defer random arm; unset otherwise.
    std::optional<bool> fed_defer_arm;
    //! The block's --fixed-off-path random arm; unset otherwise.
    std::optional<bool> fixed_off_arm;
    //! The block's --respec-job-gas random arm (1 = used); unset otherwise.
    std::optional<bool> job_gas_arm;
    //! The block's --fold-parts arm when the flag is on or random and the early folds ran; unset otherwise.
    std::optional<bool> fold_parts_arm;
    //! The block's --fold-warm arm when the flag is on or random and the early folds ran; unset otherwise.
    std::optional<bool> fold_warm_arm;
    //! The block's --warm-yield arm when the flag is on or random and the warming ran; unset otherwise.
    std::optional<bool> warm_yield_arm;
    //! The block's --rebase-acct arm when the flag is on or random; unset otherwise.
    std::optional<bool> rebase_acct_arm;
    //! The block's --loop-code-ref arm when the flag is on or random; unset otherwise.
    std::optional<bool> loop_code_ref_arm;
    //! The block's --p4-certain arm when the flag is on or random and a front pass ran; unset otherwise.
    std::optional<bool> certain_arm;
    //! The block's --spec-scout arm when the flag is random or auto; unset otherwise.
    std::optional<bool> scout_arm;
    //! The block's --code-readahead arm when the flag is on or random; unset otherwise.
    std::optional<bool> code_ra_arm;
    //! The block's --extent-prefault arm when the flag is off, slots or random (0 = off, 1 = on, 2 = slots).
    std::optional<uint8_t> extent_pf_arm;
    //! The block's --overcap-chains arm when the flag is on or random and the block was speculated; unset otherwise.
    std::optional<bool> overcap_arm;
    //! The block's --chain-warm arm when the flag is on or random and the block was speculated; unset otherwise.
    std::optional<bool> chain_warm_arm;
    //! The block's --nocap-ahead arm when the flag is on or random and the block has a reuse table; unset otherwise.
    std::optional<bool> nocap_ahead_arm;
    //! The block's --nocap-ahead-adapt arm when that flag is on or random and the block's --nocap-ahead arm is on.
    std::optional<bool> nocap_adapt_arm;
    //! The block's --precompile-cache arm when the flag is on or random; unset otherwise.
    std::optional<bool> pcache_arm;
    std::optional<bool> sweep_in_wait_arm;  //!< --sweep-in-wait off|on|random: 1 = the block's captures were prepared in the wait
    //! The block's --pool-senders arm when the flag is on or random and a front pass ran; unset otherwise.
    std::optional<bool> pool_senders_arm;
    //! The block's --respec-plan-begin-early arm when the flag is on or random; unset otherwise. 1: the plan's
    //! set-up ran in the spec barrier's wait.
    std::optional<bool> plan_begin_early_arm;
    //! The block's --warm-reads arm when the flag is late or random (1 = the read-only paths warm after the reply); unset
    //! otherwise.
    std::optional<bool> warm_reads_arm;
    //! --spec-race-serial on this block: races begun, won by the pass / the worker, ties (pass's run used, worker done
    //! before the cancel), worker runs dropped, the pass's run time in races it won or tied / lost (us).
    struct SerialRace {
        uint32_t n{0}, ser{0}, wkr{0}, tie{0}, dropped{0};
        uint64_t ser_us{0}, wkr_us{0};
    };
    std::optional<SerialRace> srace;
    //! The block's --pass-ahead random arm; unset otherwise.
    std::optional<bool> pa_arm;
    //! --pass-ahead armed on this block (ReuseTable::PassAhead): walkers, captures made, kept / over gas (not run), runs
    //! the pass overtook, times it overtook the walker, the pass's checks held / failed, the walkers' wall time (us).
    struct PassAhead {
        uint32_t walks{0}, ran{0}, kept{0}, gas{0}, late{0}, behind{0}, held{0}, failed{0};
        uint64_t busy_us{0};
    };
    std::optional<PassAhead> pa;
    //! The block's --walker-never random arm; unset otherwise.
    std::optional<bool> wn_arm;
    //! --walker-never armed (ReuseTable::WalkerNever): captures published, the pass's checks held / failed, runs the
    //! pass took first, captures taken back and run again (the map moved), the walker's wall (us), the gas its
    //! published captures used.
    struct WalkerNever {
        uint32_t run{0}, held{0}, failed{0}, late{0}, redo{0};
        uint64_t us{0}, gas{0};
    };
    std::optional<WalkerNever> wn;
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
    //! Shared code-analysis cache, during this block (all threads).
    uint64_t code_hits{0}, code_misses{0};
    std::string reuse_first_mismatch;
    std::string reuse_top_conflicts;  //!< the most frequent failed observations
    size_t prefetched{0};  //!< trie positions the prefetch touched
    size_t node_cache_size{0}, node_cache_hits{0}, node_cache_misses{0};
    //! The cross-block node cache (SharedNodeCache) during this block: the
    //! warming threads' hits and misses, then what it holds after the block;
    //! and the entries it evicted for room while the block ran (the clock's
    //! second pass over an entry; the flat cache's own count is flat_evictions).
    size_t shared_node_hits{0}, shared_node_misses{0};
    size_t shared_node_entries{0}, shared_node_bytes{0};
    size_t shared_node_evict{0};
    //! Nodes one storage owner lost for its per-owner cap during the block;
    //! and, over the process's life, its blocks written at VALID and its
    //! targeted unwinds.
    size_t shared_owner_evict{0};
    uint64_t shared_wt{0}, shared_targeted{0};
    //! The flat-state cache (FlatCache) during this block, all threads: rows it
    //! answered (hits) and rows that went to mdbx and were offered back (misses),
    //! per kind; the hits of the serial pass alone; and what it holds.
    size_t flat_acc_hits{0}, flat_acc_misses{0}, flat_slot_hits{0}, flat_slot_misses{0};
    size_t flat_code_hits{0}, flat_code_misses{0};
    size_t flat_main_acc_hits{0}, flat_main_slot_hits{0}, flat_main_code_hits{0};
    //! ...and what those answers took, per kind, in microseconds. Not on the line: the
    //! line's `db_*` waits are the database's alone (valid-line.md), and these are the
    //! other half of the same windows in DbHostBackend::ReadStats, kept so a test can
    //! check the pair against the serial pass's own meter.
    uint32_t flat_main_acc_hit_us{0}, flat_main_slot_hit_us{0}, flat_main_code_hit_us{0};
    size_t flat_entries{0}, flat_bytes{0};
    //! Rows evicted for room during the block; and, over the process's life, the scans
    //! of the slot table that a deleted account made necessary, and the times the whole
    //! cache was dropped (a reorg, a diff, a failed block).
    size_t flat_evictions{0};
    uint64_t flat_wipes{0}, flat_clears{0};
    //! Rows a single owner lost for its per-owner cap during the block; and,
    //! over the process's life, the blocks written into the cache at VALID and
    //! the targeted unwinds applied (nothing dropped).
    size_t flat_owner_evictions{0};
    uint64_t flat_wt{0}, flat_targeted{0};
    //! Database reads execution issued (unique keys, DirectState dedups)
    //! and the time spent waiting for them (Micros::db_account/db_slot/db_code).
    //! With the flat cache on,
    //! the reads it answered are not database reads: only the misses count, and only
    //! their time is in those figures; the answers the cache gave cost the
    //! flat_main_*_hit_us above.
    size_t db_accounts{0}, db_slots{0}, db_codes{0};
};

}  // namespace zilkworm::host
