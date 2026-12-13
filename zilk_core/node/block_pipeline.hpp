// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The single writer: decode -> execute -> root check -> witness -> commit.
// See docs/host-exec/impl/08-block-pipeline.md.

#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <filesystem>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <vector>
#include <string>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/protocol/validation.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/dev/parallel_folds.hpp>
#include <zilk_core/node/block_outcome.hpp>
#include <zilk_core/node/cap_adapt.hpp>
#include <zilk_core/node/nocap_ahead.hpp>
#include <zilk_core/node/ancestor_cache.hpp>
#include <zilk_core/node/absence_filter.hpp>
#include <zilk_core/node/bal_recorder.hpp>
#include <zilk_core/node/cache_persist.hpp>
#include <zilk_core/node/catchup_batch.hpp>
#include <zilk_core/node/collecting_node_sink.hpp>
#include <zilk_core/node/commit_runner.hpp>
#include <zilk_core/node/block_read_memo.hpp>
#include <zilk_core/node/certain_prefetch.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/front_pass.hpp>
#include <zilk_core/node/mem_pressure.hpp>
#include <zilk_core/node/memory_budget.hpp>
#include <zilk_core/node/thread_pool.hpp>
#include <zilk_core/node/txpool.hpp>
#include <zilk_core/node/read_meter.hpp>  // the device inflight meter
#include <zilk_core/node/prewake.hpp>     // --prewake
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/pipeline_util.hpp>  // CgroupSample (--log-detail §1.7.4)
#include <zilk_core/node/fault_attrib.hpp>   // the fa meter (plan 4 item 7)
#include <zilk_core/node/prefetch.hpp>
#include <zilk_core/node/reaper.hpp>
#include <zilk_core/node/fill_warm.hpp>
#include <zilk_core/node/warm_recorder.hpp>
#include <zilk_core/node/warm_refill.hpp>
#include <zilk_core/node/witness_recorder.hpp>
#include <zilk_core/node/witness_store.hpp>
#include <zilk_core/node/write_coalescing.hpp>

namespace zilkworm::host {

class EarlyFoldPool;

using ::silkworm::Block;
using ::silkworm::ChainConfig;

//! How one block's write set lands, resolved once per block (BlockPipeline::plan_block).
struct BlockPlan {
    //! per_block: commit_now; batch: the batch's flush thread lands it; overlay_only: no-commit, nothing lands.
    enum class Commit : uint8_t { per_block, batch, overlay_only };
    Commit commit{Commit::per_block};
    bool defer_witness{false};     //!< before the recorder's over_budget
    bool root_writes_only{false};  //!< before the recorder's over_budget
    bool on_overlay() const noexcept { return commit != Commit::per_block; }
};

//! How the speculative pass gives out a block's transactions (spec_chains.hpp): sender chains, claimed by its
//! workers as they free up.
class BlockPipeline {
  public:
    //! How one block went, as execute() reports it to the engine API and the VALID line prints it
    //! (block_outcome.hpp): the member alias keeps every use of the name BlockPipeline::Outcome.
    using Outcome = zilkworm::host::Outcome;

    //! The pipeline's test-only hooks, in one place: what a test sets (the production node never does) to hold
    //! or count what the pipeline is doing, and to force the fallback re-run (reuse_fallback_every). The
    //! pipeline holds only a pointer to this (Config::test_hooks), so a test keeps the object alive for as
    //! long as it runs the pipeline.
    struct TestHooks {
        //! Called on a respec thread before each transaction it runs again, with its index.
        std::function<void(uint32_t)> respec_probe_for_test;
        //! Called with each path the speculative warming is about to warm, on the thread that warms it (the
        //! second pass, over the serial pass's keys, is not hooked). A test makes it slow to stand in for a cold read.
        std::function<void(const prefetch::PathJob&)> warm_probe_for_test;
        //! --warm-reads: called beside warm_probe_for_test with the class a path is warmed in (0 read-only, 1 written in
        //! the block, 2 the read-only paths after the reply); the late drain's calls are this hook alone.
        std::function<void(const prefetch::PathJob&, uint8_t)> warm_class_probe_for_test;
        //! Called with the index of each transaction a speculative worker is about to run, on the thread that
        //! runs it. A test makes it slow to stand in for what the transaction costs, and counts what ran.
        std::function<void(size_t)> spec_run_probe_for_test;
        //! --chain-warm: called on a warm-only run's thread with its tx index, before it runs (false) and after (true).
        std::function<void(size_t, bool)> chain_warm_probe_for_test;
        //! Called by a speculative worker before every read its state sends to the database -- (0: an account,
        //! 1: a slot, 2: code; the address, and the slot or the code hash) -- and by nothing else (not the serial pass, not
        //! the pool's rounds). A test or a harness makes it slow to stand in for a cold read (a drive in a slow state). It
        //! must not throw: it is called from the backend's noexcept reads.
        std::function<void(unsigned, const evmc::address&, const evmc::bytes32&)> spec_read_probe_for_test;
        //! --spec-scout: called on the reading thread for every placeholder a scout run is answered. Must not throw.
        std::function<void()> scout_placeholder_for_test;
        //! --io-width-choices: called on the engine thread with the number of prefetch readers a block runs (once per
        //! block whose prefetch had jobs).
        std::function<void(unsigned)> prefetch_width_probe_for_test;
        //! --spec-scout: every scout-mode code read is a placeholder, even a cached one (accounts stay real).
        bool scout_code_miss_for_test{false};
        //! --pass-ahead: the engine thread holds this long after starting the walker (a long raced tx).
        uint32_t pass_ahead_hold_us{0};
        //! --walker-never: the engine thread holds this long after starting the walker (before the pass).
        uint32_t walker_never_hold_us{0};
        //! --nocap-ahead: the serial pass sleeps this long after it starts a walk (so the walk is seen to finish).
        uint32_t nocap_ahead_hold_us{0};
        //! Treat every Nth block whose execution applied captures (or used the node cache)
        //! as failed after the fold, so the re-run path is exercised on real blocks. 0 = never.
        uint32_t reuse_fallback_every{0};
        //! An early fold starts at the account's first write, so every later write voids it.
        bool early_fold_first_write{false};
        //! A fold thread waits this long before each early fold.
        uint32_t early_fold_delay_us{0};
        //! A begun early fold waits until the check takes it (and is never taken back): awaiting is certain.
        bool early_fold_hold_for_test{false};
        //! The first early fold (a part, with --fold-parts) comes back unclean, so the check folds it again.
        bool early_fold_unclean_for_test{false};
        //! The serial pass waits for every early fold started, so the check finds them done.
        bool early_fold_settle{false};
        //! Every early fold the check takes names a wrong storage root.
        bool early_fold_wrong_root{false};
        //! The account fold on the workers, when used, names a wrong root.
        bool account_fold_wrong_root{false};
        //! 1: the root-writes-only check names a wrong root, so the verdict's refold finds the header's; 2: and the refold meets a fault.
        uint8_t verdict_refold_seam{0};
        //! --log-detail's fa meter reads this cgroup directory instead of resolving the process's own.
        std::string fa_dir;
        //! --log-detail's fa meter reads this device stat file instead of the store's device.
        std::string fa_dev_stat;
    };

    struct Config {
        // Defaults here are minimal and test-friendly: the [node] tests build a pipeline from
        // Config{} and rely on them. The production defaults live in cli/z6m_node.cpp.
        const ChainConfig* chain{nullptr};
        Block genesis{};
        std::string network{"Mainnet"};  // name in test::kNetworkConfig, for the bundle
        bool emit_witness{true};
        //! Record each block's EIP-7928 access list as it runs (bal_recorder.hpp) and store it with the
        //! block (HostDb `bal`, the undo journal's retention). Cheap: appends on the serial pass, one sort at
        //! the end.
        enum class Bal : uint8_t { kAuto, kOn, kOff };
        Bal record_bal{Bal::kOn};  // test-friendly; the node's default is kAuto (cli/z6m_node.cpp)
        bool bal_on(evmc_revision rev) const {
            return record_bal == Bal::kOn || (record_bal == Bal::kAuto && rev >= EVMC_AMSTERDAM);
        }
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
        //! With prewarm_threads and pool_prewarm_threads this is cut at construction
        //! if the pool threads and these readers
        //! could not hold a slot each in the database's reader table (the
        //! pool's threads keep one for life): see fit_reader_budget.
        unsigned prefetch_threads{16};
        //! --io-width-choices: each block draws one of these as the most prefetch readers and warming threads that take
        //! work (its own salted hash of its number, uniform, independent of the other arms); the rest idle for the block,
        //! no thread churn. Caps prefetch_threads and warm_width (and the after-reply drain's kWarmLateWidth). VALID
        //! line io_w. Empty = off: every thread, as without the flag. Entries >= 1.
        std::vector<unsigned> io_width_choices;
        //! Speculatively execute the block's transactions on this many threads
        //! against the parent state before the real, serial execution, purely
        //! to pull their read set (flat rows and code) into the page cache and
        //! to learn the trie paths to prefetch while the real execution runs.
        //! Results are discarded. 0 or 1 = off. Only a block that can still be
        //! valid is speculated, and no thread is given more transactions than
        //! the block's gas limit could hold (SpecLimits, spec_pass.hpp).
        unsigned prewarm_threads{16};
        //! --front-overlap: the per-transaction front work of an engine_newPayload
        //! (RLP decode, the raw-byte transaction hash, sender recovery) runs on a
        //! pool of its own while the engine thread goes on to the withdrawals, the
        //! transactions root, the header hash, the engine lock and the ancestors;
        //! execute() joins the pass where the senders used to be recovered, so
        //! speculation starts as soon as they are in. Nothing the payload answers
        //! changes: every side effect stays gated on the blockHash check, which the
        //! engine thread still makes itself, and the results are the same bytes.
        bool front_overlap{false};
        //! The trie-path prefetch after the speculative pass walks only the paths the shared warming did not walk
        //! (--prefetch-skip-warmed): it re-walked ~3,000 of ~3,600 per block, every one a node-cache hit. Only when the
        //! warming drained every path it was given; otherwise the whole list, as before. Warming only: no answer changes.
        bool prefetch_skip_warmed{false};
        //! The most threads that warm trie paths at the same moment; the others that are done wait
        //! for a place (no CPU, no read), and a thread that has a place keeps it from one chunk of paths to the next.
        //! A thread in a cold path has a read on the drive, so this is the queue depth the warming adds, beside the
        //! speculative pass's own (some 12 at the start): the drive answers at its usual latency up to 16-32 reads in
        //! flight and slower past that, and two of the three slow states the probe saw began inside its 64-deep bursts
        //! (docs/host-exec/speed-loop.md, "Drive queue-depth probe"). 0: no limit, every thread that is done warms.
        unsigned warm_width{24};
        //! Re-speculation (respec.hpp). Needs a speculative pass with reuse (reuse_mode), and the serial pass started only
        //! once every worker has run (no exec_start_cap_ms/_us/_us_choices; with the race it plans on the captures that
        //! have published): else the block gets respec_mode 2 on the
        //! VALID line and runs as if off. The transactions whose first capture the version map says will fail its check are
        //! run again on `respec_threads` threads of their own, against the state the earlier ones are predicted to leave,
        //! and the serial pass tries that second capture first. Every observation of it is validated like a first one's:
        //! what is applied does not depend on the prediction, which can only be wrong in the way of costing a run.
        bool respec{false};
        //! Threads for it, kept for life and each holding a database reader slot (fit_reader_budget). They run only while
        //! the serial pass does, beside the speculative workers' trie-path warming, which takes no CPU while it waits for the
        //! drive. 0 = off.
        unsigned respec_threads{8};
        //! The serial pass waits for a second capture that a thread is making at most this long (microseconds), and at most
        //! `respec_wait_budget_us` in all in a block, and then executes the transaction itself (a transaction no thread has
        //! started is not waited for: the pass takes it off the queue and executes it), so that a run that is behind can never
        //! stall the block. A wait is worth it because what is left of a run that has begun is never more than the execution
        //! it saves; the budget is for a thread that is not getting the CPU.
        uint32_t respec_wait_limit_us{1000};
        uint32_t respec_wait_budget_us{6000};
        //! --respec-claim-grace-us: when the serial pass finds a queued second capture -- under the race it can reach a
        //! transaction before a thread has claimed the job -- it gives the threads this long (microseconds; 0: never, the
        //! pass takes the job at once as it always did) to claim it, and then waits for the run as it waits for one that
        //! is being made. The wait spends `respec_wait_budget_us`. A claim saves the pass its execution of the
        //! transaction; an expired grace costs its time and changes nothing.
        uint32_t respec_claim_grace_us{0};
        //! --never-meter: step 0 of the predicted-no-job walker. Per never-queued serial re-execution, the VALID
        //! line's `reexec_tx` row adds the plan's reason it got no job (ReuseTable::NeverWhy), the lead from the
        //! plan's decision to the loop's arrival, and the run's wall (w, ld, ru). Needs --log-detail; nothing
        //! reads it, the default path is unchanged.
        bool never_meter{false};
        //! --respec-late-sweep: with the race the plan's sweep finds only the first captures published by the cap, and
        //! the transactions whose workers are still running get no prediction and no second capture -- the serial pass
        //! executes them (the "missed" of the VALID line). On, the sweep is kept going after the cap, on a thread of the
        //! re-speculation's pool beside its workers: a first capture that publishes is predicted and queued as it comes,
        //! until every one is consumed or the block is over. One the serial pass has passed is left to the map as it
        //! stands (the pass has said what it did, or will say it). Every capture the plan grows this way is checked like
        //! any other: a late or wrong prediction wastes work, never the block. The sweeping takes one of the
        //! re-speculation pool's threads for as long as it runs, so it wants at least two (`--respec-threads`): a pool
        //! of one sweeps first and works only after.
        bool respec_late_sweep{false};
        //! --respec-late-sweep random: each block draws on/off (a hash of its number) and its VALID line says which
        //! (late_sweep). Wins over respec_late_sweep.
        bool respec_late_sweep_random{false};
        //! --respec-plan-begin-early: the re-speculation plan's set-up (the table's round-two slots, the maps' room,
        //! the callbacks) runs on the engine thread inside the spec barrier's wait, where it is idle, instead of after
        //! it; the sweep follows the barrier, so the plan is the same except that a block the cap releases sweeps
        //! up to the set-up's wall earlier (more captures left to the late sweep). A plan that then cannot run is
        //! undone. Needs --respec and a speculative pass. Random: per block, VALID line respec_plan_early 0/1,
        //! meter us.parts respec_begin_us (respec_map_us stays the plan's whole wall).
        bool respec_plan_begin_early{false}, respec_plan_begin_early_random{false};
        //! --sweep-in-wait: in the spec barrier's wait, on the engine thread, each first capture that has published has
        //! its writes prepared for the version map (VersionMap::prepare: the diff's index, the code's hash, the map's
        //! places); the plan's sweep at the release applies them in transaction order instead of inserting, and predicts
        //! as always, so its predicted and queued sets are the ones without the flag. The plan's set-up runs in the wait
        //! too (as --respec-plan-begin-early's). Needs --respec and a speculative pass. Random: per block, VALID line
        //! sweep_in_wait 0/1, us.parts respec_sw_wait_txs/respec_sw_wait_us (--sweep-meter).
        bool sweep_in_wait{false}, sweep_in_wait_random{false};
        //! --read-memo: the engine reads the block's worker answers (BlockReadMemo) before the flat cache.
        bool read_memo{false};
        //! --read-memo random: each block draws on/off (a hash of its number); the VALID line says which (read_memo).
        bool read_memo_random{false};
        //! --note-after-reply: the engine API's post-execute bookkeeping (the probe, the notes, the pool's
        //! settled mark, the VALID line) runs after the reply has gone out. random: each block draws.
        bool note_after_reply{false};
        bool note_after_reply_random{false};
        //! --map3-async: the third round's second map (map3_) is filled by a job of the re-speculation's pool, in the
        //! sweep's transaction order, instead of on the engine thread inside the plan's sweep. The third round and the
        //! serial pass's fed hook wait for it (the map content is what it is without the flag). No effect without
        //! --respec-rounds 3 and the re-speculation's pool.
        bool map3_async{false};
        //! --map3-async random: each block draws on/off (a hash of its number) and its VALID line says which (map3_async).
        //! Wins over map3_async.
        bool map3_async_random{false};
        //! --fed-defer: the fed hook's twice-updated supersede runs on the reader of that map (the third round's
        //! worker), not on the serial pass's thread; the map the second round reads is still superseded on the fed
        //! thread. No effect without --respec-rounds 3 and the re-speculation's pool.
        bool fed_defer{false};
        //! --fed-defer random: each block draws on/off (a hash of its number) and its VALID line says which (fed_defer).
        //! Wins over fed_defer.
        bool fed_defer_random{false};
        //! --fixed-off-path: the commit runs on one parked worker (no thread per block), and the recorders are
        //! swapped for fresh ones with the old freed by the reaper. Random: per block, VALID line fixed_off.
        bool fixed_off_path{false};
        bool fixed_off_path_random{false};
        //! --respec-job-gas used: admit a second capture on the gas the first capture used, not the gas declared (respec.hpp kMaxJobGas).
        bool respec_job_gas_used{false};
        //! --respec-job-gas random: each block draws limit/used (a hash of its number); its VALID line says which (job_gas).
        //! Wins over respec_job_gas_used.
        bool respec_job_gas_random{false};
        //! --sweep-meter: the plan's sweep metered (us.parts respec_sw_*, four spans of respec_map_us). Default off:
        //! the reading costs the sweep ~4 clock reads per transaction (~0.03 ms a block).
        bool sweep_meter{false};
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
        //! The test-only hooks (`TestHooks` above); null in production. The pipeline holds the pointer,
        //! not the object: a test keeps the object alive for as long as it runs the pipeline.
        const TestHooks* test_hooks{nullptr};
        //! Trie nodes kept across blocks, in accounted bytes (SharedNodeCache).
        //! The warming threads read them before mdbx and fill them from mdbx.
        //! 0 (the default) turns the cache off and leaves every read as it was.
        size_t shared_node_cache_bytes{0};
        //! Flat state (accounts, storage slots, code) kept across blocks, in accounted
        //! bytes (FlatCache). Every read of a row that would go to mdbx -- the
        //! speculative workers', the serial pass's, the pool rounds' -- asks it
        //! first and offers it what mdbx answers, and each
        //! commit updates it from the block's write set. 0 (the default) turns it off
        //! and leaves every read as it was.
        size_t flat_cache_bytes{0};
        //! H1: the block's written rows and nodes go into the cross-block caches
        //! at VALID -- when the block is answered -- instead of only when its
        //! commit lands (80-130 ms later on the live node), so the next block
        //! reads them hot. The caches' tags move at VALID; a commit that fails
        //! leaves the tag wrong and the next refresh_head() drops the caches,
        //! as it always did on a failed commit. Off by default: apply() at the
        //! commit is today's behaviour.
        bool cache_write_through{false};
        //! --pool-fill-keep: a pool round's flat-cache fills survive commits that did not write their key. Off: dropped.
        bool pool_fill_keep{false};
        //! H1: an unwind or a reorg leaves the cross-block caches alone except
        //! for the keys the rolled-back blocks' undo records name, which are
        //! brought back to what the database is restored to. Off by default:
        //! both caches are dropped whole (today's behaviour).
        bool cache_targeted_unwind{false};
        //! The eviction policy of both caches: kClock (the default, second
        //! chance per shard) or kS3Fifo (a probation queue of a tenth, a main
        //! queue, two-bit counters; a key seen once leaves through probation).
        CachePolicy cache_policy{CachePolicy::kClock};
        //! The share of the slot table and of the trie-node cache that one
        //! storage contract may hold; beyond it, that owner's own oldest
        //! entries go first. Percent of the cache's own budget; 0 (the
        //! default) = no cap, today's behaviour. The account trie is exempt.
        size_t cache_owner_cap_pct{0};
        //! --exec-start-cap: fixed (the ms/us/choices cap, today's behaviour), random (a uniform draw from CapAdapt's
        //! levels per block), adapt (a level learned per gas bucket), adapt-ab (per block either adapt's level or the
        //! fixed cap): CapMode and the choice in cap_adapt.hpp. All but fixed leave cap_arm/cap_level/cap_bucket.
        CapMode exec_start_cap{CapMode::kFixed};
        //! --exec-start-cap adapt/adapt-ab: where the learner's table persists across restarts (the --cache-persist
        //! dir's cap-adapt.bin, which the CLI derives). Empty = no persistence.
        std::string exec_cap_table;
        //! Release the serial execution once the speculative pass has run this long, instead of waiting for the
        //! slowest worker; the rest keep running alongside it. With the race (--spec-race) the release is at this
        //! cap (4 ms when it is unset). 0 = no cap.
        uint32_t exec_start_cap_ms{0};
        //! The same cap in microseconds (--exec-start-cap-us); wins over exec_start_cap_ms. Every cap is counted from
        //! the start of the speculation stage (before its setup; us.spec_setup is the part of it before the launch). 0 = release at once, the
        //! workers run beside the serial pass. Unset: exec_start_cap_ms (the race's 4 ms when that is 0 too).
        std::optional<uint32_t> exec_start_cap_us;
        //! --exec-start-cap-us-choices: each block draws one of these as its cap (its own salted hash, uniform, independent
        //! of the other arms) and the VALID line says which (cap_us). Wins over exec_start_cap_us. Empty = off.
        std::vector<uint32_t> exec_start_cap_us_choices;
        //! Keep what the speculative pass produced per transaction and let the
        //! serial pass check it: 0 = off, 1 = shadow (validate, execute anyway
        //! and compare; changes nothing), 2 = apply (a capture whose every
        //! observation still holds is applied instead of executed).
        uint8_t reuse_mode{0};
        //! With reuse on (--reuse-speculation on): release the serial pass at the barrier's cap (exec_start_cap_us_choices,
        //! exec_start_cap_us, exec_start_cap_ms, 4 ms when all are unset) instead of waiting for every worker, and let it run beside the workers still
        //! going: it takes each capture as it is published, waits -- at most spec_race_wait_us, and
        //! spec_race_budget_us in all for a block -- for one that is still being made (ReuseTable::capture_for_serial),
        //! and executes what no worker has begun. What the workers go on to publish behind it is never read. The
        //! re-speculation plans on the captures that have published; the runs it starts for the rest are wasted,
        //! never wrong.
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
        //! --spec-race-serial: where the pass would wait with no limit for a capture being made (reexec cap set), it runs
        //! the transaction itself beside the worker; the first to finish wins, the loser's run is dropped.
        bool spec_race_serial{false};
        bool spec_race_serial_random{false};  //!< each block draws on/off (VALID `srace`); wins over spec_race_serial
        //! --pass-ahead (needs the serial race and the re-speculation): while the pass races a tx, one walker runs the
        //! txs after it on the version map; the pass tries what it made first (respec.hpp walk_ahead). Random: VALID `pa`.
        bool pass_ahead{false}, pass_ahead_random{false};
        //! --walker-never (needs the re-speculation): from the plan on, one thread runs the never-queued txs in order on the
        //! version map, no gas cap; the pass checks what it made first (respec.hpp walk_never). Random: VALID `wn`.
        bool walker_never{false}, walker_never_random{false};
        //! With reuse on: a field is compared only where the transaction
        //! observed it. EIP-7702 authorizations no longer make every field of every
        //! account exact (the authorities' nonces still are), and the sender's
        //! balance is its validation threshold, not a read. Off: the exact sender
        //! balance and the strict EIP-7702 check, as before.
        bool reuse_per_field{false};
        //! --prewake: wake the idle per-block threads (the speculative/front/respec
        //! pools, the certain readers, the early folds) at a newPayload request's first
        //! bytes, so their cores have left the deep C-states of an idle wait before the
        //! work arrives, and touch engine_cpu from a pinned thread. Off: nothing.
        Prewake::Mode prewake{Prewake::Mode::kOff};
        //! Pin the thread that executes blocks to this CPU (-1 = no pinning)
        //! while it executes one: the serial pass gets a core of its own while
        //! the speculative workers run beside it. The threads it starts leave
        //! the pin (commit, speculation).
        int engine_cpu{-1};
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
        //! --pool-warm-rank first: rank a sender by its first cold transaction's effective tip, not the best in its chain.
        bool pool_warm_rank_first{false};
        //! --pool-warm-sender-cap n: pre-execute at most n transactions of one sender per head (0 = its whole chain).
        uint32_t pool_warm_sender_cap{0};
        //! --pool-warm-gas-mult x: stop a head's pre-execution once the transactions it selected declare x times the
        //! head's gas limit (0 = no cap; also off until the first block has given the gas limit).
        double pool_warm_gas_mult{0};
        //! --pool-warm-max-age n: leave out of pre-execution a transaction older than n heads since
        //! the pool added it (0 = no cap; the pool keeps it).
        uint32_t pool_warm_max_age{0};
        //! --mem-pressure-adapt on: read the cgroup once per block (not only with --log-detail) and keep
        //! the pressure figures on the VALID line (mem_pressure.hpp).
        bool mem_pressure_adapt{false};
        //! --pool-warm-dump n: at a head whose prewarm budget ran out, print what the rounds selected
        //! (pool_warm_dump.hpp), at most once per n heads, and at the next head which of it left the pool. 0 off.
        uint32_t pool_warm_dump{0};
        std::function<void(const std::string&)> pool_warm_dump_sink;  //!< test only: default is the log
        //! --absent-filter off|on|verify: the absence filter over the store's flat
        //! keys (absence_filter.hpp). on: a flat-cache miss it answers "absent"
        //! skips mdbx; verify: that answer is cross-checked in mdbx (0 false
        //! negatives is the gate). Off: no filter, no build, no line member.
        AbsenceFilter::Mode absent_filter{AbsenceFilter::Mode::kOff};
        //! --absent-build-pressure: cgroup reclaim pages/s above which the build scan pauses (AbsentPacer); 0 = never.
        uint64_t absent_build_pressure{AbsentPacer::kPressurePerSec};
        std::string warm_record;               //!< --warm-record <dir>: record read keys, rewarm them at start (warm_recorder.hpp); empty = off
        uint64_t warm_record_bytes{0};         //!< --warm-record-gib; 0 = memory total / 4
        unsigned warm_record_threads{8};       //!< --warm-record-threads
        double warm_record_halflife{300};      //!< --warm-record-halflife, blocks
        uint64_t warm_record_snapshot_s{600};   //!< --warm-record-snapshot-s, 0 = at stop only
        uint64_t warm_record_ahead_max{kWarmRecordAheadMax};  //!< --warm-record-ahead-max, blocks
        SnapIo warm_snap_io{SnapIo::kBuffered};  //!< --warm-snap-io buffered|direct|random
        //! --warm-refill on: at start, fill the in-process flat cache from the warm record's
        //! ranked keys (warm_refill.hpp); replaces the warm record's page-cache rewarm.
        bool warm_refill{false};
        unsigned warm_refill_threads{8};       //!< --warm-refill-threads (the design: 8 on A, 4 on B)
        uint64_t warm_refill_pressure{AbsentPacer::kPressurePerSec};  //!< cgroup reclaim pages/s that pause it
        bool warm_refill_slot_window{false};   //!< --warm-refill-slot-window (node B): reads only in the slot's quiet part
        uint64_t warm_refill_paths{0};         //!< --warm-refill-paths on: top-tier keys whose paths a cold node cache walks
        //! --fill-warm on: a low-priority thread reads contract code into the page
        //! cache while the container has headroom (fill_warm.hpp). Off: no thread.
        bool fill_warm{false};
        uint64_t fill_warm_free_bytes{3ull << 30};  //!< --fill-warm-free-gib: memory.max - memory.current the fill keeps
        double fill_warm_mibps{8};                 //!< --fill-warm-mibps: code bytes a second the fill reads; 0 off
        double fill_warm_psi{5};                   //!< --fill-warm-psi: cgroup io.pressure "some avg10" backoff, percent
        uint64_t fill_warm_max_bytes{2ull << 30};  //!< --fill-warm-max-gib: bytes the fill may read; 0 unbounded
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
        //! The batched catch-up commit (--catchup-commit-batch N; catchup_batch.hpp
        //! is the design and the contract; the value shapes which block goes where):
        //!   1  the per-block commit, as ever (the overlay is not engaged)
        //!   0  no-commit mode: every block -- catch-up and newPayload alike --
        //!      joins the overlay and nothing is ever written to the database;
        //!      the node says so at startup. Kills and exits drop what is
        //!      pending, which is what makes the same payloads an A/B rig.
        //!  >=2 catch-up blocks batch. A payload that extends the head executes
        //!      on the overlay too; only a call that will act below the head
        //!      (a side payload, a forkchoice that does not name the head) has
        //!      the pending batch land first.
        uint32_t catchup_commit_batch{1};
        //! The run's batch is the auto shape: the node chose it (the bare
        //! line's default, `--catchup-commit-batch auto`, or `auto` on the
        //! mem-gb flag alone, which turns batching on at the auto cap). Only
        //! this shape holds the block cap as a hard promise at every block
        //! start (CatchupBatch::over_block_cap); an explicit N keeps the
        //! flush-lags-execution shape the flag always had.
        bool catchup_commit_batch_auto{false};
        //! The overlay's accounted bytes that force a commit before the block
        //! count does (--catchup-commit-mem-gb). 0: unbounded.
        size_t catchup_commit_mem_bytes{0};
        //! --catchup-commit-mem-gb auto: the bound is the machine's live
        //! memory (memory_budget.hpp), re-derived on the engine thread at each
        //! block start -- catchup_commit_mem_bytes is then only what the first
        //! derivation starts from. The budget treats the page cache execution
        //! reads through as a cost: the overlay may hold a quarter of the
        //! machine (cgroup limit when one applies, else MemTotal) less the
        //! process's RSS and a reserve, clamped, and it drops to the floor
        //! while the kernel reports memory-pressure stalls.
        bool catchup_commit_mem_auto{false};
        //! Meter, for every block that lands, how many of its trie-node, account and slot row writes the 8 and the 32
        //! blocks before it also made: the share a node that commits every K blocks would not have to write
        //! (write_coalescing.hpp). Runs on the commit thread once the commit has landed: about 1 ms and 10-20 MB. The
        //! figures ride the next VALID line. The next block's execute() joins that thread, so with blocks back to back
        //! (a catch-up) the ms is on the way, which is why it is off unless asked for.
        bool coalesce_meter{false};
        //! The pool's sender pass (the parallel_for before the speculative
        //! pre-execution) hashes each transaction's signing RLP in a 4-way
        //! batch of equal-length lanes (Transaction::recover_senders) instead
        //! of the per-transaction scalar sender() call (--sender-batch-hash).
        //! Not measured at block level, so it is off by default; off is the
        //! per-transaction claiming the pass always ran.
        bool sender_batch_hash{false};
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
        //! is in dev/parallel_folds.hpp). It rides the workers of --parallel-folds (parallel_folds_setting): without them it
        //! does nothing (acct_fold_mode 2 on the VALID line). The root, the rows and their order, the unlinks, the nodes the
        //! witness gets and every counter are the serial fold's; a block it cannot split that way (a deleted account, a root
        //! that is not a branch, too few updates) is folded on the engine thread as before.
        bool parallel_account_fold{false};
        //! --acct-fold-deletes: a block that deletes an account is split too (writes-only fold, notes off).
        bool acct_fold_deletes{false};
        //! With it: fewer account updates than this in a block and its account fold stays on the engine thread (not a flag of
        //! the node; the tests set it to 0 so that small blocks are split too).
        size_t account_fold_min_updates{::silkworm::cmd::state_transition::kParallelAccountFoldMinUpdates};
        //! The witness assembled after VALID instead of before it (--witness-defer): on the thread that commits the block,
        //! before the commit, from the recorder (which the next block resets only after sync() has joined that thread). It
        //! is servable once that thread has staged it, a few ms after the reply. A witness that cannot be assembled then
        //! cannot send the block to the re-run that the pre-reply path takes (the reply has gone): the block has no witness
        //! and the line says so (wit_defer_mode 3).
        bool witness_defer{false};
        //! --root-writes-only: with the witness deferred, the reply needs only the root. The prefetch and the fold before
        //! the reply then walk the written keys' paths only, and the fold notes no nodes; after the reply, on the commit
        //! thread before the deferred witness, a second check runs today's full fold (read-only proof walks included, notes
        //! on) for its notes, and the write set, its undo journal and the body RLP are collected there too. The root before
        //! the reply is the same either way, and so is every row the fold puts; what moves is the witness's node reads and
        //! the checks they make. A read-only pre-value the flat state got wrong is then caught after the reply (logged, and
        //! counted on the next line as rwo_root_bad) instead of forcing a re-run. Only with witness_defer, and only with a
        //! commit thread (async_commit) does it take work off the reply's path.
        bool root_writes_only{false};
        //! --early-storage-fold (docs/host-exec/early-fold.md); needs the parallel folds, the captures and root_writes_only.
        bool early_storage_fold{false};
        //! The early-fold threads (--early-fold-threads).
        unsigned early_fold_threads{3};
        //! --fold-parts: an early fold of >= kFoldPartsMinSlots slots runs as 16 top-nibble parts; random: per block,
        //! VALID line fold_parts. Wins: random over fold_parts.
        bool fold_parts{false}, fold_parts_random{false};
        //! --fold-warm: the prefetch leaves a covered account's written slots out only when its early fold is done
        //! (every part too); a started-but-not-done fold's slots are warmed like any other account's. Random: per
        //! block, VALID line fold_warm, meter us.parts fold_warm_slots. Needs --early-storage-fold and the prefetch.
        bool fold_warm{false}, fold_warm_random{false};
        //! --warm-yield: from the prefetch stage's start until its join (the launcher's) the shared warming takes no new path:
        //! each warm thread finishes the path in hand and returns, so the payload's prefetch reads are not issued behind warm
        //! reads on a slow drive; the paths not warmed are counted, not walked (the prefetch walks what the payload needs).
        //! Random: per block, VALID line warm_yield, meters us.parts warm_yield_us/_jobs/_bypass. Needs shared warming
        //! (a speculated block) and the prefetch.
        bool warm_yield{false}, warm_yield_random{false};
        //! --warm-join-meter: the warm items in hand at the pre-root join (blocks with pf_join >= 0.3 ms), each
        //! kind/gas/us past the stop, and the fold/root hits on the node-cache fills it made after the stop.
        //! Step 0 of design/replan-1212.md §2.2. Atomics on the path; VALID line "wjm" object. Needs the full line.
        bool warm_join_meter{false};
        //! --warm-stream: a worker publishes its run's new keys' paths every 32 keys inside the run (<= 4096 a run), to the
        //! written class (the journal fills at the tx's end), and at a race cancel; the pass's own runs feed an SPSC ring that a stream thread offers to the read-only queue
        //! (--warm-reads now only). Cache-only. Random: per block. VALID line `ws`.
        bool warm_stream{false}, warm_stream_random{false};
        //! --warm-reads: written keys' paths warm before the reply, read-only keys' paths in a second class. now (default):
        //! both before the reply, as one queue did. late: the read-only queue waits and is drained after the reply, before
        //! --root-writes-only's after-reply check. random: per block. VALID line warm_reads 0/1; us.parts warm_ro/wr_keys/mf,
        //! warm_late_keys/us.
        bool warm_reads_late{false}, warm_reads_random{false};
        //! How much of the VALID line to print (--log-detail): true, the full line (the
        //! default, and the tests' line); false, the short one -- verdict, block,
        //! arrival/exec, gas, witness bytes, txs, the cache hit/miss and reuse totals,
        //! the us stretches, majflt. The detail members (us.parts with its ser_*,
        //! respec_* and commit_* meters, coalesce, shared_load, db, and the other
        //! per-mechanism figures) are what the analysis reads; docs/host-exec/valid-line.md
        //! lists both shapes member by member.
        bool log_detail{true};
        //! --read-meter on: sample the store device's inflight reads (1 in 16 engine DB reads) and print
        //! crit_samples/crit_inflight. Off (the default): no pread; --log-detail alone prints nothing of it.
        bool read_meter{false};
        //! --fa-episode-us: fa.dev.ep is 1 when the store device's mean read await over the block is
        //! at least this, microseconds (plan 5's episode label).
        uint32_t fa_episode_us{1500};
        //! --p4-double-read (TEMP meter): the serial pass's flat-cache hits are looked up twice (us.parts dbl_*).
        bool p4_double_read{false};
        //! --rebase-acct: the account path's DB-answered probes sit in the flat stores (probe_slots.hpp) instead
        //! of the nested per-address containers; random: per block, by the number, and the VALID line says which.
        bool rebase_acct{false}, rebase_acct_random{false};
        //! --loop-code-ref: a first-touched code body is kept by reference (the backend's shared body) in the state and
        //! the recorder instead of copied twice, and the recorder's slot note resolves the account once per run.
        //! Random: per block, by the number, VALID line `loop_code_ref`.
        bool loop_code_ref{false}, loop_code_ref_random{false};
        //! --p4-certain: the front pass hands the certain keys of the transactions the pool did not pre-execute
        //! -- senders, `to`s and their code, access lists, EIP-7702 targets -- to a small pool of readers that
        //! runs beside execution, ahead of the workers (certain_prefetch.hpp). Random: per block, VALID line
        //! `certain`, meters us.parts certain_{n,hit,us}. Needs --front-overlap.
        bool p4_certain{false}, p4_certain_random{false};
        //! --spec-scout: a chain with a non-pool transaction runs first on a backend that never blocks -- a flat
        //! miss queues the key to the certain readers and answers a placeholder -- and a run that saw one is
        //! discarded and run again (spec_pass.cpp). Random: per block (VALID `scout`); auto: on while the EWMA of
        //! the faulting cold reads' us per major fault, with hysteresis (scout_auto_step; needs log_detail).
        enum class Scout : uint8_t { kOff, kOn, kRandom, kAuto };
        Scout spec_scout{Scout::kOff};
        unsigned spec_scout_readers{8};  //!< the certain pool's readers with the scout on (4 otherwise); in the reader budget
        uint32_t spec_scout_auto_us{1000};  //!< auto: on at >= this, off below half, each state held >= 32 blocks
        //! --scout-miss-budget: a scouting chain's first N flat misses are read for real (synchronous), placeholders
        //! only from miss N+1, so a chain with <= N misses never discards (0: v1). Random: per block 0 or 16,
        //! VALID `scout_budget`; meters us.parts scout_budget_reads.
        uint32_t spec_scout_miss_budget{0};
        bool spec_scout_miss_budget_random{false};
        //! --code-readahead: HostDb::get_code advices a code value's pages in one madvise when it crosses
        //! a page, so the drive reads them together. Random: per block, VALID line `code_ra`,
        //! meters us.parts code_ra_{n,pages}.
        bool code_readahead{false}, code_readahead_random{false};
        //! --extent-prefault: what a region lookup advises before its binary search -- on = the whole extent,
        //! slots = the header page and the slot table, off = nothing. Random: per block, one of the three by
        //! its number. VALID line `extent_prefault` 0/1/2 when not left unset; meters us.parts
        //! ext_lookups/ext_willneed_kib.
        ExtentPrefault extent_prefault{ExtentPrefault::kOn};
        bool extent_prefault_random{false};
        //! --overcap-chains: a sender chain whose declared gas sums over the cap is admitted with its gas clamped to it
        //! on one fresh worker, which stops the chain once its gas used passes the cap (a valid block never trips it).
        //! Random: per block, VALID line `overcap`, meters us.parts overcap_{chains,txs_run}.
        bool overcap_chains{false}, overcap_chains_random{false};
        //! --chain-warm: each later tx (pos >= 1) of a chain whose later txs each declare >= chain_warm_min_gas and whose
        //! gas limits sum >= chain_warm_chain_gas also runs warm-only on an idle worker: pre-block state, sender nonce set
        //! to the tx's, balance raised to the tx's max cost if short; no capture, only cache fills read from the db.
        //! Random: per block, VALID line `chain_warm`, meters us.parts chain_warm_{txs,reads,us}.
        bool chain_warm{false}, chain_warm_random{false};
        //! --nocap-ahead: a transaction the serial pass runs with no capture (gas limit >= nocap_ahead_min_gas) is
        //! walked ahead on nocap_ahead_threads, one call frame per job (nocap_ahead.hpp). Cache fills only.
        //! Random: per block, VALID line `nocap_ahead`, meters us.parts nocap_ahead_{txs,jobs,drop,reads,us}.
        bool nocap_ahead{false}, nocap_ahead_random{false};
        unsigned nocap_ahead_threads{16};
        uint64_t nocap_ahead_min_gas{1'000'000};
        //! --precompile-cache: precompile calls priced >= precompile_cache_min_gas answered by input across blocks
        //! (core/crypto/precompile_cache.hpp). Off on a re-run; a re-run that follows a hit clears it. Random: per block, VALID line `pcache`.
        bool precompile_cache{false}, precompile_cache_random{false};
        uint64_t precompile_cache_min_gas{50'000};
        //! A walk is run by one shared worker until it has queued this many call frames (a loop of calls), then by
        //! all of them; a walk still narrow after NocapAhead::kNarrowJobs frames is dropped. 0: wide from the start.
        uint32_t nocap_ahead_wide_at{32};
        //! Which transactions are walked is learned in the run, per kind (recipient + selector): what the pass paid
        //! when it ran the kind itself and what its walks did (nocap_ahead.hpp). Off (default): gas limit >= min gas.
        //! Random: drawn per block where --nocap-ahead is on (own salt), VALID line `nocap_adapt`; the kinds are
        //! learned on every such block, the arm only decides which transactions are walked.
        bool nocap_ahead_adapt{false}, nocap_ahead_adapt_random{false};
        uint64_t chain_warm_min_gas{1'000'000}, chain_warm_chain_gas{8'000'000};
        //! --pool-senders: the front pass takes the sender the pool recovered when it admitted a
        //! transaction instead of recovering it again -- the hash is keccak of the transaction's own
        //! bytes, so a held hash is the same signed bytes and the same sender (every 64th is
        //! recomputed; one that disagrees, or whose recovery fails, is dropped and recovered here).
        //! Needs --front-overlap.
        //! Random: per block, VALID line `pool_senders`, meters us.pool_sender_{hits,bad}.
        bool pool_senders{false}, pool_senders_random{false};
    };

    BlockPipeline(HostDb& db, Config cfg);
    ~BlockPipeline();

    //! Test only: the ancestor cache, to look at it and to make it wrong.
    AncestorCache& ancestor_cache_for_test() noexcept { return ancestor_cache_; }
    //! Test only: the reaper (null with Config::reap_teardown off), to pause it and to count what it did.
    Reaper* reaper_for_test() noexcept { return reaper_.get(); }
    //! Test only: the certain-key readers (null with --p4-certain off), to see whether a block's jobs are
    //! still published and to move the cache's head under a chunk.
    CertainPrefetch* certain_for_test() noexcept { return certain_.get(); }

    //! The VALID line's "absent" object with its leading comma (absence_filter.hpp):
    //! the block's filter probes, "absent" answers, verify false negatives, the
    //! build state and the filter's size. Empty with --absent-filter off.
    std::string absent_json() const;
    //! Test only: the absence filter (null with Config::absent_filter off).
    AbsenceFilter* absent_for_test() noexcept { return absent_.get(); }
    //! The VALID line's "warmrec" object with its leading comma; empty with --warm-record off.
    std::string warmrec_json() { return warm_rec_ ? warm_rec_->json() : std::string{}; }
    WarmRecorder* warm_rec_for_test() noexcept { return warm_rec_.get(); }
    //! The VALID line's "fill" object with its leading comma; empty with --fill-warm off.
    std::string fill_json() const;
    FillWarm* fill_warm_for_test() noexcept { return fill_warm_.get(); }
    //! The engine API calls this once the pool has dropped a VALID block's transactions (--pool-warm-dump reads it).
    void note_pool_settled(uint64_t head) noexcept { pool_settled_.store(head, std::memory_order_release); }
    //! The VALID line's "pressure" object with its leading comma; empty with --mem-pressure-adapt off.
    std::string pressure_json() const;
    const MemPressure& mem_pressure() const noexcept { return pressure_; }

    //! A payload in flight: entered at its arrival (engine_api, before the decode)
    //! and in execute(), left when it is answered. The warmer and pick() poll busy_.
    void busy_enter() noexcept {
        if (busy_depth_.fetch_add(1) == 0) busy_.store(true);
    }
    void busy_leave() noexcept {
        if (busy_depth_.fetch_sub(1) == 1) {
            if (cfg_.warm_refill) {  // the reply: --warm-refill-slot-window opens after it
                reply_ms_.store(std::chrono::duration_cast<std::chrono::milliseconds>(
                                    std::chrono::system_clock::now().time_since_epoch()).count(),
                                std::memory_order_relaxed);
            }
            busy_.store(false);
            if (busy_depth_.load() > 0) busy_.store(true);  // an enter raced this leave
        }
    }
    //! One payload in flight: from where it is declared to the reply or the return.
    struct BusyGuard {
        explicit BusyGuard(BlockPipeline& p) : p_{p} { p_.busy_enter(); }
        ~BusyGuard() { p_.busy_leave(); }
        BusyGuard(const BusyGuard&) = delete;
        BusyGuard& operator=(const BusyGuard&) = delete;

      private:
        BlockPipeline& p_;
    };

    //! The config this pipeline was made with (read-only: EngineApi reads
    //! log_detail to shape the VALID line).
    const Config& config() const noexcept { return cfg_; }

    //! --prewake's waker (null when off): the HTTP server calls request_start() at
    //! the first bytes of an engine_newPayload request.
    Prewake* prewake() noexcept { return prewake_.get(); }

    //! Hashes of transactions in the next block that the pool has already
    //! pre-executed on the current head; execute() leaves them out of its own
    //! speculative pass. Consumed by the next execute(). --p4-certain's front
    //! pass waits for the same set (block_number names the block) and issues
    //! nothing for those transactions.
    void skip_prewarm(std::vector<evmc::bytes32> hashes, uint64_t block_number = 0) {
        {
            std::lock_guard lk{certain_skip_mu_};
            skip_prewarm_ = std::move(hashes);
            if (certain_ != nullptr) {
                certain_skip_ = skip_prewarm_;
                certain_skip_block_ = block_number;
                certain_skip_set_ = true;
            }
        }
        certain_skip_cv_.notify_all();
    }

    //! Execute one block and, if it is valid, commit it. `catchup` marks a
    //! block the catch-up thread pulled (the batched commit engages for those
    //! when --catchup-commit-batch says so; a payload at the head always takes
    //! the per-block commit -- unless the flag is 0, the no-commit mode, where
    //! every block joins the overlay and nothing is ever written). Called from
    //! one thread only. Never throws: anything escaping execution becomes
    //! kInternalError with the transaction rolled back, because a thrown
    //! exception must not take the node down.
    //! With --front-overlap, `front` is the pass engine_newPayload dispatched at
    //! arrival: execute() joins it where the senders used to be recovered (its
    //! transactions move into the block there), and its header check runs on the
    //! front pool beside the senders. Null (or an empty pass): everything
    //! happens here, as it always did.
    //! `pool_stamped` / `pool_warmed` (optional, --log-detail): the pool's marks by
    //! transaction -- it holds the transaction / it pre-executed it on this head;
    //! `pool_warmed` is what the Outcome's poolsplit splits the block's runs by.
    Outcome execute(Block&& block, FrontPass* front = nullptr, bool catchup = false,
                     const std::vector<uint8_t>* pool_stamped = nullptr,
                     const std::vector<uint8_t>* pool_warmed = nullptr);
    //! Pure. The late path (deferred witness, root-writes-only) needs the write set complete before it lands: never a real batch.
    static BlockPlan plan_block(const Config& cfg, bool catchup, bool batch_active) noexcept;

    //! --log-detail (redesign-r2-io.md §1.7.4): one reading of the container's own cgroup
    //! counters (the engine API calls it after the reply), as the deltas against the
    //! previous block's. valid is false when the files cannot be read and on the first
    //! block (no previous reading to delta against).
    Outcome::Refault take_refault(Outcome::Mem* mem = nullptr);
    //! The cgroup counters' deltas a -> b (valid set; run_delay_us is not a cgroup figure: 0).
    static Outcome::Refault refault_delta(const CgroupSample& a, const CgroupSample& b) noexcept;

    //! --log-detail's fa meter: the tids of the block's worker threads -- the one pool
    //! runs the speculation, the prefetch and the warming.
    std::vector<int> fa_tids() const;

    //! --front-overlap: hand one payload's decoded transaction bytes to the
    //! front pool. Returns a pass the engine thread waits on where it needs the
    //! results; empty (and nothing started, and *raw_txs untouched) when the
    //! flag is off. One at a time: a second dispatch queues behind the first
    //! on the driver's gate, in the background, not on the calling thread --
    //! except when the driver thread cannot be created: then the pass runs
    //! inline and may wait on that gate behind a previous pass.
    FrontPass front_begin(std::vector<silkworm::Bytes>* raw_txs, uint64_t block_number = 0);
    //! --payload-scan: a pass for `n` transactions whose hex arrives by FrontPass::feed while the
    //! engine thread scans on. Empty when --front-overlap is off.
    FrontPass front_stream_begin(size_t n, uint64_t block_number = 0);

    //! Whether a batched catch-up is engaged (0 = no-commit, >= 2 = batches).
    bool batch_active() const noexcept { return batch_.active(); }
    //! No-commit mode: nothing is ever written, whatever asks.
    bool batch_never_commit() const noexcept { return batch_.never_commit(); }
    //! Blocks (and bytes) a batched catch-up has executed but not committed.
    size_t batch_pending_blocks() const noexcept { return batch_.pending_blocks(); }
    size_t batch_pending_bytes() const noexcept { return batch_.pending_bytes(); }
    //! Test only: the bound the last auto re-derive installed.
    size_t batch_mem_bound() const noexcept { return batch_.max_bytes(); }
    //! Test only: pin the auto memory budget's sample (memory_budget.hpp), so
    //! an auto run can be driven to any bound without a real /proc.
    void batch_mem_sample_for_test(const MemSample& s) { mem_budget_.set_sample_for_test(s); }


    //! Commit everything a batched catch-up holds, and wait for it. What
    //! sync() and every path that decides on the database's state (a payload
    //! at the head, a forkchoice, an unwind) calls first. In no-commit mode:
    //! nothing, success. On a flush that failed: the error; the batch was
    //! already abandoned and the head is the database's again.
    Result<void> flush_batch();

    //! The clean stop's landing: everything pending, bounded by the deadline. Past it the leftover is
    //! abandoned (the next start replays it from the database head); a flush failure takes the
    //! fail_block path. No-commit mode and per-block: nothing, landed 0 dropped 0.
    struct StopDrain {
        size_t landed{0};   //!< blocks that reached the database
        size_t dropped{0};  //!< blocks left unlanded (the deadline, or a flush failure)
        uint64_t chunk_ms{0};  //!< after the deadline: the in-flight chunk's landing, or the abandon's drop
        std::optional<Error> err{};  //!< the flush failure, not the deadline
    };
    StopDrain flush_batch_until(std::chrono::steady_clock::time_point deadline);

    //! Start a batched catch-up's drain and go: no waiting, no joining (the
    //! drain is the flush thread's work). What a parked catch-up loop calls so
    //! that a batch under the cap does not sit unlanded for the whole park --
    //! see CatchupBatch::arm_flush for why waiting was the wrong shape there.
    void arm_flush_batch() { batch_.arm_flush(); }

    //! The error of a flush that failed and has not been surfaced, taken here:
    //! the take abandons the batch, whose on_reset puts the head and the caches
    //! back to the database's, so the caller then reads a head the database
    //! holds. Without an error it touches nothing (CatchupBatch::take_error).
    //! Called by EngineApi::arm_batch_landing, under the engine's lock: the drop
    //! must not run beside a block still executing on the overlay, which is the
    //! same rule execute()'s own take obeys by running on the engine thread.
    std::optional<Error> reap_batch_error() { return batch_.take_error(); }

    //! Test only: holds the flush thread, so a test can stage a batch the way
    //! a kill does -- whatever is pending when the rig dies is what a crash
    //! would have lost.
    void pause_batch_flush_for_test(bool pause) { batch_.pause_flush_for_test(pause); }
    void batch_hold_inflight_for_test(bool hold) { batch_.hold_inflight_for_test(hold); }
    //! Test only: the flush fails with `e` at its next chunk and every one
    //! after, until disarmed -- the real failure path, deterministically.
    void batch_chunk_blocks_for_test(uint32_t n) { batch_.set_chunk_blocks_for_test(n); }
    void batch_step_flush_for_test(int chunks) { batch_.step_flush_for_test(chunks); }
    size_t batch_overlay_blocks_for_test() const { return batch_.overlay_blocks_for_test(); }
    size_t batch_unlanded_blocks() const { return batch_.unlanded_blocks(); }
    void batch_fail_flush_for_test(Error e) { batch_.fail_flush_for_test(e); }
    void batch_disarm_fail_for_test() { batch_.disarm_fail_for_test(); }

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

    //! Whether the targeted unwind is on (--cache-targeted-unwind): the engine
    //! collects the undo records of the blocks it rolls back and hands them
    //! here, and the caches are brought back to the head the unwind leaves
    //! instead of dropped whole.
    bool cache_targeted_unwind() const noexcept { return cfg_.cache_targeted_unwind; }

    //! The targeted unwind, cache side. `records` are the undo records of the
    //! blocks rolled back, head first, as HostDb::unwind_to collected them;
    //! `old` is the head the caches were tagged with when the unwind began.
    //! The databases' new head is read here (the unwind has landed by the time
    //! this runs), the keys the records name are brought back to the values the
    //! database holds there, and the caches' tags move to that head, so the
    //! next refresh_head() keeps what they hold. From any other tag, nothing
    //! happens and the next refresh_head() drops the caches, as today.
    void caches_unwound(const std::vector<UndoRecord>& records, uint64_t old_number,
                        const evmc::bytes32& old_hash);

    //! The write-through at VALID (Config::cache_write_through): the block's
    //! written rows and nodes go into the caches as the block is answered,
    //! before the commit, and the tags move to its head.
    void caches_write_through(const BlockWriteSet& ws) {
        if (!cfg_.cache_write_through) return;
        flat_cache_.write_through(ws);
        shared_nodes_.write_through_nodes(ws);
    }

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

    //! --exec-start-cap adapt/adapt-ab: the learner's table across a restart (CapAdapt::load: a corrupt file
    //! leaves a fresh table and says why). Load startup only, before the engine serves a payload; save at stop
    //! and every 100 blocks (the engine's own thread), after it has stopped serving.
    bool load_cap_adapt(const std::filesystem::path& file, std::string& why);
    bool save_cap_adapt(const std::filesystem::path& file, std::string& why);

    //! Streams the shared node cache into <dir>, tagged with the head it is at,
    //! and deletes the dumps of other heads. Shutdown only, after the engine has
    //! stopped serving: the shards are read while nothing can fill or move them.
    //! A background commit is joined first, so the tag the file carries is the
    //! head the entries are valid at.
    SharedNodesIo dump_shared_nodes(const std::filesystem::path& dir);

    //! The flat cache across a restart (--flat-cache-persist; cache_persist.hpp):
    //! the same one file per head, loaded only at exactly that head. Startup
    //! only, after refresh_head() has tagged the cache with the head it resumes
    //! at; a load that fails part-way leaves it empty, tagged, a cold start.
    SharedNodesIo load_flat_cache(const std::filesystem::path& dir);
    //! Shutdown only, as dump_shared_nodes(): the engine has stopped serving, a
    //! background commit is joined first, and the file is labelled with the
    //! flat cache's tag -- refused when the cache is untagged or the tag is not
    //! the head the database holds, so a load can never take rows of another
    //! head for this one's.
    SharedNodesIo dump_flat_cache(const std::filesystem::path& dir);

    //! --warm-refill: starts the record-driven refill of the flat cache (warm_refill.hpp).
    //! After load_flat_cache(), so the skip-if-held rule sees what the dump loaded (`dump_loaded`
    //! is that load's ok: a same-head dump whose load failed is still walked for its keys); before
    //! the engine serves a payload. Refused with a catch-up batch's overlay: a refill
    //! reads mdbx directly, which the overlay's unlanded rows are not in.
    //! `node_dump_dir`/`node_dump_loaded`: the same for the node cache's dump (positions of another head re-read).
    void start_warm_refill(const std::filesystem::path& dump_dir, bool dump_loaded,
                           const std::filesystem::path& node_dump_dir = {}, bool node_dump_loaded = false);
    WarmRefill* warm_refill_for_test() const noexcept { return warm_refill_.get(); }
    //! The refill's overlay gate: true = no refill read (and a start defers its readers).
    bool refill_overlay_held() const noexcept {
        return batch_.active() && (!overlay_quiet_.load(std::memory_order_acquire) || batch_.holds_rows());
    }

    //! What load_shared_nodes() did, for the VALID line and the log.
    const SharedNodesIo& shared_nodes_load() const noexcept { return shared_nodes_load_; }

    //! Drops every row the flat cache holds. Required before the same writes, from
    //! the same places, as invalidate_shared_nodes(): the cache follows block
    //! commits only. The next refresh_head() tags it with the head the database then
    //! has.
    void invalidate_flat_cache() { flat_cache_.invalidate(); }
    //! For tests and the status line.
    FlatCache& flat_cache() noexcept { return flat_cache_; }
    const prefetch::SharedNodeCache& shared_nodes() const noexcept { return shared_nodes_; }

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
    //! Test only: the next commit or overlay append fails (kDbIo): commit_or_append, or the batch arm's append. Consumed once.
    std::atomic<bool> commit_fault_for_test{false};
    //! Test only: the next execute() throws right after it has armed --nocap-ahead (after TestHooks::nocap_ahead_hold_us):
    //! the pass's destructor stops the walks. Consumed once.
    std::atomic<bool> nocap_ahead_fault_for_test{false};
    //! Test only: frames the --nocap-ahead workers have run since construction (0: flag off).
    uint64_t nocap_ahead_jobs_for_test() const noexcept { return nocap_ahead_ ? nocap_ahead_->jobs_total() : 0; }

  private:
    HostDb& db_;
    Config cfg_;
    ReadMeter read_meter_;  // the device inflight meter (--read-meter with --log-detail)
    std::unique_ptr<WarmRecorder> warm_rec_;  //!< --warm-record; early: the reader threads that feed it go first
    std::unique_ptr<WarmRefill> warm_refill_;  //!< --warm-refill; started after the flat dump loaded, stopped first
    std::atomic<bool> overlay_quiet_{true};  //!< no batched catch-up block since the last drained per-block start
    std::unique_ptr<FillWarm> fill_warm_;     //!< --fill-warm; beside it, stopped before the store's readers go
    bool no_reuse_once_{false};  //!< set for the re-run after a failed reuse
    evmc::bytes32 mismatch_dumped_{};  //!< the block whose failed root is already in mismatch_dir
    //! Z6M_DEBUG_FOLD set to anything but empty or "0" at construction: the
    //! per-block {"fold_stat":...} line (nodes hashed, encoded bytes) next to
    //! the write-set collection, on the engine thread and on the commit
    //! thread's --root-writes-only collection. Off by default; nothing on the
    //! VALID line changes; the line's own work sits between the two time takes
    //! that surround it, so us.writeset and us.undo do not charge for it.
    static bool fold_debug_env() noexcept {
        const char* v = std::getenv("Z6M_DEBUG_FOLD");
        return v != nullptr && *v != '\0' && !(v[0] == '0' && v[1] == '\0');
    }
    bool fold_debug_{fold_debug_env()};
    //! The batched catch-up commit (--catchup-commit-batch; catchup_batch.hpp):
    //! the overlay the pending blocks' reads go through, the pending write
    //! sets, the flush thread and the witness thread. Present whatever the
    //! flag; engaged by start() only past 1 (or for the no-commit mode at 0).
    CatchupBatch batch_;
    //! The auto memory budget (memory_budget.hpp): the machine's figures, read
    //! rate-limited, when Config::catchup_commit_mem_auto. Else untouched.
    MemoryBudget mem_budget_;
    //! The head block's base fee (low 64 bits, ample for mainnet), for the
    //! pool's estimate of what the next block can include.
    std::atomic<uint64_t> head_base_fee_lo_{0};
    std::atomic<uint64_t> head_gas_limit_{0};
    std::atomic<uint64_t> pool_settled_{0};  //!< the newest head whose included transactions the pool has dropped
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
    FlatCache::Stats poolfill_prev_;  //!< the stats at the previous VALID line (poolfill's interval)

    //! Background commit state. commit_ runs the job of the block whose
    //! write set is being committed; commit_err_ its failure, if any. The phases
    //! of the last one (below) are its report: the first six are end to end.
    CommitRunner commit_;
    std::optional<Error> commit_err_;
    //! What the phases of that last commit took, in microseconds (Outcome::Micros::commit_*): written
    //! by the thread that commits, read by the next block's engine thread, which reads them only once
    //! sync() has joined that thread -- so the atomics are the hand-over
    //! between the two threads and nothing waits on them.
    struct {
        std::atomic<uint32_t> begin_write{0}, block{0}, txn{0}, shared{0}, flat{0}, after{0}, persist{0}, flush{0};
        //! The commit thread's own majflt over its commit, and the block's dirty bytes
        //! (Outcome::Micros::commit_majflt/commit_bytes).
        std::atomic<uint32_t> majflt{0};
        std::atomic<uint64_t> bytes{0};
        //! The steady point that commit ran (Outcome::Micros::commit_syncs/commit_sync_us),
        //! and the store's consecutive failed syncs as it left them
        //! (commit_sync_fails): zero on a healthy store. sync_us is uint64: a
        //! hung fsync is minutes, uint32 would wrap at ~71.6 min.
        std::atomic<uint32_t> syncs{0}, sync_fails{0};
        std::atomic<uint64_t> sync_us{0};
    } last_commit_phases_;
    //! The deferred witness of the last block (Outcome::Micros::wit_defer_*), the same hand-over as last_commit_phases_.
    struct {
        std::atomic<uint32_t> mode{0}, us{0}, bytes{0};
    } last_wit_defer_;
    //! The --root-writes-only after-reply work of the last block (Outcome::Micros::rwo_*), the same hand-over: written by
    //! the thread that ran it (the commit thread's, before the deferred witness), read by the next block's engine thread
    //! once sync() has joined it, and cleared by the commit paths of blocks that ran none.
    struct {
        std::atomic<uint32_t> late_us{0}, nodes_after{0}, wit_nodes{0}, root_bad{0}, ws_us{0}, undo_us{0},
                              body_us{0}, ws_put{0}, ws_unlink{0};
        //! --warm-reads late: the read-only paths warmed before that check (keys warmed, us). Same hand-over.
        std::atomic<uint32_t> warm_late_keys{0}, warm_late_us{0};
    } last_rwo_;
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
    //! A block whose --root-writes-only work did not run hands over zeros, so the next line does not repeat an older
    //! block's (Outcome::Micros::rwo_*). Every commit path calls one of this and finish_root_writes_only().
    void clear_root_writes_only() noexcept {
        last_rwo_.late_us.store(0, std::memory_order_relaxed);
        last_rwo_.nodes_after.store(0, std::memory_order_relaxed);
        last_rwo_.wit_nodes.store(0, std::memory_order_relaxed);
        last_rwo_.root_bad.store(0, std::memory_order_relaxed);
        last_rwo_.ws_us.store(0, std::memory_order_relaxed);
        last_rwo_.undo_us.store(0, std::memory_order_relaxed);
        last_rwo_.body_us.store(0, std::memory_order_relaxed);
        last_rwo_.ws_put.store(0, std::memory_order_relaxed);
        last_rwo_.ws_unlink.store(0, std::memory_order_relaxed);
        last_rwo_.warm_late_keys.store(0, std::memory_order_relaxed);
        last_rwo_.warm_late_us.store(0, std::memory_order_relaxed);
    }
    //! The write-coalescing meter's tables. Written by the thread that commits, after a commit has landed; read by
    //! execute() once it has joined that thread (the report is also under a lock of its own).
    WriteCoalescingMeter coalesce_;
    //! What one lap mark of the serial pass's meter costs here, measured when the pipeline is made (0: meter off).
    uint32_t serial_mark_ns_{0};

    //! Commit one write set in the calling thread; records timing.
    Result<void> commit_now(const BlockWriteSet& ws, uint64_t number);
    bool take_commit_fault() noexcept {
        return commit_fault_for_test.load(std::memory_order_relaxed) && commit_fault_for_test.exchange(false);
    }
    //! The caches follow a block, in one order. t_shared: when shared_nodes_ was done (commit_now's phase split).
    void apply_caches(const BlockWriteSet& ws, std::chrono::steady_clock::time_point* t_shared = nullptr);
    //! Error exit: the overlay (if the block used it) and the head go back to the database's.
    void fail_block(bool on_overlay);
    void fail_block(Outcome& out, bool on_overlay, Error e);
    //! per_block: commit_now; overlay_only: overlay append + caches, no db write.
    Result<void> commit_or_append(const BlockWriteSet& ws, uint64_t number, BlockPlan::Commit kind);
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
    //! The last commit's phases, as the outcome's parts (Outcome::Micros::commit_*), with the
    //! --root-writes-only after-reply figures of the block before this one.
    void read_commit_phases(Outcome::Micros& us) const noexcept;

    void pool_loop_();
    TxPool* pool_{nullptr};
    std::thread pool_thread_;
    std::mutex pool_mu_;
    std::condition_variable pool_cv_;
    //! --log-detail (§1.7.4): the previous reading of the container's own cgroup
    //! counters, against which take_refault() makes the deltas.
    CgroupSample cg_prev_{};
    bool cg_have_{false};
    std::atomic<int> engine_tid_{0};  //!< the thread that ran the last execute()
    std::vector<std::pair<int, uint64_t>> rd_prev_;  //!< run delay per tid at the last take_refault (refault_mu_)
    RunDelayReader rd_reader_;  //!< refault_mu_
    FaMeter fa_meter_;  //!< plan 4 item 7's fa window, engine thread
    mutable std::mutex refault_mu_;  //!< the take_refault writer and the line's pressure_json reader, on any thread
    MemPressure pressure_;  //!< fed by take_refault()
    bool pool_kick_{false};
    std::atomic<bool> stop_{false};
    //! A payload in flight, and the enters not yet left (guards nest).
    std::atomic<bool> busy_{false};
    std::atomic<int64_t> reply_ms_{0};  //!< unix ms of the last reply (--warm-refill)
    std::atomic<bool> executing_{false};
    std::atomic<bool> pool_round_{false};  // a pool pre-execution round runs: the hot warmer yields to it  // inside execute() only: the pool prewarm's stop signal
    std::atomic<int> busy_depth_{0};
    //! Written by the pool thread, read by the status thread.
    struct {
        std::atomic<uint64_t> rounds{0}, txs{0}, positions{0}, ms{0}, interrupted{0};
    } pool_stats_;
    //! --absent-filter: the filter (shared with HostDb, which probes and inserts
    //! through it) and its build/persist thread; null with the flag off.
    std::shared_ptr<AbsenceFilter> absent_;
    std::thread absent_thread_;
    std::atomic<AbsentPacer::Act> absent_pace_{AbsentPacer::Act::kRun};  //!< the scan's pace (absent_build_pressure)
    std::atomic<bool> absent_stop_{false};  //!< the filter's thread's own stop (the dtor's stop_ means more)
    //! The filter's thread: the paced scan to ready, then the sampled checks and a
    //! persist every AbsenceFilter::kPersistEveryBlocks heads (under the undo
    //! retention the replay needs), stopping for payloads like the hot warmer does.
    void absent_loop_(const std::filesystem::path& file) noexcept;
    //! Saves at the store's head (read in a txn that ends before the write); the head saved.
    //! paced: each chunk waits out a payload / pool round.
    std::optional<uint64_t> absent_save_(const std::filesystem::path& file, bool paced) noexcept;
    std::atomic<int64_t> last_commit_at_ms_{0};
    std::vector<evmc::bytes32> skip_prewarm_;
    //! --p4-certain: the readers of a block's certain keys (certain_prefetch.hpp), and the pool-warmed set
    //! skip_prewarm() hands the front pass's driver (certain_skip_*, under certain_skip_mu_ + cv).
    //! executing_block_ names the block execute() is running, so a different payload's dispatch does not
    //! take the readers from it.
    std::unique_ptr<CertainPrefetch> certain_;
    std::unique_ptr<BlockReadMemo> read_memo_;  //!< --read-memo (null off)
    CapAdapt cap_adapt_;  //!< --exec-start-cap adapt: the per-(gas bucket, level) scores, carried across blocks
    //! --spec-scout auto: ScoutAuto::pack of the state scout_auto_step keeps over the blocks so far.
    std::atomic<uint64_t> scout_auto_{0};
    std::mutex certain_skip_mu_;
    std::condition_variable certain_skip_cv_;
    std::vector<evmc::bytes32> certain_skip_;
    uint64_t certain_skip_block_{0};
    bool certain_skip_set_{false};
    std::atomic<uint64_t> executing_block_{0};
    //! --prewake's waker, before the pools: they attach to it (null when off).
    std::unique_ptr<Prewake> prewake_;
    //! Workers for the per-block parallel passes (senders, speculation,
    //! prefetch), kept across blocks.
    std::unique_ptr<ThreadPool> pool_threads_;
    std::thread prewarm_launcher_;
    //! --front-overlap: the workers the front pass runs on, and the gate that
    //! keeps one pass on them at a time. A second dispatch's driver queues on
    //! the gate in the background; the pool runs one batch at a time, and the
    //! passes are the only thing that runs here. Kept apart from pool_threads_
    //! so that a pass dispatched beside another request's execute() -- its
    //! launcher holds a batch of that pool -- can run all the same.
    std::unique_ptr<ThreadPool> front_pool_;
    std::mutex front_gate_mu_;
    // --payload-scan: the streamed passes' one driver, made at the first (front_stream_begin).
    std::thread sdrv_;
    std::mutex sdrv_mu_;
    std::condition_variable sdrv_cv_;
    std::deque<std::shared_ptr<FrontPass::State>> sdrv_q_;
    bool sdrv_stop_{false};
    std::vector<silkworm::Transaction> sdrv_spare_;  // the driver's: capacity for the next pass's txs
    void sdrv_loop_();
    void front_run_(FrontPass::State& st);
    void front_stream_run_(FrontPass::State& st);
    //! --pool-senders: fill the pass's sender per hash the pool holds (the driver thread, after phase A).
    void front_pool_senders_(FrontPass::State& st);
    //! --p4-certain: after a front pass's senders, hand its certain keys to the reader pool (the driver thread).
    void certain_front_(FrontPass::State& st);
    //! The threads of the re-speculation (Config::respec_threads; null when it is off), and the thread that drives them
    //! for a block, which the engine thread starts and joins, as it does the speculative workers' launcher: the
    //! pool runs one batch at a time and the engine thread must not be the one to wait for it.
    std::unique_ptr<ThreadPool> respec_pool_;
    std::unique_ptr<NocapAhead> nocap_ahead_;  //!< --nocap-ahead on or random
    std::thread respec_launcher_;
    //! The early-fold threads (null when --early-storage-fold is off).
    std::unique_ptr<EarlyFoldPool> early_pool_;
    //! Frees what a block held, after its VALID (Config::reap_teardown). Null when that is off or there
    //! is no thread for it. The destructor drains and joins it (after the commit thread), before anything
    //! its items may refer to goes.
    std::unique_ptr<Reaper> reaper_;
};

}  // namespace zilkworm::host
