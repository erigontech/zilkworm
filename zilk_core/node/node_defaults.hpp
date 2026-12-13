// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The z6m_node CLI defaults of the block pipeline's speed features (incl. respec and the thread counts), in
// one place: cli/z6m_node.cpp initialises its flag variables from these, and the EEST engine runner
// (cli/eest_engine.cpp) fills its Config with apply(), so the runner exercises what the node runs.

#pragma once

#ifdef HOST_EXEC

#include <cstdint>

#include <zilk_core/node/block_pipeline.hpp>

namespace zilkworm::host::node_defaults {

inline constexpr unsigned kParallelFolds = 8;
inline constexpr bool kParallelAccountFold = true;
inline constexpr bool kWitnessDefer = true;
inline constexpr bool kRootWritesOnly = true;
inline constexpr bool kEarlyStorageFold = true;
inline constexpr uint8_t kReuseMode = 2;
inline constexpr bool kSpecRace = true;
inline constexpr uint64_t kSpecRaceReexecMaxGas = 500000;
inline constexpr bool kFrontOverlap = true;
inline constexpr bool kReusePerField = true;
inline constexpr bool kRespec = true;
inline constexpr unsigned kRespecThreads = 8;
inline constexpr unsigned kRespecWaitUs = 1000;
inline constexpr unsigned kRespecRounds = 3;
inline constexpr unsigned kPrefetchThreads = 64;
inline constexpr unsigned kPrewarmThreads = 64;
inline constexpr unsigned kWarmWidth = 64;
inline constexpr unsigned kPoolPrewarmThreads = 16;
// Flags folded into the defaults at the record's value (fold phase P1, 2026-12-13).
inline constexpr bool kNocapAhead = true;
inline constexpr bool kPrecompileCache = true;
inline constexpr bool kSweepInWait = true;
inline constexpr bool kPassAhead = true;
inline constexpr uint32_t kPoolWarmMaxAge = 16;
inline constexpr bool kCoalesceMeter = true;
inline constexpr bool kSweepMeter = true;
inline constexpr uint32_t kPoolWarmDump = 10;
// Node options outside Config (the store and the caches).
inline constexpr bool kMdbxLifo = true;
inline constexpr uint32_t kMdbxSyncEvery = 8;
inline constexpr uint32_t kNodeCacheMb = 2048;
inline constexpr uint32_t kFlatCacheMb = 2048;
inline constexpr bool kVerifyStubReads = true;
// Node A's feature switches (test1 2G config + fable1210c), result-identical by their reviews.
inline constexpr bool kAcctFoldDeletes = true;
inline constexpr bool kFoldParts = true;
inline constexpr bool kFoldWarm = true;
inline constexpr bool kRespecLateSweep = true;
inline constexpr bool kMap3Async = true;
inline constexpr bool kFedDefer = true;
inline constexpr bool kFixedOffPath = true;
inline constexpr bool kSpecRaceSerial = true;
inline constexpr bool kNoteAfterReply = true;
inline constexpr bool kRebaseAcct = true;
inline constexpr bool kP4Certain = true;
inline constexpr bool kCodeReadahead = true;
inline constexpr bool kChainWarm = true;
inline constexpr bool kPoolSenders = false;  // --pool-senders default off: judged live by judge2
inline constexpr bool kNeverMeter = false;   // --never-meter: meter only, default off
inline constexpr bool kPrefetchSkipWarmed = true;
inline constexpr bool kPoolFillKeep = true;
inline constexpr bool kCacheTargetedUnwind = true;
inline constexpr bool kReadMemo = true;  // 12-11 judge2: -1.49 ms/blk of the CL-visible total [95% -2.64,-0.30]
inline constexpr uint32_t kExecStartCapUs = 2000;  // the race's cap when no cap is set (demote fills it)
inline constexpr AbsenceFilter::Mode kAbsentFilter = AbsenceFilter::Mode::kOn;
inline constexpr bool kPayloadScan = true;      // EngineApi::set_payload_scan, not Config
inline constexpr bool kSharedCodeCache = true;  // process-wide: silkworm::set_shared_code_cache

//! The pipeline fields of those defaults; the caller also stores kParallelFolds in parallel_folds_setting().
inline void apply(BlockPipeline::Config& pc) noexcept {
    pc.parallel_account_fold = kParallelAccountFold;
    pc.witness_defer = kWitnessDefer;
    pc.root_writes_only = kRootWritesOnly;
    pc.early_storage_fold = kEarlyStorageFold;
    pc.reuse_mode = kReuseMode;
    pc.spec_race = kSpecRace;
    pc.spec_race_reexec_max_gas = kSpecRace ? kSpecRaceReexecMaxGas : 0;
    pc.front_overlap = kFrontOverlap;
    pc.reuse_per_field = kReusePerField;
    pc.respec = kRespec;
    pc.respec_threads = kRespecThreads;
    pc.respec_wait_limit_us = kRespecWaitUs;
    pc.respec_wait_budget_us = 6 * kRespecWaitUs;  // as z6m_node sets it
    pc.respec_rounds = static_cast<uint8_t>(kRespecRounds);
    pc.prefetch_threads = kPrefetchThreads;
    pc.prewarm_threads = kPrewarmThreads;
    pc.warm_width = kWarmWidth;
    pc.pool_prewarm_threads = kPoolPrewarmThreads;
    pc.acct_fold_deletes = kAcctFoldDeletes;
    pc.fold_parts = kFoldParts;
    pc.fold_warm = kFoldWarm;
    pc.respec_late_sweep = kRespecLateSweep;
    pc.map3_async = kMap3Async;
    pc.fed_defer = kFedDefer;
    pc.fixed_off_path = kFixedOffPath;
    pc.spec_race_serial = kSpecRaceSerial;
    pc.note_after_reply = kNoteAfterReply;
    pc.rebase_acct = kRebaseAcct;
    pc.p4_certain = kP4Certain;
    pc.code_readahead = kCodeReadahead;
    pc.chain_warm = kChainWarm;
    pc.pool_senders = kPoolSenders;
    pc.never_meter = kNeverMeter;
    pc.prefetch_skip_warmed = kPrefetchSkipWarmed;
    pc.pool_fill_keep = kPoolFillKeep;
    pc.cache_targeted_unwind = kCacheTargetedUnwind;
    pc.absent_filter = kAbsentFilter;
    pc.read_memo = kReadMemo;
    pc.nocap_ahead = kNocapAhead;
    pc.precompile_cache = kPrecompileCache;
    pc.sweep_in_wait = kSweepInWait;
    pc.pass_ahead = kPassAhead;
    pc.pool_warm_max_age = kPoolWarmMaxAge;
    pc.pool_warm_dump = kPoolWarmDump;
    pc.coalesce_meter = kCoalesceMeter;
    pc.sweep_meter = kSweepMeter;
}

//! z6m_node's quiet demotions of a default that cannot run, for a Config filled by apply() and then edited (the runner's flags).
inline void demote(BlockPipeline::Config& pc, unsigned parallel_folds) noexcept {
    if (pc.reuse_mode != 0 && pc.prewarm_threads <= 1) pc.reuse_mode = 0;
    if (pc.spec_race && pc.reuse_mode != 2) pc.spec_race = false;
    if (!pc.spec_race) pc.spec_race_reexec_max_gas = 0;
    // random and adapt draw their own cap; adapt-ab's fixed arm keeps the race's default.
    if (pc.exec_start_cap != CapMode::kRandom && pc.exec_start_cap != CapMode::kAdapt && pc.spec_race &&
        !pc.exec_start_cap_us && pc.exec_start_cap_ms == 0 && pc.exec_start_cap_us_choices.empty())
        pc.exec_start_cap_us = kExecStartCapUs;
    if (pc.root_writes_only && !pc.witness_defer && pc.emit_witness) pc.root_writes_only = false;
    if (pc.parallel_account_fold && parallel_folds == 0) pc.parallel_account_fold = false;
    const bool rwo_live = pc.witness_defer && pc.emit_witness;
    if (pc.early_storage_fold && (parallel_folds == 0 || pc.reuse_mode == 0 || !pc.root_writes_only || !rwo_live))
        pc.early_storage_fold = false;
}

}  // namespace zilkworm::host::node_defaults

#endif  // HOST_EXEC
