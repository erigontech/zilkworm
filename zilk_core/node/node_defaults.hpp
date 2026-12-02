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
inline constexpr unsigned kPrefetchThreads = 32;
inline constexpr unsigned kPrewarmThreads = 64;
inline constexpr unsigned kWarmWidth = 32;
inline constexpr unsigned kPoolPrewarmThreads = 16;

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
}

//! z6m_node's quiet demotions of a default that cannot run, for a Config filled by apply() and then edited (the runner's flags).
inline void demote(BlockPipeline::Config& pc, unsigned parallel_folds) noexcept {
    if (pc.reuse_mode != 0 && pc.prewarm_threads <= 1) pc.reuse_mode = 0;
    if (pc.spec_race && pc.reuse_mode != 2) pc.spec_race = false;
    if (!pc.spec_race) pc.spec_race_reexec_max_gas = 0;
    if (pc.root_writes_only && !pc.witness_defer && pc.emit_witness) pc.root_writes_only = false;
    if (pc.parallel_account_fold && parallel_folds == 0) pc.parallel_account_fold = false;
    const bool rwo_live = pc.witness_defer && pc.emit_witness;
    if (pc.early_storage_fold && (parallel_folds == 0 || pc.reuse_mode == 0 || !pc.root_writes_only || !rwo_live))
        pc.early_storage_fold = false;
}

}  // namespace zilkworm::host::node_defaults

#endif  // HOST_EXEC
