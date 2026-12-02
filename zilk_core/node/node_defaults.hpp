// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The z6m_node CLI defaults of the block pipeline's speed features, in one place: cli/z6m_node.cpp
// initialises its flag variables from these, and the EEST engine runner (cli/eest_engine.cpp) fills its
// Config from them, so the runner exercises what the node runs.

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
}

}  // namespace zilkworm::host::node_defaults

#endif  // HOST_EXEC
