// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Hit counters on the off branches the flag fold (P6-P8) would delete: a branch is deleted only at 0 live hits.
// VALID prints "offpath":{"<name>":[since the last line, since start]}, non-zero members only.
// A reuse-fallback re-run (execute(..., nullptr)) counts its block twice: inflation only errs toward keeping a branch.

#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>

namespace zilkworm::host::probe {

enum Id : uint8_t {
    kDemote,       // a startup demotion of a default (z6m_node, node_defaults::demote)
    kRootFull,     // a block's pre-reply fold not writes-only
    kWitPre,       // the witness assembled before the reply
    kEarlyOff,     // a block without the early storage fold
    kFoldSerial,   // the state root folded with no parallel fold workers
    kNoTable,      // a block without a reuse table (serial pass executes every transaction)
    kNoFront,      // senders recovered on the pool, no front pass
    kScanMiss,     // a newPayload body the scan did not take: the full JSON parse
    kRespecOff,    // a reuse table with the re-speculation off
    kRespecLate,   // the re-speculation planned at the barrier, not in the wait (no sweep-in-wait set-up)
    kRespecSkip,   // the re-speculation on, but not run for the block (respec mode 2)
    kReuseShadow,  // a reuse table in shadow mode (reuse-speculation 1)
    kRaceOff,      // a reuse table without the race
    kSerialRaceOff,  // the race without the serial race (spec-race-serial off or reexec-max-gas 0)
    kPerFieldOff,  // a reuse table without per-field reuse
    kRebaseOff,    // a block without rebase-acct
    kFixedPathOff,  // a block without the fixed-off path
    kNoteInline,   // the post-execute notes before the reply (note-after-reply off)
    kAcctFoldOff,  // parallel folds without the account fold on them
    kAcctDelsOff,  // the account fold without acct-fold-deletes
    kLateSweepOff,  // a respec run without the late sweep
    kMap3Off,      // a respec run without map3-async
    kFedOff,       // a respec run without fed-defer
    kPassAheadOff,  // a respec run without pass-ahead
    kJobGasUsed,   // a respec run with job gas by used (not limit)
    kRoundsLt3,    // a respec run with fewer than 3 rounds
    kCount
};

inline constexpr std::array<const char*, kCount> kName{"demote",    "root_full",  "wit_pre",    "early_off",
                                                       "fold_serial", "no_table", "no_front",   "scan_miss",
                                                       "respec_off", "respec_late", "respec_skip", "reuse_shadow",
                                                       "race_off",  "serial_race_off", "per_field_off", "rebase_off",
                                                       "fixed_path_off", "note_inline", "acct_fold_off", "acct_dels_off",
                                                       "late_sweep_off", "map3_off", "fed_off", "pass_ahead_off",
                                                       "job_gas_used", "rounds_lt3"};
static_assert(kName[kCount - 1] != nullptr);  // one name per Id

inline std::array<std::atomic<uint64_t>, kCount> g_hits{};
inline std::array<std::atomic<uint64_t>, kCount> g_printed{};

inline void hit(Id id) noexcept { g_hits[id].fetch_add(1, std::memory_order_relaxed); }

inline uint64_t hits(Id id) noexcept { return g_hits[id].load(std::memory_order_relaxed); }

//! ",\"offpath\":{...}" with the counts since the previous call; "" while every counter is 0.
inline std::string json() {
    std::string s;
    for (size_t i = 0; i < kCount; ++i) {
        const uint64_t cum = g_hits[i].load(std::memory_order_relaxed);
        if (cum == 0) continue;
        const uint64_t prev = g_printed[i].exchange(cum, std::memory_order_relaxed);
        s += s.empty() ? ",\"offpath\":{\"" : ",\"";
        s += kName[i];
        s += "\":[" + std::to_string(cum >= prev ? cum - prev : 0) + "," + std::to_string(cum) + "]";
    }
    if (!s.empty()) s += "}";
    return s;
}

}  // namespace zilkworm::host::probe
