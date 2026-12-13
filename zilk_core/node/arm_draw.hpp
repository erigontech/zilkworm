// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! Per-block / per-request random arms for live A/B (--exec-start-cap-us-choices, --respec-late-sweep random,
//! --respec-job-gas random, --payload-scan random). Each knob hashes its own salt, so the draws are independent of
//! one another.

#pragma once

#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>
#include <string_view>

namespace zilkworm::host {

inline uint64_t splitmix64(uint64_t x) noexcept {
    uint64_t z = x + 0x9e3779b97f4a7c15ull;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

//! Every arm's salt, in one list: a salt added anywhere else escapes the check below that no two are equal
//! (two arms on one salt draw the same coin for every block: 12-13, nocap-adapt = serial-race).
#define Z6M_ARM_SALTS(X) \
    X(kLateSweepSalt, 0xa5a5c3c3f0f01234ull) \
    X(kPayloadScanSalt, 0x5bd1e9955bd1e995ull) \
    X(kSerialRaceSalt, 0x3c6ef372fe94f82bull) \
    X(kNoteAfterSalt, 0x7d4c91ba2f6e8a53ull) \
    X(kMap3AsyncSalt, 0x7f4a7c159e3779b9ull) \
    X(kFedDeferSalt, 0x2545f4914f6cdd1dull) \
    X(kFixedOffSalt, 0x9fb21c651e98df25ull) \
    X(kJobGasSalt, 0x2d358dccaa6c78a5ull) \
    X(kFoldPartsSalt, 0x9b05688c2b3e6c1full) \
    X(kFoldWarmSalt, 0x3f84d5b5b5470917ull) \
    X(kRebaseAcctSalt, 0x2f8a3d5c14e9b067ull) \
    X(kCertainSalt, 0x4b7a70e9b5b32944ull) \
    X(kScoutSalt, 0x61c8864680b583ebull) \
    X(kScoutBudgetSalt, 0x2545f4914f6cd917ull) \
    X(kCodeReadaheadSalt, 0x6c6f3b1d9a0e4f27ull) \
    X(kOvercapChainsSalt, 0x51ed270b9c4f8a63ull) \
    X(kWarmYieldSalt, 0x1b8735931b873593ull) \
    X(kChainWarmSalt, 0x2f4a7c15d3e9b861ull) \
    X(kWarmReadsSalt, 0x4f1bbcd6c0e7a2d3ull) \
    X(kExtentPrefaultSalt, 0x7e2a91c4b3d6508full) \
    X(kReadMemoSalt, 0x3a8f05c5d1b7e94dull) \
    X(kLoopCodeRefSalt, 0x58cb4e2d7f109a61ull) \
    X(kPrewakeSalt, 0x27d4eb2f165667c5ull) \
    X(kExecStartCapSalt, 0x6a09e667f3bcc909ull) \
    X(kCapAdaptSalt, 0xbb92f421d766b8f7ull) \
    X(kCapAdaptAbSalt, 0x3189275bf169f598ull) \
    X(kPinFirstByteSalt, 0x68e31da43b9d5f1ull) \
    X(kPassAheadSalt, 0x1d8e4e27c47d124full) \
    X(kWalkerNeverSalt, 0x5be0cd19137e2179ull) \
    X(kPoolSendersSalt, 0x6b1f9d2c47e8a305ull) \
    X(kPlanBeginEarlySalt, 0x1d8e5a9b3c72f046ull) \
    X(kIoWidthSalt, 0x7b1e5f3a9c2d4806ull) \
    X(kWarmSnapIoSalt, 0x3c9a1f7be2d86401ull) \
    X(kNocapAheadSalt, 0x6a09e667f3bcc908ull) \
    X(kNocapAdaptSalt, 0x23628798d5272083ull) \
    X(kPrecompileCacheSalt, 0x0b5f3e8d2c71a649ull) \
    X(kSweepInWaitSalt, 0x3f2c9a71d4e6058bull) \
    X(kWarmStreamSalt, 0x3e9a6b2d58c1f749ull)
#define Z6M_ARM_SALT_DEF(name, value) inline constexpr uint64_t name = value;
Z6M_ARM_SALTS(Z6M_ARM_SALT_DEF)
#undef Z6M_ARM_SALT_DEF
namespace arm_draw_detail {
#define Z6M_ARM_SALT_VAL(name, value) value,
inline constexpr uint64_t kSalts[] = {Z6M_ARM_SALTS(Z6M_ARM_SALT_VAL)};
#undef Z6M_ARM_SALT_VAL
constexpr bool salts_distinct() noexcept {
    for (size_t i = 0; i < std::size(kSalts); ++i) {
        for (size_t j = i + 1; j < std::size(kSalts); ++j) {
            if (kSalts[i] == kSalts[j]) return false;
        }
    }
    return true;
}
}  // namespace arm_draw_detail
static_assert(arm_draw_detail::salts_distinct(), "two arms share a salt");
#undef Z6M_ARM_SALTS

//! --respec-late-sweep random: the block's arm (1 = sweep kept going).
inline bool late_sweep_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kLateSweepSalt) & 1) != 0; }
inline bool read_memo_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kReadMemoSalt) & 1) != 0; }
//! --exec-start-cap-us-choices / --exec-start-cap random: the block's index into the list (its own coin, independent of the other arms).
inline uint64_t exec_start_cap_arm(uint64_t block_number, uint64_t n) noexcept {
    return splitmix64(block_number ^ kExecStartCapSalt) % n;
}
//! --exec-start-cap adapt: the block's explore coin (25% until the best's neighbours are sampled, then 10%; bit 32
//! picks the direction).
inline uint64_t cap_adapt_coin(uint64_t block_number) noexcept { return splitmix64(block_number ^ kCapAdaptSalt); }
//! --exec-start-cap adapt-ab: the block's arm (1 = adapt's level, 0 = the fixed cap).
inline bool cap_adapt_ab_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kCapAdaptAbSalt) & 1) != 0;
}
//! --io-width-choices: the block's index into the list (its own coin, independent of the other arms).
inline uint64_t io_width_arm(uint64_t block_number, uint64_t n) noexcept {
    return splitmix64(block_number ^ kIoWidthSalt) % n;
}
//! --loop-code-ref random: the block's arm (1 = code bodies kept by reference).
inline bool loop_code_ref_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kLoopCodeRefSalt) & 1) != 0; }
//! --map3-async random: the block's arm (1 = the third round's map is filled off the engine thread).
inline bool map3_async_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kMap3AsyncSalt) & 1) != 0; }
//! --fed-defer random: the block's arm (1 = the fed hook's third-round supersede waits for map3_'s readers).
inline bool fed_defer_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kFedDeferSalt) & 1) != 0; }
//! --fixed-off-path random: the block's arm (1 = parked commit worker, recorders swapped).
inline bool fixed_off_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kFixedOffSalt) & 1) != 0; }
//! --respec-job-gas random: the block's arm (1 = used).
inline bool job_gas_used_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kJobGasSalt) & 1) != 0; }
//! --rebase-acct random: the block's arm (1 = the flat probe stores of the account path).
inline bool rebase_acct_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kRebaseAcctSalt) & 1) != 0; }
//! --fold-parts random: the block's arm (1 = large early folds run as parts).
inline bool fold_parts_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kFoldPartsSalt) & 1) != 0; }
//! --fold-warm random: the block's arm (1 = a covered account's slots are warmed while its fold is not done).
inline bool fold_warm_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kFoldWarmSalt) & 1) != 0; }
//! --p4-certain random: the block's arm (1 = its certain keys are read at arrival).
inline bool certain_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kCertainSalt) & 1) != 0; }
//! --spec-scout random: the block's arm (1 = non-pool chains scout first).
inline bool scout_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kScoutSalt) & 1) != 0; }
//! --scout-miss-budget random: the block's arm (1 = 16 budgeted reads, 0 = v1).
inline bool scout_budget_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kScoutBudgetSalt) & 1) != 0;
}
//! --code-readahead random: the block's arm (1 = get_code advises the code value's pages).
inline bool code_readahead_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kCodeReadaheadSalt) & 1) != 0;
}
//! --overcap-chains random: the block's arm (1 = a sender chain over the cap is admitted clamped to it).
inline bool overcap_chains_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kOvercapChainsSalt) & 1) != 0;
}
//! --warm-yield random: the block's arm (1 = the warming yields the drive to the prefetch).
inline bool warm_yield_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kWarmYieldSalt) & 1) != 0;
}
//! --warm-reads random: the block's arm (1 = the read-only keys warm after the reply).
inline bool warm_reads_late_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kWarmReadsSalt) & 1) != 0;
}
//! --chain-warm random: the block's arm (1 = later txs of heavy chains run warm-only).
inline bool chain_warm_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kChainWarmSalt) & 1) != 0;
}
//! --pool-senders random: the block's arm (1 = the front pass takes the pool's senders).
inline bool pool_senders_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kPoolSendersSalt) & 1) != 0;
}
//! --respec-plan-begin-early random: the block's arm (1 = the plan's set-up runs in the barrier wait).
inline bool plan_begin_early_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kPlanBeginEarlySalt) & 1) != 0;
}
//! --pass-ahead random: the block's arm (1 = the walker runs ahead of a raced tx).
inline bool nocap_ahead_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kNocapAheadSalt) & 1) != 0; }
inline bool nocap_adapt_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kNocapAdaptSalt) & 1) != 0; }
//! --precompile-cache random: the block's arm (1 = cache used).
inline bool precompile_cache_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kPrecompileCacheSalt) & 1) != 0;
}
inline bool pass_ahead_arm(uint64_t block_number) noexcept { return (splitmix64(block_number ^ kPassAheadSalt) & 1) != 0; }
//! --sweep-in-wait random: the block's arm (1 = the plan's sweep prepares the published captures in the barrier's wait).
inline bool sweep_in_wait_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kSweepInWaitSalt) & 1) != 0;
}
//! --walker-never random: the block's arm (1 = the never-queued txs run on the walker).
inline bool walker_never_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kWalkerNeverSalt) & 1) != 0;
}
//! --warm-stream random: the block's arm (1 = paths published inside a run).
inline bool warm_stream_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kWarmStreamSalt) & 1) != 0;
}
//! --spec-race-serial random: the block's arm (1 = the pass races).
inline bool serial_race_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kSerialRaceSalt) & 1) != 0;
}
//! --payload-scan random: the arm (1 = scanned) of the request with this counter value.
inline bool payload_scan_arm(uint64_t request_counter) noexcept {
    return (splitmix64(request_counter ^ kPayloadScanSalt) & 1) != 0;
}
//! --engine-pin-first-byte random: the arm (1 = the worker pins at the request's first body byte) of
//! the request with this counter value.
inline bool pin_first_byte_arm(uint64_t request_counter) noexcept {
    return (splitmix64(request_counter ^ kPinFirstByteSalt) & 1) != 0;
}
//! --prewake random: the arm (1 = woken) of the newPayload request with this counter value.
inline bool prewake_arm(uint64_t request_counter) noexcept {
    return (splitmix64(request_counter ^ kPrewakeSalt) & 1) != 0;
}
//! --note-after-reply random: the block's arm (1 = the note runs after the reply).
inline bool note_after_reply_arm(uint64_t block_number) noexcept {
    return (splitmix64(block_number ^ kNoteAfterSalt) & 1) != 0;
}
//! --warm-snap-io random: the snapshot's arm (1 = the direct write), drawn by its ordinal.
inline bool warm_snap_io_arm(uint64_t seq) noexcept {
    return (splitmix64(seq ^ kWarmSnapIoSalt) & 1) != 0;
}
//! --extent-prefault random: the block's advice arm, 0 = off, 1 = on, 2 = slots (ExtentPrefault).
inline uint8_t extent_prefault_arm(uint64_t block_number) noexcept {
    return static_cast<uint8_t>(splitmix64(block_number ^ kExtentPrefaultSalt) % 3);
}

enum class Knob : uint8_t { Off, On, Random };

//! "on" / "off" / (when allowed) "random"; anything else: unset.
inline std::optional<Knob> parse_knob(std::string_view v, bool allow_random) noexcept {
    if (v == "on") return Knob::On;
    if (v == "off") return Knob::Off;
    if (allow_random && v == "random") return Knob::Random;
    return std::nullopt;
}

}  // namespace zilkworm::host
