// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// The auto memory budget (--catchup-commit-batch auto / --catchup-commit-mem-gb
// auto): how many accounted bytes the catch-up overlay may hold before the
// batch must land what is pending.
//
// Why a rule and not MemAvailable: the store is larger than RAM, so execution
// reads through the page cache, and MemAvailable COUNTS that cache -- the
// number stays fat while the overlay grows, because the kernel answers the
// growth by evicting exactly the pages execution reads (live blocks already
// take ~1400 major faults each). A budget read off MemAvailable would grow
// into the cache it displaces.
//
// The rule treats eviction as a cost. The overlay may hold a quarter of the
// machine's live memory -- the cgroup limit when one applies (the node runs in
// a container), else MemTotal -- less what the process already holds (RssAnon;
// the overlay's own growth is anonymous, and so are the caches we size, so the
// budget tightens as the overlay grows and peak process memory stays near the
// quarter mark) and a fixed reserve, clamped to [min, max]:
//
//   budget = clamp(total/4 - rss - reserve, min, max)
//
// With memory to spare that is deep (a 188 GiB machine with the node holding
// ~10 GiB anonymous budgets ~34 GiB -- the 1024-block cap binds first, as the
// owner wanted: "with 120GB to spare it makes plenty of sense to still not
// write the DB at 1024 blocks"); with memory tight it collapses to the floor
// and the catch-up lands every ~100 blocks, sparing the page cache. On top of
// the static rule the budget reacts to real pressure: when the kernel reports
// tasks stalled on memory (PSI "some avg10" above the threshold), the budget
// drops to the floor until the pressure passes -- the cheap,
// kernel-maintained form of "shrink when it hurts", instead of a majflt-rate
// meter of our own.

#pragma once

#ifdef HOST_EXEC

#include <chrono>
#include <cstdint>
#include <string>

namespace zilkworm::host {

//! What one read of the machine says. `total` is the cgroup memory limit when
//! one applies, else MemTotal; `rss` is this process's RssAnon (VmRSS if the
//! kernel does not report it); `psi_some10` is
//! the memory pressure-stall "some avg10" in hundredths of a percent (100 =
//! 1% of the last 10 s), 0 when the kernel does not report PSI.
struct MemSample {
    uint64_t total{0};
    uint64_t rss{0};
    uint32_t psi_some10{0};
};

//! Floor: flushes land about every (floor / accounted bytes per block)
//! blocks. 256 MiB is ~2 s of mainnet catch-up at the sizes the bench sees,
//! and far below anything that could hurt a page cache.
inline constexpr size_t kAutoMemMin = 256ull << 20;
//! Ceiling: even on a huge machine the overlay should not outrun the crash
//! contract (kAutoBatchBlocks bounds the block count too) or the undo records
//! it holds; the block cap binds long before this does on any real host.
inline constexpr size_t kAutoMemMax = 32ull << 30;
//! Headroom left to the machine: kernel, other processes, the allocator's own
//! slack the accounting does not see (the overlay's maps cost more than their
//! rows), and the stretch between the block-start check and the append.
inline constexpr uint64_t kAutoMemReserve = 2ull << 30;
//! The share of the machine the overlay may grow into (peak process memory
//! stays near this mark, because the budget subtracts the process's own RSS).
inline constexpr uint64_t kAutoMemFrac = 4;
//! PSI "some avg10" (hundredths of a percent) at which the budget drops to the
//! floor: 1% of the last 10 s stalled on memory is the kernel saying the
//! machine is short right now.
inline constexpr uint32_t kAutoMemPressure = 100;
//! Hot samples in a row the PSI rule needs before the budget moves
//! (MemoryBudget::bytes, which applies it): one hot sample is noise -- a page
//! cache burst reads as pressure without being one. The pure rule
//! (auto_mem_budget) floors at the first hot sample; the catch-up's reader
//! waits for two, and then walks the bound down by halves rather than jumping
//! from the ceiling to the floor in one step -- each step is a drain the
//! catch-up can absorb, and a bound that cliffed would land the whole backlog
//! at once.
inline constexpr uint32_t kAutoMemPressureSamples = 2;
//! Hysteresis of the bound's downward moves (MemoryBudget::bytes): a re-read
//! lowers the budget only past this step. RSS wobbles by a few hundred MB run
//! to run (an arena's peak, a scan's transient), and one chunk is ~250 MB of
//! accounted overlay -- a bound that flapped under that would flap the flush.
//! Moves up apply at once: memory that came back is memory the overlay may
//! grow into (the trim after a reclaim hands it back, and this is what keeps
//! the recovery from re-ratcheting the other way).
inline constexpr size_t kAutoMemDownStep = 512ull << 20;
//! Blocks between the auto mode's progress lines (block number, the overlay's
//! accounted bytes, the budget, the machine's figures). One line per ~512
//! blocks of catch-up: the measurement line, not per-block logging.
inline constexpr uint64_t kAutoMemLogEvery = 512;

//! The budget rule, pure: inputs are the sample, output the bytes.
size_t auto_mem_budget(const MemSample& s);

//! One read of the machine, relative to `root` ("/" in production; a test
//! points it at a directory of synthetic /proc and /sys files). Best effort:
//! a file that is missing or unreadable leaves its field at the default --
//! total 0 (the budget then answers the floor) and rss 0.
MemSample read_mem_sample(const std::string& root = "/");

//! The budget as the catch-up reads it: the sample re-read at most once per
//! period (a /proc pass is microseconds, but the block-start call is on the
//! engine thread and the numbers move slowly), the rule on the cached sample.
//! Engine thread only between start() and stop(); the pipeline constructs it
//! before any of that, so plain members are enough.
class MemoryBudget {
  public:
    MemoryBudget() = default;
    explicit MemoryBudget(std::string root) : root_{std::move(root)} {}

    //! The budget now (the cached one if the period has not elapsed).
    size_t bytes();
    //! The sample the last re-read took (or takes, if none yet).
    const MemSample& sample();
    //! Test only: pin the sample -- bytes() never reads, it re-derives.
    void set_sample_for_test(const MemSample& s) {
        pinned_ = true;
        cached_sample_ = s;
        have_sample_ = true;
        cached_budget_ = auto_mem_budget(s);
        have_budget_ = true;
    }
    //! Test only: the re-read period.
    void set_period_for_test(std::chrono::milliseconds p) { period_ = p; }

  private:
    std::string root_{"/"};
    std::chrono::milliseconds period_{2000};
    std::chrono::steady_clock::time_point last_read_{};
    bool have_sample_{false};
    bool have_budget_{false};
    bool pinned_{false};
    MemSample cached_sample_{};
    size_t cached_budget_{0};
    //! Hot PSI samples in a row (kAutoMemPressureSamples before the budget
    //! walks down); a cool sample resets it.
    uint32_t psi_strikes_{0};
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC