// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --slice-mode: the P3's firmware slices (node B): ~60 s windows of 4-15x slower 4 KiB reads, every ~105-300 s
// (harness/lessons/opus-nodeb-bimodal.md). The detector is the node's own view -- the store device's diskstats
// read count and read ticks, sampled per block and every 200 ms from a thread of its own -- because a probe
// read is not what the engine pays. In a slice the block's read-only warming is deferred after the reply,
// the scout's budget reads go first, and the background readers are held to the drive's measured reads/s.
//
// The arm is an EWMA (1/8) of us per device read, clipped at 2x the on threshold so one stalled interval
// moves it by at most a quarter of the threshold: in a slice at >= on_us, out below off_us.

#pragma once

#ifdef HOST_EXEC

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>

#include <zilk_core/node/fault_attrib.hpp>

namespace zilkworm::host {

//! --slice-mode <off|on|random>.
enum class SliceMode : uint8_t { kOff, kOn, kRandom };

//! The detector's arm and the two series it keeps, us per read and reads per second (both EWMA 1/8), and
//! the quiet time an arm may hold without a usable interval (a slice can idle on the drive's own 5 reads/s,
//! and the node's inter-block gap is 1.5-12 s; only a quiet stretch longer than a P3 slice's ~60 s ends it).
struct SliceState {
    uint32_t ewma_us{0};
    uint32_t reads_s{0};
    uint32_t idle_ms{0};
    bool in_slice{false};
    bool seeded{false};
};

//! The default quiet stretch an arm holds through: longer than any P3 slice (~60 s; --slice-idle-exit-ms).
inline constexpr uint32_t kSliceIdleExitMs = 90'000;

//! One sample interval: `reads` device reads completed over `ms`, their summed await `read_ms` (diskstats
//! units). Under 8 reads says nothing and the state is kept -- the quiet time is counted, and past
//! `idle_exit_ms` the arm leaves and the EWMA resets below off_us, so it cannot re-enter on the next
//! usable interval; x = read_ms * 1000 / reads us, clipped at 2 on_us. In a slice at ewma_us >= on_us,
//! out below off_us.
inline void slice_step(SliceState& s, uint64_t reads, uint64_t read_ms, uint64_t ms,
                       uint32_t on_us, uint32_t off_us, uint32_t idle_exit_ms = kSliceIdleExitMs) noexcept {
    if (ms == 0) return;
    if (reads < 8) {
        s.idle_ms = static_cast<uint32_t>(std::min<uint64_t>(uint64_t{s.idle_ms} + ms, UINT32_MAX));
        if (s.in_slice && s.idle_ms >= idle_exit_ms) {
            s.in_slice = false;
            s.idle_ms = 0;
            s.ewma_us = 0;  // below off_us: a calm interval after the quiet cannot carry the old slice in
        }
        return;
    }
    s.idle_ms = 0;
    const int64_t x = static_cast<int64_t>(std::min<uint64_t>(read_ms * 1000 / reads, uint64_t{on_us} * 2));
    const int64_t r = static_cast<int64_t>(reads * 1000 / ms);
    if (s.seeded) {
        s.ewma_us = static_cast<uint32_t>(std::max<int64_t>(s.ewma_us + (x - s.ewma_us) / 8, 0));
        s.reads_s = static_cast<uint32_t>(std::max<int64_t>(s.reads_s + (r - s.reads_s) / 8, 0));
    } else {
        s.ewma_us = static_cast<uint32_t>(x);  // the first sample seeds both
        s.reads_s = static_cast<uint32_t>(std::max<int64_t>(r, 0));
        s.seeded = true;
    }
    if (!s.in_slice && s.ewma_us >= on_us) s.in_slice = true;
    else if (s.in_slice && s.ewma_us < off_us) s.in_slice = false;
}

//! The width a slice holds the background readers at: the drive's measured completions per second times a
//! budget of `budget_ms` queue, at least `min_w` (1 when 0: reads_s is device-wide, the engine's own reads
//! inflate it) and never over `cap` (0: no cap, 64).
inline unsigned slice_width(uint32_t reads_s, uint32_t budget_ms, unsigned min_w, unsigned cap) noexcept {
    const uint64_t w = (uint64_t{reads_s} * budget_ms + 999) / 1000;
    return static_cast<unsigned>(std::min<uint64_t>(std::max<uint64_t>(w, std::max(1u, min_w)), cap == 0 ? 64 : cap));
}

//! The store device's read await, sampled. One pread of the stat file per sample; the sampler thread reads
//! every kSampleMs and the engine thread once per block, both through the same lock.
class SliceDetector {
  public:
    static constexpr uint32_t kSampleMs = 200;
    SliceDetector() = default;
    ~SliceDetector();
    SliceDetector(const SliceDetector&) = delete;
    SliceDetector& operator=(const SliceDetector&) = delete;

    //! Once; an empty or absent path leaves it closed (no samples, never a slice).
    void open(const std::string& stat_path) noexcept;
    void open_for_store(const std::string& store_path) noexcept { open(store_dev_stat_path(store_path)); }
    bool open_() const noexcept { return dev_.open_(); }

    void set_thresholds(uint32_t on_us, uint32_t off_us) noexcept;
    //! How long a quiet stretch may hold the arm (--slice-idle-exit-ms); once past it the EWMA resets.
    void set_idle_exit_ms(uint32_t ms) noexcept;
    //! Reads the counters and folds the delta since the previous sample. Thread-safe and cheap.
    void sample() noexcept;
    SliceState state() const noexcept;

    //! The sampler thread: sample() every kSampleMs until stop(). A closed detector starts nothing.
    void start() noexcept;
    void stop() noexcept;

  private:
    void loop_() noexcept;

    mutable std::mutex mu_;
    FaDevReader dev_;
    SliceState state_{};
    uint64_t prev_reads_{0}, prev_read_ms_{0};
    std::chrono::steady_clock::time_point prev_t_{};
    std::atomic<uint32_t> on_us_{4000}, off_us_{2500}, idle_exit_ms_{kSliceIdleExitMs};
    std::thread thread_;
    std::atomic<bool> stop_{false};
    std::condition_variable cv_;
    std::mutex cv_mu_;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
