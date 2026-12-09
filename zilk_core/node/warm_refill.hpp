// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --warm-refill on: at start, fills the in-process flat cache with values read from the store at its
// current head, driven by the warm record's ranked keys -- codes first, then score >= 16, then score
// >= 2 -- then, when the flat dump was taken at another head, that dump's keys, and last the record's
// single-read tail (score < 2).
//
//   one queue, one claim index, `threads` readers; a key the cache holds is skipped, so a clean restart
//   whose dump loaded reads nothing; runs only between payloads (yields on busy / a pool round);
//   paused while the cache's epoch is zero (a reorg/apply in flight) or by reclaim pressure (AbsentPacer:
//   cgroup pgsteal/refault pages, or memory.max - memory.current under the headroom), with a trickle
//   chunk after the maximum pause; a tier stops when, over stop_low_windows windows of
//   stop_window_blocks blocks, it absorbed under stop_low_pct of the window's block cold reads.
//
// Values never come from the record or the dump: both hold keys, and every value is read from the store
// inside a read transaction at the current head. A fill whose epoch moved is dropped by FlatCache.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <zilk_core/node/absence_filter.hpp>  // AbsentPacer
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/pipeline_util.hpp>  // CgroupSample
#include <zilk_core/node/warm_recorder.hpp>  // WarmKey, WarmNote, WarmRecordFile

namespace zilkworm::host {

class WarmRefill {
  public:
    static constexpr unsigned kTiers = static_cast<unsigned>(FlatCache::kTiers);

    struct Config {
        std::filesystem::path record_dir;   //!< --warm-record <dir>: keys.wrec
        std::filesystem::path dump_dir;     //!< --flat-cache-persist <dir>: a dump of another head, keys only
        bool dump_loaded{false};            //!< the dump of this head loaded: its keys are held, skip the walk
        unsigned threads{8};                //!< --warm-refill-threads: the design runs 8 on A, 4 on B
        uint64_t headroom_bytes{2ull << 30};  //!< pause while memory.max - memory.current is under it
        uint64_t tier_min_keys{50'000};     //!< a tier needs this many landed keys before a verdict
        double stop_low_pct{2.0};           //!< a window absorbs under this share of the cold reads: low
        uint64_t stop_low_windows{2};       //!< consecutive low windows before the tier stops
        uint64_t stop_window_blocks{10};    //!< the rule observes this many blocks per verdict
        uint64_t max_build_keys{4'000'000};  //!< the queue's hard cap (56 B per key, both sides)
        uint64_t pressure_pages_per_s{AbsentPacer::kPressurePerSec};  //!< reclaim pressure that pauses; 0 off
        size_t trickle_keys{16};            //!< keys a kSlow chunk may read (~32 pages, under 4,000/block)
        int engine_cpu{-1};                 //!< the CPU the readers leave to the engine
        std::function<CgroupSample()> cgroup;  //!< null: read_cgroup_counters()
        std::function<std::chrono::milliseconds(std::chrono::milliseconds)> sleep;  //!< tests: the clock's wait
    };

    //! One tier's line: its keys, the store reads they cost, the keys skipped as already held, its own
    //! time, the share of what it filled that a block then read, and why it ended: "done", "hit<5%",
    //! "stopped", "empty", "no-read-txn".
    struct Tier {
        uint64_t keys{0}, reads{0}, held{0};
        uint32_t ms{0};
        double hit_pct{0};
        std::string stop;
    };

    //! `busy` / `yield`: a payload in flight / a pool round (null: never). Nothing runs until start().
    WarmRefill(HostDb& db, FlatCache& cache, Config cfg, const std::atomic<bool>* busy = nullptr,
                const std::atomic<bool>* yield = nullptr);
    ~WarmRefill();
    WarmRefill(const WarmRefill&) = delete;
    WarmRefill& operator=(const WarmRefill&) = delete;

    //! Builds the queue and starts the readers. `threads` false: a test drives refill_some() itself.
    //! No record and no stale dump: an empty queue, and start() does nothing.
    void start(bool threads = true);
    //! Sets the stop flag, joins the readers and logs the tiers still open. Idempotent.
    void stop() noexcept;

    //! The block being executed: the hit-rate rule counts its window in blocks.
    void set_height(uint64_t h) noexcept { height_.store(h, std::memory_order_relaxed); }

    size_t refill_some(size_t max_keys);  //!< claims and refills up to max_keys; returns keys processed
    //! The tier stop rule, pure: a window that absorbed `hits` of `cold` block cold reads is low
    //! when that share is under `pct` percent.
    static bool window_low(uint64_t hits, uint64_t cold, double pct) noexcept {
        return cold != 0 && 100.0 * static_cast<double>(hits) < pct * static_cast<double>(cold);
    }
    //! Test: one window verdict for the tier at the current height, as after_chunk_ asks it.
    void judge_for_test(size_t tier) { maybe_stop_tier_(tier); }
    //! Test: the tier ended on the absorbed-share rule.
    bool tier_stopped_for_test(size_t tier) const;
    const std::vector<WarmNote>& queue_for_test() const noexcept { return queue_; }
    std::vector<size_t> bounds_for_test() const { return bounds_; }
    std::vector<Tier> tiers() const;  //!< after stop(), or after refill_some() drained the queue
    uint64_t reads() const noexcept { return reads_.load(std::memory_order_relaxed); }
    uint64_t held() const noexcept { return held_.load(std::memory_order_relaxed); }
    uint64_t throttled_ms() const noexcept { return throttled_ms_.load(std::memory_order_relaxed); }

  private:
    enum class Stop : uint8_t { kDone = 0, kEmpty, kHitRate, kStopped, kNoTxn };
    struct TierState {
        uint64_t keys{0};
        uint64_t done{0}, skipped{0}, reads{0}, held{0};
        uint64_t hits_seen{0}, misses_seen{0};  //!< the counters at the last window's start
        uint64_t h_eval{UINT64_MAX};            //!< the height at the last window's start
        uint32_t low_windows{0};                //!< consecutive windows whose absorbed share was low
        int64_t t0_ns{0};
        Stop stop{Stop::kDone};
        bool closed{false};
        Tier line;  //!< the line as logged, once closed
    };

    static constexpr size_t kChunk = 64;      //!< keys per claim, read txn and reader epoch
    static constexpr uint64_t kNoHeight = UINT64_MAX;
    static constexpr uint64_t kUnknownHeadroom = UINT64_MAX;
    static constexpr uint32_t kPollMs = 100;
    static constexpr uint64_t kBuildReserve = 512ull << 20;  //!< memory the build leaves to the process

    //! One reader's gate state: the pressure pacer and the headroom pause are per thread (no shared
    //! mutable pacing), and `trickle` says the last verdict was kSlow: this chunk is a short one.
    struct Gate {
        AbsentPacer pacer;
        uint64_t hr_pause_since_ms{0};
        bool trickle{false};
    };

    bool build_();                            //!< the queue and bounds_; false: nothing to do
    std::optional<std::pair<size_t, size_t>> claim_chunk_(size_t max_chunk);
    void after_chunk_(size_t tier, size_t n, uint64_t reads, uint64_t held);
    void maybe_stop_tier_(size_t tier);
    void stop_tier_(size_t tier, Stop reason);
    void maybe_close_tier_(size_t tier, bool force = false);
    void maybe_finish_();
    void log_tier_(size_t tier, const Tier& t);
    void refill_loop_() noexcept;
    bool gate_(Gate& g);                       //!< false: stop; g.trickle for a kSlow chunk
    uint64_t headroom_();
    uint64_t now_ms_() const noexcept;
    void sleep_ms_(uint32_t ms);
    bool busy_now_() const noexcept {
        return (busy_ != nullptr && busy_->load(std::memory_order_relaxed)) ||
               (yield_ != nullptr && yield_->load(std::memory_order_relaxed));
    }
    size_t tier_of_(size_t rank) const noexcept;
    const char* tier_name_(size_t tier) const noexcept;
    const char* stop_name_(Stop s, uint64_t keys) const noexcept;

    HostDb& db_;
    FlatCache& cache_;
    const Config cfg_;
    const std::atomic<bool>* const busy_;
    const std::atomic<bool>* const yield_;

    std::vector<WarmNote> queue_;
    std::vector<size_t> bounds_;               //!< kTiers + 1 tier boundaries in queue_

    std::vector<TierState> tiers_;

    std::atomic<size_t> claim_{0};
    std::atomic<uint64_t> height_{0};
    std::atomic<uint64_t> reads_{0}, held_{0};
    std::atomic<uint64_t> throttled_ms_{0};
    std::atomic<bool> stop_{false}, stopped_{false}, finished_{false};
    bool started_{false};
    mutable std::mutex st_mu_;                 //!< tiers_
    std::mutex log_mu_;                        //!< one tier line at a time
    std::vector<std::thread> threads_;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
