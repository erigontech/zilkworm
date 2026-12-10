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
//
// Trie nodes (a SharedNodeCache given): a written (w) key's trie path, and a stale node dump's positions
// (shallowest first, after the flat dump tier), go into the node cache through fill_at(rt head): taken only
// while the cache is tagged with the read txn's head, under the tag lock, so a later commit's apply /
// write-through / unwind moves the entry like any other, and a fill read before a commit never lands after it.
// Gate on node B: every read is a --crit-read-gate background unit, and slot_window keeps the refill to the
// slot's quiet part (slot_open). A cache wipe (either cache's clears count moves) rebuilds the queue from the
// recorder's in-memory ranking.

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
#include <zilk_core/node/cache_persist.hpp>    // NodeKeyRow
#include <zilk_core/node/crit_read_gate.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/pipeline_util.hpp>  // CgroupSample
#include <zilk_core/node/prefetch.hpp>       // SharedNodeCache, warm_path
#include <zilk_core/node/warm_recorder.hpp>  // WarmKey, WarmNote, WarmRecordFile

namespace zilkworm::host {

class WarmRefill {
  public:
    static constexpr unsigned kTiers = static_cast<unsigned>(FlatCache::kTiers);

    //! The slot's quiet part, in unix ms: open from the reply + after_reply until the next slot's start +
    //! close (the payload's expected arrival less a margin); a slot with no payload by reopen opens again.
    struct SlotWindow {
        int64_t slot_ms{12'000};
        int64_t close_ms{400};       //!< arrival lag p0.1 423 ms
        int64_t after_reply_ms{50};
        int64_t reopen_ms{4'000};
    };
    //! `head_ts_ms`: the last block's timestamp (its slot start); `reply_ms`: the last reply (0: none).
    static bool slot_open(const SlotWindow& w, int64_t now_ms, int64_t head_ts_ms, int64_t reply_ms) noexcept {
        if (reply_ms != 0 && now_ms - reply_ms < w.after_reply_ms) return false;
        if (head_ts_ms <= 0 || now_ms < head_ts_ms || w.slot_ms <= 0) return true;
        const int64_t since = now_ms - head_ts_ms;
        if (since < w.slot_ms) return true;  // the head's own slot, answered
        const int64_t phase = since % w.slot_ms;
        return phase < w.close_ms || phase >= w.reopen_ms;
    }

    struct Config {
        std::filesystem::path record_dir;   //!< --warm-record <dir>: keys.wrec
        std::filesystem::path dump_dir;     //!< --flat-cache-persist <dir>: a dump of another head, keys only
        bool dump_loaded{false};            //!< the dump of this head loaded: its keys are held, skip the walk
        uint64_t record_ahead_max{kWarmRecordAheadMax};  //!< --warm-record-ahead-max: a record this far ahead is used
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
        prefetch::SharedNodeCache* nodes{nullptr};  //!< w keys' paths + node dump positions; null: flat only
        std::filesystem::path node_dump_dir;  //!< --cache-persist <dir>: a node dump of another head, positions only
        bool node_dump_loaded{false};         //!< the node dump of this head loaded
        uint64_t max_node_keys{2'000'000};    //!< positions kept from a stale node dump (66 B each)
        uint64_t paths_max{0};                //!< --warm-refill-paths: score16/score2 keys whose trie paths are walked
                                              //!< when no node dump serves (cold node cache); 0 off
        CritReadGate* crit_gate{nullptr};     //!< every refill read is a background unit (inert at width 0)
        bool slot_window{false};              //!< --warm-refill-slot-window (node B): slot_open gates the reads
        SlotWindow window{};
        const std::atomic<int64_t>* reply_ms{nullptr};  //!< unix ms of the last reply (null: none)
        std::function<int64_t()> wall_ms;     //!< tests: unix ms now (null: system_clock)
        WarmRecorder* recorder{nullptr};      //!< a cache wipe rebuilds the queue from its ranking (null: never)
        uint32_t rebuild_min_ms{30'000};      //!< at most one rebuild per this (a diff catch-up drops often)
        //! true: execution may read rows mdbx does not hold (a batched catch-up or its undrained overlay):
        //! no refill read; true at start() defers the readers until it turns false.
        std::function<bool()> overlay;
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
    //! The block being executed's timestamp (s): its slot's start, for slot_window.
    void set_head_time(uint64_t ts) noexcept { head_ts_.store(ts, std::memory_order_relaxed); }
    //! A cache wipe since the last look: rebuilds the queue from the recorder (the readers are joined
    //! first and restarted after when threads run). True if it rebuilt.
    bool rebuild_if_wiped();
    uint64_t rebuilds() const noexcept { return rebuilds_.load(std::memory_order_relaxed); }
    //! start() found the overlay held: the readers wait for it to clear.
    bool deferred() const noexcept { return deferred_.load(std::memory_order_acquire); }
    const std::vector<cache_persist::NodeKeyRow>& nodes_for_test() const noexcept { return nodes_; }
    //! Trie paths walked (w keys), node positions read from the store, node dump positions held.
    uint64_t paths() const noexcept { return paths_.load(std::memory_order_relaxed); }
    uint64_t node_reads() const noexcept { return node_reads_.load(std::memory_order_relaxed); }
    uint64_t node_held() const noexcept { return node_held_.load(std::memory_order_relaxed); }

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

    bool build_(bool from_memory);            //!< the queue and bounds_; false: nothing to do
    void spawn_readers_();
    void join_readers_() noexcept;
    void super_loop_() noexcept;
    uint64_t clears_now_() const noexcept;
    bool halted_() const noexcept {
        return stop_.load(std::memory_order_relaxed) || halt_.load(std::memory_order_relaxed);
    }
    bool window_open_() const noexcept;
    void reopen_windows_();                   //!< a pause's blocks are not a tier's window
    bool overlay_now_() const { return cfg_.overlay && cfg_.overlay(); }
    //! A read txn whose head the flat cache (and with `nodes` the node cache) is tagged with, after a few
    //! short retries while a commit lands; the flags say which matched.
    struct AtTag {
        bool txn{false}, flat{false}, nodes{false};
    };
    AtTag open_at_tag_(std::optional<HostDb::Txn>& txn, prefetch::SharedNodeCache::Head& head, bool nodes);
    bool node_turn_() const noexcept;
    size_t node_chunk_(size_t want);
    void log_nodes_();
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
    size_t path_end_{0};                       //!< queue_[< path_end_] walks its path (paths_max); set before readers

    std::vector<TierState> tiers_;
    std::vector<cache_persist::NodeKeyRow> nodes_;  //!< a stale node dump's positions, shallowest first
    std::atomic<size_t> nclaim_{0};

    std::atomic<size_t> claim_{0};
    std::atomic<uint64_t> height_{0};
    std::atomic<uint64_t> reads_{0}, held_{0};
    std::atomic<uint64_t> throttled_ms_{0};
    std::atomic<bool> stop_{false}, stopped_{false}, finished_{false};
    std::atomic<bool> halt_{false};            //!< a rebuild joins this generation's readers
    std::atomic<bool> deferred_{false};
    uint64_t built_head_{0};                   //!< the store head build_ saw
    std::atomic<uint64_t> head_ts_{0};
    std::atomic<uint64_t> rebuilds_{0}, paths_{0}, node_reads_{0}, node_held_{0}, path_skips_{0};
    uint64_t seen_clears_{0};
    int64_t last_rebuild_ms_{0};
    bool threaded_{false};
    std::thread super_;
    bool started_{false};
    mutable std::mutex st_mu_;                 //!< tiers_
    std::mutex log_mu_;                        //!< one tier line at a time
    std::vector<std::thread> threads_;
};

}  // namespace zilkworm::host

#endif  // HOST_EXEC
