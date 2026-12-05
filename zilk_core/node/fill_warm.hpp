// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --fill-warm on: a low-priority thread that reads contract code into the page
// cache while the container has headroom: the warm record's code keys first,
// then the codes execution read since start by count, then the rest of the code
// table in key order from a cursor beside the warm record.
//
//   gate: memory.max - memory.current >= --fill-warm-free-gib; without a numeric
//         limit (or a readable current) the host's MemAvailable, and open if
//         neither is readable
//   pause: a payload or a pool round in flight, or no headroom; resume when clear
//   read txn: one per batch, at most Config::batch (1 s)
//
// Values come from the store at its head; nothing in-process is filled.

#pragma once

#ifdef HOST_EXEC

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>

#include <zilk_core/node/pipeline_util.hpp>  // CgroupSample

namespace zilkworm::host {

class HostDb;

class FillWarm {
  public:
    struct Config {
        uint64_t free_bytes{3ull << 30};   //!< --fill-warm-free-gib: headroom the fill keeps
        std::chrono::milliseconds batch{1000};  //!< a read txn's longest life
        size_t batch_keys{256};            //!< codes per read txn at most
        double mibps{8};                   //!< --fill-warm-mibps: code bytes a second; 0 off
        double psi_max10{5};               //!< --fill-warm-psi: the cgroup's io.pressure "some avg10" backoff, percent; 0 off
        double quiet_s{2};                 //!< seconds after a payload (busy seen) before the fill resumes
        uint64_t max_bytes{2ull << 30};    //!< --fill-warm-max-gib: bytes the fill may read per warm record,
                                           //!< kept in the cursor file across restarts; 0 unbounded
        std::string cursor_path;           //!< beside the warm record; empty = a restart starts the table over
        int engine_cpu{-1};                //!< the CPU the thread leaves to the engine
        std::string mem_root{"/"};         //!< /proc root (meminfo, pressure/io); tests: a fake
        //! null: read_cgroup_counters(); a test fakes the container.
        std::function<CgroupSample()> cgroup;
        //! Tests: the clock the rate cap and the quiet window read (null: steady).
        std::function<std::chrono::steady_clock::time_point()> now;
        //! Tests: the rate cap's wait, recorded instead of slept (null: sleep).
        std::function<void(std::chrono::milliseconds)> sleep;
    };

    struct Stats {
        uint64_t codes{0};           //!< code values read since start
        uint64_t bytes{0};           //!< their est page bytes
        uint64_t throttled_ms{0};    //!< rate-cap sleep since start
        bool paused{false};          //!< waiting on a payload/pool round, headroom, io.pressure or the quiet window
    };

    //! Recorded first in their order, then executed by count (hash asc on a tie),
    //! each code once. A 64-bit fingerprint dedups; a collision would merge two codes.
    static std::vector<evmc::bytes32> rank_codes(const std::vector<evmc::bytes32>& recorded,
                                               const std::vector<std::pair<evmc::bytes32, uint64_t>>& executed);
    //! A numeric memory.max with a readable memory.current decides; otherwise the
    //! host's MemAvailable (nullopt: unreadable). free_bytes 0: open. Neither
    //! source readable: open (the flag is the only guard such a host has).
    static bool headroom_ok(const CgroupSample& s, std::optional<uint64_t> mem_available,
                            uint64_t free_bytes) noexcept;

    //! `recorded` is the warm record's code keys in rank order. `start_thread`
    //! false: a test drives fill_some() itself.
    FillWarm(HostDb& db, Config cfg, const std::atomic<bool>* busy = nullptr,
             const std::atomic<bool>* yield = nullptr, std::vector<evmc::bytes32> recorded = {},
             bool start_thread = true);
    ~FillWarm();
    FillWarm(const FillWarm&) = delete;
    FillWarm& operator=(const FillWarm&) = delete;

    //! Joins the thread and persists the cursor. Idempotent.
    void stop() noexcept;
    bool live() const noexcept { return thread_.joinable(); }

    //! Up to max_codes code values: the priority list first, then the table from
    //! the cursor; 0 when paused (payload/pool round, no headroom) or done.
    size_t fill_some(size_t max_codes);

    //! An execution's code read, counted now (the hook publishes per-thread
    //! batches lock-free and the fill thread drains them).
    void note_code(const evmc::bytes32& h) noexcept;
    //! Test: reads this thread's buffered notes into the published stack now.
    static void flush_this_thread();
    //! Test only: the count of `h`, after draining the published batches.
    uint64_t exec_count_for_test(const evmc::bytes32& h);

    Stats stats() const;
    //! The VALID line's "fill" object with its leading comma.
    std::string json() const;

    //! Writes the cursor (tmp + rename); the thread throttles it, stop() always.
    void persist_cursor() noexcept;

    //! Test only: each code touched, in order.
    std::function<void(const evmc::bytes32&)> on_touch_for_test;

  private:
    struct Batch {
        size_t touched{0}, examined{0};
        uint64_t bytes{0};
        bool wrapped{false};
    };
    void run() noexcept;
    void build_priority_() noexcept;
    Batch priority_batch_(size_t max_keys);
    Batch table_batch_(size_t max_keys);
    bool in_priority_(const evmc::bytes32& h) const noexcept;
    bool busy_now_() const noexcept {
        return (busy_ != nullptr && busy_->load(std::memory_order_relaxed)) ||
               (yield_ != nullptr && yield_->load(std::memory_order_relaxed));
    }
    bool headroom_() const;
    static uint64_t touch_pages(const void* base, size_t n) noexcept;
    void load_cursor_() noexcept;
    void maybe_persist_() noexcept;
    void count_one_(const evmc::bytes32& h) noexcept;  //!< exec_mu_ held
    size_t drain_published_() noexcept;  //!< the hook's batches into exec_; returns the notes taken
    std::chrono::steady_clock::time_point now_() const {
        return cfg_.now ? cfg_.now() : std::chrono::steady_clock::now();
    }
    //! busy/pool round, the quiet window after one, or a hot/unreadable cgroup io.pressure.
    bool paused_by_load_(std::chrono::steady_clock::time_point now);
    //! --fill-warm-mibps: the wait for `bytes` touched at `now`; slept (or recorded for a test).
    //! A token bucket, burst = 1 s of the rate; no credit banks while paused.
    std::chrono::milliseconds rate_wait_(uint64_t bytes, std::chrono::steady_clock::time_point now) noexcept;
    //! The cgroup's io.pressure "some avg10" (percent) or /proc/pressure/io; nullopt unreadable.
    std::optional<double> io_pressure_some10_() const noexcept;
    bool budget_hit_() noexcept;  //!< sets done_ at --fill-warm-max-gib

    struct Exec {
        evmc::bytes32 h{};
        uint64_t n{0};
    };
    static constexpr size_t kMaxExecCodes = size_t{1} << 20;  // beyond it new codes are not ranked, the table has them

    HostDb& db_;
    const Config cfg_;
    const std::atomic<bool>* const busy_;
    const std::atomic<bool>* const yield_;

    // The round's priority order: recorded_ + a snapshot of exec_ at its build.
    std::vector<evmc::bytes32> recorded_;
    std::vector<evmc::bytes32> priority_;
    std::unordered_set<uint64_t> priority_fp_;
    size_t pri_pos_{0};

    mutable std::mutex exec_mu_;
    std::unordered_map<uint64_t, Exec> exec_;  // fp -> (code, executions)

    // The table walk's last visited key; have_cursor_ false: the next batch starts at the top.
    evmc::bytes32 cursor_key_{};
    bool have_cursor_{false};
    bool cursor_dirty_{false};
    std::chrono::steady_clock::time_point last_persist_{};

    // The rate bucket, the last payload seen (the quiet window counts from it), and
    // the budget spent (persisted in the cursor file with the walk position).
    bool rate_init_{false};
    double rate_tokens_{0};
    std::chrono::steady_clock::time_point rate_last_{};
    std::chrono::steady_clock::time_point last_busy_{};
    std::atomic<uint64_t> budget_spent_{0};  //!< --fill-warm-max-gib spent, kept across restarts
    bool budget_dirty_{false};               //!< spent changed since the last cursor write
    bool done_{false};                       //!< the budget is spent: no more reads until restart

    std::atomic<uint64_t> codes_{0}, bytes_{0}, throttled_ms_{0};
    std::atomic<bool> paused_{false};

    std::atomic<bool> stop_{false};
    bool started_{false}, stopped_{false};
    std::mutex cv_mu_;
    std::condition_variable cv_;
    std::thread thread_;
};

//! Process-wide switch: --fill-warm on and the object alive. One relaxed load
//! per code read when off.
inline std::atomic<bool> g_fill_on{false};
void fill_note_code_(const evmc::bytes32& h) noexcept;
//! A code execution read (flat-cache hits included): buffered per thread, the
//! buffer published lock-free and drained by the fill thread. No locks here.
inline void fill_note_code(const evmc::bytes32& h) noexcept {
    if (g_fill_on.load(std::memory_order_relaxed)) fill_note_code_(h);
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
