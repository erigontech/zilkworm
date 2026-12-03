// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Dynamic hot-contract scoring from the txfeed and the page-cache warmer that
// follows it: a contract the pool keeps seeing transactions for, whose storage
// is large, is picked and its whole storage subtree read into the page cache
// between payloads. Nothing is hardcoded -- traffic x size, a top-frac cut and
// a RAM budget. --hot-warm off (the default) builds neither the scorer nor the
// thread.

#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <evmc/evmc.hpp>

#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/cli/warm_walk.hpp>  // WarmPos: where an interrupted walk stopped

namespace zilkworm::host {

//! One scored contract; every time is seconds on the scorer's own clock.
struct HotContract {
    double traffic{0};       //!< decayed accepted-tx count, decayed to last_s
    double last_s{0};        //!< the clock reading traffic is decayed to
    uint64_t rows{0};        //!< storage rows (dup_count), 0 = not counted yet
    double rows_s{-1e18};    //!< when rows was counted (row counts go stale)
    double warmed_s{-1e18};  //!< last walk that finished, -1e18 = never
    WarmPos pos{};           //!< an unfinished walk's resume point (have = false: none)
    double pos_s{-1e18};     //!< when that walk began: a resume point older than rewarm_s restarts
};

//! One contract to walk: its storage rows and the traffic that picked it.
struct HotPick {
    evmc::address addr{};
    uint64_t rows{0};
    double traffic{0};
};

//! The scorer: fed one accepted transaction at a time, pick() ranks.
class HotContracts {
  public:
    struct Config {
        double halflife_s{600};             //!< --hot-warm-halflife-s
        double top_frac{0.2};               //!< --hot-warm-top-frac: busiest share considered
        uint64_t budget_bytes{20ull << 30}; //!< --hot-warm-gib
        uint64_t rewarm_s{1800};            //!< --hot-warm-rewarm-s
    };
    //! Seconds since an epoch; injectable so decay and rewarm are testable.
    using Clock = std::function<double()>;

    //! One storage row in RAM: 84 B x ~1.35 page overhead (the budget's estimate).
    static constexpr double kRowBytes = 84.0 * 1.35;
    //! A row count older than this is counted again (a contract's storage grows).
    static constexpr double kSizeTtlS = 600.0;
    //! Below this decayed traffic an entry is dropped (~7 half-lives old).
    static constexpr double kPruneTraffic = 0.01;
    //! note_tx drops the coldest half here: the map never grows past it (amortised
    //! over half of it in inserts).
    static constexpr size_t kMaxEntries = 200000;

    HotContracts(HostDb& db, Config cfg, Clock clock = {});

    //! One accepted transaction whose `to` is a contract -- the pool's only feed.
    void note_tx(const evmc::address& to);

    //! What to warm now: the top_frac of contracts by decayed traffic, of those
    //! ranked by rows x traffic, skipping what was warmed within rewarm_s, until
    //! the budget is spent (contracts warmed within rewarm_s count against it,
    //! so the resident set stays inside it). An unfinished walk ranks first.
    //! `busy` set: the row counts stop (a payload arrived) and nothing is picked.
    std::vector<HotPick> pick(const std::atomic<bool>* busy = nullptr);

    //! A walk of `addr` finished: rewarm_s counts from here; `rows` is every row
    //! of it, all its segments. Clears its resume point.
    void mark_warmed(const evmc::address& addr, uint64_t rows);

    //! Where an interrupted walk of `addr` stopped: the last dup it counted and
    //! the rows it took so far. have = false: there is none.
    WarmPos walk_of(const evmc::address& addr);
    //! That walk stopped here (a payload or the stop flag): resume from here.
    void walk_stop(const evmc::address& addr, const WarmPos& pos);

    //! Test only: decayed traffic of `addr` at the clock's now (0: never seen).
    double traffic_of(const evmc::address& addr);

    //! Test only: how many contracts are remembered (kMaxEntries caps it).
    size_t size_for_test() const {
        std::lock_guard lk{mu_};
        return by_.size();
    }

    //! "0x" + 40 lowercase hex digits.
    static std::string hex(const evmc::address& addr);

  private:
    using ByAddr = std::map<evmc::address, HotContract>;
    void decay_(HotContract& c, double now) const noexcept;
    void drop_cold_(double now);  // under mu_: the coldest half of a map at its cap
    uint64_t rows_of_(const evmc::address& addr, double now);

    HostDb& db_;
    const Config cfg_;
    const Clock clock_;
    mutable std::mutex mu_;
    ByAddr by_;
};

//! The warmer: one low-priority thread that walks a picked contract's storage
//! subtree read-only (cli/warm_walk.hpp, only_key), never while a payload is in
//! flight -- `busy` is set when a payload arrives (engine_api) and in execute(),
//! cleared when it is answered -- and it starts only after the first payload has
//! run. A stopped walk keeps its resume point and finishes later.
class HotWarm {
  public:
    struct Stats {
        uint64_t picked{0};   //!< contracts the last pick returned
        uint64_t done{0};     //!< walks that finished (and were marked warmed)
        uint64_t rows{0};     //!< rows read over every segment of every walk, each row once
        std::string warming;  //!< the contract being walked, "-" between walks
    };

    //! `busy` is the pipeline's executing(); `engine_cpu` the CPU to leave
    //! (pipeline_util.hpp); `start_thread` false: a test drives warm_one() itself
    //! and live() says so.
    HotWarm(HostDb& db, std::shared_ptr<HotContracts> scorer, std::atomic<bool>* busy,
            int engine_cpu, bool start_thread);
    ~HotWarm();

    HotWarm(const HotWarm&) = delete;
    HotWarm& operator=(const HotWarm&) = delete;

    HotContracts& scorer() noexcept { return *scorer_; }
    //! Whether the background thread was started (the flag's "no thread" when off).
    bool live() const noexcept { return thread_.joinable(); }

    Stats stats() const;
    //! The VALID line's "hotwarm" object with its leading comma.
    std::string json() const;

    //! One pick and one walk on the caller's thread: the loop runs it, a test
    //! drives it. Returns every row of a walk it finished and marked warmed --
    //! all its segments, if the walk had been stopped and resumed; 0 when
    //! nothing was picked, a payload held it off (the resume point stands), or
    //! it failed.
    uint64_t warm_one();

    //! Test only: at each batch edge with the rows walked so far -- the edge is
    //! where a walk notices the busy flag, so a test sets it there.
    std::function<void(uint64_t)> on_progress_for_test;

  private:
    void run() noexcept;
    void wait_for(std::chrono::milliseconds ms);
    void set_warming(std::string s);

    HostDb& db_;
    std::shared_ptr<HotContracts> scorer_;
    std::atomic<bool>* busy_;
    const int engine_cpu_;
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::atomic<bool> stop_{false};
    Stats stats_;
    std::thread thread_;  //!< last: it starts in the constructor
};

}  // namespace zilkworm::host