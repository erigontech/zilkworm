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
#include <zilk_core/node/page_track.hpp>
#include <zilk_core/node/slot_track.hpp>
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
    double frac{1.0};        //!< share of its rows still held after a prune (the budget counts rows x frac)
    double hold_s{-1e18};    //!< not picked before this: its pages kept leaving the cache under memory pressure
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
    //! `budget_scale` < 1 shrinks the budget for this pick (memory pressure); a held contract is not picked.
    std::vector<HotPick> pick(const std::atomic<bool>* busy = nullptr, double budget_scale = 1.0);

    //! `addr` is not picked for the next 4 x rewarm_s: its pages do not stay in the cache.
    void hold(const evmc::address& addr);
    //! Ends a hold (a prune that came due must not wait for it).
    void release(const evmc::address& addr);

    //! A walk of `addr` finished: rewarm_s counts from here; `rows` is every row
    //! of it, all its segments. Clears its resume point.
    void mark_warmed(const evmc::address& addr, uint64_t rows);

    //! `addr` was pruned down to `frac` of its rows: the budget counts that much.
    void set_resident_frac(const evmc::address& addr, double frac);

    //! The budget share rows still count at (1.0 until a prune; 1.0 when unknown).
    double frac_of(const evmc::address& addr);
    //! When `addr` was last warmed (the scorer's clock; -1e18 when never).
    double warmed_of(const evmc::address& addr);
    //! The scorer's clock now (the persist dump's scorer_s anchor).
    double now_s() const;

    //! A loaded dump's entry: rows and the budget share as they were, warmed_s as
    //! it was (steady s: the resident set counts against the budget at once and
    //! its rewarm clock continues across the restart). Traffic stays 0: the pool
    //! feed refills it.
    void seed(const evmc::address& addr, uint64_t rows, double frac, double warmed_s);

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

//! HotWarm's reporting, key-stable pruning and the walked state across a restart.
struct HotPageOpts {
    uint64_t report_s{600};      //!< --hot-warm-report-s: report every this often, idle only
    uint64_t prune_s{0};         //!< --hot-warm-prune-s: this long after a contract's first warm, drop its pages with no touched slot bucket; 0 off
    bool prune_pageout{false};   //!< --hot-warm-prune-mode: MADV_PAGEOUT (true) or MADV_COLD (false)
    std::string persist;         //!< --hot-warm-persist <path>: dump walked_ at a clean stop and every report_s; load it at start (empty = off)
    std::function<uint64_t()> head;  //!< the store's head block, into the dump and against it at load (null: unchecked)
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
        uint64_t churn_held{0}; //!< contracts held: a walk under pressure major-faulted on a large share of its pages
        uint64_t scaled{0};     //!< picks made on a shrunk budget
        uint64_t done{0};     //!< walks that finished (and were marked warmed)
        uint64_t rows{0};     //!< rows read over every segment of every walk, each row once
        std::string warming;  //!< the contract being walked, "-" between walks
        // From the last report (every report_s): leaf pages of finished walks.
        uint64_t pages{0};     //!< page-number basis: leaf pages held (pruned ones excluded)
        uint64_t touched{0};   //!< slot-bucket basis: pages held execution used (estimate before the prune, exact after)
        uint64_t resident{0};  //!< page-number basis: of `pages`, in the page cache (mincore, 1 in 8 sampled)
        uint64_t pruned{0};    //!< pages dropped (or made cold) for want of a touched bucket, all prunes
        uint64_t buckets{0};   //!< touched slot buckets over the warmed contracts
    };
    using PageOpts = HotPageOpts;
    //! Below this many rows a contract's dups sit in a shared leaf: never pruned.
    static constexpr uint64_t kMinPruneRows = 1024;

    //! `busy` is the pipeline's executing(); `engine_cpu` the CPU to leave
    //! (pipeline_util.hpp); `start_thread` false: a test drives warm_one() itself
    //! and live() says so.
    HotWarm(HostDb& db, std::shared_ptr<HotContracts> scorer, std::atomic<bool>* busy,
            int engine_cpu, bool start_thread, PageTrack* track = nullptr, PageOpts popts = {},
            const std::atomic<bool>* yield = nullptr, SlotTrack* slots = nullptr,
            const std::atomic<bool>* pressure = nullptr);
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

    //! Writes walked_ to PageOpts::persist (tmp + rename); the destructor and the
    //! idle loop call it, a test drives it. Never throws.
    void persist_dump() noexcept;

    //! Test only: at each batch edge with the rows walked so far -- the edge is
    //! where a walk notices the busy flag, so a test sets it there.
    std::function<void(uint64_t)> on_progress_for_test;

    //! Per finished walk: pages warmed and resident (page numbers: a report only), touched
    //! slot buckets and kept/dropped pages (the key-stable map); logs the top contracts and
    //! a total. Stops early (false) on busy.
    bool report(double now_s);

    //! Test only: the clock first_s / prune_s count on (null: steady).
    std::function<double()> now_for_test;

    //! Test only: each flush of dropped leaf pages, as page-start addresses, before madvise.
    std::function<void(const std::vector<uintptr_t>&)> on_drop_for_test;
    //! A walk under pressure that major-faulted on at least this share of the pages it listed holds the contract.
    static constexpr double kChurnFaultShare = 0.25;
    static constexpr size_t kMinChurnPages = 64;
    //! The pick's budget share under pressure.
    static constexpr double kPressureScale = 0.5;
    //! Test only: replaces the thread's major-fault count.
    std::function<uint64_t()> majflt_for_test;
    //! Test only: the contract's bucket-range re-warm and its prune state.
    bool pruned_for_test(const evmc::address& a) const {
        const auto it = walked_.find(a);
        return it != walked_.end() && it->second.pruned;
    }

  private:
    void run() noexcept;
    void wait_for(std::chrono::milliseconds ms);
    void set_warming(std::string s);
    //! Reads PageOpts::persist into walked_ + the scorer (constructor, before the thread starts).
    void persist_load() noexcept;

    //! One contract's walk, warmer thread only: its leaf pages, when it finished.
    struct Walked {
        std::vector<uint32_t> pages;  //!< in walk order, held (pruned pages removed)
        double done_s{-1};            //!< last finish (steady s), -1: never finished
        double first_s{-1};           //!< first finish: prune_s counts from here
        bool pruned{false};           //!< pages now holds only the kept ones; re-warms walk touched buckets
        bool pruning{false};          //!< the full walk under way decides drops as it reads (the scorer's WarmPos resumes it)
        bool lost{false};             //!< a stop left decided pages unadvised: the prune is tried again
        uint64_t kept{0}, dropped{0};  //!< pages the prune kept / advised
        uintptr_t cur{0};             //!< the leaf page being judged
        bool cur_t{false};            //!< a row on it is in a touched bucket
        std::vector<uintptr_t> drop;  //!< decided this txn, advised before it closes
        std::vector<uint32_t> kept_pg;
        bool ranging{false};          //!< a bucket-range re-warm is under way (rpos, rruns resume it)
        RangePos rpos{};
        std::vector<BucketRun> rruns{};
        uint64_t rows_ranged{0};      //!< rows the bucket-range re-warm has taken so far
        uintptr_t pend{0};            //!< the page a txn ended on: kept (its number may be reused after the txn)
        uint64_t rows{0};
        uint64_t rewarms{0};          //!< every 4th re-warm walks again: commits move pages (copy-on-write)
        uint64_t walk_faults{0};      //!< the warmer thread's major faults over the walk under way (all its segments)
        bool held{false};             //!< held in the scorer for churn
    };
    uint64_t rewarm_ranges(const HotPick& p, Walked& w);
    bool prune_wanted_(const Walked& w, double now) const;
    void prune_judge_(Walked& w, const SlotTrack::Entry& e, const MDBX_val& v);
    void prune_edge_(Walked& w, bool at_end);
    void prune_decide_(Walked& w);
    void prune_finish_(const evmc::address& addr, Walked& w);
    double now_() const { return now_for_test ? now_for_test() : steady_s_(); }
    static double steady_s_();
    //! The warmer thread's major faults so far (a walk's own reads: the pages it walked just now).
    uint64_t faults_now_() const;
    bool pressured_() const noexcept { return pressure_ != nullptr && pressure_->load(std::memory_order_relaxed); }
    //! A payload in flight, or (yield) a pool pre-execution round running: the warmer steps aside.
    bool busy() const noexcept {
        return (busy_ != nullptr && busy_->load(std::memory_order_relaxed)) ||
               (yield_ != nullptr && yield_->load(std::memory_order_relaxed));
    }

    HostDb& db_;
    std::shared_ptr<HotContracts> scorer_;
    std::atomic<bool>* busy_;
    const int engine_cpu_;
    const std::atomic<bool>* const yield_;
    const std::atomic<bool>* const pressure_;  //!< MemPressure::flag(), null: no adaptation
    PageTrack* const track_;
    SlotTrack* const slots_;
    const PageOpts popts_;
    std::map<evmc::address, Walked> walked_;
    double last_report_s_{0};
    mutable std::mutex mu_;
    std::condition_variable cv_;
    std::atomic<bool> stop_{false};
    Stats stats_;
    std::thread thread_;  //!< last: it starts in the constructor
};

}  // namespace zilkworm::host