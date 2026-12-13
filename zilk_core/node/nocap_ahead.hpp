// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

// --nocap-ahead: a transaction the serial pass runs itself (no capture) is walked ahead of it, one call frame per job.
//
//   root job  = the transaction's top call, run on the block's pre-state
//   in a job  : STATICCALL, CREATE, precompile -> run in place (real answers)
//               CALL / DELEGATECALL / CALLCODE -> not run: a new job, the caller gets success + words of 1
//   job state : thrown away; the reads go through the worker's backend (flat cache, read memo, page cache)
//
// A loop of calls is serial only for the thread that walks it: the frames' reads are issued here `threads` wide.
// Cache-only: no capture, no table entry, nothing the pass or the root reads but what the database holds.
//
// Width: a walk starts narrow -- all narrow walks share one worker, a frame at a time (the walk of the transaction
// the pass is running first), and one that has run
// kNarrowJobs frames without going wide is dropped. A walk that has queued `wide_at` frames (a loop of calls) goes
// wide: every worker takes its frames. A transaction that calls a few contracts adds one read in flight, not 16:
// on a drive whose latency grows with its queue the pass's own reads paid for the difference.
//
// Which (adapt): learned in this run, per kind of transaction (recipient + selector), nothing known in advance.
//   stall = what the pass paid when it ran the kind itself, plus the time its walk's reads took (EWMA, us); a
//           walked occurrence a worker captured in time counts with the walk's reads alone, so the stall decays
//   worth walking = stall >= kWorthReads read latencies (the walkers' reads' own time in the database, measured)
//   back-off = a walk that ended with no loop of calls and under kWorthReads cold reads was of no use: the kind's
//              next 2, 4, .. 32 occurrences are not walked; a walk that goes wide or finds reads clears it
// A kind the workers always capture in time never stalls the pass and is never walked; one that stalls the pass is
// walked from the pass's start the next time; one a walk cannot help is tried again ever more rarely. A kind not
// seen yet is walked when the pass reaches it, if its gas limit is over the floor. A walk cut short (the pass or a
// worker got there first: a frame stopped, skipped or left queued) gives no verdict on the kind.
//
// When: at the pass's start for the heaviest transactions still without a capture (their worker's reads are warmed
// too, so the capture may come in time), and at the pass's arrival for any other it runs itself. A walk ends when
// the pass has run its transaction or a worker has published it.
//
// Threads: arm/start/done/disarm on the engine thread; the workers (nice 19, off the engine's CPU) take jobs under
// `mu_`. disarm() returns with every worker idle, so nothing of the block is read after it. A frame is aborted at
// evmone's abort points only (storage, call, keccak, log): disarm() waits out a pure-compute one (stop_ns).

#pragma once

#include <array>
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include <evmc/evmc.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/execution/tx_capture.hpp>
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/node/ancestor_cache.hpp>
#include <zilk_core/node/block_read_memo.hpp>
#include <zilk_core/node/flat_cache.hpp>
#include <zilk_core/node/host_db.hpp>

namespace zilkworm::host {

class NocapAhead {
  public:
    static constexpr unsigned kMaxRuns = 8;           //!< transactions walked per block
    static constexpr uint32_t kMaxJobs = 8192;        //!< jobs per transaction
    static constexpr size_t kMaxInput = 64 * 1024;    //!< bytes of calldata a job may carry
    static constexpr size_t kMaxQueued = size_t{32} << 20;  //!< bytes of calldata queued at once
    static constexpr unsigned kMaxEarly = 4;          //!< of kMaxRuns, started before the pass (start_pending)
    static constexpr uint32_t kNarrowJobs = 16;       //!< frames a walk may run before it has gone wide
    static constexpr uint32_t kWorthReads = 16;       //!< adapt: a kind is walked for a stall or a yield of this many reads
    static constexpr size_t kKinds = 1024;            //!< adapt: kinds remembered (direct-mapped)

    //! What a block's jobs read. Everything outlives disarm().
    struct Ctx {
        HostDb* db{nullptr};
        const silkworm::Block* block{nullptr};
        const silkworm::ChainConfig* chain{nullptr};
        FlatCache::Reader flat;
        BlockReadMemo* memo{nullptr};
        std::shared_ptr<const AncestorSet> anc;
        bool overlay{false};
        uint64_t min_gas{0};  //!< a transaction's gas limit below this is not walked
        const silkworm::ReuseTable* table{nullptr};  //!< the pass's place and the published captures (moot walks)
        uint32_t wide_at{0};  //!< calls queued by a walk before every worker takes them (0: wide from the start)
        bool adapt{false};    //!< which transactions are walked is learned (see above); false: gas limit >= min_gas
        bool learn{false};    //!< the kinds are learned on this block (adapt, or its random arm's off blocks)
    };

    //! One block's figures.
    struct Stats {
        uint32_t txs{0};      //!< transactions walked
        uint32_t early{0};    //!< of those, started before the pass reached them
        uint32_t wide{0};     //!< walks that went wide
        uint32_t cut{0};      //!< walks dropped narrow, at kNarrowJobs frames
        uint32_t skipped{0};  //!< adapt: transactions the pass ran itself whose kind was known not to be worth a walk
        uint32_t lat_us{0};   //!< adapt: the walkers' database read latency (EWMA, us); a kind's stall is weighed against it
        uint32_t jobs{0};     //!< frames run
        uint32_t dropped{0};  //!< calls and transactions over a cap, or lost to a failed set-up
        uint32_t reads{0};    //!< reads of the jobs that reached the database
        uint64_t ns{0};       //!< the jobs' wall time, summed over the threads
        uint64_t cpu_ns{0};   //!< the workers' CPU time inside walks (set-up included)
        uint64_t stop_ns{0};  //!< what disarm() waited for the workers
    };

    //! `engine_cpu`: the CPU the engine thread is pinned to (-1: none); the workers stay off it, at nice 19.
    explicit NocapAhead(unsigned threads, int engine_cpu = -1);
    ~NocapAhead();
    NocapAhead(const NocapAhead&) = delete;
    NocapAhead& operator=(const NocapAhead&) = delete;

    unsigned threads() const noexcept { return static_cast<unsigned>(threads_.size()); }
    //! Frames run since construction (tests: a walk ran on a block that reports no figures).
    uint64_t jobs_total() const noexcept { return jobs_total_.load(std::memory_order_relaxed); }

    //! Before the serial pass.
    void arm(Ctx ctx) noexcept;
    //! Right after arm(): of the transactions whose capture a worker has not published yet, the kMaxEarly with the
    //! largest learned stall that are worth a walk (adapt), or the heaviest by gas limit.
    void start_pending() noexcept;
    //! The pass is about to run transaction i with no capture (a walk start_pending began goes on).
    void start(size_t i) noexcept;
    //! It has run it: what is left of its walk is moot.
    void done(size_t i) noexcept;
    //! After the serial pass: stops the walks and waits for the workers.
    Stats disarm() noexcept;

  private:
    struct Run;
    struct Job {
        Run* run{nullptr};
        evmc_message msg{};
        std::unique_ptr<uint8_t[]> input;  //!< msg.input_data, when the job owns it
    };
    struct Run {
        std::atomic<uint8_t> stop{0};  //!< 1: moot (the jobs' abort mark)
        size_t tx{0};
        std::atomic<uint32_t> spawned{0};
        std::deque<Job> q;   // mu_
        uint32_t ran{0};     // mu_: frames taken
        bool wide{false};    // mu_
        std::atomic<uint64_t> walk_ns{0};  //!< its frames' time in reads that reached the database
        std::atomic<uint32_t> reads{0};    //!< those reads
        std::atomic<bool> cut_short{false};  //!< a frame of it was stopped, skipped or left queued: no verdict
        std::atomic<bool> arrived{false};    //!< the pass is running (or has run) its transaction
        uint64_t pass_ns{0};               //!< engine thread: what the pass's own run of the transaction took (0: none)
        bool cut{false};                   // mu_: dropped narrow
    };
    //! adapt: one kind of transaction, as this run has seen it. key 0: empty.
    struct Kind {
        uint64_t key{0};
        uint32_t stall_us{0};
        uint8_t backoff{0};    //!< consecutive walks of no use (log2 of the occurrences to skip), <= kMaxBackoff
        uint8_t skip_left{0};  //!< occurrences still to skip
    };
    static constexpr uint8_t kMaxBackoff = 5;
    struct Hook;

    void loop() noexcept;
    void serve() noexcept;
    bool spawn(Run& run, const evmc_message& msg) noexcept;
    bool moot(Run& run) noexcept;
    bool launch(size_t i, bool arrived) noexcept;    // engine thread: a walk of transaction i; false: none started
    static uint64_t kind_key(const silkworm::Transaction& txn) noexcept;
    uint32_t worth_us() const noexcept { return kWorthReads * lat_us_; }
    //! engine thread: 1 worth a walk, 0 known and not worth one (now), -1 not seen yet.
    int worth(const silkworm::Transaction& txn) const noexcept;
    //! engine thread. `walk`: 0 none, 1 cut short (no verdict), 2 ended of no use, 3 of use.
    void learn(uint64_t key, uint64_t pass_ns, uint64_t walk_ns, int walk) noexcept;
    bool eligible_() const noexcept;                 // mu_ held: a frame some worker may take now
    bool take_(Job& job, bool& narrow) noexcept;     // mu_ held
    void release_(Run& run) noexcept;                // mu_ held: drops its queued frames

    std::mutex mu_;
    std::condition_variable work_cv_, idle_cv_;
    size_t q_bytes_{0};      // mu_: the queued jobs' calldata
    bool narrow_busy_{false};  // mu_: a worker is on a narrow walk's frame
    bool armed_{false};      // mu_
    bool quit_{false};       // mu_
    unsigned busy_{0};       // mu_: workers inside serve()
    Ctx ctx_;                // written by arm/disarm with no worker busy
    std::array<Run, kMaxRuns> runs_;
    unsigned n_runs_{0};     // written by the engine thread under mu_; the workers read it under mu_
    std::atomic<uint32_t> txs_{0}, early_{0}, wide_{0}, cut_{0}, jobs_{0}, dropped_{0}, reads_{0};
    std::atomic<uint64_t> db_ns_{0};  // the block's frames' time in reads that reached the database
    // adapt, engine thread only; kept across blocks
    std::array<Kind, kKinds> kinds_{};
    uint32_t lat_us_{100};   // the walkers' read latency, EWMA; clamped to [50, 2000]
    uint32_t skipped_{0};
    size_t pass_tx_{0};      // the transaction the pass is running itself, and since when
    int64_t pass_t0_ns_{0};
    std::atomic<uint64_t> ns_{0}, cpu_ns_{0}, jobs_total_{0};
    int engine_cpu_{-1};
    std::vector<std::thread> threads_;
};

}  // namespace zilkworm::host
