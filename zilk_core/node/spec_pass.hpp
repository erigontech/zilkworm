// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! The speculative pass: a block's transactions run on the pool's workers before
//! the serial pass has validated the payload, and the re-speculation run beside
//! it (block_pipeline.cpp executes the serial pass; execute() drives the pass
//! through this object). One SpecPass per execute() call, the last member of the
//! block's BlockHeld: its destructor joins the workers and the re-speculation's
//! threads before anything they read goes -- the order the LauncherGuard and
//! RespecGuard used to enforce by declaration order in execute() (step 16b), now
//! by member order. SpecLimits (what a transaction must pass before a worker may
//! run it) moved here from pipeline_internal.hpp; pool_prewarm.cpp reads them
//! for its rounds.

#pragma once

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <mutex>
#include <optional>
#include <span>
#include <thread>
#include <unordered_map>
#include <vector>

#include <evmc/evmc.hpp>
#include <intx/intx.hpp>

#include <zilk_core/core/chain/config.hpp>
#include <zilk_core/core/execution/processor.hpp>  // ExecutionProcessor, Receipt
#include <zilk_core/core/execution/respec.hpp>  // RespecRun
#include <zilk_core/core/execution/task_meter.hpp>  // ClassMeter, TaskMeter (--log-detail §1.7.1)
#include <zilk_core/core/execution/tx_capture.hpp>  // ReuseTable
#include <zilk_core/core/protocol/param.hpp>  // kElasticityMultiplier, kMaxGasLimit
#include <zilk_core/core/protocol/rule_set.hpp>  // rule_set_factory
#include <zilk_core/core/protocol/validation.hpp>  // pre_validate_transaction
#include <zilk_core/core/types/block.hpp>
#include <zilk_core/core/types/transaction.hpp>
#include <zilk_core/node/cap_adapt.hpp>
#include <zilk_core/node/nocap_ahead.hpp>
#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/block_pipeline.hpp>  // BlockPipeline (Config, TestHooks, Outcome), AncestorSet
#include <zilk_core/node/certain_prefetch.hpp>  // CertainPrefetch (--spec-scout's readers)
#include <zilk_core/node/host_backend_db.hpp>  // DbHostBackend
#include <zilk_core/node/spec_chains.hpp>  // SpecChains
#include <zilk_core/node/warm_queue.hpp>  // WarmQueue, WarmSlot, summarize
#include <zilk_core/node/warm_join_meter.hpp>  // WarmJoinMeter (--warm-join-meter)

namespace zilkworm::host {

//! What the speculative pass may assume about a transaction before its payload
//! has been validated. The workers execute with nothing between them and the
//! EVM, but evmone only asserts its preconditions (compiled out of a release
//! build): a transaction whose gas limit is below its intrinsic gas starts with
//! an allowance that wrapped around, and one that declares 2^62 gas runs until
//! it has burnt it, with memory that grows as the gas allows and no way to stop
//! it from outside. Any proposer can send such a payload, and a pool
//! transaction needs only a balance. So a transaction is speculated only if it
//! passes what the serial pass applies to every transaction before it executes
//! one (pre_validate_transaction, via pre_validate_block_body) and declares no
//! more gas than a valid block of this height could allow.
struct SpecLimits {
    evmc_revision rev{EVMC_FRONTIER};
    uint64_t chain_id{0};
    std::optional<intx::uint256> base_fee;
    std::optional<intx::uint256> blob_gas_price;
    //! The most gas one transaction may declare, and the most that the
    //! transactions one worker is given may declare together.
    uint64_t gas_cap{0};

    bool admits(const silkworm::Transaction& tx) const {
        return tx.gas_limit <= gas_cap &&
               silkworm::protocol::pre_validate_transaction(tx, rev, chain_id, base_fee, blob_gas_price) ==
                   silkworm::ValidationResult::kOk;
    }
};

//! The limits for a block on top of a parent of `parent_gas_limit`. The cap is
//! the header's gas limit, held to what a valid header could carry (within 1/1024
//! of its parent's, twice the parent's at the London fork). `h` must be a header
//! that has passed validate_block_header, or one read from the database: the blob
//! price below is a series whose length the excess blob gas sets, and a crafted
//! one does not end in any useful time.
inline SpecLimits spec_limits(const BlockHeader& h, uint64_t parent_gas_limit, const ChainConfig& chain) {
    SpecLimits l;
    l.rev = chain.revision(h.number, h.timestamp);
    l.chain_id = chain.chain_id;
    l.base_fee = h.base_fee_per_gas;
    l.blob_gas_price = h.blob_gas_price(chain);
    uint64_t base = parent_gas_limit;
    if (chain.london_block && h.number == *chain.london_block) base *= silkworm::protocol::kElasticityMultiplier;
    const uint64_t step = base / 1024;
    const uint64_t legal = base > UINT64_MAX - step ? UINT64_MAX : base + step;
    l.gas_cap = std::min({h.gas_limit, legal, silkworm::protocol::kMaxGasLimit});
    return l;
}

//! What one speculative worker did with the transactions it ran, for the VALID line (Micros::spec_*): a cache line of its own,
//! written by that thread alone and read after the workers have been joined.
struct alignas(64) SpecSlot {
    std::chrono::steady_clock::time_point end{};  //!< when it finished its last run; unset for a thread that ran no transaction
    std::chrono::nanoseconds busy{};              //!< the time inside the chains it was given
    uint32_t txs{0};                              //!< transactions it ran
    uint32_t overcap_txs{0};                      //!< of them, those of a chain admitted over the cap (--overcap-chains)
    uint64_t max_tx_gas{0};                       //!< the heaviest gas limit among them
};

//! Whether the pipeline keeps threads for the re-speculation (Config::respec): it needs the speculative pass and its
//! captures.
inline bool respec_enabled(const BlockPipeline::Config& c) noexcept {
    return c.respec && c.respec_threads > 0 && c.reuse_mode != 0 && c.prewarm_threads > 1;
}

//! The block's release cap in microseconds when one is asked for: a draw from the choices (its own salted hash of the number,
//! independent of the other arms), else the fixed one; unset: the ms cap / the race's default.
inline std::optional<uint32_t> exec_cap_us_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    if (c.exec_start_cap_us_choices.empty()) return c.exec_start_cap_us;
    return c.exec_start_cap_us_choices[exec_start_cap_arm(number, c.exec_start_cap_us_choices.size())];
}

//! --exec-start-cap random|adapt: the block's cap from CapAdapt's levels; unset under the fixed mode (the
//! fixed/choices/ms path decides). level/bucket are the VALID line's cap fields.
struct ExecCapChoice {
    std::optional<uint32_t> us;
    uint8_t arm{0}, level{0}, bucket{0};
};

inline ExecCapChoice exec_cap_choice(const BlockPipeline::Config& c, const CapAdapt& adapt, uint64_t number,
                                       uint64_t gas) noexcept {
    ExecCapChoice ch;
    if (c.exec_start_cap == BlockPipeline::Config::CapMode::kFixed) return ch;
    ch.bucket = static_cast<uint8_t>(CapAdapt::bucket(gas));
    if (c.exec_start_cap == BlockPipeline::Config::CapMode::kRandom) {
        ch.arm = 1;
        ch.level = static_cast<uint8_t>(exec_start_cap_arm(number, CapAdapt::kLevels));
    } else {
        ch.arm = 2;
        ch.level = static_cast<uint8_t>(adapt.pick(cap_adapt_coin(number), ch.bucket));
    }
    ch.us = CapAdapt::level_us(ch.level);
    return ch;
}

//! --io-width-choices: the block's cap on the prefetch readers and warm threads that take work (its own salted hash of
//! the number); 0: no cap, every thread, as without the flag.
inline unsigned io_width_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    if (c.io_width_choices.empty()) return 0;
    return c.io_width_choices[io_width_arm(number, c.io_width_choices.size())];
}

//! The block's late-sweep arm: the flag, or under --respec-late-sweep random a draw by the number (independent of the cap's).
inline bool late_sweep_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    return c.respec_late_sweep_random ? late_sweep_arm(number) : c.respec_late_sweep;
}

//! The block's plan-begin-early arm: the flag, or under --respec-plan-begin-early random a draw by the number.
inline bool plan_begin_early_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    return c.respec_plan_begin_early_random ? plan_begin_early_arm(number) : c.respec_plan_begin_early;
}

//! The block's sweep-in-wait arm: the flag, or under --sweep-in-wait random a draw by the number.
inline bool sweep_in_wait_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    return c.sweep_in_wait_random ? sweep_in_wait_arm(number) : c.sweep_in_wait;
}

//! The block's serial-race arm: the flag, or under --spec-race-serial random a draw by the number.
inline bool serial_race_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    return c.spec_race_serial_random ? serial_race_arm(number) : c.spec_race_serial;
}

//! The block's pass-ahead arm: the flag, or under --pass-ahead random a draw by the number.
inline bool pass_ahead_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    return c.pass_ahead_random ? pass_ahead_arm(number) : c.pass_ahead;
}

//! The block's walker-never arm: the flag, or under --walker-never random a draw by the number.
inline bool walker_never_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    return c.walker_never_random ? walker_never_arm(number) : c.walker_never;
}

//! The block's map3-async arm: the flag, or under --map3-async random a draw by the number.
inline bool map3_async_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    return c.map3_async_random ? map3_async_arm(number) : c.map3_async;
}

//! The block's fed-defer arm: the flag, or under --fed-defer random a draw by the number.
inline bool fed_defer_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    return c.fed_defer_random ? fed_defer_arm(number) : c.fed_defer;
}

//! The block's over-cap-chains arm: the flag, or under --overcap-chains random a draw by the number.
inline bool overcap_chains_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    return c.overcap_chains || (c.overcap_chains_random && overcap_chains_arm(number));
}

//! The block's job-gas arm: the flag, or under --respec-job-gas random a draw by the number (1 = used).
inline bool job_gas_used_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    return c.respec_job_gas_random ? job_gas_used_arm(number) : c.respec_job_gas_used;
}

//! The block's --warm-reads arm (1 = the read-only paths warm after the reply), a draw by the number under random.
inline bool warm_reads_late_for(const BlockPipeline::Config& c, uint64_t number) noexcept {
    return c.warm_reads_late || (c.warm_reads_random && warm_reads_late_arm(number));
}

//! The threads (and so the queue width) of the after-reply read-only drain: every pool thread that is free takes
//! a path at once.
inline constexpr unsigned kWarmLateWidth = 32;

//! --chain-warm's jobs: pos >= 1 of each chain (claimable or left out over the cap) with >= 2 txs, every pos >= 1 declaring
//! >= min_gas and the chain's own gas limits summing >= chain_gas; in claim order, then left-out order, pos ascending.
//! A tx with authorizations is skipped (the watched run takes none).
inline std::vector<size_t> chain_warm_plan(const SpecChains& plan, std::span<const silkworm::Transaction> txs,
                                           uint64_t min_gas, uint64_t chain_gas) {
    std::vector<size_t> jobs;
    auto add = [&](const SpecChains::Chain& c) {
        const auto idx = plan.indices(c);
        if (idx.size() < 2) return;
        uint64_t sum = 0;
        for (size_t k = 0; k < idx.size(); ++k) {
            const uint64_t g = txs[idx[k]].gas_limit;
            if (k >= 1 && g < min_gas) return;
            sum = g > UINT64_MAX - sum ? UINT64_MAX : sum + g;
        }
        if (sum < chain_gas) return;
        for (size_t k = 1; k < idx.size(); ++k) {
            if (txs[idx[k]].authorizations.empty()) jobs.push_back(idx[k]);
        }
    };
    for (const auto& c : plan.in_claim_order()) add(c);
    for (const auto& c : plan.over_cap()) add(c);
    return jobs;
}

//! --spec-scout auto's state: the EWMA of us per fault, the arm, and blocks since the arm last changed.
struct ScoutAuto {
    static constexpr uint32_t kDwell = 32;  //!< blocks each state is held at least
    uint32_t ewma_us{0};
    bool on{false};
    uint32_t since{kDwell};
    static ScoutAuto unpack(uint64_t v) noexcept {
        return {static_cast<uint32_t>(v), (v >> 63) != 0, static_cast<uint32_t>((v >> 32) & 0x7fffffffu)};
    }
    uint64_t pack() const noexcept {
        return uint64_t{ewma_us} | (uint64_t{std::min<uint32_t>(since, 0x7fffffffu)} << 32) | (uint64_t{on} << 63);
    }
};

//! One block into --spec-scout auto: x = fault_ns / 1000 / faults (the faulting reads' us; faults = h1 + 2 h2 +
//! 3 h3), clipped at 2 on_us so one stalled block moves the EWMA by at most on_us / 4; EWMA 1/8, seeded by the
//! first x; a block under 8 faults leaves it. On at ewma >= on_us, off below on_us / 2, each held >= kDwell blocks.
inline uint64_t scout_auto_step(uint64_t packed, uint64_t fault_ns, uint64_t faults, uint32_t on_us) noexcept {
    ScoutAuto s = packed == 0 ? ScoutAuto{} : ScoutAuto::unpack(packed);
    if (faults >= 8) {
        const uint64_t cap = uint64_t{on_us} * 2;
        const auto x = static_cast<int64_t>(std::min<uint64_t>(fault_ns / 1000 / faults, cap));
        const auto e = static_cast<int64_t>(s.ewma_us);
        s.ewma_us = static_cast<uint32_t>(e == 0 ? x : e + (x - e) / 8);
    }
    if (s.since < ScoutAuto::kDwell) ++s.since;
    const bool want = s.on ? s.ewma_us >= on_us / 2 : s.ewma_us >= on_us;
    if (want != s.on && s.since >= ScoutAuto::kDwell) {
        s.on = want;
        s.since = 0;
    }
    return s.pack();
}

//! One block's speculative pass, owned by the block (BlockHeld's last member, so its destructor joins the
//! pass's threads before any other BlockHeld member goes). The members are the locals execute() used to
//! hold for the pass (step 16b); execute() binds nothing to them, it calls the methods and reads the
//! figures off them. The references it holds all outlive it: the block is execute()'s parameter,
//! flat_reader is declared before BlockHeld, and the BlockHeld members the threads read go after it in
//! BlockHeld's own member order.
struct SpecPass {
    using clock = std::chrono::steady_clock;

    SpecPass(std::thread* launcher, std::thread* respec_thread, const BlockPipeline::Config& conf, HostDb& db_ref,
             ThreadPool& pool, ThreadPool* respec_threads, Block& blk, const FlatCache::Reader& flat,
             BlockPipeline::Outcome& outcome, prefetch::SharedNodeCache* cross_cache,
             std::vector<evmc::bytes32>& skip_source, std::vector<prefetch::PathJob>& jobs,
             std::optional<SpecChains>& chains, prefetch::NodeCache& cache, std::optional<silkworm::ReuseTable>& table,
             std::optional<prefetch::WarmQueue>& queue, std::optional<prefetch::WarmQueue>& queue_late,
             std::optional<silkworm::RespecRun>& rerun, CapAdapt& cap_adapt_ref,
             const std::shared_ptr<const AncestorSet>& ancestors, const HostDb::Overlay* overlay_p)
        : prewarm_launcher{launcher},
          respec_launcher{respec_thread},
          cfg{conf},
          db{db_ref},
          pool_threads{pool},
          respec_pool{respec_threads},
          block{blk},
          flat_reader{flat},
          out{outcome},
          cap_adapt{cap_adapt_ref},
          shared{cross_cache},
          skip_prewarm{skip_source},
          spec_jobs{jobs},
          spec_chains{chains},
          node_cache{cache},
          reuse_table{table},
          warm_queue{queue},
          warm_late{queue_late},
          respec{rerun},
          anc_set{ancestors},
          overlay{overlay_p} {}

    //! Joins the pass's threads on every way out of the block. execute() declared two guards for this
    //! (LauncherGuard, and RespecGuard after it -- so destroyed first); the pass is now the last member of
    //! BlockHeld, which execute()'s frame outlives, so the join happens before anything the threads read is
    //! destroyed. An exit that finds them still running has no use for the rest of what they do: they are
    //! told to stop, rather than waited out.
    //!
    //! A hand-over (HeldBlock::defer/hand_off) settles the pass first: both joins have happened by then
    //! (the re-speculation at the serial pass's end, the workers' launcher before the fold), and the
    //! destructor may run later, on a reaper or commit thread, beside the NEXT block's engine thread --
    //! which is setting these very pipeline thread members. A join there would touch another block's
    //! thread; the settled flag leaves the members alone.
    ~SpecPass() {
        stop_ahead();  // its own thread: joined on every way out
        stop_stream();  // no-op after a join_launcher
        if (settled_) return;
        stop_nocap();
        if (respec_launcher->joinable()) {
            respec_cancel.store(true);
            respec_launcher->join();
        }
        if (prewarm_launcher->joinable()) {
            spec_cancel.store(true);
            chain_warm_stop.store(1, std::memory_order_relaxed);
            if (warm_queue) warm_queue->wake();  // threads waiting for paths stop too
            if (warm_late) warm_late->wake();
            prewarm_launcher->join();
        }
    }

    SpecPass(const SpecPass&) = delete;
    SpecPass& operator=(const SpecPass&) = delete;

    //! The pass: the block's sender chains and what the workers are given (spec_chains.hpp), the launcher
    //! thread that sets the pool on them, and the barrier wait -- released when every worker has run, or at
    //! the cap (the race: --exec-start-cap-ms, --spec-race). The caller judged the block worth speculating
    //! (`lim`). `io_width` is the block's --io-width-choices cap (0: none): the warming's queue widths are
    //! lowered to it.
    void launch(const SpecLimits& lim, clock::time_point t_pre, unsigned io_width = 0);

    //! Stops and joins the re-speculation's threads, as execute() did wherever the block moved on without
    //! them (and as the dtor does on every way out).
    void stop_respec() {
        stop_nocap();
        stop_ahead();  // the walker reads the run's maps
        if (reuse_table) reuse_table->on_race = nullptr;
        respec_cancel.store(true);
        if (respec_launcher->joinable()) respec_launcher->join();
    }

    //! The block has been answered and both joins have happened (the re-speculation's at the serial
    //! pass's end, the workers' launcher's before the fold): the destructor has nothing left to do.
    //! HeldBlock calls this before every hand-over (to the reaper on VALID, to the commit thread with
    //! --root-writes-only), so that the destructor never runs later -- on a reaper thread, beside the
    //! next block's engine thread setting these very pipeline thread members.
    void settle() noexcept { settled_ = true; }

    //! Joins the workers' launcher when it is still running: the fold does this before its own prefetch;
    //! the dtor does it on every other way out, after telling the workers to stop.
    //! `rwo`: the block is --root-writes-only, so the fold reads no read-only path: a now-mode read-only drain is cut too.
    void join_launcher(bool rwo = false) {
        stop_stream();  // its thread is a producer the drains below wait for
        if (wjm != nullptr) wjm->stop();  // the items in hand are post-stop from here (--warm-join-meter)
        if (cfg.log_detail && chain_warm_stop.load(std::memory_order_relaxed) == 0) {
            join_stop_ns.store(clock::now().time_since_epoch().count(), std::memory_order_relaxed);
        }
        chain_warm_stop.store(1, std::memory_order_relaxed);  // a warm-only run is moot past the serial pass
        const bool cut = drains_stop_at_join();
        if (cut) warm_queue->stop();
        if (shared_warm && !late_class && (cut || rwo)) warm_late->stop();  // late: drained after the reply anyway
        if (prewarm_launcher->joinable()) prewarm_launcher->join();
    }

    //! --chain-warm: the join stops the drains; the prefetch warms the paths they left (--root-writes-only: the read-only
    //! ones in late_work). No prefetch: they finish. Not every block: cutting the written class is --warm-yield, which
    //! lost on both nodes (they are the fold's paths).
    bool drains_stop_at_join() const noexcept {
        // --warm-stream: in-run keys of any class sit in the written queue; the prefetch warms what the cut leaves.
        return shared_warm && (!chain_warm_jobs.empty() || stream) && cfg.prefetch_threads > 1;
    }

    //! The re-speculation's plan and its threads (respec.hpp): execute() calls this where the serial pass is
    //! about to start, with every first capture in. Returns the run, or null when there is none (the mode it
    //! stood the plan down with is on the line).
    silkworm::RespecRun* respec_plan();

    //! --nocap-ahead: arms the block's walks (nocap_ahead.hpp) when its arm is on. Before the serial pass.
    void arm_nocap();
    //! Stops them and takes the block's figures. Engine thread; stop_respec() calls it at the serial pass's end.
    void stop_nocap() noexcept {
        if (!nocap_armed_) return;
        nocap_armed_ = false;
        if (reuse_table) reuse_table->on_nocap = nullptr;
        nocap_stats = nocap->disarm();
    }
    NocapAhead* nocap{nullptr};  //!< the pipeline's (null: flag off)
    NocapAhead::Stats nocap_stats;
    bool nocap_armed_{false};

    //! --pass-ahead: the walker over the txs after a raced one (respec.hpp walk_ahead), one at a time.
    void launch_ahead(silkworm::RespecRun& run, size_t from) noexcept;
    //! --walker-never: its thread from the plan on (respec.hpp walk_never).
    void launch_never(silkworm::RespecRun& run) noexcept;
    void stop_ahead() noexcept {
        ahead_cancel.store(true, std::memory_order_relaxed);
        if (never_thread.joinable()) {
            reuse_table->pass_all_ahead();  // its run in progress aborts (watched slot)
            never_thread.join();
        }
        if (ahead_thread.joinable()) ahead_thread.join();
    }
    std::thread ahead_thread;
    std::thread never_thread;
    std::atomic<bool> ahead_cancel{false};
    std::atomic<bool> ahead_busy{false};

    // The pipeline's pieces the pass runs on. They are the pipeline's own members, bound for one block: the
    // pipeline outlives it, and the two launcher threads are the pipeline's (joined here, and by the
    // pipeline's destructor on the way out). The references into the block's BlockHeld all outlive this
    // object: the block is execute()'s parameter, flat_reader is declared before BlockHeld, and the BlockHeld
    // members the threads read go after it in BlockHeld's own member order.
    std::thread* const prewarm_launcher;  //!< the pipeline's launcher thread for the workers
    std::thread* const respec_launcher;   //!< the pipeline's thread that drives the re-speculation's pool
    const BlockPipeline::Config& cfg;
    HostDb& db;
    BlockReadMemo* read_memo{nullptr};  //!< --read-memo: the workers put their answers here (null off)
    ThreadPool& pool_threads;
    ThreadPool* respec_pool;  //!< null when the re-speculation is off (Config::respec)
    Block& block;
    const FlatCache::Reader& flat_reader;
    BlockPipeline::Outcome& out;
    CapAdapt& cap_adapt;  //!< --exec-start-cap adapt: the pipeline's learning state, carried across blocks
    prefetch::SharedNodeCache* shared{nullptr};  //!< the cross-block cache, or null (the warming reads it, so does the prefetch)
    std::vector<evmc::bytes32>& skip_prewarm;  //!< the pipeline's queue of heads already warmed (the launch consumes it)
    std::vector<prefetch::PathJob>& spec_jobs;  //!< the workers' read set (prefetch consumes it after the join)
    std::optional<SpecChains>& spec_chains;     //!< the block's sender chains, claimed by the workers
    prefetch::NodeCache& node_cache;            //!< the per-block node cache the warming fills
    std::optional<silkworm::ReuseTable>& reuse_table;
    std::optional<prefetch::WarmQueue>& warm_queue;  //!< engaged when the warming is shared: the written keys' paths
    std::optional<prefetch::WarmQueue>& warm_late;   //!< engaged with it: the read-only keys' paths (--warm-reads)
    std::optional<silkworm::RespecRun>& respec;
    const std::shared_ptr<const AncestorSet>& anc_set;
    //! The batch's overlay when this block executes on it (a batched catch-up
    //! block, or every block in no-commit mode), else null: the workers'
    //! read transactions capture it at begin (host_db.hpp begin_read_overlay).
    const HostDb::Overlay* const overlay;

    // What execute()'s frame used to hold for the pass (step 16b), in the order it declared it.
    clock::time_point t_launch0{}, t_launch1{};  //!< around the launcher thread's creation
    std::mutex jobs_mu;
    std::atomic<unsigned> exec_done{0};
    std::atomic<size_t> spec_tx_done{0};
    size_t spec_total = 0;
    //! The count of speculated transactions the barrier wants published before it releases the
    //! serial pass (all of them: the cap, or the race at the cap, can release it early); set in the
    //! barrier, read again at the re-speculation's plan.
    size_t spec_need = 0;
    //! When half and nine tenths of the speculated transactions had published their capture (steady_clock ns; 0 never).
    std::atomic<int64_t> spec_t50_ns{0}, spec_t90_ns{0};
    //! The index of the last transaction any worker published, for the tail's place in the block (Micros::spec_last_index).
    std::atomic<size_t> spec_last_index{0};
    std::atomic<size_t> spec_warmed{0};           //!< positions read by the pre-reply drains (both classes)
    //! --warm-reads: the paths each class's pre-reply drain warmed, and the workers' own major faults over them.
    std::atomic<uint32_t> warm_ro_done{0}, warm_wr_done{0}, warm_ro_mf{0}, warm_wr_mf{0};
    //! Set when the block is answered without the rest of the speculation: the workers stop at their next transaction.
    std::atomic<bool> spec_cancel{false};
    unsigned spawned = 0;
    bool spec_race{false};                       //!< the barrier releases at the cap and the serial pass runs beside the workers
    bool shared_warm{false};                     //!< the shared queue runs, and every worker can warm from it at once
    bool late_class{false};                      //!< --warm-reads late for this block: the read-only paths warm after the reply
    unsigned warm_width{0};                      //!< the width warm_queue ran with this block (--io-width-choices can lower Config's)
    std::vector<prefetch::WarmSlot> warm_slots;  //!< each worker's own times, read after the join
    std::vector<SpecSlot> spec_slots;            //!< each worker's own figures, read after the join
    unsigned claimers = 0;
    std::atomic<unsigned> claimers_left{0};
    //! How many paths are being warmed at this moment, and the most there were (Micros::warm_peak): each is a read on
    //! the drive at most, so this is the queue depth the warming added.
    std::atomic<unsigned> warm_inflight{0}, warm_peak{0};
    std::atomic<bool> respec_cancel{false};
    //! --log-detail (redesign-r2-io.md §1.7.1): the pass's thread classes' own faults
    //! and off-CPU time, per block. The workers' transaction runs go to spec (begun
    //! before the serial pass started) or race (begun after), the warming chunks to
    //! warm, the re-speculation's capture runs to respec -- one sample pair per task,
    //! fetch_add'ed relaxed and read after the class's threads are joined. All zero
    //! with the flag off.
    ClassMeter k_spec, k_race, k_respec, k_warm;
    //! --log-detail (§1.7.3): the block's cold-read histogram (misses that reached
    //! mdbx, by table), summed here from the workers', the re-speculation's, the
    //! serial backend's and the fold backends' own histograms. Zero with the flag off.
    MissHistTotals hist;
    //! coldmiss_static: the block's senders and `to`s, filled before the workers start (--log-detail).
    StaticBloom stat_bloom;
    //! Set when the barrier has released the serial pass: a worker transaction begun
    //! after it is a race execution (the pass runs beside the workers). Relaxed: the
    //! classification of one task tolerates a late store.
    std::atomic<bool> pass_started{false};
    std::optional<uint64_t> release_cap_us;  //!< the release cap, from t_stage0 (launch)
    clock::time_point t_stage0{};
    //! The barrier's hold: true while it would still keep the serial pass back (no cap reached, workers left).
    bool barrier_holds() const noexcept {
        if (release_cap_us && static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                                  clock::now() - t_stage0).count()) >= *release_cap_us) {
            return false;
        }
        return exec_done.load() < spawned && spec_tx_done.load(std::memory_order_relaxed) < spec_need;
    }
    //! --spec-scout: set before launch(). The readers its misses go to (the certain pool), and per transaction
    //! 1 = the pool pre-executed it on this head (launch fills it; such a chain alone does not scout).
    bool scout{false};
    CertainPrefetch* scout_pool{nullptr};
    std::vector<uint8_t> scout_pool_warm;
    //! Z6M_RACE_COVER and --log-detail: the workers' runs log their cold keys, for the cover meter (launch sets it).
    bool race_cover{false};
    //! --scout-miss-budget: a scouting chain's flat misses read for real before the first placeholder (0: v1).
    uint32_t scout_miss_budget{0};
    //! Scout runs, of them discarded, queued keys the chain's real run read, budget reads, the runs' wall (ns).
    std::atomic<uint64_t> scout_runs{0}, scout_discard{0}, scout_hit{0}, scout_ns{0}, scout_budget_reads{0};
    //! --chain-warm: the txs to run warm-only (set in launch, read-only after), the next to take, the stop the runs watch
    //! (1: abort, evmone::AbortWatch), and runs started / their mdbx reads / their wall (ns).
    std::vector<size_t> chain_warm_jobs;
    std::atomic<size_t> chain_warm_next{0};
    std::atomic<uint8_t> chain_warm_stop{0};
    std::atomic<uint64_t> chain_warm_runs{0}, chain_warm_reads{0}, chain_warm_ns{0};
    //! --log-detail: the join's stop, and the last end of a worker's chain_warm + drain (clock ns); pf_join_warm.
    std::atomic<int64_t> join_stop_ns{0}, warm_end_ns{0};
    bool settled_{false};  //!< both joins done before a hand-over: the destructor has nothing to do (see settle)
    //! --warm-join-meter: the block's meter, null off. The workers wrap each warm item, the join stops it.
    prefetch::WarmJoinMeter* wjm{nullptr};
    //! --warm-stream: the block's arm (launch); a worker publishes every kStreamEvery keys inside a run, <= kStreamMax.
    static constexpr uint32_t kStreamEvery = 32;
    static constexpr size_t kStreamMax = 4096;
    bool stream{false};
    //! The pass's own-run keys (arm on, now mode, a reuse table): engaged in launch, read by the stream thread.
    std::optional<StreamRing> stream_ring;
    DbHostBackend* stream_tapped{nullptr};  //!< the serial backend the ring taps (block_pipeline sets it)
    std::atomic<bool> stream_stop{false};
    static constexpr std::chrono::microseconds kStreamBackstop{500};  //!< the parked stream thread looks again after this
    std::once_flag stream_once;
    std::thread streamer;  //!< started by start_stream, joined by the launcher thread after the workers
    std::atomic<uint32_t> ws_pub{0}, ws_fl{0}, ws_cap{0}, ws_ring{0};
    //! Ends the ring's feed and its thread (which then gives up its producer place on warm_late). Engine thread.
    void stop_stream() noexcept {
        if (stream_tapped != nullptr) stream_tapped->set_key_tap(nullptr);
        stream_tapped = nullptr;
        stream_stop.store(true, std::memory_order_release);
        if (stream_ring) stream_ring->wake();
    }

    // The pass's own code (spec_pass.cpp): the workers, the warming, the re-speculation's threads.
  private:
    bool launch_respec(silkworm::RespecRun& run);
    void worker(unsigned t);
    void chain_warm(const HostDb::Txn& txn, unsigned t);
    void stream_pass() noexcept;
    void start_stream() noexcept;
};

}  // namespace zilkworm::host