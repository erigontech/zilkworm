// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
//! The speculative pass's own code (spec_pass.hpp holds the object): the
//! launcher's workers, the warming they do beside their runs, and the
//! re-speculation's threads. Moved out of BlockPipeline::execute() (step 16b);
//! the destruction order the LauncherGuard/RespecGuard enforced by declaration
//! is SpecPass's member order now.

#include <zilk_core/node/db_trace.hpp>   // --db-trace roles
#include <zilk_core/node/spec_pass.hpp>

#include <algorithm>
#include <bit>
#include <chrono>
#include <span>
#include <thread>
#include <unordered_map>
#include <utility>

#include <zilk_core/core/common/util.hpp>  // keccak256, ByteView
#include <zilk_core/core/state_zz/direct_state.hpp>  // DirectState
#include <zilk_core/node/pipeline_util.hpp>  // leave_engine_cpu
#include <zilk_core/node/prefetch.hpp>  // warm_path

namespace zilkworm::host {

namespace {

evmc::bytes32 hash_address(const evmc::address& a) noexcept {
    return std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{a.bytes, 20}));
}

evmc::bytes32 hash_slot(const evmc::bytes32& s) noexcept {
    return std::bit_cast<evmc::bytes32>(::silkworm::keccak256(ByteView{s.bytes, 32}));
}

//! What the speculative pass's workers run on when a test or a harness has set TestHooks::spec_read_probe_for_test: the
//! database backend, behind a call to the probe before every read that reaches it (so one that a cache would have answered
//! pays too: the test runs without one). Only made when the test hooks set the probe, so the node's reads are the backend's
//! own. A test's probe is the only thing that ever makes it.
class ProbedBackend final : public ::zilkworm::HostBackend {
  public:
    using Probe = std::function<void(unsigned, const evmc::address&, const evmc::bytes32&)>;
    ProbedBackend(const ::zilkworm::HostBackend& inner, const Probe& probe) noexcept : inner_{inner}, probe_{probe} {}

    bool get_account(const evmc::address& a, ::zilkworm::Account& out) const noexcept override {
        probe_(0, a, evmc::bytes32{});
        return inner_.get_account(a, out);
    }
    bool get_storage(const evmc::address& a, const evmc::bytes32& key, evmc::bytes32& out) const noexcept override {
        probe_(1, a, key);
        return inner_.get_storage(a, key, out);
    }
    ByteView get_code(const evmc::bytes32& code_hash) const noexcept override {
        probe_(2, evmc::address{}, code_hash);
        return inner_.get_code(code_hash);
    }
    std::optional<ByteView> get_node(const evmc::bytes32& h) const noexcept override { return inner_.get_node(h); }
    std::optional<std::pair<evmc::bytes32, ByteView>> get_node_at(const evmc::bytes32& owner,
                                                                  std::span<const uint8_t> path) const noexcept override {
        return inner_.get_node_at(owner, path);
    }

  private:
    const ::zilkworm::HostBackend& inner_;
    const Probe& probe_;
};

}  // namespace

//! The thread that drives the second round's threads (respec.hpp), whichever way the plan was made: it starts
//! the re-speculation's pool on the queue, and whatever nobody ran before the block ended it takes off it. With
//! the plan made early (--respec-early) it is started during the barrier wait, on the jobs queued so far;
//! with the plan made after the barrier, as it always ran, right after the plan. False: the thread could not be
//! made (nothing will run what was queued, and `finish` has taken it off the queue).
bool SpecPass::launch_respec(silkworm::RespecRun& run) {
    try {
        *respec_launcher = std::thread([this, &run] {
            leave_engine_cpu(cfg.engine_cpu);  // not the engine's pin
            const auto work_unit = [&](unsigned) {
                // The block can be over before this task's turn comes (a short queue, a sweep that ended the
                // waiting): nothing it would run is wanted -- and no reader is opened for it.
                if (respec_cancel.load(std::memory_order_relaxed)) return;
                try {
                    auto rt = overlay ? db.begin_read_overlay() : db.begin_read();  // this block's snapshot: on the overlay when the block is a batch block
                    if (!rt) return;
                    DbHostBackend be{db, *rt};
                    be.set_detail(cfg.log_detail);
                    // --log-detail (§1.7.3): the task's cold-read histogram joins the block's
                    // on every way out (the backend is one task's own).
                    struct HistJoin {
                        DbHostBackend& be;
                        MissHistTotals& t;
                        ~HistJoin() {
                            if (be.detail()) be.join_miss_hist(t);
                        }
                    } hist_join{be, hist};
                    be.set_flat_cache(flat_reader);
                    silkworm::RespecWorker worker{block, *cfg.chain, be, run.map(), anc_set->hashes,
                                         cfg.log_detail ? &k_respec : nullptr};
                    run.work(worker, respec_cancel,
                             cfg.test_hooks && cfg.test_hooks->respec_probe_for_test
                                 ? &cfg.test_hooks->respec_probe_for_test
                                 : nullptr);
                    // The third round (--respec-rounds 3) runs on these very threads, once the second has
                    // drained them: the transactions whose second capture the twice-updated map says will
                    // fail are run again against it, so that the serial pass can apply a third capture
                    // where it would have executed the transaction.
                    if (run.round3()) {
                        silkworm::RespecWorker worker3{block, *cfg.chain, be, run.map3(), anc_set->hashes,
                                          cfg.log_detail ? &k_respec : nullptr};
                        run.work3(worker3, respec_cancel);
                    }
                } catch (...) {
                    // Only a help: a thread that cannot run (no reader slot, no memory) leaves its transactions
                    // to the others, and to the serial pass.
                }
            };
            // --respec-late-sweep: the plan's sweep is completed beside the pass (respec.hpp sweep_late),
            // on one more task of the same batch -- the first thread of the pool to take a task sweeps while
            // the others run the queue it keeps feeding; when the sweep is done its thread claims a task
            // that is left and runs the queue with the rest. Without it, as it always ran. (A pool with no
            // threads has no sweeping either: the plan stands where it stopped, and the pass judges.)
            if (run.late_sweep() && respec_pool->size() > 0) {
                respec_pool->parallel_for(respec_pool->size() + 1, [&](unsigned unit) {
                    if (unit == 0) {
                        run.sweep_late(respec_cancel);
                    } else {
                        work_unit(unit);
                    }
                });
            } else {
                respec_pool->parallel_for(respec_pool->size(), work_unit);
            }
            run.finish();
        });
        return true;
    } catch (...) {
        run.finish();  // no thread: nothing will run what was queued, and the serial pass must not wait for it
        return false;
    }
}

void SpecPass::worker(unsigned t) {
    const dbtrace::RoleScope role{dbtrace::kRoleSpecWorker};  // --db-trace role 3
    // One path warmed, on the calling thread's own snapshot: what every worker and helper does with a path.
    auto warm_on = [this](const HostDb::Txn& txn) {
        const BlockPipeline::TestHooks* const th = cfg.test_hooks;
        const HostDb::Txn* const snap = &txn;
        return [this, snap, th](const prefetch::PathJob& j) -> size_t {
            const unsigned level = warm_inflight.fetch_add(1, std::memory_order_relaxed) + 1;
            struct InFlight {
                std::atomic<unsigned>& n;
                ~InFlight() { n.fetch_sub(1, std::memory_order_relaxed); }
            } in_flight{warm_inflight};
            for (unsigned peak = warm_peak.load(std::memory_order_relaxed);
                 peak < level && !warm_peak.compare_exchange_weak(peak, level, std::memory_order_relaxed);) {
            }
            if (th && th->warm_probe_for_test) th->warm_probe_for_test(j);
            return prefetch::warm_path(db, *snap, j.first, j.second, nullptr, &node_cache, shared);
        };
    };
    const BlockPipeline::TestHooks* const th = cfg.test_hooks;  // read once: the probes below are per transaction and per read
    prefetch::WarmSlot& wslot = warm_slots[t];
    SpecSlot& sslot = spec_slots[t];
    // Whether this task runs transactions: the first `claimers` do; the rest only warm.
    const bool runs = t < claimers;
    if (!runs) {
        // Nothing to run (a worker given no transaction, or a task with no chains left to claim). With a
        // queue engaged it warms like any worker that is done; without one there was nothing to speculate,
        // and it has nothing to do.
        if (!shared_warm) return;
        try {
            auto rt = overlay ? db.begin_read_overlay() : db.begin_read();
            if (!rt) return;
            spec_warmed.fetch_add(warm_queue->drain(warm_on(*rt), &wslot.warm,
                                                cfg.log_detail ? &k_warm : nullptr));
        } catch (...) {
            // Speculation only; nothing to recover.
        }
        return;
    }
    {
        struct Done {
            std::atomic<unsigned>& c;
            bool fired{false};
            void fire() { if (!fired) { fired = true; c.fetch_add(1); } }
            ~Done() { fire(); }
        } done{exec_done};
        // Whatever this worker leaves unrun (an early return, a throw) must not keep the serial pass waiting for
        // it: the chain it holds, from the moment it takes one (the earlier ones have run, and a
        // transaction that has published is not touched).
        struct Unqueue {
            silkworm::ReuseTable* t;
            std::span<const size_t> mine;
            ~Unqueue() {
                if (t != nullptr) for (const size_t i : mine) t->unqueue(i);
            }
        } unqueue{reuse_table ? &*reuse_table : nullptr, std::span<const size_t>{}};
        // Whatever way this worker stops claiming, once: the last to stop gives back the chains that no
        // worker took (none will run them), so that the serial pass is not released with them still awaited.
        struct ClaimEnd {
            std::atomic<unsigned>& left;
            const SpecChains* plan;
            silkworm::ReuseTable* table;
            bool fired{false};
            void fire() noexcept {
                if (fired) return;
                fired = true;
                if (left.fetch_sub(1, std::memory_order_acq_rel) != 1 || table == nullptr) return;
                plan->for_each_unclaimed([this](const SpecChains::Chain& c) {
                    for (const size_t i : plan->indices(c)) table->unqueue(i);
                });
            }
            ~ClaimEnd() { fire(); }
        } claim_end{claimers_left, &*spec_chains, reuse_table ? &*reuse_table : nullptr};
        // Whatever way this worker leaves, the queue is told, once, that it publishes no more: a thread that
        // is done waits for every worker, and one that never said so would be waited for for ever.
        struct Publishing {
            prefetch::WarmQueue* q;
            bool fired{false};
            void fire() {
                if (q != nullptr && !fired) {
                    fired = true;
                    q->producer_done();
                }
            }
            ~Publishing() { fire(); }
        } publishing{shared_warm ? &*warm_queue : nullptr};
        try {
            auto rt = overlay ? db.begin_read_overlay() : db.begin_read();
            if (!rt) return;
            auto blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
            ::zilkworm::DirectState st{std::span<uint8_t>{blob.data(), blob.size()}};
            if (!st.sanitize()) return;
            DbHostBackend be{db, *rt};
            be.set_detail(cfg.log_detail);
            // --log-detail (§1.7.3): the worker's cold-read histogram joins the block's on
            // every way out of the try block, the early returns included. Nothing is
            // summed without the flag (the backend never counted).
            struct HistJoin {
                DbHostBackend& be;
                MissHistTotals& t;
                ~HistJoin() {
                    if (be.detail()) be.join_miss_hist(t);
                }
            } hist_join{be, hist};
            be.set_flat_cache(flat_reader);
            // A test's or a harness's probe before every read that reaches the database, if there is one.
            std::optional<ProbedBackend> probed;
            if (th && th->spec_read_probe_for_test) probed.emplace(be, th->spec_read_probe_for_test);
            WitnessRecorder rec;
            if (probed) st.attach_host(*probed, rec); else st.attach_host(be, rec);
            // BLOCKHASH only: a worker executes transactions and never asks for a header.
            st.insert_block_hashes(anc_set->hashes);
            auto rs = silkworm::protocol::rule_set_factory(*cfg.chain);
            if (!rs) return;
            silkworm::ExecutionProcessor proc{block, *rs, st, *cfg.chain};
            // Shared: for each account this worker has published, its hash and how many of its slots (the
            // recorder only ever appends to those), so that a transaction publishes what it added, no more.
            struct Published {
                evmc::bytes32 owner{};
                size_t slots{0};
            };
            std::unordered_map<evmc::address, Published> published;
            std::vector<prefetch::PathJob> fresh;
            auto publish_new = [&] {
                fresh.clear();
                for (const auto& [addr, ar] : rec.accounts()) {
                    const auto [it, first] = published.try_emplace(addr);
                    Published& pub = it->second;
                    if (first) {
                        pub.owner = hash_address(addr);
                        fresh.emplace_back(evmc::bytes32{}, pub.owner);
                    }
                    for (; pub.slots < ar.slots.size(); ++pub.slots) {
                        fresh.emplace_back(pub.owner, hash_slot(ar.slots[pub.slots].first));
                    }
                }
                if (fresh.empty()) return;
                {
                    std::lock_guard lk{jobs_mu};
                    spec_jobs.insert(spec_jobs.end(), fresh.begin(), fresh.end());
                }
                warm_queue->publish(fresh);
            };
            // What it runs, a chain at a time: the next one that is free and fits what is left of
            // its cap, until none is (or a stop).
            SpecChains::Claimer me;
            auto next_run = [&]() -> std::span<const size_t> {
                if (spec_cancel.load(std::memory_order_relaxed)) return {};
                const SpecChains::Chain* c = spec_chains->claim(me);
                return c != nullptr ? spec_chains->indices(*c) : std::span<const size_t>{};
            };
            bool unpublished = false;  // the paths of the last transaction run are not on the queue yet
            bool stopped = false;
            for (std::span<const size_t> run = next_run(); !run.empty() && !stopped; run = next_run()) {
                unqueue.mine = run;
                const auto t_run = clock::now();
                for (const size_t i : run) {
                    if (spec_cancel.load(std::memory_order_relaxed)) {
                        stopped = true;
                        break;
                    }
                    // All but the last transaction publish here, before the next one begins; the last one's
                    // paths go after the serial pass has been released (done.fire(), below), as the whole
                    // list always did.
                    if (unpublished) {
                        publish_new();
                        unpublished = false;
                    }
                    // With the race, the transaction is in flight before anything of it is done -- before
                    // the probe that stands in for its cost, so that a test's slow transaction is one the
                    // serial pass waits for, and one a test throws away is one it stops waiting for
                    // (unqueue clears the mark).
                    // --log-detail (§1.7.1): the run's own faults and off-CPU time, one sample
                    // pair per transaction run, to the first run's class -- or to the race's
                    // when it begins after the serial pass has been released, which is what
                    // makes it a race execution. The test probe above stands in for the
                    // transaction's cost, so it is inside the meter.
                    const TaskMeter tm{cfg.log_detail
                                           ? (pass_started.load(std::memory_order_relaxed) ? &k_race : &k_spec)
                                           : nullptr};
                    // --log-detail (§1.7.2): the same run's figures for the awaited capture --
                    // the entry samples are the meter's, and the run's cold reads are taken
                    // from the meter's own brackets, which carry no meter (the ReadStats
                    // windows cover the meter too). Written into the slot before publish(i);
                    // the pass reads them at a race wait.
                    const bool meas_tx = cfg.log_detail && reuse_table.has_value();
                    const DbHostBackend::MissRun ms0{meas_tx ? be.miss_run() : DbHostBackend::MissRun{}};
                    if (reuse_table) reuse_table->start(i);
                    if (th && th->spec_run_probe_for_test) th->spec_run_probe_for_test(i);
                    silkworm::Receipt r;
                    if (reuse_table) proc.set_capture(&reuse_table->slot(i));
                    proc.execute_transaction(block.transactions[i], r);
                    if (meas_tx) {
                        const TaskSample t1 = TaskSample::take();
                        const auto ms1 = be.miss_run();
                        auto& m = reuse_table->slot(i).meas;
                        m.wall_ns = t1.wall >= tm.a.wall ? t1.wall - tm.a.wall : 0;
                        m.cpu_ns = t1.cpu >= tm.a.cpu ? t1.cpu - tm.a.cpu : 0;
                        m.majflt = static_cast<uint32_t>(
                            std::min<uint64_t>(t1.mf >= tm.a.mf ? t1.mf - tm.a.mf : 0, UINT32_MAX));
                        // The meter's own measured cost inside the run (the fault samples'
                        // wall, every table) leaves the run's wall and CPU alike: neither
                        // reports the instrument, and the meter is on-CPU, so wall - cpu --
                        // the off-CPU the design decision needs -- is the same either way.
                        const uint64_t meter_ns = ms1.own_ns >= ms0.own_ns ? ms1.own_ns - ms0.own_ns : 0;
                        m.wall_ns = m.wall_ns > meter_ns ? m.wall_ns - meter_ns : 0;
                        m.cpu_ns = m.cpu_ns > meter_ns ? m.cpu_ns - meter_ns : 0;
                        // db_n and db_us from the run's own meter brackets: exactly the cold
                        // reads the run made and what they waited, with no meter inside.
                        const uint64_t db_n = ms1.n >= ms0.n ? ms1.n - ms0.n : 0;
                        const uint64_t db_ns = ms1.ns >= ms0.ns ? ms1.ns - ms0.ns : 0;
                        m.db_n = static_cast<uint32_t>(std::min<uint64_t>(db_n, UINT32_MAX));
                        m.db_us = static_cast<uint32_t>(std::min<uint64_t>(db_ns / 1000, UINT32_MAX));
                    }
                    if (reuse_table) reuse_table->publish(i);
                    {
                        const size_t d = spec_tx_done.fetch_add(1, std::memory_order_relaxed) + 1;
                        const size_t n50 = (spec_total + 1) / 2, n90 = (spec_total * 9 + 9) / 10;
                        if (d == n50 || d == n90) {
                            const int64_t now_ns = clock::now().time_since_epoch().count();
                            if (d == n50) spec_t50_ns.store(now_ns, std::memory_order_relaxed);
                            if (d == n90) spec_t90_ns.store(now_ns, std::memory_order_relaxed);
                        }
                    }
                    ++sslot.txs;
                    if (block.transactions[i].gas_limit > sslot.max_tx_gas) sslot.max_tx_gas = block.transactions[i].gas_limit;
                    // The last transaction any worker published: an atomic max, the workers racing (the idiom
                    // of warm_peak below is the same).
                    for (size_t cur = spec_last_index.load(std::memory_order_relaxed);
                         i > cur && !spec_last_index.compare_exchange_weak(cur, i, std::memory_order_relaxed);) {
                    }
                    unpublished = shared_warm;
                }
                sslot.end = clock::now();
                sslot.busy += sslot.end - t_run;
            }
            if (sslot.txs > 0) wslot.exec_end = sslot.end;
            claim_end.fire();
            done.fire();
            if (spec_cancel.load(std::memory_order_relaxed)) return;
            publish_new();
            publishing.fire();
            spec_warmed.fetch_add(warm_queue->drain(warm_on(*rt), &wslot.warm,
                                                cfg.log_detail ? &k_warm : nullptr));
        } catch (...) {
            // Speculation only; nothing to recover.
        }
    }
}

void SpecPass::launch(const SpecLimits& lim, clock::time_point t_pre) {
    spec_race = reuse_table && cfg.spec_race;
    const unsigned W = static_cast<unsigned>(
        std::min<size_t>(cfg.prewarm_threads, block.transactions.size()));
    std::vector<evmc::bytes32> skip = std::move(skip_prewarm);
    skip_prewarm.clear();
    std::sort(skip.begin(), skip.end());
    // The block's sender chains: what the workers claim (spec_chains.hpp).
    auto& plan = spec_chains.emplace(lim.gas_cap);
    for (size_t i = 0; i < block.transactions.size(); ++i) {
        if (!reuse_table && !skip.empty() &&
            std::binary_search(skip.begin(), skip.end(), block.transactions[i].hash())) {
            continue;  // the pool already ran it on this head (and nothing is to be reused)
        }
        if (const auto& snd = block.transactions[i].sender()) plan.add(i, *snd, block.transactions[i].gas_limit);
    }
    plan.seal();
    // The first `claimers` tasks claim chains (the pool starts the tasks in order, so these are the threads awake
    // first; one that wakes late finds fewer left and is not waited for beyond that). No more of them than there
    // are chains to take. A chain over the cap is left out as a whole: it is not queued, so no capture is awaited.
    claimers = static_cast<unsigned>(std::min<size_t>(W, plan.claimable_chains()));
    claimers_left.store(claimers);
    spawned = claimers;
    spec_total = plan.claimable_txs();
    if (reuse_table) {
        for (const auto& c : plan.in_claim_order()) {
            for (const size_t i : plan.indices(c)) reuse_table->queue(i);
        }
    }
    if (reuse_table) {
        reuse_table->race = spec_race;
        reuse_table->race_limit_us = cfg.spec_race_wait_us;
        reuse_table->race_budget_us = cfg.spec_race_budget_us;
        reuse_table->race_reexec_max_gas = spec_race ? cfg.spec_race_reexec_max_gas : 0;
        reuse_table->race_run_cap_us = cfg.spec_race_run_cap_us;
        reuse_table->per_field = cfg.reuse_per_field;
    }
    // Shared warming has a worker wait for the others to finish publishing, so every worker must be able to
    // run at once: none may wait for a pool thread that a waiting one holds. The pool is built from the
    // larger of prewarm_threads and prefetch_threads (BlockPipeline's constructor), and W is never more
    // than prewarm_threads, so every running worker has a thread of its own -- the check that used to sit
    // here (W <= pool_threads.size()) was dead. With no worker to publish there is nothing to share, and
    // the tasks past the claimers take their guarded way out (worker() above).
    shared_warm = spawned > 0;
    warm_slots.resize(W);
    spec_slots.resize(W);
    if (shared_warm) {
        warm_queue.emplace(spawned, W, &spec_cancel, cfg.warm_width);
    }
    // One launcher thread drives the pool, so the caller can go on to
    // the real execution while the workers are still warming paths.
    //
    // After each transaction a worker publishes the paths of what it first touched to the one queue, a path two
    // workers touched is queued once, and a thread that is done -- a worker that has run its transactions, or one
    // that was given none -- warms from the queue until it is empty and every worker has finished publishing, at
    // most Config::warm_width of them at a time (the others wait for a place).
    t_launch0 = clock::now();
    *prewarm_launcher = std::thread([this, W] {
        leave_engine_cpu(cfg.engine_cpu);  // not the engine's pin
        pool_threads.parallel_for(W, [this](unsigned t) { worker(t); });
    });
    t_launch1 = clock::now();
    // The re-speculation's plan, made early (--respec-early, respec.hpp): what needs no capture yet is made
    // now, and the sweep that predicts runs with the barrier wait below, over the contiguous PUBLISHED prefix
    // of the first captures -- the workers of the second round start on the jobs it has queued when the
    // speculation is down to its last worker. It needs the same preconditions the plan after the barrier does
    // (every worker must have a chance to have run, so that the map can take its captures' first reads); only
    // that they all did is known at the barrier, and the run stands down when they did not.
    if (cfg.respec_early && reuse_table && respec_enabled(cfg) && respec_pool &&
        spawned > 0) {
        auto& run =
            respec.emplace(*reuse_table, block, cfg.respec_rounds >= 3, /*concurrent=*/true);
        reuse_table->round_two_limit = cfg.respec_wait_limit_us;
        reuse_table->round_two_budget = cfg.respec_wait_budget_us;
        reuse_table->claim_grace_us = cfg.respec_claim_grace_us;
        if (cfg.test_hooks && cfg.test_hooks->respec_sweep_probe_for_test)
            run.set_sweep_probe(cfg.test_hooks->respec_sweep_probe_for_test);
        run.plan_begin();
        respec_early_run = &run;  // the first sweep step happens in the wait below, with the captures of the
                                  // first transactions published by then
    }
    // Released when every worker has run (the old barrier), or at the cap: the
    // slowest worker's chain no longer sets the start of the serial
    // pass, which goes on behind the stragglers. With the race the
    // cap alone bounds the wait (--exec-start-cap-ms, 4 ms when it is
    // unset -- the workers' first wave is worth a little of it, no
    // more): past it the serial pass takes what has published as it
    // goes and executes what no worker has begun.
    auto ms_since = [](clock::time_point t) {
        return static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(clock::now() - t).count());
    };
    const uint32_t race_cap_ms = spec_race && cfg.exec_start_cap_ms == 0 ? 4u : cfg.exec_start_cap_ms;
    spec_need = spec_total;
    while (!(reuse_table && spec_race && ms_since(t_pre) >= race_cap_ms) &&
           exec_done.load() < spawned &&
           spec_tx_done.load(std::memory_order_relaxed) < spec_need &&
           (cfg.exec_start_cap_ms == 0 || ms_since(t_pre) < cfg.exec_start_cap_ms)) {
        if (respec_early_run != nullptr) {
            respec_early_run->plan_step();
            // The second round's threads start on the jobs queued so far once the speculation is down to its
            // last worker: its tail is the only time the pool's cores are idle, and a job begun now is done
            // before the serial pass would have had to wait for it. The thread that cannot be made stands the
            // run down at the barrier (the queue keeps whatever was queued, and nobody will run it).
            if (!respec_early_launched && exec_done.load() + 1 >= spawned) {
                respec_early_launched = launch_respec(*respec_early_run);
                respec_early_broken = !respec_early_launched;
            }
        }
        std::this_thread::sleep_for(std::chrono::microseconds(100));
    }
    {
        const size_t done_now = spec_tx_done.load(std::memory_order_relaxed);
        out.spec_left = exec_done.load() < spawned && done_now < spec_total ? spec_total - done_now : 0;
    }
    // The serial pass starts here: a worker transaction begun after this is a race
    // execution, and its meter goes to the race's class (§1.7.1). A task's own
    // classification tolerates the load racing its read, so relaxed.
    if (cfg.log_detail) pass_started.store(true, std::memory_order_relaxed);
}

// Re-speculation (respec.hpp): the transactions whose first capture the serial pass would find stale are run again,
// on threads of their own, against the state the earlier ones are predicted to leave, while the serial pass goes on
// through the ones before them. It needs every first capture (the workers have all run; with the race it plans on
// the ones that have published -- the runs it starts for the rest are
// wasted, never wrong). The sweep that predicts is on the engine thread, before the serial pass starts --
// or, with --respec-early, it began during the barrier wait and only the rest of it runs here (plan_finish,
// respec.hpp), the second round's threads possibly having begun under it. Either way the serial pass starts with
// the whole plan made: a prediction is never late, and round two never waits for one. With --respec-late-sweep
// (the race's case, the plan made after the barrier only): the plan sweeps to the end, as it always did -- the
// captures that had not published yet are left aside -- and the sweep is completed beside the pass on a thread of
// the rounds' own pool (sweep_late, respec.hpp), which revisits them as they publish: the transactions whose first
// capture publishes late are still predicted and queued.
silkworm::RespecRun* SpecPass::respec_plan() {
    if (respec_early_run != nullptr) {
        // The plan made early: the barrier opened. Only with every worker run can it go on -- the map takes the
        // first reads of their captures, and a worker that left early leaves the transactions it did not run
        // without one -- else the run stands down: what it queued is taken off the queue, its threads are stopped
        // and joined before the serial pass, which judges the first captures as it does when the re-speculation
        // never started at all (the second captures it finds already made are checked like any other).
        // With the race the barrier opens on the cap with workers still running, so the wait for them here is
        // bounded: the workers are between their last publish and their Done once the barrier has released them,
        // and a worker that cannot get there (a throw fires its Done on the way out) never holds the pass for
        // more than the 1 ms -- past it the early plan stands down, which is the race's own case: a real
        // straggler is what the race lets the serial pass pass by.
        if ((spawned > 0 && [&] {
                 if (exec_done.load() >= spawned) return true;
                 const auto give_up = clock::now() + std::chrono::milliseconds(1);
                 while (exec_done.load() < spawned && clock::now() < give_up) std::this_thread::yield();
                 return exec_done.load() >= spawned;
             }()) &&
            !respec_early_broken) {
            respec_early_run->plan_finish();
            out.us.respec.mode = 1;
            if (!respec_early_launched) respec_early_launched = launch_respec(*respec_early_run);
            return respec_early_run;
        } else {
            stop_respec();
            out.us.respec.mode = 2;
            return nullptr;
        }
    } else if (reuse_table && respec_enabled(cfg)) {
        // The race plans on what has published, so it does not wait for
        // the workers here. Without it the re-speculation runs only once
        // every worker has stopped claiming (its threads read the table
        // and the block). Every capture is in when the barrier released
        // (that is what spec_need measured), so the workers are between
        // their last publish and their Done -- microseconds the barrier's
        // poll covers before the engine is here. Given back here, bounded:
        // a worker that cannot get there (a throw fires its Done on the
        // way out) never holds the pass for more than this.
        const bool all_run = spawned > 0 && (spec_race || [&] {
            if (exec_done.load() >= spawned) return true;
            if (spec_tx_done.load(std::memory_order_relaxed) < spec_need) return false;
            const auto give_up = clock::now() + std::chrono::milliseconds(1);
            while (exec_done.load() < spawned && clock::now() < give_up) std::this_thread::yield();
            return exec_done.load() >= spawned;
        }());
        if (respec_pool && all_run) {
            // --respec-late-sweep is the race's case: without it every worker has run (all_run waited for them),
            // so every capture the plan can have is published, and a sweep kept going would find nothing to
            // revisit -- the flag stands down for the block.
            auto& run = respec.emplace(*reuse_table, block, cfg.respec_rounds >= 3, /*concurrent=*/false,
                                       cfg.respec_late_sweep && spec_race);
            reuse_table->round_two_limit = cfg.respec_wait_limit_us;
            reuse_table->round_two_budget = cfg.respec_wait_budget_us;
            reuse_table->claim_grace_us = cfg.respec_claim_grace_us;
            run.plan();
            out.us.respec.mode = 1;
            (void)launch_respec(run);
            return &run;
        } else {
            out.us.respec.mode = 2;
            return nullptr;
        }
    }
    return nullptr;
}

}  // namespace zilkworm::host