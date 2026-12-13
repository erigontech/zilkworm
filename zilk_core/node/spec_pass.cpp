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
#include <optional>
#include <span>
#include <thread>
#include <unordered_map>
#include <utility>

#include <zilk_core/core/common/util.hpp>  // keccak256, ByteView
#include <zilk_core/core/state_zz/direct_state.hpp>  // DirectState
#include <zilk_core/node/pipeline_util.hpp>  // leave_engine_cpu
#include <zilk_core/node/prefetch.hpp>  // warm_path
#include <zilk_core/node/scout_backend.hpp>
#include <zilk_core/node/race_cover.hpp>  // Z6M_RACE_COVER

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
    ByteView get_code(const evmc::bytes32& code_hash,
                               std::shared_ptr<const Bytes>* held = nullptr) const noexcept override {
        probe_(2, evmc::address{}, code_hash);
        return inner_.get_code(code_hash, held);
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

//! The thread that drives the second round's threads (respec.hpp): it starts
//! the re-speculation's pool on the queue, and whatever nobody ran before the block ended it takes off it.
//! False: the thread could not be
//! made (nothing will run what was queued, and `finish` has taken it off the queue).
bool SpecPass::launch_respec(silkworm::RespecRun& run) {
    try {
        *respec_launcher = std::thread([this, &run] {
            leave_engine_cpu(cfg.engine_cpu);  // not the engine's pin
            const dbtrace::RoleScope launcher_role{dbtrace::kRoleRespecWorker};
            const auto work_unit = [&](unsigned) {
                const dbtrace::RoleScope respec_role{dbtrace::kRoleRespecWorker};
                // The block can be over before this task's turn comes (a short queue, a sweep that ended the
                // waiting): nothing it would run is wanted -- and no reader is opened for it.
                if (respec_cancel.load(std::memory_order_relaxed)) return;
                try {
                    auto rt = overlay ? db.begin_read_overlay() : db.begin_read();  // this block's snapshot: on the overlay when the block is a batch block
                    if (!rt) return;
                    DbHostBackend be{db, *rt};
                    be.set_detail(cfg.log_detail);
                    be.set_static(cfg.log_detail ? &stat_bloom : nullptr);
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
                    be.set_memo_putter(read_memo);  // --read-memo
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
            // --map3-async: the third round's map (respec.hpp map3_fill) is filled on the first task of the
            // batch, and the third round and the fed hook wait for it.
            // --respec-late-sweep: the plan's sweep is completed beside the pass (respec.hpp sweep_late),
            // on one more task of the same batch -- the first thread of the pool to take a task sweeps while
            // the others run the queue it keeps feeding; when the sweep is done its thread claims a task
            // that is left and runs the queue with the rest. Without it, as it always ran. (A pool with no
            // threads has no sweeping either: the plan stands where it stopped, and the pass judges.)
            const bool sweep_late = run.late_sweep() && respec_pool->size() > 0;
            const bool fill = run.map3_async() && respec_pool->size() > 0;
            const unsigned fill_unit = fill ? 1u : 0u;
            const unsigned extra = fill_unit + (sweep_late ? 1u : 0u);
            if (extra != 0) {
                respec_pool->parallel_for(respec_pool->size() + extra, [&](unsigned unit) {
                    if (fill && unit == 0) {
                        run.map3_fill(&respec_cancel);  // --map3-async: the block can be over before it ends
                    } else if (sweep_late && unit == fill_unit) {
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

//! --pass-ahead: from the engine thread, before it races tx from - 1. One walker at a time: a live one is ahead
//! already. The walker reads this block's snapshot, as a respec worker does.
void SpecPass::launch_ahead(silkworm::RespecRun& run, size_t from) noexcept {
    if (ahead_busy.load(std::memory_order_acquire)) return;
    try {
        if (ahead_thread.joinable()) ahead_thread.join();  // stopped already
        ahead_busy.store(true, std::memory_order_release);
        ahead_thread = std::thread([this, &run, from] {
            leave_engine_cpu(cfg.engine_cpu);
            const dbtrace::RoleScope role{dbtrace::kRoleRespecWorker};
            const auto t0 = clock::now();
            try {
                const silkworm::VersionMap* map = nullptr;
                while ((map = run.ahead_map()) == nullptr && !ahead_cancel.load(std::memory_order_relaxed)) {
                    std::this_thread::yield();  // --map3-async: its fill is a respec pool job
                }
                auto rt = overlay ? db.begin_read_overlay() : db.begin_read();
                if (map != nullptr && rt) {
                    DbHostBackend be{db, *rt};
                    be.set_flat_cache(flat_reader);
                    be.set_memo_putter(read_memo);
                    silkworm::RespecWorker worker{block, *cfg.chain, be, *map, anc_set->hashes};
                    reuse_table->ahead.walks.fetch_add(1, std::memory_order_relaxed);
                    run.walk_ahead(worker, static_cast<uint32_t>(from), ahead_cancel);
                }
            } catch (...) {
            }
            reuse_table->ahead.busy_us.fetch_add(
                static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(clock::now() - t0).count()),
                std::memory_order_relaxed);
            ahead_busy.store(false, std::memory_order_release);
        });
    } catch (...) {
        ahead_busy.store(false, std::memory_order_release);
    }
}

//! --walker-never: from the engine thread, once the plan is made. Same reads as the pass-ahead walker's.
void SpecPass::launch_never(silkworm::RespecRun& run) noexcept {
    try {
        never_thread = std::thread([this, &run] {
            leave_engine_cpu(cfg.engine_cpu);
            const dbtrace::RoleScope role{dbtrace::kRoleRespecWorker};
            const auto t0 = clock::now();
            try {
                const silkworm::VersionMap* map = nullptr;
                while ((map = run.ahead_map()) == nullptr && !ahead_cancel.load(std::memory_order_relaxed)) {
                    std::this_thread::yield();  // --map3-async: its fill is a respec pool job
                }
                auto rt = overlay ? db.begin_read_overlay() : db.begin_read();
                if (map != nullptr && rt) {
                    DbHostBackend be{db, *rt};
                    be.set_flat_cache(flat_reader);
                    be.set_memo_putter(read_memo);
                    silkworm::RespecWorker worker{block, *cfg.chain, be, *map, anc_set->hashes};
                    run.walk_never(worker, ahead_cancel);
                }
            } catch (...) {
            }
            reuse_table->never_walk.busy_us.fetch_add(
                static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(clock::now() - t0).count()),
                std::memory_order_relaxed);
        });
    } catch (...) {
    }
}

void SpecPass::worker(unsigned t) {
    const dbtrace::RoleScope role{dbtrace::kRoleSpecWorker};
    // One path warmed, on the calling thread's own snapshot: what every worker and helper does with a path.
    // --warm-join-meter: the item is begun/ended around each path run; its handle's probe tags the fills.
    auto warm_on = [this, t](const HostDb::Txn& txn, prefetch::WarmJoinMeter::Kind kind) {
        const BlockPipeline::TestHooks* const th = cfg.test_hooks;
        const HostDb::Txn* const snap = &txn;
        return [this, snap, th, kind, t](const prefetch::PathJob& j) -> size_t {
            const dbtrace::RoleScope warm_role{dbtrace::kRoleWarmQueue};
            const prefetch::WarmJoinMeter::Handle mh =
                wjm != nullptr ? wjm->begin(t, kind) : prefetch::WarmJoinMeter::Handle{0};
            struct MEnd {
                prefetch::WarmJoinMeter* m;
                prefetch::WarmJoinMeter::Handle h;
                ~MEnd() { if (m != nullptr) m->end(h); }
            } m_end{wjm, mh};
            prefetch::WarmJoinMeter::Rec* const mrec = wjm != nullptr ? wjm->rec(mh) : nullptr;
            const unsigned level = warm_inflight.fetch_add(1, std::memory_order_relaxed) + 1;
            struct InFlight {
                std::atomic<unsigned>& n;
                ~InFlight() { n.fetch_sub(1, std::memory_order_relaxed); }
            } in_flight{warm_inflight};
            for (unsigned peak = warm_peak.load(std::memory_order_relaxed);
                 peak < level && !warm_peak.compare_exchange_weak(peak, level, std::memory_order_relaxed);) {
            }
            if (th && th->warm_probe_for_test) th->warm_probe_for_test(j);
            return prefetch::warm_path(db, *snap, j.first, j.second, nullptr, &node_cache, shared, nullptr,
                                        mrec != nullptr ? &mrec->probe : nullptr);
        };
    };
    const BlockPipeline::TestHooks* const th = cfg.test_hooks;  // read once: the probes below are per transaction and per read
    prefetch::WarmSlot& wslot = warm_slots[t];
    SpecSlot& sslot = spec_slots[t];
    // A done worker's warming: the written keys' paths, then (now) the read-only ones; late leaves the read-only queue
    // for after the reply.
    auto drain_warm = [&](const HostDb::Txn& txn) {
        const auto on_wr = warm_on(txn, prefetch::WarmJoinMeter::kDrainWr);
        const auto on_ro = warm_on(txn, prefetch::WarmJoinMeter::kDrainRo);
        auto classed = [th](const auto& on, uint8_t klass) {
            return [on, th, klass](const prefetch::PathJob& j) -> size_t {
                if (th && th->warm_class_probe_for_test) th->warm_class_probe_for_test(j, klass);
                return on(j);
            };
        };
        {
            const uint64_t mf0 = thread_major_faults();
            const uint32_t jobs0 = wslot.warm.jobs;
            spec_warmed.fetch_add(warm_queue->drain(classed(on_wr, 1), &wslot.warm, cfg.log_detail ? &k_warm : nullptr));
            warm_wr_done.fetch_add(wslot.warm.jobs - jobs0);
            warm_wr_mf.fetch_add(static_cast<uint32_t>(thread_major_faults() - mf0));
        }
        if (late_class) return;
        const uint64_t mf0 = thread_major_faults();
        const uint32_t jobs0 = wslot.warm.jobs;
        spec_warmed.fetch_add(warm_late->drain(classed(on_ro, 0), &wslot.warm, cfg.log_detail ? &k_warm : nullptr));
        warm_ro_done.fetch_add(wslot.warm.jobs - jobs0);
        warm_ro_mf.fetch_add(static_cast<uint32_t>(thread_major_faults() - mf0));
    };
    auto note_warm_end = [this] {
        if (!cfg.log_detail) return;
        const int64_t now = clock::now().time_since_epoch().count();
        for (int64_t e = warm_end_ns.load(std::memory_order_relaxed);
             e < now && !warm_end_ns.compare_exchange_weak(e, now, std::memory_order_relaxed);) {
        }
    };
    // Whether this task runs transactions: the first `claimers` do; the rest only warm.
    const bool runs = t < claimers;
    if (!runs) {
        // Nothing to run (a worker given no transaction, or a task with no chains left to claim). --chain-warm's jobs
        // run first: behind the blocking drain they would never start.
        if (!shared_warm && chain_warm_jobs.empty()) return;
        try {
            auto rt = overlay ? db.begin_read_overlay() : db.begin_read();
            if (!rt) return;
            chain_warm(*rt, t);                    // the join stops it
            start_stream();
            if (shared_warm) drain_warm(*rt);  // the join stops it too (drains_stop_at_join)
            note_warm_end();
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
            prefetch::WarmQueue* q_late;
            bool fired{false};
            void fire() {
                if (q == nullptr || fired) return;
                fired = true;
                q->producer_done();
                q_late->producer_done();
            }
            ~Publishing() { fire(); }
        } publishing{shared_warm ? &*warm_queue : nullptr, shared_warm ? &*warm_late : nullptr};
        try {
            auto rt = overlay ? db.begin_read_overlay() : db.begin_read();
            if (!rt) return;
            DbHostBackend be{db, *rt};
            be.set_detail(cfg.log_detail);
            be.set_static(cfg.log_detail ? &stat_bloom : nullptr);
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
            be.set_memo_putter(read_memo);  // --read-memo
            // A test's or a harness's probe before every read that reaches the database, if there is one.
            std::optional<ProbedBackend> probed;
            if (th && th->spec_read_probe_for_test) probed.emplace(be, th->spec_read_probe_for_test);
            const ::zilkworm::HostBackend& base =
                probed ? static_cast<const ::zilkworm::HostBackend&>(*probed) : static_cast<const ::zilkworm::HostBackend&>(be);
            // --spec-scout: every read of a scout block passes through it (kReal outside a scout run).
            std::optional<ScoutBackend> scout_be;
            if (scout) {
                scout_be.emplace(base, db, *rt, flat_reader, scout_pool, block.header.number,
                                 th ? &th->scout_placeholder_for_test : nullptr,
                                 th != nullptr && th->scout_code_miss_for_test, scout_miss_budget);
            }
            const ::zilkworm::HostBackend& host =
                scout_be ? static_cast<const ::zilkworm::HostBackend&>(*scout_be) : base;
            auto rs = silkworm::protocol::rule_set_factory(*cfg.chain);
            if (!rs) return;
            // The worker's state, recorder and processor; built again after a scout run saw a placeholder (dirty):
            // nothing of that run -- answers, writes, recorded keys, the VM's code cache -- outlives them.
            std::vector<uint8_t> blob;
            std::optional<::zilkworm::DirectState> st;
            std::optional<WitnessRecorder> rec;
            std::optional<silkworm::ExecutionProcessor> proc;
            bool dirty = false;
            auto build = [&]() -> bool {
                proc.reset();
                st.reset();
                rec.reset();
                blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
                st.emplace(std::span<uint8_t>{blob.data(), blob.size()});
                if (!st->sanitize()) return false;
                rec.emplace();
                st->attach_host(host, *rec);
                // BLOCKHASH only: a worker executes transactions and never asks for a header.
                st->insert_block_hashes(anc_set->hashes);
                proc.emplace(block, *rs, *st, *cfg.chain);
                dirty = false;
                return true;
            };
            if (!build()) return;
            // Shared: for each account this worker has published, its hash and how many of its slots (the
            // recorder only ever appends to those), so that a transaction publishes what it added, no more.
            struct Published {
                evmc::bytes32 owner{};
                size_t slots{0};
            };
            std::unordered_map<evmc::address, Published> published;
            // --warm-reads: a key in this worker's change journal is written in the block; it goes to the pre-reply
            // queue, the others to the read-only one.
            std::vector<prefetch::PathJob> fresh_wr, fresh_ro;
            auto publish_new = [&]() -> size_t {
                if (dirty) return 0;  // a placeholder run's keys are never warmed
                fresh_wr.clear();
                fresh_ro.clear();
                const auto& waddrs = st->changed_addresses_journal();
                const auto& wslots = st->changed_storage_journal();
                for (const auto& [addr, ar] : rec->accounts()) {
                    const auto [it, first] = published.try_emplace(addr);
                    Published& pub = it->second;
                    if (first) {
                        pub.owner = hash_address(addr);
                        (waddrs.contains(addr) ? fresh_wr : fresh_ro).emplace_back(evmc::bytes32{}, pub.owner);
                    }
                    const auto wt = wslots.find(addr);
                    for (; pub.slots < ar.slots.size(); ++pub.slots) {
                        const auto& slot = ar.slots[pub.slots].first;
                        (wt != wslots.end() && wt->second.contains(slot) ? fresh_wr : fresh_ro)
                            .emplace_back(pub.owner, hash_slot(slot));
                    }
                }
                if (fresh_wr.empty() && fresh_ro.empty()) return 0;
                {
                    std::lock_guard lk{jobs_mu};
                    spec_jobs.insert(spec_jobs.end(), fresh_wr.begin(), fresh_wr.end());
                    spec_jobs.insert(spec_jobs.end(), fresh_ro.begin(), fresh_ro.end());
                }
                return warm_queue->publish(fresh_wr) + warm_late->publish(fresh_ro);
            };
            // --warm-stream: a real run's keys as the backend reads them; every kStreamEvery of them go out at once, on
            // this thread, to the written class: the journal is filled at the tx's end (apply_state_diff), so inside a run
            // any key may still be written. publish_new skips them after (pub.slots).
            std::vector<StreamRing::Key> pending;
            auto publish_stream = [&]() -> size_t {
                fresh_wr.clear();
                for (const auto& k : pending) {
                    const auto [it, first] = published.try_emplace(k.a);
                    Published& pub = it->second;
                    if (first) {
                        pub.owner = hash_address(k.a);
                        fresh_wr.emplace_back(evmc::bytes32{}, pub.owner);
                    }
                    if (k.slot) fresh_wr.emplace_back(pub.owner, hash_slot(k.s));
                }
                // The recorder's count, not ours: the key in hand is not noted yet (publish_new sends it again, deduped).
                const auto& accs = rec->accounts();
                for (const auto& k : pending) {
                    if (const auto a = accs.find(k.a); a != accs.end()) published[k.a].slots = a->second.slots.size();
                }
                pending.clear();
                if (fresh_wr.empty()) return 0;
                {
                    std::lock_guard lk{jobs_mu};
                    spec_jobs.insert(spec_jobs.end(), fresh_wr.begin(), fresh_wr.end());
                }
                return warm_queue->publish(fresh_wr);
            };
            struct Stream final : KeyTap {
                std::vector<StreamRing::Key>& pending;
                std::function<size_t()> flush;
                SpecPass& sp;
                bool live{false};
                size_t sent{0};
                Stream(std::vector<StreamRing::Key>& p, std::function<size_t()> f, SpecPass& s)
                    : pending{p}, flush{std::move(f)}, sp{s} {}
                void count(size_t q) noexcept {
                    if (q == 0) return;
                    sp.ws_pub.fetch_add(static_cast<uint32_t>(std::min<size_t>(q, UINT32_MAX)), std::memory_order_relaxed);
                    sp.ws_fl.fetch_add(1, std::memory_order_relaxed);
                }
                // Between two reads of the run, on its own thread: nothing of the state or the recorder is mid-change.
                void on_key(const evmc::address& a, const evmc::bytes32* slot) noexcept override {
                    if (!live) return;
                    try {
                        pending.push_back({a, slot != nullptr ? *slot : evmc::bytes32{}, slot != nullptr});
                        if (pending.size() < kStreamEvery) return;
                        const size_t q = flush();
                        count(q);
                        sent += q;
                        if (sent >= kStreamMax) {
                            live = false;  // the rest of the run goes out after it, as without the flag
                            sp.ws_cap.fetch_add(1, std::memory_order_relaxed);
                        }
                    } catch (...) {
                        live = false;
                        pending.clear();
                    }
                }
            };
            Stream stream_tap{pending, publish_stream, *this};
            if (stream) be.set_key_tap(&stream_tap);
            // The paths of everything this worker wrote, published at its end: a key that was read-only when it was
            // published and a later transaction wrote it is promoted here, before the drain can end.
            std::vector<prefetch::PathJob> journal_jobs;
            auto publish_written = [&] {
                if (dirty) return;  // a placeholder run's writes are not the block's
                const auto& waddrs = st->changed_addresses_journal();
                const auto& wslots = st->changed_storage_journal();
                if (waddrs.empty() && wslots.empty()) return;
                journal_jobs.clear();
                for (const auto& addr : waddrs) journal_jobs.emplace_back(evmc::bytes32{}, hash_address(addr));
                for (const auto& [addr, keys] : wslots) {
                    const auto owner = hash_address(addr);
                    for (const auto& k : keys) journal_jobs.emplace_back(owner, hash_slot(k));
                }
                {
                    std::lock_guard lk{jobs_mu};
                    spec_jobs.insert(spec_jobs.end(), journal_jobs.begin(), journal_jobs.end());
                }
                warm_queue->publish(journal_jobs);
            };
            // After a rebuild's replay: what the recorder holds was published by the runs it replays.
            auto mark_published = [&] {
                published.clear();
                for (const auto& [addr, ar] : rec->accounts()) {
                    Published& pub = published[addr];
                    pub.owner = hash_address(addr);
                    pub.slots = ar.slots.size();
                }
            };
            // What it runs, a chain at a time: the next one that is free and fits what is left of
            // its cap, until none is (or a stop).
            const uint64_t cap = spec_chains->cap();
            const SpecChains::Chain* claimed = nullptr;
            SpecChains::Claimer me;
            auto next_run = [&]() -> std::span<const size_t> {
                if (spec_cancel.load(std::memory_order_relaxed)) return {};
                claimed = spec_chains->claim(me);
                return claimed != nullptr ? spec_chains->indices(*claimed) : std::span<const size_t>{};
            };
            bool unpublished = false;  // the paths of the last transaction run are not on the queue yet
            bool stopped = false;
            bool over_chain = false;   // the chain in hand was admitted over the cap (--overcap-chains)
            uint64_t used = 0;         // the gas the chain in hand's transactions have used
            // The chain used more gas than the cap: it stops here (a valid block's never does), and nothing after it
            // is awaited.
            auto stop_chain = [&](std::span<const size_t> run, size_t k) {
                if (reuse_table) {
                    for (const size_t i : run.subspan(k + 1)) reuse_table->unqueue(i);
                }
                unqueue.mine = {};
                stopped = true;
            };
            // One run of transaction i. kReal: as always. kScoutCapture: on the scout backend, the capture kept only
            // if no placeholder was answered; kScoutOnly: on a dirty state, for the keys alone.
            enum class Run : uint8_t { kReal, kScoutCapture, kScoutOnly };
            enum class Ran : uint8_t { kPublished, kDropped, kDirty };
            auto run_tx = [&](size_t i, std::span<const size_t> run, Run how) -> Ran {
                const bool scouting = how != Run::kReal;
                const bool capture = how != Run::kScoutOnly && reuse_table.has_value();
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
                if (capture) {
                    auto& slot = reuse_table->slot(i);
                    proc->set_capture(&slot);
                    // --log-detail (plan 6 idea 0): the run's live read count, for the serial pass's top-nocap rows.
                    if (meas_tx) slot.reads_ptr = reuse_table->reads(i);
                }
                const auto& txn = block.transactions[i];
                const int64_t trace_t0 = ::silkworm::ser_trace_now();
                if (capture && (trace_t0 != 0 || race_cover)) be.set_cold_log(&reuse_table->slot(i).cold);
                const uint64_t miss0 = scouting ? scout_be->misses() : 0;
                const uint64_t queued0 = scouting ? scout_be->queued_total() : 0;
                if (scouting) scout_be->begin_run();
                const auto t_s0 = clock::now();
                // --log-detail race meter: the run's start, us after the launch, for the serial pass's rows.
                if (meas_tx) {
                    reuse_table->note_run_start(i, static_cast<uint64_t>(std::max<int64_t>(
                        0, std::chrono::duration_cast<std::chrono::microseconds>(t_s0 - t_launch0).count())));
                }
                // --spec-race-serial: the run stops if the pass finishes i first (kMarkCancelled).
                const uint64_t gas0 = proc->cumulative_gas_used();
                stream_tap.live = stream && how == Run::kReal;
                stream_tap.sent = 0;
                const bool ran = !scouting && reuse_table && reuse_table->serial_race && txn.authorizations.empty()
                                     ? proc->execute_transaction_watched(txn, r, reuse_table->mark(i),
                                                                         silkworm::ReuseTable::kMarkCancelled)
                                     : (proc->execute_transaction(txn, r), true);
                stream_tap.live = false;
                pending.clear();  // noted by now: publish_new takes them
                be.set_cold_log(nullptr);
                // --overcap-chains: the chain's gas used (a discarded scout run's does not count).
                if (!scouting && ran) used += r.cumulative_gas_used - gas0;
                if (scouting) {
                    // --log-detail (plan 6 idea 0): the keys this transaction's scout run queued.
                    if (reuse_table) {
                        reuse_table->note_scout_keys(i, static_cast<uint32_t>(
                            std::min<uint64_t>(scout_be->queued_total() - queued0, UINT32_MAX)));
                    }
                    scout_runs.fetch_add(1, std::memory_order_relaxed);
                    scout_ns.fetch_add(static_cast<uint64_t>((clock::now() - t_s0).count()), std::memory_order_relaxed);
                    if (how == Run::kScoutOnly || scout_be->misses() != miss0) {
                        dirty = true;  // unpublished, and the state it ran on goes
                        scout_discard.fetch_add(1, std::memory_order_relaxed);
                        return Ran::kDirty;
                    }
                    scout_be->commit();
                }
                if (meas_tx) {
                    const TaskSample t1 = TaskSample::take();
                    const auto ms1 = be.miss_run();
                    auto& m = reuse_table->slot(i).meas;
                    m.wall_ns = t1.wall >= tm.a.wall ? t1.wall - tm.a.wall : 0;
                    m.cpu_ns = t1.cpu >= tm.a.cpu ? t1.cpu - tm.a.cpu : 0;
                    m.t0_ns = tm.a.wall;  // the run's start: the meter's entry sample, read again at the race wait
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
                    m.absent_acc = static_cast<uint32_t>(
                        std::min<uint64_t>(ms1.absent_acc >= ms0.absent_acc ? ms1.absent_acc - ms0.absent_acc : 0,
                                           UINT32_MAX));
                    m.absent_slot = static_cast<uint32_t>(
                        std::min<uint64_t>(ms1.absent_slot >= ms0.absent_slot ? ms1.absent_slot - ms0.absent_slot : 0,
                                           UINT32_MAX));
                }
                if (reuse_table && ran) reuse_table->slot(i).stamp(trace_t0);
                if (reuse_table && (!ran || !reuse_table->publish(i))) {
                    // Cancelled: the rest of the chain hangs on i, and the pass is past it.
                    reuse_table->srace.dropped.fetch_add(1, std::memory_order_relaxed);
                    for (auto it = std::find(run.begin(), run.end(), i) + 1; it < run.end(); ++it) {
                        reuse_table->unqueue(*it);
                    }
                    unpublished = shared_warm;
                    if (stream) {  // --warm-stream: a cancelled run's keys go out now, not at the next run
                        stream_tap.count(publish_new());
                        unpublished = false;
                    }
                    return Ran::kDropped;
                }
                {
                    const size_t d = spec_tx_done.fetch_add(1, std::memory_order_relaxed) + 1;
                    const size_t n50 = (spec_total + 1) / 2, n90 = (spec_total * 9 + 9) / 10;
                    if (d == n50 || d == n90) {
                        const int64_t now_ns = clock::now().time_since_epoch().count();
                        if (d == n50) spec_t50_ns.store(now_ns, std::memory_order_relaxed);
                        if (d == n90) spec_t90_ns.store(now_ns, std::memory_order_relaxed);
                    }
                }
                if (meas_tx) {
                    reuse_table->note_pub(i, static_cast<uint64_t>(
                        std::chrono::duration_cast<std::chrono::microseconds>(clock::now() - t_launch0).count()));
                }
                ++sslot.txs;
                if (over_chain) ++sslot.overcap_txs;
                if (block.transactions[i].gas_limit > sslot.max_tx_gas) sslot.max_tx_gas = block.transactions[i].gas_limit;
                // The last transaction any worker published: an atomic max, the workers racing (the idiom
                // of warm_peak below is the same).
                for (size_t cur = spec_last_index.load(std::memory_order_relaxed);
                     i > cur && !spec_last_index.compare_exchange_weak(cur, i, std::memory_order_relaxed);) {
                }
                unpublished = shared_warm;
                return Ran::kPublished;
            };
            for (std::span<const size_t> run = next_run(); !run.empty() && !stopped; run = next_run()) {
                unqueue.mine = run;
                over_chain = claimed->over_cap;
                used = 0;
                const auto t_run = clock::now();
                if (dirty && !build()) return;
                size_t k = 0;  // the first of the run's transactions still to run on the real backend
                // --spec-scout: a chain with a non-pool transaction scouts first. Its clean prefix publishes as
                // always; from the first placeholder on, the rest only scouts, then the state is rebuilt, the
                // prefix replayed (no capture), and the rest run again, blocking: their keys landed or are in flight.
                // --scout-miss-budget: the chain's first N flat misses were real reads, so only a miss past N is
                // a placeholder and only from there is the chain dirty (the backend holds the count).
                if (scout_be) {
                    scout_be->begin_chain();
                    scout_be->set_mode(ScoutBackend::Mode::kReal);
                    const bool scouts = std::any_of(run.begin(), run.end(), [&](size_t i) {
                        return i < scout_pool_warm.size() && scout_pool_warm[i] == 0;
                    });
                    if (scouts) {
                        scout_be->set_mode(ScoutBackend::Mode::kScout);
                        size_t first_dirty = run.size();
                        bool dropped = false;
                        {
                            for (size_t s = 0; s < run.size(); ++s) {
                                if (spec_cancel.load(std::memory_order_relaxed)) {
                                    stopped = true;
                                    break;
                                }
                                if (unpublished) {
                                    publish_new();
                                    unpublished = false;
                                }
                                const bool clean = first_dirty == run.size();
                                const Ran r = run_tx(run[s], run, clean ? Run::kScoutCapture : Run::kScoutOnly);
                                if (r == Ran::kDropped) {
                                    dropped = true;
                                    break;
                                }
                                if (r == Ran::kDirty && clean) first_dirty = s;
                            }
                        }
                        scout_be->set_mode(ScoutBackend::Mode::kReal);
                        k = stopped || dropped ? run.size() : first_dirty;
                        if (k < run.size()) {
                            const auto t_re = clock::now();  // the rebuild and the clean prefix's replay are the scout's cost
                            if (!build()) return;
                            unpublished = false;
                            for (size_t s = 0; s < k; ++s) {
                                const uint64_t gas0 = proc->cumulative_gas_used();
                                silkworm::Receipt r;
                                proc->execute_transaction(block.transactions[run[s]], r);
                                used += r.cumulative_gas_used - gas0;  // --overcap-chains: the replayed prefix's gas
                                if (SpecChains::used_past_cap(used, cap)) {
                                    stop_chain(run, s);
                                    break;
                                }
                            }
                            if (stopped) k = run.size();
                            mark_published();
                            scout_ns.fetch_add(static_cast<uint64_t>((clock::now() - t_re).count()),
                                               std::memory_order_relaxed);
                        }
                    }
                }
                for (; k < run.size(); ++k) {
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
                    if (run_tx(run[k], run, Run::kReal) == Ran::kDropped) break;
                    if (SpecChains::used_past_cap(used, cap)) {  // --overcap-chains: a valid block never gets here
                        stop_chain(run, k);
                        break;
                    }
                }
                if (scout_be) {
                    scout_hit.fetch_add(scout_be->take_hits(), std::memory_order_relaxed);
                    scout_budget_reads.fetch_add(scout_be->take_budget_reads(), std::memory_order_relaxed);
                }
                sslot.end = clock::now();
                sslot.busy += sslot.end - t_run;
            }
            if (sslot.txs > 0) wslot.exec_end = sslot.end;
            claim_end.fire();
            done.fire();
            if (spec_cancel.load(std::memory_order_relaxed)) return;
            publish_new();
            publish_written();
            publishing.fire();
            chain_warm(*rt, t);  // while the serial pass runs: the join stops it
            start_stream();
            drain_warm(*rt);  // the join stops it too (drains_stop_at_join)
            note_warm_end();
        } catch (...) {
            // Speculation only; nothing to recover.
        }
    }
}

// Safety (--chain-warm): proc has no capture set (no TxCapture written) and nothing here touches reuse_table but two
// reads, spec_jobs or warm_queue; st, rec and proc are this run's own; the backend's interface is const and its only
// shared writes are flat-cache fills of what db_ returned at this snapshot (host_backend_db.hpp get_account/get_storage/
// get_code). Callers: a task with no chain left to claim, so no real run waits for this one.
void SpecPass::chain_warm(const HostDb::Txn& txn, unsigned t) {
    if (chain_warm_jobs.empty()) return;
    const BlockPipeline::TestHooks* const th = cfg.test_hooks;
    auto stop = [&] {
        return spec_cancel.load(std::memory_order_relaxed) || chain_warm_stop.load(std::memory_order_relaxed) != 0;
    };
    auto rs = silkworm::protocol::rule_set_factory(*cfg.chain);
    if (!rs) return;
    for (;;) {
        if (stop()) return;
        const size_t j = chain_warm_next.fetch_add(1, std::memory_order_relaxed);
        if (j >= chain_warm_jobs.size()) return;
        const size_t i = chain_warm_jobs[j];
        // Moot: the real run has published, or the serial pass is past i.
        if (reuse_table && (reuse_table->capture_state(i) == silkworm::ReuseTable::CaptureState::kPublished ||
                            reuse_table->serial_cursor() > i)) {
            continue;
        }
        if (th && th->chain_warm_probe_for_test) th->chain_warm_probe_for_test(i, false);
        if (stop()) return;
        const auto t0 = clock::now();
        chain_warm_runs.fetch_add(1, std::memory_order_relaxed);
        DbHostBackend be{db, txn};
        be.set_flat_cache(flat_reader);
        be.set_memo_putter(read_memo);  // --read-memo
        std::vector<uint8_t> blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
        ::zilkworm::DirectState st{std::span<uint8_t>{blob.data(), blob.size()}};
        if (!st.sanitize()) return;
        WitnessRecorder rec;
        st.attach_host(be, rec);
        st.insert_block_hashes(anc_set->hashes);
        silkworm::ExecutionProcessor proc{block, *rs, st, *cfg.chain};
        const auto& txn_i = block.transactions[i];
        const evmc::address sender = *txn_i.sender();
        // The patch, in st only: nonce = the tx's (the CREATE address), balance >= its max cost (no wrap in transition).
        intx::uint256 need = intx::uint256{txn_i.gas_limit} * txn_i.max_fee_per_gas + txn_i.value;
        if (txn_i.type == silkworm::TransactionType::kBlob) {
            need += intx::uint256{txn_i.total_blob_gas()} * txn_i.max_fee_per_blob_gas;
        }
        if (st.get_balance(sender) < need) st.set_balance(sender, need);
        st.set_nonce(sender, txn_i.nonce);
        silkworm::Receipt r;
        const prefetch::WarmJoinMeter::Handle mh = wjm != nullptr
            ? wjm->begin(t, prefetch::WarmJoinMeter::kChainWarm, txn_i.gas_limit)
            : prefetch::WarmJoinMeter::Handle{0};
        struct MEnd {  // --warm-join-meter: the transaction in hand, ended on every way out
            SpecPass* p;
            prefetch::WarmJoinMeter::Handle h;
            ~MEnd() { if (p->wjm != nullptr) p->wjm->end(h); }
        } m_end{this, mh};
        (void)proc.execute_transaction_watched(txn_i, r, &chain_warm_stop, 1);
        if (wjm != nullptr) wjm->end(mh);
        const auto& rd = be.read_stats();
        chain_warm_reads.fetch_add(rd.accounts + rd.slots + rd.codes, std::memory_order_relaxed);
        chain_warm_ns.fetch_add(static_cast<uint64_t>((clock::now() - t0).count()), std::memory_order_relaxed);
        if (th && th->chain_warm_probe_for_test) th->chain_warm_probe_for_test(i, true);
    }
}

// --warm-stream: the stream thread, once, from the first worker at its drain (the ring's keys warm in the read-only
// class, which no drain takes before that) or from the launcher after the workers. A failed spawn gives its place up.
void SpecPass::start_stream() noexcept {
    if (!stream_ring) return;
    std::call_once(stream_once, [this] {
        try {
            streamer = std::thread([this] { stream_pass(); });
        } catch (...) {
            warm_late->producer_done();
        }
    });
}

// --warm-stream: the pass's own-run keys, off the ring onto the read-only queue (a path the written queue has is left).
// One of warm_late's producers: its place goes on every way out, after the stop or the cancel.
void SpecPass::stream_pass() noexcept {
    struct Done {
        prefetch::WarmQueue& q;
        ~Done() { q.producer_done(); }
    } done{*warm_late};
    const dbtrace::RoleScope role{dbtrace::kRoleWarmQueue};
    try {
        std::vector<prefetch::PathJob> batch;
        StreamRing::Key k;
        for (;;) {
            if (spec_cancel.load(std::memory_order_relaxed)) return;
            const bool last = stream_stop.load(std::memory_order_acquire);  // before the pops: they see every push
            batch.clear();
            while (batch.size() < prefetch::WarmQueue::kMaxChunk && stream_ring->pop(k)) {
                ws_ring.fetch_add(1, std::memory_order_relaxed);
                const prefetch::PathJob j = k.slot ? prefetch::PathJob{hash_address(k.a), hash_slot(k.s)}
                                                   : prefetch::PathJob{evmc::bytes32{}, hash_address(k.a)};
                if (!warm_queue->published(j)) batch.push_back(j);
            }
            if (!batch.empty()) {
                warm_late->publish(batch);
                continue;
            }
            if (last) return;
            stream_ring->park(kStreamBackstop);
        }
    } catch (...) {
    }
}

void SpecPass::launch(const SpecLimits& lim, clock::time_point t_pre, unsigned io_width) {
    spec_race = reuse_table && cfg.spec_race;
    const unsigned W = static_cast<unsigned>(
        std::min<size_t>(cfg.prewarm_threads, block.transactions.size()));
    std::vector<evmc::bytes32> skip = std::move(skip_prewarm);
    skip_prewarm.clear();
    std::sort(skip.begin(), skip.end());
    if (scout) {
        scout_pool_warm.assign(block.transactions.size(), 0);
        for (size_t i = 0; !skip.empty() && i < block.transactions.size(); ++i) {
            scout_pool_warm[i] = std::binary_search(skip.begin(), skip.end(), block.transactions[i].hash()) ? 1 : 0;
        }
    }
    // The block's sender chains: what the workers claim (spec_chains.hpp). --overcap-chains admits a chain whose declared gas
    // sums over the cap, clamped to it, on one fresh worker.
    const bool admit_over_cap = overcap_chains_for(cfg, block.header.number);
    if (cfg.overcap_chains || cfg.overcap_chains_random) out.overcap_arm = admit_over_cap;
    auto& plan = spec_chains.emplace(lim.gas_cap, admit_over_cap);
    for (size_t i = 0; i < block.transactions.size(); ++i) {
        if (!reuse_table && !skip.empty() &&
            std::binary_search(skip.begin(), skip.end(), block.transactions[i].hash())) {
            continue;  // the pool already ran it on this head (and nothing is to be reused)
        }
        if (const auto& snd = block.transactions[i].sender()) plan.add(i, *snd, block.transactions[i].gas_limit);
    }
    plan.seal();
    const bool warm_chains = cfg.chain_warm || (cfg.chain_warm_random && chain_warm_arm(block.header.number));
    if (cfg.chain_warm || cfg.chain_warm_random) out.chain_warm_arm = warm_chains;
    if (warm_chains) {
        chain_warm_jobs = chain_warm_plan(plan, block.transactions, cfg.chain_warm_min_gas, cfg.chain_warm_chain_gas);
    }
    // The first `claimers` tasks claim chains (the pool starts the tasks in order, so these are the threads awake
    // first; one that wakes late finds fewer left and is not waited for beyond that). No more of them than there
    // are chains to take. A chain over the cap is left out as a whole unless admitted: it is not queued, so no capture is
    // awaited for it.
    claimers = static_cast<unsigned>(std::min<size_t>(W, plan.claimable_chains()));
    claimers_left.store(claimers);
    spawned = claimers;
    spec_total = plan.claimable_txs();
    if (reuse_table) {
        for (const auto& c : plan.in_claim_order()) {
            for (const size_t i : plan.indices(c)) reuse_table->queue(i);
        }
        // --log-detail (plan 6 idea 0): each transaction's place in its chain, the left-out ones' as well. The serial
        // pass reads it into the no-capture rows, which print on the detail line only (serial_parts_json).
        if (cfg.log_detail) {
            auto note_places = [&](std::span<const SpecChains::Chain> chains, bool over_cap) {
                for (const auto& c : chains) {
                    const auto idx = plan.indices(c);
                    for (size_t k = 0; k < idx.size(); ++k) {
                        reuse_table->note_chain(idx[k], static_cast<uint32_t>(c.size()), static_cast<uint32_t>(k),
                                               over_cap);
                    }
                }
            };
            note_places(plan.in_claim_order(), /*over_cap=*/false);
            note_places(plan.over_cap(), /*over_cap=*/true);
        }
    }
    if (reuse_table) {
        reuse_table->race = spec_race;
        reuse_table->race_limit_us = cfg.spec_race_wait_us;
        reuse_table->race_budget_us = cfg.spec_race_budget_us;
        reuse_table->race_reexec_max_gas = spec_race ? cfg.spec_race_reexec_max_gas : 0;
        reuse_table->race_run_cap_us = cfg.spec_race_run_cap_us;
        reuse_table->serial_race = spec_race && cfg.spec_race_reexec_max_gas != 0 && serial_race_for(cfg, block.header.number);
        if (cfg.spec_race_serial_random) out.srace_arm = reuse_table->serial_race;
        if (cfg.pass_ahead_random) out.pa_arm = pass_ahead_for(cfg, block.header.number);
        if (cfg.walker_never_random) out.wn_arm = walker_never_for(cfg, block.header.number);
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
    if (wjm != nullptr) wjm->size(W);  // before any worker reads its slot
    if (shared_warm) {
        // --io-width-choices: the block's cap lowers each queue's own width (a width of 0 is no limit, so the cap
        // itself is the width then).
        const unsigned warm_w = io_width == 0 ? cfg.warm_width
                               : (cfg.warm_width == 0 ? io_width : std::min(cfg.warm_width, io_width));
        warm_width = warm_w;
        warm_queue.emplace(spawned, W, &spec_cancel, warm_w);  // the written keys' paths: before the reply
        // --warm-reads: the read-only keys' paths, on their own queue. A width at or above the drainers binds nothing,
        // so late mode is 32-wide when the pool is larger; now-mode keeps warm_queue's geometry.
        late_class = warm_reads_late_for(cfg, block.header.number);
        // --warm-stream, now mode only (late: read-only paths must not run before the reply). The ring's thread is one more
        // producer of the read-only queue.
        stream = !late_class && (cfg.warm_stream || (cfg.warm_stream_random && warm_stream_arm(block.header.number)));
        if (stream && reuse_table) stream_ring.emplace(&reuse_table->own_run);
        if (late_class) warm_late.emplace(spawned, pool_threads.size(), &spec_cancel,
                                          io_width == 0 ? kWarmLateWidth : std::min(kWarmLateWidth, io_width));
        else warm_late.emplace(spawned + (stream_ring ? 1u : 0u), W, &spec_cancel, warm_w);  // now-mode: the one queue's width
        // The arm is --warm-reads' own: armcheck pairs the flag's draws.
        if (cfg.warm_reads_late || cfg.warm_reads_random) out.warm_reads_arm = warm_reads_late_for(cfg, block.header.number);
    }
    // One launcher thread drives the pool, so the caller can go on to
    // the real execution while the workers are still warming paths.
    //
    // After each transaction a worker publishes the paths of what it first touched to the queue of their class, a path
    // two workers touched is queued once, and a thread that is done -- a worker that has run its transactions, or one
    // that was given none -- warms from the queues until they are empty and every worker has finished publishing, at
    // most Config::warm_width of them at a time (the others wait for a place). With --warm-reads late the read-only
    // queue is left for the after-reply drain.
    race_cover = race_cover_on() && cfg.log_detail;  // Z6M_RACE_COVER: once per block, not per run
    t_launch0 = clock::now();
    *prewarm_launcher = std::thread([this, W] {
        leave_engine_cpu(cfg.engine_cpu);  // not the engine's pin
        pool_threads.parallel_for(W, [this](unsigned t) { worker(t); });
        if (stream_ring) {
            start_stream();  // no worker got to its drain (a cancel): its producer place still goes
            if (streamer.joinable()) streamer.join();
        }
    });
    t_launch1 = clock::now();
    // Released when every worker has run (the old barrier), or at the cap: the
    // slowest worker's chain no longer sets the start of the serial
    // pass, which goes on behind the stragglers. With the race the
    // cap alone bounds the wait: past it the serial pass takes what has published as it
    // goes and executes what no worker has begun.
    // Cap in us from t_pre (the stage's start, setup included): --exec-start-cap random/adapt/adapt-ab, else choices, --exec-start-cap-us, else --exec-start-cap-ms, else the race's 4 ms; none: no cap.
    const auto cap_choice = exec_cap_choice(cfg.exec_start_cap, cap_adapt, block.header.number, block.header.gas_used);
    const auto asked_us = cap_choice.us ? cap_choice.us : exec_cap_us_for(cfg, block.header.number);
    out.exec_cap_us = asked_us;
    if (cap_choice.drew) {
        out.cap_arm = cap_choice.arm;
        out.cap_bucket = cap_choice.bucket;
        if (cap_choice.us) out.cap_level = cap_choice.level;
    }
    if (cfg.respec_late_sweep_random) out.late_sweep_arm = late_sweep_for(cfg, block.header.number);
    if (asked_us) release_cap_us = *asked_us;
    else if (cfg.exec_start_cap_ms != 0) release_cap_us = uint64_t{cfg.exec_start_cap_ms} * 1000;
    else if (spec_race) release_cap_us = 4000;
    t_stage0 = t_pre;
    spec_need = spec_total;
    // --respec-plan-begin-early: the re-speculation's set-up (the table's round-two slots,
    // the maps' room, the callbacks) runs where the barrier keeps the engine idle; the
    // sweep follows the barrier and sees what it saw without the flag, except on a block
    // the cap releases, whose sweep now starts up to the set-up's wall earlier -- more captures
    // still unpublished, left to the late sweep. A plan that then cannot run (a worker that
    // never stopped claiming) is undone before the serial pass starts.
    // --sweep-in-wait: the set-up and the published captures' preparing (RespecRun::sweep_wait)
    // run in the same wait; the sweep's steps at the release apply what was prepared, in the same
    // order and with the same predictions, so the plan is the flag-off one.
    const bool pbe = plan_begin_early_for(cfg, block.header.number);  // each arm its own draw (valid-line.md: own salt)
    const bool sw = sweep_in_wait_for(cfg, block.header.number);
    const bool early =
        respec_enabled(cfg) && spawned > 0 && reuse_table.has_value() && respec_pool != nullptr && (pbe || sw);
    const bool sw_wait = early && sw;
    if (cfg.respec_plan_begin_early || cfg.respec_plan_begin_early_random) out.plan_begin_early_arm = early && pbe;
    if (cfg.sweep_in_wait || cfg.sweep_in_wait_random) out.sweep_in_wait_arm = sw_wait;
    if (early) {
        const bool map3_async =
            cfg.respec_rounds >= 3 && respec_pool->size() > 0 && map3_async_for(cfg, block.header.number);
        const bool fed_defer =
            cfg.respec_rounds >= 3 && respec_pool->size() > 0 && fed_defer_for(cfg, block.header.number);
        respec.emplace(*reuse_table, block, cfg.respec_rounds >= 3,
                       late_sweep_for(cfg, block.header.number) && spec_race, map3_async, fed_defer);
        respec->set_job_gas_by_used(job_gas_used_for(cfg, block.header.number));
        respec->set_sweep_meter(cfg.sweep_meter);
        respec->set_sweep_in_wait(sw_wait);
        reuse_table->round_two_limit = cfg.respec_wait_limit_us;
        reuse_table->round_two_budget = cfg.respec_wait_budget_us;
        reuse_table->claim_grace_us = cfg.respec_claim_grace_us;
        respec->plan_begin();
    }
    while (barrier_holds()) {
        if (sw_wait && respec->sweep_wait()) continue;  // a capture prepared: look for the next at once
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
// the serial pass starts with
// the whole plan made: a prediction is never late, and round two never waits for one. With --respec-late-sweep
// (the race's case): the plan sweeps to the end, as it always did -- the
// captures that had not published yet are left aside -- and the sweep is completed beside the pass on a thread of
// the rounds' own pool (sweep_late, respec.hpp), which revisits them as they publish: the transactions whose first
// capture publishes late are still predicted and queued.
void SpecPass::arm_nocap() {
    if (nocap == nullptr || !reuse_table) return;
    const bool on = cfg.nocap_ahead || (cfg.nocap_ahead_random && nocap_ahead_arm(block.header.number));
    out.nocap_ahead_arm = on;
    if (!on) return;
    const bool learn = cfg.nocap_ahead_adapt || cfg.nocap_ahead_adapt_random;
    const bool adapt = cfg.nocap_ahead_adapt || (cfg.nocap_ahead_adapt_random && nocap_adapt_arm(block.header.number));
    if (learn) out.nocap_adapt_arm = adapt;
    nocap->arm({&db, &block, cfg.chain, flat_reader, read_memo, anc_set, overlay != nullptr, cfg.nocap_ahead_min_gas,
                &*reuse_table, cfg.nocap_ahead_wide_at, adapt, learn});
    const uint32_t hold_us = cfg.test_hooks != nullptr ? cfg.test_hooks->nocap_ahead_hold_us : 0;
    reuse_table->on_nocap = [n = nocap, hold_us](size_t i, bool begin) {
        if (!begin) return n->done(i);
        n->start(i);
        if (hold_us != 0) std::this_thread::sleep_for(std::chrono::microseconds{hold_us});
    };
    nocap_armed_ = true;
    nocap->start_pending();
}

silkworm::RespecRun* SpecPass::respec_plan() {
    if (reuse_table && respec_enabled(cfg)) {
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
            const bool map3_async =
                cfg.respec_rounds >= 3 && respec_pool->size() > 0 && map3_async_for(cfg, block.header.number);
            if (cfg.map3_async_random) out.map3_async_arm = map3_async;
            const bool fed_defer =
                cfg.respec_rounds >= 3 && respec_pool->size() > 0 && fed_defer_for(cfg, block.header.number);
            if (cfg.fed_defer_random) out.fed_defer_arm = fed_defer;
            if (cfg.respec_job_gas_random) out.job_gas_arm = job_gas_used_for(cfg, block.header.number);
            if (!respec) {  // not made in the barrier by --respec-plan-begin-early: the whole plan here, as always
                respec.emplace(*reuse_table, block, cfg.respec_rounds >= 3,
                              late_sweep_for(cfg, block.header.number) && spec_race, map3_async, fed_defer);
                respec->set_job_gas_by_used(job_gas_used_for(cfg, block.header.number));
                respec->set_sweep_meter(cfg.sweep_meter);
                reuse_table->round_two_limit = cfg.respec_wait_limit_us;
                reuse_table->round_two_budget = cfg.respec_wait_budget_us;
                reuse_table->claim_grace_us = cfg.respec_claim_grace_us;
                respec->plan();
            } else {
                respec->plan_sweep();
            }
            auto& run = *respec;
            out.us.respec.mode = 1;
            (void)launch_respec(run);
            const bool pa = reuse_table->serial_race && pass_ahead_for(cfg, block.header.number);
            const bool wn = walker_never_for(cfg, block.header.number);
            if (pa || wn) {
                reuse_table->enable_ahead();
                reuse_table->pa_armed = pa;
                reuse_table->wn_armed = wn;
            }
            if (wn) {
                launch_never(run);
                const uint32_t hold_us = cfg.test_hooks != nullptr ? cfg.test_hooks->walker_never_hold_us : 0;
                if (hold_us != 0) std::this_thread::sleep_for(std::chrono::microseconds{hold_us});
            }
            if (pa) {
                const uint32_t hold_us = cfg.test_hooks != nullptr ? cfg.test_hooks->pass_ahead_hold_us : 0;
                reuse_table->on_race = [this, &run, hold_us](size_t i) {
                    launch_ahead(run, i + 1);
                    if (hold_us != 0) std::this_thread::sleep_for(std::chrono::microseconds{hold_us});
                };
            }
            return &run;
        } else {
            if (respec) {  // --respec-plan-begin-early's set-up, for a plan that cannot run: taken back
                reuse_table->disable_rounds();
                respec.reset();
            }
            out.us.respec.mode = 2;
            return nullptr;
        }
    }
    return nullptr;
}

}  // namespace zilkworm::host