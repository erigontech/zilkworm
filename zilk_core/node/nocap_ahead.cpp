// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <zilk_core/node/nocap_ahead.hpp>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <span>
#include <utility>

#ifdef __linux__
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include <evmone/call_ahead.hpp>
#include <intx/intx.hpp>

#include <zilk_core/core/execution/processor.hpp>
#include <zilk_core/core/protocol/rule_set.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
#include <zilk_core/node/host_backend_db.hpp>
#include <zilk_core/node/pipeline_util.hpp>  // leave_engine_cpu
#include <zilk_core/node/thread_pool.hpp>  // cpus::restore_startup
#include <zilk_core/node/witness_recorder.hpp>

namespace zilkworm::host {

struct NocapAhead::Hook final : evmone::CallAhead {
    explicit Hook(NocapAhead& a) noexcept : ahead{a} {}
    bool skip(const evmc_message& msg) noexcept override { return ahead.spawn(*run, msg); }
    NocapAhead& ahead;
    Run* run{nullptr};
};

NocapAhead::NocapAhead(unsigned threads, int engine_cpu) : engine_cpu_{engine_cpu} {
    threads_.reserve(threads);
    try {
        for (unsigned t = 0; t < threads; ++t) threads_.emplace_back([this] { loop(); });
    } catch (...) {  // fewer threads: a narrower walk
    }
}

NocapAhead::~NocapAhead() {
    (void)disarm();
    {
        const std::lock_guard lk{mu_};
        quit_ = true;
    }
    work_cv_.notify_all();
    for (auto& t : threads_) t.join();
}

void NocapAhead::arm(Ctx ctx) noexcept {
    const std::lock_guard lk{mu_};
    if (armed_ || busy_ != 0 || threads_.empty()) return;
    ctx_ = std::move(ctx);
    n_runs_ = 0;
    armed_ = ctx_.db != nullptr && ctx_.block != nullptr && ctx_.chain != nullptr;
}

void NocapAhead::wait_jobs(uint64_t jobs, std::chrono::steady_clock::time_point deadline) noexcept {
    const uint64_t target = jobs_total_.load(std::memory_order_relaxed) + jobs;
    jobs_waiting_.store(true, std::memory_order_relaxed);
    std::unique_lock lk{mu_};
    jobs_cv_.wait_until(lk, deadline, [&] { return jobs_total_.load(std::memory_order_relaxed) >= target; });
    jobs_waiting_.store(false, std::memory_order_relaxed);
}

void NocapAhead::start_pending() noexcept {
    if (ctx_.block == nullptr || ctx_.table == nullptr) return;
    using State = silkworm::ReuseTable::CaptureState;
    std::array<size_t, kMaxEarly> top{};  // by weight, heaviest first
    std::array<uint64_t, kMaxEarly> wt{};
    unsigned n = 0;
    const auto& txs = ctx_.block->transactions;
    for (size_t i = 0; i < txs.size(); ++i) {
        if (ctx_.table->capture_state(i) != State::kPending || !txs[i].to) continue;
        const uint64_t w = txs[i].gas_limit;
        if (w < ctx_.min_gas) continue;
        unsigned at = n;
        while (at > 0 && wt[at - 1] < w) --at;
        if (at == kMaxEarly) continue;
        for (unsigned k = std::min(n, kMaxEarly - 1); k > at; --k) {
            top[k] = top[k - 1];
            wt[k] = wt[k - 1];
        }
        top[at] = i;
        wt[at] = w;
        n = std::min(n + 1, kMaxEarly);
    }
    for (unsigned k = 0; k < n; ++k) {
        if (launch(top[k], false)) early_.fetch_add(1, std::memory_order_relaxed);
    }
}

void NocapAhead::start(size_t i) noexcept {
    if (ctx_.block == nullptr || i >= ctx_.block->transactions.size()) return;
    const auto& txn = ctx_.block->transactions[i];
    for (unsigned r = 0; r < n_runs_; ++r) {
        if (runs_[r].tx != i) continue;  // walked already (start_pending): its frames go first from here
        runs_[r].arrived.store(true, std::memory_order_relaxed);
        return;
    }
    if (txn.gas_limit < ctx_.min_gas) return;
    (void)launch(i, true);
}

bool NocapAhead::launch(size_t i, bool arrived) noexcept {
    const auto& txn = ctx_.block->transactions[i];
    const auto sender = txn.sender();
    if (!txn.to || !sender) return false;
    if (n_runs_ == kMaxRuns) {
        dropped_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    Run& run = runs_[n_runs_];
    run.tx = i;
    run.stop.store(0, std::memory_order_relaxed);
    run.spawned.store(1, std::memory_order_relaxed);
    run.arrived.store(arrived, std::memory_order_relaxed);
    Job job;
    job.run = &run;
    job.msg.kind = EVMC_CALL;
    job.msg.gas = static_cast<int64_t>(txn.gas_limit);
    job.msg.recipient = *txn.to;
    job.msg.code_address = *txn.to;
    job.msg.sender = *sender;
    job.msg.input_data = txn.data.data();  // the block's: outlives the walk
    job.msg.input_size = txn.data.size();
    job.msg.value = intx::be::store<evmc::uint256be>(txn.value);
    try {
        const std::lock_guard lk{mu_};
        if (!armed_) return false;
        run.ran = 0;
        run.wide = ctx_.wide_at == 0;
        run.q.push_back(std::move(job));
        ++n_runs_;
    } catch (...) {
        dropped_.fetch_add(1, std::memory_order_relaxed);
        return false;
    }
    txs_.fetch_add(1, std::memory_order_relaxed);
    work_cv_.notify_one();
    return true;
}

void NocapAhead::done(size_t i) noexcept {
    for (unsigned r = 0; r < n_runs_; ++r) {
        if (runs_[r].tx != i) continue;
        runs_[r].stop.store(1, std::memory_order_relaxed);
    }
}

NocapAhead::Stats NocapAhead::disarm() noexcept {
    const auto t0 = std::chrono::steady_clock::now();
    {
        std::unique_lock lk{mu_};
        armed_ = false;
        for (auto& r : runs_) {
            r.stop.store(1, std::memory_order_relaxed);
            r.q.clear();
        }
        q_bytes_ = 0;
        idle_cv_.wait(lk, [&] { return busy_ == 0; });
        narrow_busy_ = false;
    }
    Stats s;
    s.reads = reads_.exchange(0, std::memory_order_relaxed);
    {
        const std::lock_guard lk{mu_};
        ctx_ = {};
        n_runs_ = 0;
    }
    s.txs = txs_.exchange(0, std::memory_order_relaxed);
    s.early = early_.exchange(0, std::memory_order_relaxed);
    s.wide = wide_.exchange(0, std::memory_order_relaxed);
    s.cut = cut_.exchange(0, std::memory_order_relaxed);
    s.jobs = jobs_.exchange(0, std::memory_order_relaxed);
    s.dropped = dropped_.exchange(0, std::memory_order_relaxed);
    s.ns = ns_.exchange(0, std::memory_order_relaxed);
    s.cpu_ns = cpu_ns_.exchange(0, std::memory_order_relaxed);
    s.stop_ns = static_cast<uint64_t>((std::chrono::steady_clock::now() - t0).count());
    return s;
}

bool NocapAhead::moot(Run& run) noexcept {
    if (run.stop.load(std::memory_order_relaxed) != 0) return true;
    const silkworm::ReuseTable* const t = ctx_.table;
    if (t == nullptr || (t->pass_cursor() <= run.tx &&
                         t->capture_state(run.tx) != silkworm::ReuseTable::CaptureState::kPublished)) {
        return false;
    }
    run.stop.store(1, std::memory_order_relaxed);
    return true;
}

bool NocapAhead::spawn(Run& run, const evmc_message& msg) noexcept {
    if (moot(run)) return true;
    if (msg.input_size > kMaxInput || run.spawned.load(std::memory_order_relaxed) >= kMaxJobs) {
        dropped_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }
    try {
        Job job;
        job.run = &run;
        job.msg = msg;
        job.msg.code = nullptr;
        job.msg.code_size = 0;
        if (msg.input_size != 0) {
            job.input.reset(new uint8_t[msg.input_size]);
            std::memcpy(job.input.get(), msg.input_data, msg.input_size);
        }
        job.msg.input_data = job.input.get();
        bool wide = false, widened = false;
        {
            const std::lock_guard lk{mu_};
            if (!armed_) return true;
            if (q_bytes_ + msg.input_size > kMaxQueued) {
                dropped_.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
            q_bytes_ += msg.input_size;
            run.q.push_back(std::move(job));
            const uint32_t n = run.spawned.fetch_add(1, std::memory_order_relaxed) + 1;
            if (!run.wide && n > ctx_.wide_at) {  // n counts the root
                run.wide = true;
                widened = true;
                wide_.fetch_add(1, std::memory_order_relaxed);
            }
            wide = run.wide;
        }
        // A narrow walk's frame is taken by the worker that is on the narrow lane now (this one), when it is done.
        if (widened) {
            work_cv_.notify_all();
        } else if (wide) {
            work_cv_.notify_one();
        }
    } catch (...) {
        dropped_.fetch_add(1, std::memory_order_relaxed);
    }
    return true;
}

void NocapAhead::release_(Run& run) noexcept {
    for (const Job& j : run.q) {
        if (j.input) q_bytes_ -= j.msg.input_size;
    }
    run.q.clear();
}

bool NocapAhead::eligible_() const noexcept {
    for (unsigned r = 0; r < n_runs_; ++r) {
        const Run& run = runs_[r];
        if (!run.q.empty() && run.stop.load(std::memory_order_relaxed) == 0 && (run.wide || !narrow_busy_)) return true;
    }
    return false;
}

bool NocapAhead::take_(Job& job, bool& narrow) noexcept {
    // The walk of the transaction the pass is at first, then the rest in start order (the heaviest first).
    for (const bool arrived : {true, false}) {
        for (unsigned r = 0; r < n_runs_; ++r) {
            Run& run = runs_[r];
            if (run.q.empty() || run.arrived.load(std::memory_order_relaxed) != arrived) continue;
            if (run.stop.load(std::memory_order_relaxed) != 0) {
                release_(run);
                continue;
            }
            if (!run.wide) {
                if (narrow_busy_) continue;
                if (run.ran >= kNarrowJobs) {  // no loop of calls in sight: not worth a reader
                    run.stop.store(1, std::memory_order_relaxed);
                    release_(run);
                    cut_.fetch_add(1, std::memory_order_relaxed);
                    continue;
                }
                narrow_busy_ = true;
                narrow = true;
            }
            job = std::move(run.q.front());
            run.q.pop_front();
            if (job.input) q_bytes_ -= job.msg.input_size;
            ++run.ran;
            return true;
        }
    }
    return false;
}

void NocapAhead::loop() noexcept {
    cpus::restore_startup();
    leave_engine_cpu(engine_cpu_);
#ifdef __linux__
    (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), 19);  // behind the workers and the pass
#endif
    std::unique_lock lk{mu_};
    for (;;) {
        work_cv_.wait(lk, [&] { return quit_ || (armed_ && eligible_()); });
        if (quit_) return;
        ++busy_;
        lk.unlock();
        serve();
        lk.lock();
        if (--busy_ == 0) idle_cv_.notify_all();
    }
}

void NocapAhead::serve() noexcept {
    using clock = std::chrono::steady_clock;
    bool ready = false;
    const uint64_t cpu0 = thread_cpu_ns();
    struct Lane {  // the narrow lane, given back on every way out
        NocapAhead& a;
        bool held{false};
        void give_back() noexcept {
            if (!held) return;
            const std::lock_guard lk{a.mu_};
            a.narrow_busy_ = false;
            held = false;
        }
        ~Lane() { give_back(); }
    } lane{*this};
    try {
        const Ctx& c = ctx_;
        auto rt = c.overlay ? c.db->begin_read_overlay() : c.db->begin_read();
        auto rs = silkworm::protocol::rule_set_factory(*c.chain);
        if (rt && rs) {
            DbHostBackend be{*c.db, *rt};
            be.set_flat_cache(c.flat);
            be.set_memo_putter(c.memo);
            std::vector<uint8_t> blob = ::zilkworm::DirectState::build_blob_from_accounts({}, {}, {});
            ::zilkworm::DirectState st{std::span<uint8_t>{blob.data(), blob.size()}};
            if (st.sanitize()) {
                WitnessRecorder rec;
                st.attach_host(be, rec);
                if (c.anc) st.insert_block_hashes(c.anc->hashes);
                silkworm::ExecutionProcessor proc{*c.block, *rs, st, *c.chain};
                Hook hook{*this};
                ready = true;
                for (;;) {
                    Job job;
                    lane.give_back();
                    {
                        const std::lock_guard lk{mu_};
                        if (!armed_ || !take_(job, lane.held)) break;
                    }
                    if (moot(*job.run)) continue;
                    hook.run = job.run;
                    const auto& rd = be.read_stats();  // the reads that reached the database, and the time in them
                    const size_t reads0 = rd.accounts + rd.slots + rd.codes;
                    const auto t0 = clock::now();
                    proc.run_message_ahead(c.block->transactions[job.run->tx], job.msg, hook, &job.run->stop);
                    const auto wall = static_cast<uint64_t>((clock::now() - t0).count());
                    const auto reads = static_cast<uint32_t>(rd.accounts + rd.slots + rd.codes - reads0);
                    ns_.fetch_add(wall, std::memory_order_relaxed);
                    reads_.fetch_add(reads, std::memory_order_relaxed);
                    jobs_.fetch_add(1, std::memory_order_relaxed);
                    jobs_total_.fetch_add(1, std::memory_order_relaxed);
                    if (jobs_waiting_.load(std::memory_order_relaxed)) jobs_cv_.notify_all();
                }
            }
        }
    } catch (...) {
    }
    cpu_ns_.fetch_add(thread_cpu_ns() - cpu0, std::memory_order_relaxed);
    lane.give_back();
    if (!ready) {  // no set-up, no walk: an unserved queue would spin the workers
        const std::lock_guard lk{mu_};
        for (unsigned r = 0; r < n_runs_; ++r) {
            dropped_.fetch_add(static_cast<uint32_t>(runs_[r].q.size()), std::memory_order_relaxed);
            release_(runs_[r]);
        }
    }
}

}  // namespace zilkworm::host
