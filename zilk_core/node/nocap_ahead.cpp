// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <zilk_core/node/nocap_ahead.hpp>

#include <algorithm>
#include <chrono>
#include <ctime>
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

namespace {
    uint64_t thread_cpu_ns() noexcept {
#ifdef __linux__
        timespec ts{};
        if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &ts) == 0) {
            return static_cast<uint64_t>(ts.tv_sec) * 1'000'000'000ull + static_cast<uint64_t>(ts.tv_nsec);
        }
#endif
        return 0;
    }
}  // namespace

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

void NocapAhead::start_pending() noexcept {
    if (ctx_.block == nullptr || ctx_.table == nullptr) return;
    using State = silkworm::ReuseTable::CaptureState;
    std::array<size_t, kMaxEarly> top{};  // by gas limit, heaviest first
    unsigned n = 0;
    const auto& txs = ctx_.block->transactions;
    for (size_t i = 0; i < txs.size(); ++i) {
        if (txs[i].gas_limit < ctx_.min_gas || ctx_.table->capture_state(i) != State::kPending) continue;
        unsigned at = n;
        while (at > 0 && txs[top[at - 1]].gas_limit < txs[i].gas_limit) --at;
        if (at == kMaxEarly) continue;
        for (unsigned k = std::min(n, kMaxEarly - 1); k > at; --k) top[k] = top[k - 1];
        top[at] = i;
        n = std::min(n + 1, kMaxEarly);
    }
    for (unsigned k = 0; k < n; ++k) {
        const unsigned before = n_runs_;
        start(top[k]);
        if (n_runs_ != before) early_.fetch_add(1, std::memory_order_relaxed);
    }
}

void NocapAhead::start(size_t i) noexcept {
    if (ctx_.block == nullptr || i >= ctx_.block->transactions.size()) return;
    const auto& txn = ctx_.block->transactions[i];
    const auto sender = txn.sender();
    if (!txn.to || !sender || txn.gas_limit < ctx_.min_gas) return;
    for (unsigned r = 0; r < n_runs_; ++r) {
        if (runs_[r].tx == i) return;  // walked already (start_pending)
    }
    if (n_runs_ == kMaxRuns) {
        dropped_.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    Run& run = runs_[n_runs_];
    run.tx = i;
    run.stop.store(0, std::memory_order_relaxed);
    run.spawned.store(1, std::memory_order_relaxed);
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
        if (!armed_) return;
        q_.push_back(std::move(job));
        ++n_runs_;
    } catch (...) {
        dropped_.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    txs_.fetch_add(1, std::memory_order_relaxed);
    work_cv_.notify_one();
}

void NocapAhead::done(size_t i) noexcept {
    for (unsigned r = 0; r < n_runs_; ++r) {
        if (runs_[r].tx == i) runs_[r].stop.store(1, std::memory_order_relaxed);
    }
}

NocapAhead::Stats NocapAhead::disarm() noexcept {
    const auto t0 = std::chrono::steady_clock::now();
    {
        std::unique_lock lk{mu_};
        armed_ = false;
        for (auto& r : runs_) r.stop.store(1, std::memory_order_relaxed);
        q_.clear();
        q_bytes_ = 0;
        idle_cv_.wait(lk, [&] { return busy_ == 0; });
        ctx_ = {};
        n_runs_ = 0;
    }
    Stats s;
    s.txs = txs_.exchange(0, std::memory_order_relaxed);
    s.early = early_.exchange(0, std::memory_order_relaxed);
    s.jobs = jobs_.exchange(0, std::memory_order_relaxed);
    s.dropped = dropped_.exchange(0, std::memory_order_relaxed);
    s.reads = reads_.exchange(0, std::memory_order_relaxed);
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
        {
            const std::lock_guard lk{mu_};
            if (!armed_) return true;
            if (q_bytes_ + msg.input_size > kMaxQueued) {
                dropped_.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
            q_bytes_ += msg.input_size;
            q_.push_back(std::move(job));
        }
        run.spawned.fetch_add(1, std::memory_order_relaxed);
        work_cv_.notify_one();
    } catch (...) {
        dropped_.fetch_add(1, std::memory_order_relaxed);
    }
    return true;
}

void NocapAhead::loop() noexcept {
    cpus::restore_startup();
    leave_engine_cpu(engine_cpu_);
#ifdef __linux__
    (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), 19);  // behind the workers and the pass
#endif
    std::unique_lock lk{mu_};
    for (;;) {
        work_cv_.wait(lk, [&] { return quit_ || (armed_ && !q_.empty()); });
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
                    {
                        const std::lock_guard lk{mu_};
                        if (!armed_ || q_.empty()) break;
                        job = std::move(q_.front());
                        q_.pop_front();
                        if (job.input) q_bytes_ -= job.msg.input_size;
                    }
                    if (moot(*job.run)) continue;
                    hook.run = job.run;
                    const auto t0 = clock::now();
                    proc.run_message_ahead(c.block->transactions[job.run->tx], job.msg, hook, &job.run->stop);
                    ns_.fetch_add(static_cast<uint64_t>((clock::now() - t0).count()), std::memory_order_relaxed);
                    jobs_.fetch_add(1, std::memory_order_relaxed);
                    jobs_total_.fetch_add(1, std::memory_order_relaxed);
                }
                const auto& rd = be.read_stats();
                reads_.fetch_add(static_cast<uint32_t>(rd.accounts + rd.slots + rd.codes), std::memory_order_relaxed);
            }
        }
    } catch (...) {
    }
    cpu_ns_.fetch_add(thread_cpu_ns() - cpu0, std::memory_order_relaxed);
    if (!ready) {  // no set-up, no walk: an unserved queue would spin the workers
        const std::lock_guard lk{mu_};
        dropped_.fetch_add(static_cast<uint32_t>(q_.size()), std::memory_order_relaxed);
        q_.clear();
        q_bytes_ = 0;
    }
}

}  // namespace zilkworm::host
