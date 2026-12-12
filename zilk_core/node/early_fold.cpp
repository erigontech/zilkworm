// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// See early_fold.hpp.

#include "early_fold.hpp"

#ifdef HOST_EXEC

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <thread>

#include <zilk_core/node/pipeline_util.hpp>
#include <zilk_core/node/pool_fold.hpp>
#include <zilk_core/print.hpp>

namespace zilkworm::host {

using ::silkworm::cmd::state_transition::EarlyFoldWorker;
using ::silkworm::cmd::state_transition::EarlyResult;
using ::silkworm::cmd::state_transition::FoldSlots;
using ::silkworm::cmd::state_transition::PartResult;

namespace {

using clock = std::chrono::steady_clock;

uint64_t ns_since(clock::time_point t) {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(clock::now() - t).count());
}

uint32_t us32(uint64_t ns) { return static_cast<uint32_t>(std::min<uint64_t>(ns / 1000, UINT32_MAX)); }

#ifdef __linux__
//! The CPUs of the thread's startup mask less the engine's core: its CPU and the siblings that share it (SMT).
void leave_engine_core(int engine_cpu) noexcept {
    if (engine_cpu < 0) return;
    try {
        cpu_set_t set = cpus::startup();
        if (CPU_COUNT(&set) == 0) return leave_engine_cpu(engine_cpu);
        cpu_set_t drop;
        CPU_ZERO(&drop);
        CPU_SET(static_cast<size_t>(engine_cpu), &drop);
        std::string path = "/sys/devices/system/cpu/cpu" + std::to_string(engine_cpu) + "/topology/thread_siblings_list";
        if (std::FILE* f = std::fopen(path.c_str(), "r")) {
            char buf[256]{};
            if (std::fgets(buf, sizeof buf, f) != nullptr) {
                for (const char* p = buf; *p != '\0';) {  // "4,68" or "4-5"
                    char* end = nullptr;
                    const long a = std::strtol(p, &end, 10);
                    if (end == p) break;
                    long b = a;
                    if (*end == '-') b = std::strtol(end + 1, &end, 10);
                    for (long c = a; c <= b && c < CPU_SETSIZE; ++c) CPU_SET(static_cast<size_t>(c), &drop);
                    p = *end == ',' ? end + 1 : end;
                    if (*end != ',') break;
                }
            }
            std::fclose(f);
        }
        cpu_set_t keep;
        CPU_ZERO(&keep);
        for (size_t c = 0; c < CPU_SETSIZE; ++c) {
            if (CPU_ISSET(c, &set) && !CPU_ISSET(c, &drop)) CPU_SET(c, &keep);
        }
        if (CPU_COUNT(&keep) > 0) (void)sched_setaffinity(0, sizeof(keep), &keep);
        else leave_engine_cpu(engine_cpu);
    } catch (...) {
    }
}
#else
void leave_engine_core(int) noexcept {}
#endif

//! An idle fold thread looks for a fold this often: a submit then costs the engine thread no wake-up.
constexpr auto kPoll = std::chrono::microseconds{100};

void leave_engine_core_once(int engine_cpu) noexcept {
    thread_local int done_for = -2;
    if (done_for == engine_cpu) return;
    done_for = engine_cpu;
    leave_engine_core(engine_cpu);
}

}  // namespace

std::unique_ptr<::zilkworm::HostBackend> open_early_backend(const HostDb& db, bool on_overlay,
                                                            const prefetch::NodeCache& cache) {
    static std::atomic<size_t> hits{0}, misses{0};
    return PoolFoldBackend::open(db, cache, hits, misses, on_overlay, nullptr, /*locked_cache=*/true);
}

// ---- EarlyFoldSet ----------------------------------------------------------------------------------------------------

EarlyFoldSet::Task* EarlyFoldSet::submit(FoldSlots&& slots, bool split) {
    auto t = std::make_unique<Task>();
    t->slots = std::move(slots);
    t->split = split;
    Task* p = t.get();
    {
        std::lock_guard lk{mu_};
        tasks_.push_back(std::move(t));
        queue_.push_back(p);
    }
    return p;
}

bool EarlyFoldSet::steal(Task& t) noexcept {
    if (hold_for_test_) return false;  // tests: the check waits for the fold instead of taking it back
    uint8_t q = kQueued;
    return t.state.compare_exchange_strong(q, kStolen, std::memory_order_acq_rel);
}

void EarlyFoldSet::steal_parts(Task& t) noexcept {
    if (t.state.load(std::memory_order_acquire) != kDone) return;
    for (Task* p : t.parts) (void)steal(*p);
}

//! A fold thread: the parts go to the queue's front, largest first. False: fewer than two, fold it whole.
bool EarlyFoldSet::split(Task& t) {
    std::vector<FoldSlots> rows;
    std::vector<uint8_t> nibs;
    if (!FoldSlots::split(t.slots, rows, nibs)) return false;
    std::vector<std::unique_ptr<Task>> made;
    made.reserve(rows.size());
    for (size_t i = 0; i < rows.size(); ++i) {
        auto p = std::make_unique<Task>();
        p->slots = std::move(rows[i]);
        p->nib = static_cast<int8_t>(nibs[i]);
        p->last = i + 1 == rows.size();
        made.push_back(std::move(p));
    }
    std::vector<Task*> order;
    order.reserve(made.size());
    for (const auto& p : made) order.push_back(p.get());
    std::stable_sort(order.begin(), order.end(), [](const Task* a, const Task* b) { return a->slots.rows.size() > b->slots.rows.size(); });
    std::vector<Task*> parts;
    parts.reserve(made.size());
    for (const auto& p : made) parts.push_back(p.get());  // nibble order, as combine_parts takes them
    {
        std::lock_guard lk{mu_};
        tasks_.reserve(tasks_.size() + made.size());  // may throw: nothing owned or named yet
        for (auto& p : made) tasks_.push_back(std::move(p));
        t.parts = std::move(parts);  // named only once tasks_ owns them
        for (auto it = order.rbegin(); it != order.rend(); ++it) queue_.push_front(*it);
    }
    cv_.notify_all();
    return true;
}

void EarlyFoldSet::wait_done(Task& t) noexcept {
    if (t.state.load(std::memory_order_acquire) == kDone) return;
    std::unique_lock lk{mu_};
    done_cv_.wait(lk, [&] { return t.state.load(std::memory_order_acquire) == kDone; });
}

unsigned EarlyFoldSet::busy() noexcept {
    std::lock_guard lk{mu_};
    // Tests: a queued task no one can take back is as good as running at the wait that follows.
    return running_ + (hold_for_test_ ? static_cast<unsigned>(queue_.size()) : 0u);
}

void EarlyFoldSet::close(bool abandon) noexcept {
    {
        std::lock_guard lk{mu_};
        closed_ = true;
        abandoned_ = abandoned_ || abandon;
    }
    cv_.notify_all();
    if (abandon) hold_cv_.notify_all();  // a held fold goes on only when the set is abandoned (end() drains it)
}

//! Tests: the hold ends; every begun fold runs on (one call covers the block's folds).
void EarlyFoldSet::release_hold() noexcept {
    if (!hold_for_test_) return;  // the production path takes no lock
    {
        std::lock_guard lk{mu_};
        released_ = true;
    }
    hold_cv_.notify_all();
}

void EarlyFoldSet::drain() noexcept {
    release_hold();  // a held fold runs on: the block is over
    std::unique_lock lk{mu_};
    done_cv_.wait(lk, [&] { return running_ == 0 && sessions_ == 0; });
}

void EarlyFoldSet::work() noexcept {
    leave_engine_core_once(engine_cpu_);  // a pool thread has its creator's CPUs, whose pin is the engine's
    std::unique_ptr<EarlyFoldWorker> wk;  // this thread's read snapshot and state, made at its first fold
    bool no_backend = false;
    for (;;) {
        Task* t = nullptr;
        {
            std::unique_lock lk{mu_};
            cv_.wait_for(lk, kPoll, [&] { return closed_ || !queue_.empty(); });
            if (abandoned_ || queue_.empty()) {
                if (closed_) break;
                continue;
            }
            t = queue_.front();
            queue_.pop_front();
            ++running_;
        }
        uint8_t q = kQueued;
        if (!t->state.compare_exchange_strong(q, kRunning, std::memory_order_acq_rel)) {  // taken back
            { std::lock_guard lk{mu_}; --running_; }
            done_cv_.notify_all();
            continue;
        }
        bool ok = false;
        if (hold_for_test_) {
            std::unique_lock lk{mu_};
            hold_cv_.wait(lk, [&] { return released_ || abandoned_; });  // the check takes it first
        }
        try {
            if (t->split && split(*t)) {
                ok = true;
            } else {
                if (delay_us_ != 0) std::this_thread::sleep_for(std::chrono::microseconds{delay_us_});
                if (!wk && !no_backend) {
                    if (auto be = open_()) {
                        wk = std::make_unique<EarlyFoldWorker>(std::move(be));
                        std::lock_guard lk{mu_};
                        ++sessions_;
                    } else {
                        no_backend = true;
                    }
                }
                if (wk) {
                    ok = t->nib >= 0 ? wk->run_part(t->slots, static_cast<uint8_t>(t->nib), t->last, sink_, t->part)
                                     : wk->run(t->slots, sink_, t->result);
                }
            }
        } catch (...) {
            ok = false;
        }
        // Tests: the first fold actually run (a part of a split one, or a whole one) comes back unclean, once.
        const bool ran_fold = t->nib >= 0 || !t->split;
        t->clean = ok && !(unclean_for_test_ && ran_fold && !unclean_used_.exchange(true));
        t->state.store(kDone, std::memory_order_release);
        { std::lock_guard lk{mu_}; --running_; }  // a waiter that has checked the state is on done_cv_ before this notify
        done_cv_.notify_all();
    }
    if (wk) {
        wk.reset();  // the snapshot is closed on this thread, before the block's end() returns
        { std::lock_guard lk{mu_}; --sessions_; }
        done_cv_.notify_all();
    }
}

// ---- EarlyFoldPool ---------------------------------------------------------------------------------------------------

void EarlyFoldPool::launch(std::shared_ptr<EarlyFoldSet> set) {
    // A returned launcher is dropped; one still running is waited for only if several are behind.
    while (!launchers_.empty() && (launchers_.front()->done.load(std::memory_order_acquire) || launchers_.size() > 3)) {
        launchers_.pop_front();
    }
    launchers_.push_back(pool_.submit([this, set = std::move(set)] {
        pool_.parallel_for(pool_.size(), [&set](unsigned) { set->work(); });
    }));
}

// ---- EarlyFolds ------------------------------------------------------------------------------------------------------

EarlyFolds::EarlyFolds(Env env) : env_{std::move(env)} {}

void EarlyFolds::begin() {
    const auto t0 = clock::now();
    set_ = std::make_shared<EarlyFoldSet>(env_.open_backend, env_.sink, env_.delay_us, env_.engine_cpu,
                                          env_.unclean_for_test, env_.hold_for_test);
    accts_.reserve(1024);
    unscanned_.reserve(env_.txs);
    for (uint32_t i = 0; i < env_.txs; ++i) unscanned_.push_back(i);
    unknown_ = env_.txs == 0 ? -1 : static_cast<int32_t>(env_.txs) - 1;
    rescan(-1);
    meters_.unknown_begin = static_cast<uint32_t>(unscanned_.size());
    env_.pool.launch(set_);
    began_ = true;
    hook_ns_ += ns_since(t0);
}

void EarlyFolds::finish_loop() noexcept {
    if (!began_ || ended_) return;
    loop_done_ = true;
    set_->close(/*abandon=*/false);
}

bool EarlyFolds::covers(const evmc::address& addr) const noexcept {
    const auto it = accts_.find(addr);
    return it != accts_.end() && it->second.task != nullptr && !it->second.dirty;
}

bool EarlyFolds::fold_done(const evmc::address& addr) const noexcept {
    const auto it = accts_.find(addr);
    if (it == accts_.end() || !covers(addr)) return false;
    const EarlyFoldSet::Task& task = *it->second.task;
    // parts and clean are written before the kDone (release): visible here once done. Unclean: the check refolds.
    if (task.state.load(std::memory_order_acquire) != EarlyFoldSet::kDone || !task.clean) return false;
    for (const auto* p : task.parts) {
        if (p->state.load(std::memory_order_acquire) != EarlyFoldSet::kDone || !p->clean) return false;
    }
    return true;
}

void EarlyFolds::end() noexcept {
    if (ended_) return;
    ended_ = true;
    if (set_) {
        set_->close(/*abandon=*/true);
        set_->drain();  // the block's node cache is read by the folds: none may outlive the block
    }
    engine_wk_.reset();
    meters_.redone = meters_.started - std::min(meters_.started, meters_.used);
    meters_.unknown = static_cast<uint32_t>(unscanned_.size());
    for (const auto& [addr, a] : accts_) meters_.writers += a.wlast != kUnset ? 1u : 0u;
    meters_.hook_us = us32(hook_ns_);
    meters_.snap_us = us32(snap_ns_);
}

void EarlyFolds::settle() noexcept {
    set_->release_hold();  // tests: a held fold runs now, so the wait below ends
    for (auto& [addr, a] : accts_) {
        if (a.task == nullptr || a.task->state.load(std::memory_order_acquire) == EarlyFoldSet::kStolen) continue;
        set_->wait_done(*a.task);
        for (auto* p : a.task->parts) {
            if (p->state.load(std::memory_order_acquire) != EarlyFoldSet::kStolen) set_->wait_done(*p);
        }
    }
}

EarlyFolds::Acct& EarlyFolds::acct(const evmc::address& a) {
    auto [it, fresh] = accts_.try_emplace(a);
    if (fresh) it->second.addr = a;
    return it->second;
}

void EarlyFolds::scan_capture(uint32_t i, const ::silkworm::TxCapture& c) {
    for (const auto& m : c.diff.modified_accounts) {
        if (m.modified_storage.empty() && !m.code) continue;
        Acct& a = acct(m.addr);
        const int32_t before = a.pred_last;
        if (m.code) a.pred_last = kNever;  // created: no early fold
        else if (a.pred_last != kNever) a.pred_last = std::max(a.pred_last, static_cast<int32_t>(i));
        if (a.pred_last != before && a.queued) moved_.push_back(&a);
    }
    for (const auto& d : c.diff.deleted_accounts) {
        Acct& a = acct(d);
        if (a.pred_last != kNever && a.queued) moved_.push_back(&a);
        a.pred_last = kNever;
    }
}

void EarlyFolds::rescan(int32_t t) {
    last_rescan_ = t;
    moved_.clear();
    size_t keep = 0;
    for (const uint32_t i : unscanned_) {
        if (env_.table.capture_state(i) == ::silkworm::ReuseTable::CaptureState::kPublished) {
            if (const auto* c = env_.table.ready(i)) {
                scan_capture(i, *c);
                continue;
            }
        }
        unscanned_[keep++] = i;
    }
    unscanned_.resize(keep);
    const int32_t u = unscanned_.empty() ? -1 : static_cast<int32_t>(unscanned_.back());
    if (u < unknown_) {
        unknown_ = u;
        requeue_waiting(t);  // the plan moved earlier for every account waiting
    } else {
        for (Acct* a : moved_) queue_due(*a, t);
    }
}

void EarlyFolds::requeue_waiting(int32_t t) {
    size_t keep = 0;
    for (Acct* a : waiting_) {
        if (!a->queued) continue;
        waiting_[keep++] = a;
        queue_due(*a, t);
    }
    waiting_.resize(keep);
}

void EarlyFolds::queue_due(Acct& a, int32_t t) {
    if (a.task != nullptr || a.tainted) return;
    const int32_t at = env_.first_write ? t : std::max({a.pred_last, unknown_, t});
    if (a.heap_at == at) return;  // queued for it already
    a.heap_at = at;
    ++a.gen;
    due_.push(Due{at, a.gen, &a});
}

//! A started fold's copy is no longer the account's final slots: take the task back and count the fold late.
void EarlyFolds::void_fold(Acct& a) {
    if (a.task == nullptr || a.dirty) return;
    a.dirty = true;
    ++meters_.late;
    (void)set_->steal(*a.task);  // not begun: no thread spends the time
    set_->steal_parts(*a.task);
}

void EarlyFolds::taint(Acct& a) {
    a.tainted = true;
    void_fold(a);
}

void EarlyFolds::note_write(Acct& a, int32_t t) {
    a.wlast = std::max(a.wlast, t);
    if (a.task != nullptr) {
        void_fold(a);
        return;
    }
    if (!a.queued) {
        a.queued = true;
        waiting_.push_back(&a);
    }
}

void EarlyFolds::start(Acct& a) {
    const auto t0 = clock::now();
    a.queued = false;
    FoldSlots slots;
    if (!FoldSlots::capture(env_.state, a.addr, slots)) {
        a.tainted = true;  // not foldable from a copy: the check does it
        return;
    }
    const bool split = env_.parts && slots.rows.size() >= ::silkworm::cmd::state_transition::kFoldPartsMinSlots &&
                       slots.storage_root != evmc::bytes32{} && slots.storage_root != ::silkworm::kEmptyRoot;
    a.task = set_->submit(std::move(slots), split);
    ++meters_.started;
    snap_ns_ += ns_since(t0);
}

void EarlyFolds::on_applied(uint32_t idx, const evmone::state::StateDiff& diff, bool captured) noexcept {
    if (!began_ || ended_) return;
    const auto t0 = clock::now();
    try {
        const int32_t t = static_cast<int32_t>(idx) - 1;  // the transaction; -1 the block-start calls, txs the block-end ones
        const bool in_loop = idx >= 1 && idx <= env_.txs && !loop_done_;
        wrote_now_.clear();
        for (const auto& m : diff.modified_accounts) {
            const bool wrote = !m.modified_storage.empty();
            if (!wrote && !m.code) continue;
            Acct& a = acct(m.addr);
            if (m.code) taint(a);
            if (wrote) {
                note_write(a, t);
                // Plan 6 idea 0: the fold's slots by their writer's kind (writes, not distinct keys).
                const auto n = static_cast<uint32_t>(std::min<size_t>(m.modified_storage.size(), UINT32_MAX));
                if (captured) a.slots_cap += n;
                else a.slots_nocap += n;
                if (a.task == nullptr) wrote_now_.push_back(&a);
            }
        }
        for (const auto& d : diff.deleted_accounts) taint(acct(d));
        if (in_loop) {
            if (unknown_ >= 0 && t - last_rescan_ >= 4) rescan(t);
            if (!seeded_) {
                seeded_ = true;  // what the block-start calls wrote
                requeue_waiting(t);
            }
            // The accounts this diff wrote are placed (again) at the first transaction no later capture can touch them in.
            for (Acct* a : wrote_now_) {
                if (a->queued) queue_due(*a, t);
            }
            while (!due_.empty() && due_.top().at <= t) {
                const Due d = due_.top();
                due_.pop();
                if (d.gen != d.a->gen || d.a->task != nullptr || d.a->tainted || !d.a->queued) continue;
                start(*d.a);
            }
        }
        if (idx > env_.txs) loop_done_ = true;
    } catch (...) {
        // Out of memory: the check folds what was not started.
    }
    hook_ns_ += ns_since(t0);
}

//! The await of `a`'s fold, `slots` of them: awaited grows; the largest awaited fold's slots (ties: the last,
//! so await_work_us is always the largest fold's), and the kinds of its writers (plan 6 idea 0), replace the
//! figures. await_busy is the fold threads busy at the first wait.
void EarlyFolds::note_await(Acct& a, uint32_t slots) noexcept {
    ++meters_.awaited;
    if (slots >= meters_.await_slots) {
        meters_.await_slots = slots;
        meters_.await_work_us = 0;
        meters_.await_slots_cap = a.slots_cap;
        meters_.await_slots_nocap = a.slots_nocap;
    }
    if (meters_.await_busy == 0) meters_.await_busy = set_->busy();
}

EarlyFolds::Claim EarlyFolds::claim(const evmc::address& addr) noexcept {
    const auto it = accts_.find(addr);
    if (it == accts_.end() || it->second.task == nullptr || it->second.dirty) return kNone;
    Acct& a = it->second;
    auto& task = *a.task;
    const uint8_t s = task.state.load(std::memory_order_acquire);
    if (s == EarlyFoldSet::kDone) {
        if (!task.parts.empty()) return kRunning;
        if (task.clean) return kReady;
        if (env_.parts) ++meters_.parts_unclean;  // run whole and unclean in a parts block: the check folds it again
        return kNone;
    }
    if (s == EarlyFoldSet::kQueued && set_->steal(task)) {
        if (env_.parts) ++meters_.parts_unclean;  // still queued behind the parts: the check folds it itself
        return kNone;
    }
    return s == EarlyFoldSet::kStolen ? kNone : kRunning;
}

std::unique_ptr<EarlyResult> EarlyFolds::take(const evmc::address& addr) noexcept {
    const auto it = accts_.find(addr);
    if (it == accts_.end() || it->second.task == nullptr) return nullptr;
    Acct& a = it->second;
    auto& task = *a.task;
    if (task.split) {
        set_->release_hold();  // no-op unless the set is held for a test
        set_->wait_done(task);  // the split: one keccak a slot
        if (!task.parts.empty()) return take_parts(task, a);
    }
    const bool waited = task.state.load(std::memory_order_acquire) != EarlyFoldSet::kDone;
    if (waited) note_await(a, static_cast<uint32_t>(task.slots.rows.size()));
    set_->release_hold();  // after note_await: a held fold runs only once the wait has been counted
    set_->wait_done(task);
    if (!task.clean) {
        if (env_.parts) ++meters_.parts_unclean;  // unclean in a parts block: the check folds it again
        return nullptr;
    }
    try {
        auto r = std::make_unique<EarlyResult>(std::move(task.result));
        if (env_.wrong_root) r->root.bytes[0] ^= 1;
        ++meters_.used;
        meters_.work_us += r->run_us;
        if (waited) {
            const auto slots = static_cast<uint32_t>(task.slots.rows.size());
            if (slots == meters_.await_slots) meters_.await_work_us = r->run_us;
        }
        return r;
    } catch (...) {
        return nullptr;
    }
}

//! Runs here the parts no thread has begun, then waits for the rest, then combines them.
std::unique_ptr<EarlyResult> EarlyFolds::take_parts(EarlyFoldSet::Task& whole, Acct& a) noexcept {
    const auto& parts = whole.parts;
    meters_.parts_n += static_cast<uint32_t>(parts.size());
    uint32_t pool_us = 0;
    bool waited = false, ok = true;
    std::vector<uint8_t> here(parts.size(), 0);
    for (size_t i = 0; i < parts.size(); ++i) {
        EarlyFoldSet::Task& p = *parts[i];
        if (!set_->steal(p)) continue;
        here[i] = 1;
        ++meters_.parts_engine;
        try {
            if (!engine_wk_ && env_.engine_backend != nullptr) {
                engine_wk_ = std::make_unique<::silkworm::cmd::state_transition::EarlyFoldWorker>(*env_.engine_backend);
            }
        } catch (...) {
        }
        p.clean = engine_wk_ && engine_wk_->run_part(p.slots, static_cast<uint8_t>(p.nib), p.last, env_.sink, p.part);
    }
    for (size_t i = 0; i < parts.size(); ++i) {
        if (here[i] != 0) continue;
        EarlyFoldSet::Task& p = *parts[i];
        if (p.state.load(std::memory_order_acquire) == EarlyFoldSet::kStolen) {
            ok = false;  // taken back earlier: nobody ran it
            continue;
        }
        if (p.state.load(std::memory_order_acquire) != EarlyFoldSet::kDone) waited = true;
        set_->wait_done(p);
        pool_us += p.part.run_us;
    }
    if (waited) note_await(a, static_cast<uint32_t>(whole.slots.rows.size()));
    try {
        std::vector<PartResult> rs;
        rs.reserve(parts.size());
        for (auto* p : parts) {
            ok = ok && p->clean;
            if (!ok) break;
            rs.push_back(std::move(p->part));
        }
        if (!ok) {
            ++meters_.parts_unclean;  // a part taken back or unclean: the check folds the account again
            return nullptr;
        }
        auto r = std::make_unique<EarlyResult>();
        if (!::silkworm::cmd::state_transition::combine_parts(whole.slots.addr, rs, env_.sink, *r)) return nullptr;
        r->run_us = pool_us;
        if (env_.wrong_root) r->root.bytes[0] ^= 1;
        ++meters_.used;
        meters_.work_us += r->run_us;
        if (waited && static_cast<uint32_t>(whole.slots.rows.size()) == meters_.await_slots) meters_.await_work_us = pool_us;
        return r;
    } catch (...) {
        return nullptr;
    }
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
