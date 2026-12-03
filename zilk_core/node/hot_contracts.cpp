// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "hot_contracts.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>

#ifdef __linux__
#include <pthread.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include <zilk_core/print.hpp>

#include <zilk_core/node/cli/warm_walk.hpp>  // dup_count, warm_table (only_key)
#include <zilk_core/node/pipeline_util.hpp>  // leave_engine_cpu

namespace zilkworm::host {

namespace {

double steady_now_s() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

//! One storage row's key in the storage DUPSORT table.
std::vector<uint8_t> storage_key(const evmc::address& a) {
    return {a.bytes, a.bytes + 20};
}

}  // namespace

HotContracts::HotContracts(HostDb& db, Config cfg, Clock clock)
    : db_(db), cfg_(cfg), clock_(clock ? std::move(clock) : Clock{steady_now_s}) {}

void HotContracts::decay_(HotContract& c, double now) const noexcept {
    const double dt = now - c.last_s;
    if (dt > 0 && cfg_.halflife_s > 0) c.traffic *= std::exp2(-dt / cfg_.halflife_s);
}

void HotContracts::note_tx(const evmc::address& to) {
    std::lock_guard lk{mu_};
    const double now = clock_();
    HotContract& c = by_[to];
    decay_(c, now);
    c.last_s = now;
    c.traffic += 1.0;
}

uint64_t HotContracts::rows_of_(const evmc::address& addr, double now) {
    {
        std::lock_guard lk{mu_};
        const auto it = by_.find(addr);
        if (it != by_.end() && now - it->second.rows_s < kSizeTtlS) return it->second.rows;
    }
    // Outside the lock: dup_count opens a read txn and note_tx must not wait on it.
    uint64_t rows = 0;
    if (const auto n = dup_count(db_, "storage", storage_key(addr))) rows = *n;
    std::lock_guard lk{mu_};
    HotContract& c = by_[addr];  // pick() holds it; only pick() erases
    c.rows = rows;
    c.rows_s = now;
    return rows;
}

std::vector<HotPick> HotContracts::pick() {
    const double now = clock_();
    std::vector<std::pair<double, evmc::address>> by_traffic;  // (decayed traffic, addr)
    {
        std::lock_guard lk{mu_};
        for (auto it = by_.begin(); it != by_.end();) {
            decay_(it->second, now);
            it->second.last_s = now;
            if (it->second.traffic < kPruneTraffic) {  // cold long enough to forget
                it = by_.erase(it);
                continue;
            }
            by_traffic.emplace_back(it->second.traffic, it->first);
            ++it;
        }
        std::sort(by_traffic.begin(), by_traffic.end(),
                  [](const auto& a, const auto& b) { return a.first > b.first; });
        const size_t n = by_traffic.size();
        size_t k = static_cast<size_t>(std::ceil(cfg_.top_frac * static_cast<double>(n)));
        if (k == 0) k = 1;
        by_traffic.resize(std::min(k, n));
    }
    if (by_traffic.empty()) return {};

    std::vector<HotPick> ranked;
    ranked.reserve(by_traffic.size());
    for (const auto& [traffic, addr] : by_traffic) {
        const uint64_t rows = rows_of_(addr, now);  // cached; counted once per TTL
        if (rows != 0) ranked.push_back(HotPick{addr, rows, traffic});
    }
    std::sort(ranked.begin(), ranked.end(), [](const HotPick& a, const HotPick& b) {
        return a.rows * a.traffic > b.rows * b.traffic;
    });

    std::lock_guard lk{mu_};
    double left = static_cast<double>(cfg_.budget_bytes);
    for (const auto& [addr, c] : by_) {  // already resident: it spends the budget too
        if (now - c.warmed_s < static_cast<double>(cfg_.rewarm_s)) {
            left -= static_cast<double>(c.rows) * kRowBytes;
        }
    }
    std::vector<HotPick> out;
    for (const auto& p : ranked) {
        const auto it = by_.find(p.addr);
        if (it == by_.end()) continue;  // pruned while its size was read
        if (now - it->second.warmed_s < static_cast<double>(cfg_.rewarm_s)) continue;
        const double est = static_cast<double>(p.rows) * kRowBytes;
        if (est > left) continue;  // a smaller contract may still fit
        left -= est;
        out.push_back(p);
    }
    return out;
}

void HotContracts::mark_warmed(const evmc::address& addr, uint64_t rows) {
    std::lock_guard lk{mu_};
    const double now = clock_();
    HotContract& c = by_[addr];
    c.warmed_s = now;
    c.rows = rows;
    c.rows_s = now;
}

double HotContracts::traffic_of(const evmc::address& addr) {
    std::lock_guard lk{mu_};
    const auto it = by_.find(addr);
    if (it == by_.end()) return 0.0;
    HotContract c = it->second;
    decay_(c, clock_());
    return c.traffic;
}

std::string HotContracts::hex(const evmc::address& a) {
    static const char* const d = "0123456789abcdef";
    std::string s = "0x";
    s.reserve(42);
    for (const uint8_t x : a.bytes) {
        s += d[x >> 4];
        s += d[x & 15];
    }
    return s;
}

// ---------------------------------------------------------------- HotWarm ---

HotWarm::HotWarm(HostDb& db, std::shared_ptr<HotContracts> scorer, std::atomic<bool>* busy,
                 int engine_cpu, bool start_thread)
    : db_(db), scorer_(std::move(scorer)), busy_(busy), engine_cpu_(engine_cpu) {
    stats_.warming = "-";
    if (start_thread) {
        try {
            thread_ = std::thread([this] { run(); });
        } catch (...) {
            sys_println("{\"hotwarm\":\"thread_start_failed\"}");  // live() then says so
        }
    }
}

HotWarm::~HotWarm() {
    stop_.store(true, std::memory_order_relaxed);
    cv_.notify_all();
    if (thread_.joinable()) thread_.join();
}

void HotWarm::wait_for(std::chrono::milliseconds ms) {
    std::unique_lock lk{mu_};
    cv_.wait_for(lk, ms, [this] { return stop_.load(std::memory_order_relaxed); });
}

void HotWarm::set_warming(std::string s) {
    std::lock_guard lk{mu_};
    stats_.warming = std::move(s);
}

HotWarm::Stats HotWarm::stats() const {
    std::lock_guard lk{mu_};
    return stats_;
}

std::string HotWarm::json() const {
    const Stats s = stats();
    char gib[24];
    std::snprintf(gib, sizeof gib, "%.3f",
                  static_cast<double>(s.rows) * HotContracts::kRowBytes / 1073741824.0);
    return ",\"hotwarm\":{\"picked\":" + std::to_string(s.picked) +
           ",\"warming\":\"" + s.warming + "\"" +
           ",\"done\":" + std::to_string(s.done) +
           ",\"rows\":" + std::to_string(s.rows) +
           ",\"gib\":" + gib + "}";
}

void HotWarm::run() noexcept {
    leave_engine_cpu(engine_cpu_);
#ifdef __linux__
    (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), 19);
    lower_io_priority();  // as the commit and catch-up threads: this one only reads
    (void)pthread_setname_np(pthread_self(), "z6m-hotwarm");
#endif
    // Held off until a payload has run once: the busy flag going true is what
    // proves the engine is up, and no walk may begin before that.
    bool ran = false;
    uint64_t thrown = 0;  // run() is noexcept: every throw is caught here
    for (;;) {
        if (stop_.load(std::memory_order_relaxed)) break;
        try {
            const bool busy = busy_ != nullptr && busy_->load(std::memory_order_relaxed);
            if (busy) ran = true;
            if (busy || !ran) {
                wait_for(std::chrono::milliseconds(ran ? 50 : 10));
                continue;
            }
            if (warm_one() == 0) wait_for(std::chrono::milliseconds(200));
        } catch (...) {
            // First and then rarely: a loop that throws every round must not flood the log.
            ++thrown;
            if (thrown == 1 || thrown % 1000 == 0)
                sys_println("{\"hotwarm\":\"exception\",\"n\":" + std::to_string(thrown) + "}");
            wait_for(std::chrono::milliseconds(500));
        }
    }
}

uint64_t HotWarm::warm_one() {
    if (busy_ != nullptr && busy_->load(std::memory_order_relaxed)) return 0;
    const std::vector<HotPick> picks = scorer_->pick();
    {
        std::lock_guard lk{mu_};
        stats_.picked = picks.size();
    }
    if (picks.empty()) return 0;
    const HotPick p = picks.front();
    set_warming(HotContracts::hex(p.addr));

    WarmOpts o;
    o.only_key.assign(p.addr.bytes, p.addr.bytes + 20);
    o.pace_ms = 1;  // one batch of 4096 rows, then a millisecond: this thread can wait
    bool stopped = false;
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = warm_table(db_, "storage", o, [&](const char*, uint64_t rows, uint64_t, double) {
        if (on_progress_for_test) on_progress_for_test(rows);
        stopped = stopped || stop_.load(std::memory_order_relaxed) ||
                  (busy_ != nullptr && busy_->load(std::memory_order_relaxed));
        return !stopped;
    });
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
    const uint64_t walked = r ? r->rows : 0;
    {
        std::lock_guard lk{mu_};
        stats_.rows += walked;
        stats_.warming = "-";
    }
    if (!r || stopped) return 0;
    scorer_->mark_warmed(p.addr, walked);
    {
        std::lock_guard lk{mu_};
        ++stats_.done;
    }
    sys_println("{\"hotwarm\":\"done\",\"addr\":\"" + HotContracts::hex(p.addr) +
                "\",\"rows\":" + std::to_string(walked) +
                ",\"ms\":" + std::to_string(ms) + "}");
    return walked;
}

}  // namespace zilkworm::host