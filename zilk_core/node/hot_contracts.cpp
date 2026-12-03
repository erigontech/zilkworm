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
    if (by_.size() >= kMaxEntries) drop_cold_(now);  // paid back over half the cap in feeds
}

void HotContracts::drop_cold_(double now) {
    std::vector<ByAddr::iterator> v;
    v.reserve(by_.size());
    for (auto it = by_.begin(); it != by_.end(); ++it) {
        decay_(it->second, now);
        it->second.last_s = now;
        if (!it->second.pos.have) v.push_back(it);  // an unfinished walk keeps its resume point
    }
    const size_t keep = kMaxEntries / 2;
    if (v.size() <= keep) return;
    // nth_element puts the v.size() - keep coldest before the iterator it is given.
    std::nth_element(v.begin(), v.begin() + static_cast<std::ptrdiff_t>(v.size() - keep), v.end(),
                     [](const ByAddr::iterator& a, const ByAddr::iterator& b) {
                         return a->second.traffic < b->second.traffic;
                     });
    for (size_t i = 0; i < v.size() - keep; ++i) by_.erase(v[i]);
}

uint64_t HotContracts::rows_of_(const evmc::address& addr, double now) {
    {
        std::lock_guard lk{mu_};
        const auto it = by_.find(addr);
        // Whatever the count was, 0 included: an EOA is not counted again within the TTL.
        if (it != by_.end() && now - it->second.rows_s < kSizeTtlS) return it->second.rows;
    }
    // Outside the lock: dup_count opens a read txn and note_tx must not wait on it.
    uint64_t rows = 0;
    if (const auto n = dup_count(db_, "storage", storage_key(addr))) rows = *n;
    std::lock_guard lk{mu_};
    HotContract& c = by_[addr];  // a prune may have dropped it: it returns with its count
    c.rows = rows;
    c.rows_s = now;
    return rows;
}

std::vector<HotPick> HotContracts::pick(const std::atomic<bool>* busy) {
    const double now = clock_();
    struct Cand {  // one entry, copied under mu_: everything below runs outside it
        evmc::address addr;
        double traffic;
        double warmed_s;
        uint64_t rows;
        bool have_pos;
    };
    std::vector<Cand> all;
    {
        std::lock_guard lk{mu_};
        all.reserve(by_.size());
        for (auto it = by_.begin(); it != by_.end();) {
            decay_(it->second, now);
            it->second.last_s = now;
            if (it->second.traffic < kPruneTraffic &&
                !it->second.pos.have) {  // cold long enough to forget
                it = by_.erase(it);
                continue;
            }
            all.push_back(Cand{it->first, it->second.traffic, it->second.warmed_s, it->second.rows,
                               it->second.pos.have});
            ++it;
        }
    }
    if (all.empty()) return {};
    const auto held = [busy] { return busy != nullptr && busy->load(std::memory_order_relaxed); };
    if (held()) return {};  // a payload arrived: nothing is picked or counted now

    std::sort(all.begin(), all.end(),
              [](const Cand& a, const Cand& b) { return a.traffic > b.traffic; });
    const size_t n = all.size();
    size_t k = static_cast<size_t>(std::ceil(cfg_.top_frac * static_cast<double>(n)));
    if (k == 0) k = 1;
    k = std::min(k, n);
    for (size_t i = 0; i < k; ++i) {
        if (held()) return {};  // one dup_count between polls: a payload stops the counting
        all[i].rows = rows_of_(all[i].addr, now);  // cached; counted once per TTL
    }
    std::sort(all.begin(), all.begin() + static_cast<std::ptrdiff_t>(k),
              [](const Cand& a, const Cand& b) { return a.rows * a.traffic > b.rows * b.traffic; });
    if (held()) return {};

    double left = static_cast<double>(cfg_.budget_bytes);
    for (const auto& c : all) {  // already resident: it spends the budget too
        if (now - c.warmed_s < static_cast<double>(cfg_.rewarm_s)) {
            left -= static_cast<double>(c.rows) * kRowBytes;
        }
    }
    std::vector<HotPick> out;
    for (size_t i = 0; i < k; ++i) {
        const Cand& c = all[i];
        if (c.rows == 0) continue;  // no storage: nothing to walk
        if (now - c.warmed_s < static_cast<double>(cfg_.rewarm_s)) continue;
        const double est = static_cast<double>(c.rows) * kRowBytes;
        if (est > left) continue;  // a smaller contract may still fit
        left -= est;
        out.push_back(HotPick{c.addr, c.rows, c.traffic});
    }
    // An unfinished walk goes first: it costs only the rest of it, and one walked
    // halfway must not be left behind for a contract that merely ranks higher.
    const auto unf = std::find_if(all.begin(), all.end(), [](const Cand& c) { return c.have_pos; });
    if (unf != all.end()) {
        const HotPick p{unf->addr, unf->rows, unf->traffic};
        const auto it =
            std::find_if(out.begin(), out.end(), [&](const HotPick& x) { return x.addr == p.addr; });
        if (it != out.end()) out.erase(it);
        out.insert(out.begin(), p);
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
    c.pos = WarmPos{};  // finished: no row of it is left to resume at
}

WarmPos HotContracts::walk_of(const evmc::address& addr) {
    std::lock_guard lk{mu_};
    const auto it = by_.find(addr);
    if (it == by_.end()) return WarmPos{};
    if (it->second.pos.have && clock_() - it->second.pos_s > static_cast<double>(cfg_.rewarm_s))
        it->second.pos = WarmPos{};  // its early rows may have left the cache: walk it again
    return it->second.pos;
}

void HotContracts::walk_stop(const evmc::address& addr, const WarmPos& pos) {
    std::lock_guard lk{mu_};
    auto& c = by_[addr];
    if (!c.pos.have) c.pos_s = clock_();  // the walk's first stop dates it
    c.pos = pos;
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
    const std::vector<HotPick> picks = scorer_->pick(busy_);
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
    WarmPos pos = scorer_->walk_of(p.addr);  // an unfinished walk continues where it stopped
    o.resume = &pos;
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
    const uint64_t segment = r ? r->rows : 0;
    {
        std::lock_guard lk{mu_};
        stats_.rows += segment;  // each row of a contract once, however many segments it took
        stats_.warming = "-";
    }
    if (!r) return 0;  // the count failed: the resume point of the last segment stands
    pos.rows += segment;
    if (stopped) {
        scorer_->walk_stop(p.addr, pos);  // a payload took it: it continues from here
        return 0;
    }
    scorer_->mark_warmed(p.addr, pos.rows);
    {
        std::lock_guard lk{mu_};
        ++stats_.done;
    }
    sys_println("{\"hotwarm\":\"done\",\"addr\":\"" + HotContracts::hex(p.addr) +
                "\",\"rows\":" + std::to_string(pos.rows) +
                ",\"ms\":" + std::to_string(ms) + "}");
    return pos.rows;
}

}  // namespace zilkworm::host