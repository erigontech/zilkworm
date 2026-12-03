// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "hot_contracts.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <sys/mman.h>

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

//! Calls f(first, count) for each run of consecutive pages of sorted `pages`.
template <class F>
void for_runs(const std::vector<uint32_t>& pages, F&& f) {
    for (size_t i = 0; i < pages.size();) {
        size_t j = i + 1;
        while (j < pages.size() && pages[j] == pages[j - 1] + 1) ++j;
        f(pages[i], j - i);
        i = j;
    }
}

//! madvise over runs of sorted `pages` in chunks of at most 4096 pages (16 MiB);
//! false: `stop` said so between chunks (a payload arrived).
template <class Stop>
bool advise_runs(const PageTrack& t, const std::vector<uint32_t>& pages, int advice, Stop&& stop) {
    bool ok = true;
    for_runs(pages, [&](uint32_t pg, size_t n) {
        for (size_t off = 0; ok && off < n; off += 4096) {
            if (stop()) { ok = false; return; }
            if (off != 0) std::this_thread::sleep_for(std::chrono::milliseconds(1));  // pace: 16 MiB per ms at most
            (void)::madvise(t.addr_of(pg + static_cast<uint32_t>(off)), std::min<size_t>(4096, n - off) * PageTrack::kPage, advice);
        }
    });
    return ok;
}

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
                 int engine_cpu, bool start_thread, PageTrack* track, PageOpts popts,
                 const std::atomic<bool>* yield)
    : db_(db), scorer_(std::move(scorer)), busy_(busy), engine_cpu_(engine_cpu), yield_(yield), track_(track),
      popts_(popts) {
    last_report_s_ = steady_now_s();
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
           ",\"gib\":" + gib +
           ",\"mib\":" + std::to_string(s.pages * PageTrack::kPage >> 20) +
           ",\"touched_mib\":" + std::to_string(s.touched * PageTrack::kPage >> 20) +
           ",\"resident_mib\":" + std::to_string(s.resident * PageTrack::kPage >> 20) +
           ",\"pruned_mib\":" + std::to_string(s.pruned * PageTrack::kPage >> 20) + "}";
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
            if (busy || !ran || this->busy()) {  // this->busy(): a pool round runs too
                wait_for(std::chrono::milliseconds(ran ? 50 : 10));
                continue;
            }
            if (warm_one() == 0) {
                const double now = steady_now_s();
                if (track_ != nullptr && now - last_report_s_ >= double(popts_.report_s) && report(now))
                    last_report_s_ = now;
                wait_for(std::chrono::milliseconds(200));
            }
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
    if (busy()) return 0;
    const std::vector<HotPick> picks = scorer_->pick(busy_);
    {
        std::lock_guard lk{mu_};
        stats_.picked = picks.size();
    }
    if (picks.empty()) return 0;
    const HotPick p = picks.front();
    Walked& w = walked_[p.addr];
    if (track_ != nullptr && w.done_s >= 0 && !w.pages.empty() && ++w.rewarms % 4 != 0) {
        // A re-warm of a walked contract: ask for its listed pages (only the used ones once
        // pruned); resident pages cost no I/O, so only what was evicted is read again.
        std::vector<uint32_t> sorted = w.pages;
        std::sort(sorted.begin(), sorted.end());
        if (!advise_runs(*track_, sorted, MADV_WILLNEED, [&] { return busy() || stop_.load(); })) {
            --w.rewarms;  // a payload cut it short: the same re-warm next time
            return 0;
        }
        w.done_s = steady_now_s();
        scorer_->mark_warmed(p.addr, w.rows);
        sys_println("{\"hotwarm\":\"rewarm_pages\",\"addr\":\"" + HotContracts::hex(p.addr) +
                    "\",\"pages\":" + std::to_string(w.pages.size()) + ",\"pruned\":" + (w.pruned ? "true" : "false") + "}");
        return std::max<uint64_t>(w.rows, 1);
    }
    set_warming(HotContracts::hex(p.addr));

    WarmOpts o;
    o.only_key.assign(p.addr.bytes, p.addr.bytes + 20);
    o.pace_ms = 1;  // one batch of 4096 rows, then a millisecond: this thread can wait
    WarmPos pos = scorer_->walk_of(p.addr);  // an unfinished walk continues where it stopped
    o.resume = &pos;
    if (!pos.have) w.pages.clear();  // a fresh walk lists its pages anew
    o.track = track_;
    o.pages = &w.pages;
    bool stopped = false;
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = warm_table(db_, "storage", o, [&](const char*, uint64_t rows, uint64_t, double) {
        if (on_progress_for_test) on_progress_for_test(rows);
        stopped = stopped || stop_.load(std::memory_order_relaxed) || busy();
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
    w.done_s = steady_now_s();
    if (w.first_s < 0) w.first_s = w.done_s;
    w.rows = pos.rows;
    {
        std::lock_guard lk{mu_};
        ++stats_.done;
    }
    sys_println("{\"hotwarm\":\"done\",\"addr\":\"" + HotContracts::hex(p.addr) +
                "\",\"rows\":" + std::to_string(pos.rows) + ",\"pages\":" + std::to_string(w.pages.size()) +
                ",\"ms\":" + std::to_string(ms) + "}");
    return pos.rows;
}

bool HotWarm::report(double now) {
    if (track_ == nullptr) return true;
    struct Row {
        evmc::address addr;
        uint64_t pages, touched, resident;
        double age_s;
    };
    std::vector<Row> rows;
    uint64_t pages = 0, touched = 0, resident = 0, pruned = 0;
    size_t polled = 0;
    for (auto& [addr, w] : walked_) {
        if (w.done_s < 0) continue;  // a walk in progress has no settled page list yet
        uint64_t t = 0, r = 0;
        std::vector<uint32_t> cold;  // never touched since the first warm
        for (size_t i = 0; i < w.pages.size(); ++i) {
            if ((++polled & 1023) == 0 && busy()) return false;  // a payload: report next time
            const uint32_t pg = w.pages[i];
            if (track_->was_touched(pg)) ++t;
            else cold.push_back(pg);
            if (i % 8 == 0) {  // residency sampled: one mincore call per 8th page
                unsigned char v = 0;
                if (::mincore(track_->addr_of(pg), PageTrack::kPage, &v) == 0 && (v & 1)) r += 8;
            }
        }
        r = std::min<uint64_t>(r, w.pages.size());
        if (popts_.prune_s > 0 && !w.pruned && w.first_s >= 0 && now - w.first_s >= double(popts_.prune_s)) {
            std::sort(cold.begin(), cold.end());
            if (!advise_runs(*track_, cold, MADV_PAGEOUT, [&] { return busy() || stop_.load(); })) return false;
            pruned += cold.size();
            std::erase_if(w.pages, [&](uint32_t pg) { return !track_->was_touched(pg); });
            w.pruned = true;
            sys_println("{\"hotwarm\":\"prune\",\"addr\":\"" + HotContracts::hex(addr) +
                        "\",\"dropped\":" + std::to_string(cold.size()) +
                        ",\"kept\":" + std::to_string(w.pages.size()) + "}");
        }
        rows.push_back({addr, w.pages.size(), t, r, now - w.first_s});
        pages += w.pages.size();
        touched += t;
        resident += std::min<uint64_t>(r, w.pages.size());
    }
    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) { return a.pages > b.pages; });
    const auto mib = [](uint64_t pg) { return std::to_string(pg * PageTrack::kPage >> 20); };
    for (size_t i = 0; i < rows.size() && i < 20; ++i) {  // the biggest contracts, one line each
        const Row& x = rows[i];
        sys_println("{\"hotwarm\":\"report\",\"addr\":\"" + HotContracts::hex(x.addr) +
                    "\",\"age_s\":" + std::to_string(static_cast<int64_t>(x.age_s)) +
                    ",\"mib\":" + mib(x.pages) + ",\"touched_mib\":" + mib(x.touched) +
                    ",\"resident_mib\":" + mib(x.resident) + "}");
    }
    sys_println("{\"hotwarm\":\"report_total\",\"contracts\":" + std::to_string(rows.size()) +
                ",\"mib\":" + mib(pages) + ",\"touched_mib\":" + mib(touched) +
                ",\"resident_mib\":" + mib(resident) + ",\"pruned_mib\":" + mib(pruned) + "}");
    std::lock_guard lk{mu_};
    stats_.pages = pages;
    stats_.touched = touched;
    stats_.resident = resident;
    stats_.pruned += pruned;
    return true;
}

}  // namespace zilkworm::host