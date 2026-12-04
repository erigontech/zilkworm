// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "hot_contracts.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#ifdef __linux__
#include <pthread.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#endif

#include <zilk_core/print.hpp>

#include <zilk_core/node/cache_persist.hpp>  // crc32, le put/get, Fd (the dump's file plumbing)
#include <zilk_core/node/cli/warm_walk.hpp>  // dup_count, warm_table (only_key)
#include <zilk_core/node/pipeline_util.hpp>  // leave_engine_cpu

#include <cstring>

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

#ifndef MADV_COLD
#define MADV_COLD 20
#endif
#ifndef MADV_PAGEOUT
#define MADV_PAGEOUT 21
#endif

//! madvise over the page-start addresses `pages` (sorted and made unique here) as runs of at most
//! 4096 pages; returns the pages advised: fewer than pages.size() when `stop` said so between chunks.
template <class Stop>
size_t advise_addrs(std::vector<uintptr_t>& pages, int advice, Stop&& stop) {
    constexpr size_t kPg = PageTrack::kPage;
    std::sort(pages.begin(), pages.end());
    pages.erase(std::unique(pages.begin(), pages.end()), pages.end());
    size_t done = 0;
    for (size_t i = 0; i < pages.size();) {
        size_t j = i + 1;
        while (j < pages.size() && j - i < 4096 && pages[j] == pages[j - 1] + kPg) ++j;
        if (stop()) break;
        (void)::madvise(reinterpret_cast<void*>(pages[i]), (j - i) * kPg, advice);
        done += j - i;
        i = j;
    }
    return done;
}

double steady_now_s() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

//! One storage row's key in the storage DUPSORT table.
std::vector<uint8_t> storage_key(const evmc::address& a) {
    return {a.bytes, a.bytes + 20};
}

// --hot-warm-persist: walked_ at a clean stop (and every report_s when idle), so
// the first pass after a restart re-advises the page lists instead of re-reading
// every row. One file, magic + version + whole-payload crc, tmp + rename.

constexpr char kHwMagic[8] = {'Z', '6', 'M', 'H', 'W', 'S', '1', 0};
constexpr uint32_t kHwVersion = 1;
// the header: magic 0, version 8, count 12, pages 16, payload_bytes 24, payload_crc 32,
// header_crc 36 (bytes 0..35), dump_s 40 (the warmer's steady clock), scorer_s 48 (the
// scorer's clock, which a test injects), head 56 (the store's head block at the dump),
// wall_s 64 (system clock, the age check)
constexpr size_t kHwDumpSAt = 40;
constexpr size_t kHwScorerSAt = 48;
constexpr size_t kHwHeadAt = 56;
constexpr size_t kHwWallSAt = 64;
constexpr size_t kHwHeaderSize = 96;
// addr, rows, frac, warmed_s, first_s, done_s, pruned, npages
constexpr size_t kHwFixed = 20 + 8 + 8 + 8 + 8 + 8 + 1 + 4;
constexpr size_t kHwIoBuffer = 1u << 20;
constexpr double kHwMaxAgeS = 3600.0;  // older: seed the scorer, drop the page lists
constexpr size_t kHwMaxFile = 256ull << 20;  // a bigger file is not ours: cold, and no unbounded alloc

double wall_now_s() {
    return std::chrono::duration<double>(std::chrono::system_clock::now().time_since_epoch()).count();
}

struct HwWriter {
    int fd;
    std::vector<uint8_t> buf;
    uint32_t crc{0xFFFFFFFFu};
    uint64_t bytes{0};
    int err{0};
    explicit HwWriter(int f) : fd{f} { buf.reserve(kHwIoBuffer); }
    void put(const uint8_t* p, size_t n) {
        if (err != 0) return;
        if (buf.size() + n > kHwIoBuffer) flush();
        if (err == 0) buf.insert(buf.end(), p, p + n);
    }
    void flush() {
        if (buf.empty() || err != 0) return;
        err = cache_persist::detail::write_exact(fd, buf.data(), buf.size());
        if (err != 0) return;
        crc = cache_persist::detail::crc32_update(crc, buf.data(), buf.size());
        bytes += buf.size();
        buf.clear();
    }
};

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

void HotContracts::release(const evmc::address& addr) {
    std::lock_guard lk{mu_};
    const auto it = by_.find(addr);
    if (it != by_.end()) it->second.hold_s = -1e18;
}

void HotContracts::hold(const evmc::address& addr) {
    std::lock_guard lk{mu_};
    const double now = clock_();
    by_[addr].hold_s = now + 4.0 * static_cast<double>(cfg_.rewarm_s);
}

std::vector<HotPick> HotContracts::pick(const std::atomic<bool>* busy, double budget_scale) {
    const double now = clock_();
    struct Cand {  // one entry, copied under mu_: everything below runs outside it
        evmc::address addr;
        double traffic;
        double warmed_s;
        uint64_t rows;
        double frac;
        bool have_pos;
        double hold_s;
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
                               it->second.frac, it->second.pos.have, it->second.hold_s});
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

    double left = static_cast<double>(cfg_.budget_bytes) * std::clamp(budget_scale, 0.0, 1.0);
    for (const auto& c : all) {  // already resident: it spends the budget too
        if (now - c.warmed_s < static_cast<double>(cfg_.rewarm_s)) {
            left -= static_cast<double>(c.rows) * kRowBytes * c.frac;
        }
    }
    std::vector<HotPick> out;
    for (size_t i = 0; i < k; ++i) {
        const Cand& c = all[i];
        if (c.rows == 0) continue;  // no storage: nothing to walk
        if (now < c.hold_s) continue;
        if (now - c.warmed_s < static_cast<double>(cfg_.rewarm_s)) continue;
        const double est = static_cast<double>(c.rows) * kRowBytes * c.frac;
        if (est > left) continue;  // a smaller contract may still fit
        left -= est;
        out.push_back(HotPick{c.addr, c.rows, c.traffic});
    }
    // An unfinished walk goes first: it costs only the rest of it, and one walked
    // halfway must not be left behind for a contract that merely ranks higher.
    const auto unf = std::find_if(all.begin(), all.end(), [now](const Cand& c) { return c.have_pos && now >= c.hold_s; });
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

void HotContracts::set_resident_frac(const evmc::address& addr, double frac) {
    std::lock_guard lk{mu_};
    by_[addr].frac = std::clamp(frac, 0.0, 1.0);
}

double HotContracts::frac_of(const evmc::address& addr) {
    std::lock_guard lk{mu_};
    const auto it = by_.find(addr);
    return it == by_.end() ? 1.0 : it->second.frac;
}

double HotContracts::warmed_of(const evmc::address& addr) {
    std::lock_guard lk{mu_};
    const auto it = by_.find(addr);
    return it == by_.end() ? -1e18 : it->second.warmed_s;
}

double HotContracts::now_s() const {
    std::lock_guard lk{mu_};
    return clock_();
}

void HotContracts::seed(const evmc::address& addr, uint64_t rows, double frac, double warmed_s) {
    std::lock_guard lk{mu_};
    HotContract& c = by_[addr];
    c.rows = rows;
    c.rows_s = clock_();
    c.frac = std::clamp(frac, 0.0, 1.0);
    c.warmed_s = warmed_s;  // shifted to this boot at load; a pre-reboot dump never gets here
    c.pos = WarmPos{};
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
                 const std::atomic<bool>* yield, SlotTrack* slots, const std::atomic<bool>* pressure)
    : db_(db), scorer_(std::move(scorer)), busy_(busy), engine_cpu_(engine_cpu), yield_(yield), pressure_(pressure),
      track_(track),
      slots_(slots), popts_(popts) {
    last_report_s_ = steady_now_s();
    stats_.warming = "-";
    if (!popts_.persist.empty()) persist_load();  // before the thread starts: walked_ is its own after that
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
    if (!popts_.persist.empty()) persist_dump();  // the clean stop's dump: after the join, walked_ is ours
}

// walked_ is the warmer thread's; the dump runs on it, in the destructor after
// its join, or on a test's thread. Never throws: a failed dump keeps the old file.
void HotWarm::persist_dump() noexcept {
    const auto t0 = std::chrono::steady_clock::now();
    const std::string tmp = popts_.persist + "." + std::to_string(::getpid()) + ".tmp";
    uint32_t count = 0;
    uint64_t pages_total = 0;
    bool ok = false;
    {
        cache_persist::detail::Fd fd{::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644)};
        if (fd.fd >= 0) {
            uint8_t zero[kHwHeaderSize] = {};  // the header's place, written once the counts are known
            ok = cache_persist::detail::write_exact(fd.fd, zero, kHwHeaderSize) == 0;
            HwWriter w{fd.fd};
            std::vector<uint8_t> e;
            for (const auto& [addr, wlk] : walked_) {
                if (!ok) break;
                if (wlk.done_s < 0 || wlk.pages.empty()) continue;  // a walk in progress has no settled list
                e.clear();
                e.insert(e.end(), addr.bytes, addr.bytes + 20);
                const auto u64 = [&e](uint64_t v) {
                    uint8_t b[8];
                    cache_persist::detail::put_le64(b, v);
                    e.insert(e.end(), b, b + 8);
                };
                const auto f64 = [&e](double v) {
                    uint8_t b[8];
                    std::memcpy(b, &v, 8);
                    e.insert(e.end(), b, b + 8);
                };
                u64(wlk.rows);
                f64(scorer_->frac_of(addr));
                f64(scorer_->warmed_of(addr));
                f64(wlk.pruned ? -1.0 : wlk.first_s);  // first_s < 0 on load means "unset": a pruned contract re-prunes from its next live finish
                f64(wlk.done_s);
                e.push_back(wlk.pruned ? 1 : 0);
                e.insert(e.end(), 4, 0);
                cache_persist::detail::put_le32(e.data() + e.size() - 4,
                                                static_cast<uint32_t>(wlk.pages.size()));
                for (const uint32_t pg : wlk.pages) {
                    uint8_t b[4];
                    cache_persist::detail::put_le32(b, pg);
                    e.insert(e.end(), b, b + 4);
                }
                w.put(e.data(), e.size());
                ++count;
                pages_total += wlk.pages.size();
            }
            w.flush();
            if (w.err == 0 && ::fsync(fd.fd) != 0) w.err = errno;
            if (w.err == 0) {
                uint8_t h[kHwHeaderSize] = {};
                std::memcpy(h, kHwMagic, 8);
                cache_persist::detail::put_le32(h + 8, kHwVersion);
                cache_persist::detail::put_le32(h + 12, count);
                cache_persist::detail::put_le64(h + 16, pages_total);
                cache_persist::detail::put_le64(h + 24, w.bytes);
                cache_persist::detail::put_le32(h + 32, w.crc ^ 0xFFFFFFFFu);
                cache_persist::detail::put_le32(h + 36, cache_persist::detail::crc32(h, 36));
                const double dump_s = steady_now_s();  // the load shifts done_s/first_s by now - dump_s
                const double scorer_s = scorer_->now_s();  // warmed_s shifts by the scorer's own clock
                std::memcpy(h + kHwDumpSAt, &dump_s, 8);
                std::memcpy(h + kHwScorerSAt, &scorer_s, 8);
                cache_persist::detail::put_le64(h + kHwHeadAt, popts_.head ? popts_.head() : 0);
                const double wall_s = wall_now_s();
                std::memcpy(h + kHwWallSAt, &wall_s, 8);
                ok = ::lseek(fd.fd, 0, SEEK_SET) == 0 &&
                     cache_persist::detail::write_exact(fd.fd, h, kHwHeaderSize) == 0;
            }
        }
    }
    std::error_code ec;
    if (ok) {
        std::filesystem::rename(tmp, popts_.persist, ec);
        ok = !ec;
    }
    if (!ok) (void)!::unlink(tmp.c_str());
    const uint32_t ms = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    sys_println(std::string{"{\"hotwarm\":\"persist_dump\",\"contracts\":"} + std::to_string(ok ? count : 0) +
                ",\"pages\":" + std::to_string(ok ? pages_total : 0) + ",\"ms\":" + std::to_string(ms) +
                (ok ? "" : ",\"why\":\"dump failed, the previous file stands\"") + "}");
}

// The constructor, before the thread starts. A missing, truncated or corrupt
// file seeds nothing: the first pass walks from scratch, as with no path.
void HotWarm::persist_load() noexcept {
    const auto t0 = std::chrono::steady_clock::now();
    cache_persist::detail::Fd fd{::open(popts_.persist.c_str(), O_RDONLY | O_CLOEXEC)};
    std::vector<uint8_t> all;
    const char* why = "no file";
    if (fd.fd >= 0) {
        struct stat st{};
        if (::fstat(fd.fd, &st) != 0 || st.st_size < static_cast<off_t>(kHwHeaderSize)) {
            why = "too small";
        } else if (st.st_size > static_cast<off_t>(kHwMaxFile)) {
            why = "too big";
        } else {
            all.resize(static_cast<size_t>(st.st_size));
            if (cache_persist::detail::read_exact(fd.fd, all.data(), all.size()) != 0) {
                why = "read failed";
                all.clear();
            }
        }
    }
    uint32_t count = 0, seeded = 0;
    uint64_t pages = 0;
    if (!all.empty()) {
        const uint8_t* h = all.data();
        do {
            if (std::memcmp(h, kHwMagic, 8) != 0 || cache_persist::detail::get_le32(h + 8) != kHwVersion) {
                why = "not a hotwarm dump";
                break;
            }
            if (cache_persist::detail::get_le32(h + 36) != cache_persist::detail::crc32(h, 36)) {
                why = "header crc";
                break;
            }
            const uint64_t payload_bytes = cache_persist::detail::get_le64(h + 24);
            if (payload_bytes != all.size() - kHwHeaderSize ||
                cache_persist::detail::crc32(h + kHwHeaderSize, all.size() - kHwHeaderSize) !=
                    cache_persist::detail::get_le32(h + 32)) {
                why = "payload crc";
                break;
            }
            double dump_s, scorer_s;
            std::memcpy(&dump_s, h + kHwDumpSAt, 8);
            std::memcpy(&scorer_s, h + kHwScorerSAt, 8);
            const double shift = steady_now_s() - dump_s;  // < 0: the dump predates this boot
            const double sshift = scorer_->now_s() - scorer_s;  // the scorer's clock moves on its own
            if (!std::isfinite(dump_s) || !std::isfinite(scorer_s) || !(shift >= 0) || !(sshift >= 0)) {
                why = "pre-reboot dump";
                break;
            }
            if (popts_.head) {
                const uint64_t cur = popts_.head();
                if (cache_persist::detail::get_le64(h + kHwHeadAt) > cur) {  // a dump from a store ahead of this one
                    why = "head ahead";
                    break;
                }
            }
            double wall_s;
            std::memcpy(&wall_s, h + kHwWallSAt, 8);
            const double age = std::isfinite(wall_s) ? std::max(0.0, wall_now_s() - wall_s) : kHwMaxAgeS + 1;
            const bool stale_pages = age > kHwMaxAgeS;  // the page numbers moved too much to advise
            count = cache_persist::detail::get_le32(h + 12);
            size_t off = kHwHeaderSize;
            while (seeded < count) {
                if (off + kHwFixed > all.size()) {
                    why = "truncated";
                    break;
                }
                const uint8_t* e = all.data() + off;
                const uint32_t npages = cache_persist::detail::get_le32(e + kHwFixed - 4);
                if (off + kHwFixed + static_cast<size_t>(npages) * 4 > all.size()) {
                    why = "truncated";
                    break;
                }
                evmc::address a{};
                std::memcpy(a.bytes, e, 20);
                double frac, warmed_s, first_s, done_s;
                std::memcpy(&frac, e + 28, 8);
                std::memcpy(&warmed_s, e + 36, 8);
                std::memcpy(&first_s, e + 44, 8);
                std::memcpy(&done_s, e + 52, 8);
                off += kHwFixed;
                if (!std::isfinite(frac) || !std::isfinite(warmed_s) || !std::isfinite(done_s) ||
                    !std::isfinite(first_s)) {
                    why = "bad double";
                    break;
                }
                warmed_s += sshift;
                done_s += shift;
                if (first_s >= 0) first_s += shift;  // -1 (pruned, unset) stays
                if (warmed_s < 0 || done_s < 0 || first_s < -1.0) {
                    why = "pre-reboot dump";
                    break;
                }
                Walked w;
                if (!stale_pages) {
                    w.pages.resize(npages);
                    for (uint32_t p = 0; p < npages; ++p)
                        w.pages[p] = cache_persist::detail::get_le32(all.data() + off + static_cast<size_t>(p) * 4);
                    pages += npages;
                }  // stale: no page list, the first pass walks the contract and lists its pages anew
                off += static_cast<size_t>(npages) * 4;
                w.rows = cache_persist::detail::get_le64(e + 20);
                if (stale_pages) {
                    w.done_s = -1;
                    w.first_s = -1;
                } else {
                    w.done_s = done_s;
                    w.first_s = first_s;
                    w.pruned = e[60] != 0;
                }
                walked_.emplace(a, std::move(w));
                scorer_->seed(a, w.rows, frac, warmed_s);
                ++seeded;
            }
            if (seeded == count) why = nullptr;  // the whole payload parsed
        } while (false);
    }
    const uint32_t ms = static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
    sys_println(std::string{"{\"hotwarm\":\"persist_load\",\"contracts\":"} + std::to_string(seeded) +
                ",\"pages\":" + std::to_string(pages) + ",\"ms\":" + std::to_string(ms) +
                (why ? std::string{",\"why\":\""} + why + "\"" : "") + "}");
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
           ",\"buckets\":" + std::to_string(s.buckets) +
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
                if ((track_ != nullptr || slots_ != nullptr) && now - last_report_s_ >= double(popts_.report_s) &&
                    report(now)) {
                    last_report_s_ = now;
                    if (!popts_.persist.empty()) persist_dump();  // idle: the report's cadence carries the dump
                }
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

double HotWarm::steady_s_() { return steady_now_s(); }

uint64_t HotWarm::warm_one() {
    if (busy()) return 0;
    const bool under = pressured_();
    {  // a prune that has come due does not wait for a churn hold
        const double now = now_();
        for (auto& [addr, w] : walked_) {
            if (w.held && prune_wanted_(w, now)) {
                scorer_->release(addr);
                w.held = false;
            }
        }
    }
    const std::vector<HotPick> picks = scorer_->pick(busy_, under ? kPressureScale : 1.0);
    {
        std::lock_guard lk{mu_};
        stats_.picked = picks.size();
        if (under && !picks.empty()) ++stats_.scaled;
    }
    if (picks.empty()) return 0;
    const HotPick p = picks.front();
    Walked& w = walked_[p.addr];
    if (slots_ != nullptr) (void)slots_->add(p.addr);  // execution's reads count from the first warm
    if (w.pruned && slots_ != nullptr) return rewarm_ranges(p, w);  // page numbers moved; the touched buckets did not (a loaded pruned entry with the prune off re-advises its page list below)
    const bool prune_now = prune_wanted_(w, now_());
    const bool listed = track_ != nullptr && w.done_s >= 0 && !w.pages.empty() && !prune_now;
    const bool page_rewarm = listed && ++w.rewarms % 4 != 0;
    if (page_rewarm) {
        // A re-warm of a walked contract: ask for its listed pages (only the used ones once
        // pruned); resident pages cost no I/O, so only what was evicted is read again.
        std::vector<uint32_t> sorted = w.pages;
        std::sort(sorted.begin(), sorted.end());
        if (!advise_runs(*track_, sorted, MADV_WILLNEED, [&] { return busy() || stop_.load(); })) {
            --w.rewarms;  // a payload cut it short: the same re-warm next time
            return 0;
        }
        w.done_s = now_();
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
    if (!pos.have) {  // a fresh walk lists its pages anew, and begins a prune when one is due
        w.pages.clear();
        w.pruning = prune_now;
        w.lost = false;
        w.kept = w.dropped = 0;
        w.cur = w.pend = 0;
        w.drop.clear();
        w.kept_pg.clear();
        w.walk_faults = 0;
    }
    o.track = track_;
    o.pages = &w.pages;
    const SlotTrack::Entry* const judged = w.pruning && slots_ != nullptr ? slots_->find(p.addr) : nullptr;
    if (w.pruning && judged == nullptr) w.pruning = false;
    if (w.pruning) {
        o.on_row = [&](const MDBX_val&, const MDBX_val& v) { prune_judge_(w, *judged, v); };
        o.on_edge = [&](bool at_end) { prune_edge_(w, at_end); };
    }
    bool stopped = false;
    const bool rewalk = w.done_s >= 0;  // a first walk reads cold pages by definition: no churn verdict from it
    const uint64_t mf0 = faults_now_();
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = warm_table(db_, "storage", o, [&](const char*, uint64_t rows, uint64_t, double) {
        if (on_progress_for_test) on_progress_for_test(rows);
        stopped = stopped || stop_.load(std::memory_order_relaxed) || busy();
        return !stopped;
    });
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
    w.walk_faults += faults_now_() - mf0;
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
    w.done_s = now_();
    if (w.first_s < 0) w.first_s = w.done_s;
    w.rows = pos.rows;
    if (w.pruning) prune_finish_(p.addr, w);
    {
        std::lock_guard lk{mu_};
        ++stats_.done;
    }
    // Its pages kept leaving the cache since the last walk: feeding them under pressure only pushes out others.
    // The pages are the walk's own (current numbers); a prune that is due is not put off.
    if (under && rewalk && w.pages.size() >= kMinChurnPages && !prune_wanted_(w, now_()) &&
        static_cast<double>(w.walk_faults) >= kChurnFaultShare * static_cast<double>(w.pages.size())) {
        scorer_->hold(p.addr);
        w.held = true;
        std::lock_guard lk{mu_};
        ++stats_.churn_held;
    }
    sys_println("{\"hotwarm\":\"done\",\"addr\":\"" + HotContracts::hex(p.addr) +
                "\",\"rows\":" + std::to_string(pos.rows) + ",\"pages\":" + std::to_string(w.pages.size()) +
                ",\"ms\":" + std::to_string(ms) + "}");
    return pos.rows;
}

uint64_t HotWarm::rewarm_ranges(const HotPick& p, Walked& w) {
    SlotTrack::Entry* e = slots_->find(p.addr);
    if (e == nullptr) return 0;
    if (!w.ranging) {  // a fresh re-warm takes the buckets touched so far; a stopped one keeps its runs
        w.rruns.clear();
        for (const auto& [lo, hi] : SlotTrack::runs(*e)) w.rruns.push_back({lo, hi});
        w.rpos = RangePos{};
        w.ranging = true;
    }
    set_warming(HotContracts::hex(p.addr));
    WarmOpts o;
    o.pace_ms = 1;
    bool stopped = false;
    const auto t0 = std::chrono::steady_clock::now();
    const auto r = warm_ranges(db_, "storage", std::vector<uint8_t>(p.addr.bytes, p.addr.bytes + 20), w.rruns,
                               w.rpos, o, [&](const char*, uint64_t rows, uint64_t, double) {
                                   if (on_progress_for_test) on_progress_for_test(rows);
                                   stopped = stopped || stop_.load(std::memory_order_relaxed) || busy();
                                   return !stopped;
                               });
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    const uint64_t segment = r ? r->rows : 0;
    {
        std::lock_guard lk{mu_};
        stats_.rows += segment;
        stats_.warming = "-";
    }
    if (!r) {
        w.ranging = false;
        return 0;
    }
    w.rows_ranged += segment;
    if (w.rpos.run < w.rruns.size()) return 0;  // a payload took it: the same runs continue next time
    w.ranging = false;
    scorer_->mark_warmed(p.addr, w.rows);
    w.done_s = now_();
    sys_println("{\"hotwarm\":\"rewarm_ranges\",\"addr\":\"" + HotContracts::hex(p.addr) +
                "\",\"runs\":" + std::to_string(w.rruns.size()) + ",\"rows\":" + std::to_string(w.rows_ranged) +
                ",\"ms\":" + std::to_string(ms) + "}");
    w.rows_ranged = 0;
    return std::max<uint64_t>(w.rows, 1);
}

uint64_t HotWarm::faults_now_() const {
    return majflt_for_test ? majflt_for_test() : major_faults(false);
}

bool HotWarm::prune_wanted_(const Walked& w, double now) const {
    if (slots_ == nullptr || popts_.prune_s == 0 || w.pruned) return false;
    if (w.pruning) return true;  // a stopped deciding walk goes on
    return w.done_s >= 0 && w.first_s >= 0 && w.rows >= kMinPruneRows && now - w.first_s >= double(popts_.prune_s);
}

// The full walk judges as it reads (a prune never adds a walk: evicted leaves it must read are read anyway).
// A leaf page is kept when any row on it sits in a touched bucket.
void HotWarm::prune_judge_(Walked& w, const SlotTrack::Entry& e, const MDBX_val& v) {
    constexpr uintptr_t kMask = ~(uintptr_t{PageTrack::kPage} - 1);
    const uintptr_t pg = reinterpret_cast<uintptr_t>(v.iov_base) & kMask;
    if (pg == w.pend) return;  // the page the last txn ended on is already kept
    w.pend = 0;
    if (pg != w.cur) {
        prune_decide_(w);
        w.cur = pg;
        w.cur_t = false;
    }
    w.cur_t = w.cur_t || v.iov_len < 32 ||
              SlotTrack::test(e, SlotTrack::bucket_of(static_cast<const uint8_t*>(v.iov_base)));
}

void HotWarm::prune_decide_(Walked& w) {
    if (w.cur == 0) return;
    if (w.cur_t) {
        ++w.kept;
        if (track_ != nullptr && track_->covers(reinterpret_cast<void*>(w.cur)))
            w.kept_pg.push_back(track_->page_of(reinterpret_cast<void*>(w.cur)));
    } else {
        w.drop.push_back(w.cur);
    }
    w.cur = 0;
}

// Runs with the read txn still open: its snapshot pins every page decided in it, so none is reused before the madvise.
void HotWarm::prune_edge_(Walked& w, bool at_end) {
    if (at_end) {
        prune_decide_(w);
    } else if (w.cur != 0) {  // the next txn sees this page under a number nothing pins: it stays
        w.cur_t = true;
        const uintptr_t last = w.cur;
        prune_decide_(w);
        w.pend = last;
    }
    if (on_drop_for_test) on_drop_for_test(w.drop);
    const size_t n = advise_addrs(w.drop, popts_.prune_pageout ? MADV_PAGEOUT : MADV_COLD,
                                  [&] { return busy() || stop_.load(std::memory_order_relaxed); });
    w.dropped += n;
    if (n < w.drop.size()) w.lost = true;  // advised: n; the rest stay resident, so this prune is not final
    w.drop.clear();
}

void HotWarm::prune_finish_(const evmc::address& addr, Walked& w) {
    w.pruning = false;
    w.pend = 0;
    if (w.lost) {  // the next full walk decides again
        w.lost = false;
        w.kept_pg.clear();
        std::lock_guard lk{mu_};
        stats_.pruned += w.dropped;
        return;
    }
    w.pruned = true;
    w.pages = std::move(w.kept_pg);
    w.kept_pg.clear();
    const uint64_t all = w.kept + w.dropped;
    scorer_->set_resident_frac(addr, all == 0 ? 1.0 : double(w.kept) / double(all));
    {
        std::lock_guard lk{mu_};
        stats_.pruned += w.dropped;
    }
    const SlotTrack::Entry* e = slots_->find(addr);
    sys_println("{\"hotwarm\":\"prune\",\"addr\":\"" + HotContracts::hex(addr) + "\",\"mode\":\"" +
                (popts_.prune_pageout ? "pageout" : "cold") + "\",\"buckets\":" + std::to_string(e ? SlotTrack::count(*e) : 0) +
                ",\"kept\":" + std::to_string(w.kept) + ",\"dropped\":" + std::to_string(w.dropped) + "}");
}

bool HotWarm::report(double now) {
    if (track_ == nullptr && slots_ == nullptr) return true;
    struct Row {
        evmc::address addr;
        uint64_t pages, pg_touched, resident, kept, dropped, touched;
        uint32_t buckets;
        bool pruned;
        double age_s;
    };
    std::vector<Row> rows;
    uint64_t pages = 0, touched = 0, resident = 0, buckets = 0;
    size_t polled = 0;
    for (auto& [addr, w] : walked_) {
        if (w.done_s < 0) continue;  // a walk in progress has no settled page list yet
        uint64_t t = 0, r = 0;
        if (track_ != nullptr) {  // page-number basis: a report, not a decision
            for (size_t i = 0; i < w.pages.size(); ++i) {
                if ((++polled & 1023) == 0 && busy()) return false;  // a payload: report next time
                const uint32_t pg = w.pages[i];
                if (track_->was_touched(pg)) ++t;
                if (i % 8 == 0) {  // residency sampled: one mincore call per 8th page
                    unsigned char v = 0;
                    if (::mincore(track_->addr_of(pg), PageTrack::kPage, &v) == 0 && (v & 1)) r += 8;
                }
            }
            r = std::min<uint64_t>(r, w.pages.size());
        }
        uint32_t nb = 0;
        if (slots_ != nullptr)
            if (const SlotTrack::Entry* e = slots_->find(addr)) nb = SlotTrack::count(*e);
        // slot-bucket basis: exact once pruned, else the pages' share by touched buckets
        const uint64_t tb = w.pruned ? w.kept
                                     : static_cast<uint64_t>(double(w.pages.size()) * nb / double(SlotTrack::kBuckets));
        rows.push_back({addr, w.pages.size(), t, r, w.kept, w.dropped, tb, nb, w.pruned, now - w.first_s});
        pages += w.pages.size();
        touched += tb;
        resident += r;
        buckets += nb;
    }
    std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b) { return a.pages > b.pages; });
    const auto mib = [](uint64_t pg) { return std::to_string(pg * PageTrack::kPage >> 20); };
    for (size_t i = 0; i < rows.size() && i < 20; ++i) {  // the biggest contracts, one line each
        const Row& x = rows[i];
        char share[16];
        std::snprintf(share, sizeof share, "%.5f", double(x.buckets) / double(SlotTrack::kBuckets));
        sys_println("{\"hotwarm\":\"report\",\"addr\":\"" + HotContracts::hex(x.addr) +
                    "\",\"age_s\":" + std::to_string(static_cast<int64_t>(x.age_s)) +
                    ",\"buckets\":" + std::to_string(x.buckets) + ",\"bucket_share\":" + share +
                    ",\"pruned\":" + (x.pruned ? "true" : "false") + ",\"kept_pages\":" + std::to_string(x.kept) +
                    ",\"dropped_pages\":" + std::to_string(x.dropped) +
                    ",\"pg_mib\":" + mib(x.pages) + ",\"pg_touched_mib\":" + mib(x.pg_touched) +
                    ",\"pg_resident_mib\":" + mib(x.resident) + "}");  // pg_*: page numbers, unstable under COW
    }
    uint64_t dropped_all;
    {
        std::lock_guard lk{mu_};
        dropped_all = stats_.pruned;
    }
    sys_println("{\"hotwarm\":\"report_total\",\"contracts\":" + std::to_string(rows.size()) +
                ",\"buckets\":" + std::to_string(buckets) + ",\"pg_mib\":" + mib(pages) +
                ",\"touched_mib\":" + mib(touched) + ",\"pg_resident_mib\":" + mib(resident) +
                ",\"pruned_mib\":" + mib(dropped_all) + "}");
    std::lock_guard lk{mu_};
    stats_.pages = pages;
    stats_.touched = touched;
    stats_.resident = resident;
    stats_.buckets = buckets;
    return true;
}

}  // namespace zilkworm::host
