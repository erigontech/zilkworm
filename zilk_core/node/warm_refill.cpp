// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include "warm_refill.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>

#ifdef __linux__
#include <pthread.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include <zilk_core/node/cache_persist.hpp>  // read_flat_keys
#include <zilk_core/node/db_trace.hpp>       // json_escape
#include <zilk_core/print.hpp>               // sys_println

namespace zilkworm::host {

namespace {

int64_t ns_now() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch()).count();
}

}  // namespace

WarmRefill::WarmRefill(HostDb& db, FlatCache& cache, Config cfg, const std::atomic<bool>* busy,
                     const std::atomic<bool>* yield)
    : db_{db}, cache_{cache}, cfg_{std::move(cfg)}, busy_{busy}, yield_{yield} {
    tiers_.resize(kTiers);
}

WarmRefill::~WarmRefill() { stop(); }

bool WarmRefill::build_() {
    auto rt = db_.begin_read();
    if (!rt) {
        sys_println("{\"warmrefill\":\"start\",\"keys\":0,\"why\":\"no read txn\"}");
        return false;
    }
    const Meta meta = db_.get_meta(*rt);
    rt->abort();

    // The record's ranked rows, split into the three tiers: every code, then the non-code rows by
    // score. The file is score-desc, so each tier keeps its rank.
    std::vector<WarmNote> codes, score16, score2;
    std::string record_why;
    const WarmRecordFile rec = read_warm_record(cfg_.record_dir / "keys.wrec", meta.head);
    if (rec.ok) {
        for (const auto& [w, score] : rec.rows) {
            if (w.key.kind == WarmKey::kCode) {
                codes.push_back(w);
            } else if (score >= 16.0f) {
                score16.push_back(w);
            } else if (score >= 2.0f) {
                score2.push_back(w);
            }
        }
    } else {
        record_why = rec.why;
    }

    // The flat dump of another head: keys only, after the record's. A dump of exactly this head
    // was loaded (startup's fast path): its keys are held, and the header alone tells us, so
    // a clean restart does not walk the file.
    std::vector<cache_persist::FlatKeyRow> dump;
    std::string dump_why = "off";
    bool dump_stale = false;
    if (!cfg_.dump_dir.empty()) {
        const cache_persist::FlatKeys header = cache_persist::flat_dump_header(cfg_.dump_dir);
        if (!header.ok) {
            dump_why = header.why;
        } else if (header.head == meta.head && header.head_hash == meta.head_hash &&
                   header.state_root == meta.state_root) {
            dump_why = "this head: loaded";
        } else {
            const cache_persist::FlatKeys d = cache_persist::read_flat_keys(cfg_.dump_dir, dump);
            if (!d.ok) {
                dump_why = d.why;
            } else {
                dump_stale = true;
                dump_why = "head " + std::to_string(d.head);
            }
        }
    }

    bounds_.assign(kTiers + 1, 0);
    queue_.clear();
    queue_.reserve(codes.size() + score16.size() + score2.size() + (dump_stale ? dump.size() : 0));
    const auto append = [this](const std::vector<WarmNote>& v) {
        queue_.insert(queue_.end(), v.begin(), v.end());
    };
    append(codes);
    bounds_[1] = queue_.size();
    append(score16);
    bounds_[2] = queue_.size();
    append(score2);
    bounds_[3] = queue_.size();
    if (dump_stale) {
        for (const auto& r : dump) {
            if (r.kind == 0) {
                queue_.push_back(WarmNote{WarmKey::account(r.addr), 0});
            } else if (r.kind == 1) {
                queue_.push_back(WarmNote{WarmKey::slot(r.addr, r.word), 0});
            } else if (r.kind == 2) {
                queue_.push_back(WarmNote{WarmKey::code(r.word), 0});
            }
        }
    }
    bounds_[kTiers] = queue_.size();
    for (size_t t = 0; t < kTiers; ++t) tiers_[t].keys = bounds_[t + 1] - bounds_[t];

    sys_println(std::string{"{\"warmrefill\":\"start\",\"keys\":"} + std::to_string(queue_.size()) +
                ",\"codes\":" + std::to_string(tiers_[0].keys) +
                ",\"score16\":" + std::to_string(tiers_[1].keys) +
                ",\"score2\":" + std::to_string(tiers_[2].keys) +
                ",\"dump\":" + std::to_string(tiers_[3].keys) +
                ",\"head\":" + std::to_string(meta.head) +
                ",\"record\":\"" + dbtrace::json_escape(rec.ok ? std::string{"ok"} : record_why) +
                "\",\"dump_state\":\"" + dbtrace::json_escape(dump_why) + "\"}");
    return !queue_.empty();
}

void WarmRefill::start(bool threads) {
    if (started_) return;
    started_ = true;
    if (!build_()) return;
    if (!threads) return;
    const unsigned n = std::max(1u, cfg_.threads);
    try {
        threads_.reserve(n);
        for (unsigned i = 0; i < n; ++i) threads_.emplace_back([this] { refill_loop_(); });
    } catch (...) {
        sys_println("{\"warmrefill\":\"thread_start_failed\"}");
    }
}

void WarmRefill::stop() noexcept {
    if (stopped_.exchange(true)) return;
    stop_.store(true);
    for (auto& t : threads_) {
        if (t.joinable()) t.join();
    }
    threads_.clear();
    // The tiers a stop left open: logged once each, the rounds each had done so far.
    for (size_t t = 0; t < kTiers; ++t) maybe_close_tier_(t, /*force=*/true);
}

size_t WarmRefill::tier_of_(size_t rank) const noexcept {
    size_t t = 0;
    while (t + 1 < bounds_.size() && rank >= bounds_[t + 1]) ++t;
    return t;
}

const char* WarmRefill::tier_name_(size_t tier) const noexcept {
    static const char* const kNames[kTiers] = {"codes", "score16", "score2", "dump"};
    return tier < kTiers ? kNames[tier] : "?";
}

const char* WarmRefill::stop_name_(Stop s, uint64_t keys) const noexcept {
    switch (s) {
        case Stop::kEmpty:
            return "empty";
        case Stop::kHitRate:
            return "hit<5%";
        case Stop::kStopped:
            return "stopped";
        case Stop::kNoTxn:
            return "no-read-txn";
        case Stop::kDone:
            break;
    }
    return keys == 0 ? "empty" : "done";
}

std::optional<std::pair<size_t, size_t>> WarmRefill::claim_chunk_() {
    const size_t n = queue_.size();
    for (;;) {
        size_t c = claim_.load(std::memory_order_relaxed);
        if (c >= n) return std::nullopt;
        const size_t tier = tier_of_(c);
        // A chunk never crosses a tier's end: the tiers' meters and stops are per tier.
        const size_t end = std::min({c + kChunk, n, bounds_[tier + 1]});
        if (end <= c) {
            return std::nullopt;  // a zero-length tier can only be at c, and tier_of_ skipped it
        }
        if (claim_.compare_exchange_weak(c, end, std::memory_order_relaxed)) {
            std::lock_guard lk{st_mu_};
            TierState& s = tiers_[tier];
            if (s.t0_ns == 0) s.t0_ns = ns_now();
            if (s.h0 == kNoHeight) s.h0 = height_.load(std::memory_order_relaxed);
            return std::pair<size_t, size_t>{c, end};
        }
    }
}

void WarmRefill::after_chunk_(size_t tier, size_t n, uint64_t reads, uint64_t held) {
    {
        std::lock_guard lk{st_mu_};
        TierState& s = tiers_[tier];
        s.done += n;
        s.reads += reads;
        s.held += held;
    }
    reads_.fetch_add(reads, std::memory_order_relaxed);
    held_.fetch_add(held, std::memory_order_relaxed);
    maybe_stop_tier_(tier);
    maybe_close_tier_(tier);
    maybe_finish_();
}

void WarmRefill::maybe_stop_tier_(size_t tier) {
    if (stop_.load(std::memory_order_relaxed)) return;
    const unsigned t1 = static_cast<unsigned>(tier + 1);
    const uint64_t landed = cache_.refill_landed(t1);
    if (landed < cfg_.tier_min_keys) return;
    uint64_t h0 = kNoHeight;
    {
        std::lock_guard lk{st_mu_};
        if (tiers_[tier].closed) return;
        h0 = tiers_[tier].h0;
    }
    const uint64_t h = height_.load(std::memory_order_relaxed);
    if (h0 == kNoHeight || h <= h0) return;  // no block has run since the tier began: no verdict yet
    const uint64_t hits = cache_.refill_hits(t1);
    if (100.0 * static_cast<double>(hits) >= cfg_.tier_min_hit_pct * static_cast<double>(landed)) return;
    stop_tier_(tier, Stop::kHitRate);
}

void WarmRefill::stop_tier_(size_t tier, Stop reason) {
    const size_t end = bounds_[tier + 1];
    size_t c = claim_.load(std::memory_order_relaxed);
    while (c < end) {
        // The winner moves the claim past the tier and counts the keys nobody will read; a loser
        // finds the claim moved and adds nothing.
        if (claim_.compare_exchange_weak(c, end, std::memory_order_relaxed)) {
            std::lock_guard lk{st_mu_};
            TierState& s = tiers_[tier];
            if (s.stop == Stop::kDone) s.stop = reason;
            s.skipped += end - c;
            return;
        }
    }
}

void WarmRefill::maybe_close_tier_(size_t tier, bool force) {
    Tier out;
    bool log = false;
    {
        std::lock_guard lk{st_mu_};
        TierState& s = tiers_[tier];
        if (s.closed) return;
        if (!force && s.done + s.skipped < s.keys) return;
        s.closed = true;
        if (force && s.stop == Stop::kDone) s.stop = Stop::kStopped;
        out.keys = s.keys;
        out.reads = s.reads;
        out.held = s.held;
        out.ms = s.t0_ns != 0
                     ? static_cast<uint32_t>(std::max<int64_t>(0, (ns_now() - s.t0_ns) / 1000000))
                     : 0;
        const unsigned t1 = static_cast<unsigned>(tier + 1);
        const uint64_t landed = cache_.refill_landed(t1);
        const uint64_t hits = cache_.refill_hits(t1);
        out.hit_pct = landed != 0 ? 100.0 * static_cast<double>(hits) / static_cast<double>(landed) : 0.0;
        out.stop = stop_name_(s.stop, s.keys);
        s.line = out;
        log = true;
    }
    if (log) log_tier_(tier, out);
}

void WarmRefill::maybe_finish_() {
    for (size_t t = 0; t < kTiers; ++t) {
        if (tiers_[t].keys == 0) maybe_close_tier_(t);  // reads no locks but st_mu_: cheap idempotent close
    }
    {
        std::lock_guard lk{st_mu_};
        for (const TierState& s : tiers_) {
            if (s.keys > 0 && !s.closed) return;
        }
    }
    bool expect = false;
    if (!finished_.compare_exchange_strong(expect, true)) return;
    for (size_t t = 0; t < kTiers; ++t) maybe_close_tier_(t);
}

void WarmRefill::log_tier_(size_t tier, const Tier& t) {
    char pct[24];
    std::snprintf(pct, sizeof pct, "%.1f", t.hit_pct);
    {
        std::lock_guard lk{log_mu_};
        sys_println(std::string{"{\"warmrefill\":\"tier\",\"tier\":"} + std::to_string(tier + 1) +
                    ",\"name\":\"" + tier_name_(tier) + "\",\"keys\":" + std::to_string(t.keys) +
                    ",\"reads\":" + std::to_string(t.reads) + ",\"held\":" + std::to_string(t.held) +
                    ",\"ms\":" + std::to_string(t.ms) + ",\"hit_pct\":" + pct +
                    ",\"stop\":\"" + t.stop + "\"}");
    }
}

std::vector<WarmRefill::Tier> WarmRefill::tiers() const {
    std::vector<Tier> out(kTiers);
    std::lock_guard lk{st_mu_};
    for (size_t t = 0; t < kTiers; ++t) {
        const TierState& s = tiers_[t];
        if (s.closed) {
            out[t] = s.line;
            continue;
        }
        out[t].keys = s.keys;
        out[t].reads = s.reads;
        out[t].held = s.held;
        out[t].ms = s.t0_ns != 0
                    ? static_cast<uint32_t>(std::max<int64_t>(0, (ns_now() - s.t0_ns) / 1000000))
                    : 0;
        out[t].stop = "running";
    }
    return out;
}

bool WarmRefill::gate_() {
    for (;;) {
        if (stop_.load(std::memory_order_relaxed)) return false;
        if (busy_now_()) {
            sleep_ms_(2);
            continue;
        }
        const uint64_t hr = headroom_();
        if (hr == kUnknownHeadroom || hr >= cfg_.headroom_bytes) return true;
        // Within the headroom of memory.max: wait. The cache's own growth (the fills) is what
        // the cap sees, so a pause here is the throttle the design asks for.
        const int64_t t0 = ns_now();
        sleep_ms_(kPollMs);
        throttled_ms_.fetch_add(static_cast<uint64_t>(std::max<int64_t>(0, (ns_now() - t0) / 1000000)),
                                std::memory_order_relaxed);
    }
}

uint64_t WarmRefill::headroom_() {
    CgroupSample s;
    try {
        s = cfg_.cgroup ? cfg_.cgroup() : read_cgroup_counters();
    } catch (...) {
        return kUnknownHeadroom;
    }
    // A numeric limit with a readable current decides; anything else is open (the flag is the guard).
    if (!s.ok || s.max_b == 0 || s.max_b == UINT64_MAX || s.cur_b == 0) return kUnknownHeadroom;
    return s.max_b > s.cur_b ? s.max_b - s.cur_b : 0;
}

void WarmRefill::sleep_ms_(uint32_t ms) {
    if (cfg_.sleep) {
        (void)cfg_.sleep(std::chrono::milliseconds{ms});
        return;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds{ms});
}

void WarmRefill::refill_loop_() noexcept {
#ifdef __linux__
    leave_engine_cpu(cfg_.engine_cpu);
    (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), 19);
    (void)pthread_setname_np(pthread_self(), "z6m-refill");
#endif
    try {
        (void)refill_some(SIZE_MAX);
    } catch (...) {
    }
}

size_t WarmRefill::refill_some(size_t max_keys) {
    size_t did = 0;
    while (did < max_keys && !stop_.load(std::memory_order_relaxed)) {
        if (!gate_()) break;
        const auto chunk = claim_chunk_();
        if (!chunk) {
            maybe_finish_();
            break;
        }
        const size_t c = chunk->first, end = chunk->second;
        const size_t tier = tier_of_(c);
        uint64_t reads = 0, held = 0;
        size_t processed = 0;
        std::optional<HostDb::Txn> txn;
        FlatCache::Reader reader;
        const auto open = [&] {
            // The reader's epoch is taken before the read txn it serves (FlatCache's protocol).
            reader = cache_.reader(FlatCache::Src::kRefill);
            reader.set_refill_tier(static_cast<uint8_t>(tier + 1));
            auto rt = db_.begin_read();
            if (!rt) return false;
            txn.emplace(std::move(*rt));
            return true;
        };
        bool fatal = false;
        if (!open()) {
            fatal = true;
        } else {
            for (size_t i = c; i < end && !stop_.load(std::memory_order_relaxed); ++i) {
                if (busy_now_()) {
                    txn.reset();  // pins nothing while the payload commits
                    while (busy_now_() && !stop_.load(std::memory_order_relaxed)) sleep_ms_(2);
                    if (stop_.load(std::memory_order_relaxed)) break;
                    if (!open()) {
                        fatal = true;
                        break;
                    }
                }
                const WarmKey& k = queue_[i].key;
                bool is_held = false;
                switch (k.kind) {
                    case WarmKey::kAccount:
                        is_held = cache_.holds_account(k.addr());
                        break;
                    case WarmKey::kSlot:
                        is_held = cache_.holds_slot(k.addr(), k.word());
                        break;
                    case WarmKey::kCode:
                        is_held = cache_.holds_code(k.word());
                        break;
                    default:
                        is_held = true;
                        break;
                }
                ++processed;
                if (is_held) {
                    ++held;
                    continue;
                }
                try {
                    // The value is the store's at this read transaction's head; a fill whose
                    // epoch moved is dropped by FlatCache, never kept for a stale head.
                    switch (k.kind) {
                        case WarmKey::kAccount:
                            reader.fill_account(k.addr(), db_.get_account(*txn, k.addr()));
                            break;
                        case WarmKey::kSlot:
                            reader.fill_storage(k.addr(), k.word(),
                                                db_.get_storage(*txn, k.addr(), k.word(), /*touch=*/false));
                            break;
                        case WarmKey::kCode: {
                            const auto body = db_.get_code(*txn, k.word());
                            if (body) reader.fill_code(k.word(), *body);
                            break;
                        }
                        default:
                            break;
                    }
                } catch (...) {
                }
                ++reads;
            }
        }
        if (fatal) {
            {
                std::lock_guard lk{st_mu_};
                if (tiers_[tier].stop == Stop::kDone) tiers_[tier].stop = Stop::kNoTxn;
            }
            stop_.store(true);  // no read transaction now: none for the next key either
        }
        did += processed;
        if (processed > 0) after_chunk_(tier, processed, reads, held);
    }
    return did;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
