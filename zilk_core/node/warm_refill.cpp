// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include "warm_refill.hpp"

#include <algorithm>
#include <bit>
#include <chrono>
#include <cstdio>
#include <numeric>
#include <utility>

#ifdef __linux__
#include <pthread.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

#include <zilk_core/core/common/util.hpp>     // keccak256
#include <zilk_core/core/types/block.hpp>      // the head header's timestamp
#include <zilk_core/node/cache_persist.hpp>  // flat_dump_header, read_flat_keys
#include <zilk_core/node/db_trace.hpp>       // json_escape
#include <zilk_core/print.hpp>               // sys_println

namespace zilkworm::host {

namespace {

int64_t ns_now() noexcept {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
               std::chrono::steady_clock::now().time_since_epoch()).count();
}

//! What the queue's two copies cost per key at its peak: a read row and its queue entry (the build
//! budget divides the headroom by this).
constexpr uint64_t kKeyCharge = sizeof(std::pair<WarmNote, float>) + sizeof(WarmNote) +
                                 sizeof(cache_persist::FlatKeyRow);

}  // namespace

WarmRefill::WarmRefill(HostDb& db, FlatCache& cache, Config cfg, const std::atomic<bool>* busy,
                     const std::atomic<bool>* yield)
    : db_{db}, cache_{cache}, cfg_{std::move(cfg)}, busy_{busy}, yield_{yield} {
    tiers_.resize(kTiers);
}

WarmRefill::~WarmRefill() { stop(); }

bool WarmRefill::build_(bool from_memory) {
    auto rt = db_.begin_read();
    if (!rt) {
        sys_println("{\"warmrefill\":\"start\",\"keys\":0,\"why\":\"no read txn\"}");
        return false;
    }
    const Meta meta = db_.get_meta(*rt);
    built_head_ = meta.head;
    if (cfg_.slot_window && head_ts_.load() == 0) {  // the slot clock before the first payload
        if (const auto raw = db_.get_header_rlp(*rt, meta.head)) {
            silkworm::BlockHeader hdr;
            ByteView v{*raw};
            if (silkworm::rlp::decode(v, hdr)) head_ts_.store(hdr.timestamp);
        }
    }
    rt->abort();

    // The build's own memory is bounded first: the headroom less a reserve for the process,
    // and a hard cap. Both lists are the hottest/representative prefix when they do not fit.
    uint64_t allow = cfg_.max_build_keys;
    uint64_t budget = UINT64_MAX;
    const uint64_t hr = headroom_();
    if (hr != kUnknownHeadroom) {
        budget = hr > kBuildReserve ? hr - kBuildReserve : 0;
        allow = std::min<uint64_t>(allow, budget / kKeyCharge);
    }

    // The record's ranked rows: every code, then the non-code rows by score, then its single-read tail.
    // After a wipe the recorder's in-memory ranking stands in for the file, and the dumps are not read.
    std::vector<WarmNote> codes, score16, score2, tail;
    std::string record_why;
    WarmRecordFile rec;
    if (from_memory) {
        rec.rows = cfg_.recorder->ranked(static_cast<size_t>(allow));
        rec.ok = true;
    } else {
        rec = read_warm_record(cfg_.record_dir / "keys.wrec", meta.head, static_cast<size_t>(allow),
                               cfg_.record_ahead_max);
    }
    if (rec.ok) {
        for (const auto& [w, score] : rec.rows) {
            if (w.key.kind == WarmKey::kCode) {
                codes.push_back(w);
            } else if (score >= 16.0f) {
                score16.push_back(w);
            } else if (score >= 2.0f) {
                score2.push_back(w);
            } else {
                tail.push_back(w);
            }
        }
    } else {
        record_why = rec.why;
    }

    // The flat dump of another head: keys only, after the record's. A dump of exactly this head
    // that loaded has its keys held (skip-if-held): the header alone tells us, no walk of the file.
    // If that load failed, the dump still names real keys of this head and is walked.
    std::vector<cache_persist::FlatKeyRow> dump;
    std::string dump_why = from_memory ? "wipe" : "off";
    bool dump_used = false;
    if (!from_memory && !cfg_.dump_dir.empty()) {
        const cache_persist::FlatKeys header = cache_persist::flat_dump_header(cfg_.dump_dir);
        if (!header.ok) {
            dump_why = header.why;
        } else if (header.head == meta.head && header.head_hash == meta.head_hash &&
                   header.state_root == meta.state_root && cfg_.dump_loaded) {
            dump_why = "this head: loaded";
        } else {
            const uint64_t left = allow > rec.rows.size() ? allow - rec.rows.size() : 0;
            const cache_persist::FlatKeys d = cache_persist::read_flat_keys(cfg_.dump_dir, dump, left);
            if (!d.ok) {
                dump_why = d.why;
            } else {
                dump_used = true;
                dump_why = "head " + std::to_string(d.head) + (d.truncated ? " (prefix)" : "");
            }
        }
    }

    // The node dump of another head: positions only, the same rule. load() kept it for us; read, it goes.
    nodes_.clear();
    std::string node_why = from_memory ? "wipe" : "off";
    const bool node_on = cfg_.nodes != nullptr && cfg_.nodes->enabled();
    if (!from_memory && node_on && !cfg_.node_dump_dir.empty()) {
        const cache_persist::NodeKeys header = cache_persist::node_dump_header(cfg_.node_dump_dir);
        if (!header.ok) {
            node_why = header.why;
        } else if (header.head == meta.head && header.head_hash == meta.head_hash &&
                   header.state_root == meta.state_root && cfg_.node_dump_loaded) {
            node_why = "this head: loaded";
        } else {
            const uint64_t used = (rec.rows.size() + dump.size()) * kKeyCharge;
            const uint64_t room = budget == UINT64_MAX ? UINT64_MAX : (budget > used ? budget - used : 0);
            const uint64_t node_allow =
                std::min<uint64_t>(cfg_.max_node_keys, room / (2 * sizeof(cache_persist::NodeKeyRow)));
            const cache_persist::NodeKeys d =
                cache_persist::read_node_keys(cfg_.node_dump_dir, nodes_, static_cast<size_t>(node_allow));
            node_why = d.ok ? "head " + std::to_string(d.head) + (d.truncated ? " (shallowest)" : "") : d.why;
            if (header.head != meta.head) {
                cache_persist::remove_other_dumps(cfg_.node_dump_dir,
                                                  cache_persist::file_of(cfg_.node_dump_dir, meta.head));
            }
        }
    }
    nclaim_.store(0);

    {
        std::lock_guard lk{st_mu_};
        tiers_.assign(kTiers, TierState{});
    }
    claim_.store(0);
    finished_.store(false);
    bounds_.assign(kTiers + 1, 0);
    queue_.clear();
    queue_.reserve(codes.size() + score16.size() + score2.size() + (dump_used ? dump.size() : 0) +
                   tail.size());
    const auto append = [this](const std::vector<WarmNote>& v) {
        queue_.insert(queue_.end(), v.begin(), v.end());
    };
    append(codes);
    bounds_[1] = queue_.size();
    append(score16);
    bounds_[2] = queue_.size();
    append(score2);
    bounds_[3] = queue_.size();
    if (dump_used && !dump.empty()) {
        // dump_flat walks the cache table by table and shard by shard, so its file order groups the
        // kinds. A stride over the rows makes the tier's early prefix a sample of all of them: the
        // stop rule judges a prefix, and it must stand for the tier.
        const size_t dn = dump.size();
        size_t step = 1;
        if (dn > 1) {
            step = 7919 % dn;
            if (step == 0) step = 1;
            while (std::gcd(step, dn) != 1) ++step;
        }
        for (size_t k = 0; k < dn; ++k) {
            const auto& r = dump[(k * step) % dn];
            if (r.kind == 0) {
                queue_.push_back(WarmNote{WarmKey::account(r.addr), 0});
            } else if (r.kind == 1) {
                queue_.push_back(WarmNote{WarmKey::slot(r.addr, r.word), 0});
            } else if (r.kind == 2) {
                queue_.push_back(WarmNote{WarmKey::code(r.word), 0});
            }
        }
    }
    bounds_[4] = queue_.size();
    append(tail);
    bounds_[kTiers] = queue_.size();
    for (size_t t = 0; t < kTiers; ++t) tiers_[t].keys = bounds_[t + 1] - bounds_[t];
    size_t written = 0;
    for (const WarmNote& n : queue_) written += n.w != 0 ? 1 : 0;
    // Cold node cache (no node dump of this head, none of another): the top tiers' paths too.
    path_end_ = 0;
    uint64_t path_keys = 0;
    if (node_on && cfg_.paths_max != 0 && nodes_.empty() && node_why != "this head: loaded") {
        size_t i = bounds_[1];
        for (; i < bounds_[3] && path_keys < cfg_.paths_max; ++i) path_keys += queue_[i].key.kind != WarmKey::kCode ? 1u : 0u;
        path_end_ = i;
    }

    sys_println(std::string{"{\"warmrefill\":\""} + (from_memory ? "rebuild" : "start") +
                "\",\"keys\":" + std::to_string(queue_.size()) +
                ",\"codes\":" + std::to_string(tiers_[0].keys) +
                ",\"score16\":" + std::to_string(tiers_[1].keys) +
                ",\"score2\":" + std::to_string(tiers_[2].keys) +
                ",\"dump\":" + std::to_string(tiers_[3].keys) +
                ",\"tail\":" + std::to_string(tiers_[4].keys) +
                ",\"written\":" + std::to_string(node_on ? written : 0) +
                ",\"path_keys\":" + std::to_string(path_keys) +
                ",\"nodes\":" + std::to_string(nodes_.size()) +
                ",\"head\":" + std::to_string(meta.head) +
                ",\"build_cap\":" + std::to_string(allow) +
                ",\"record\":\"" + dbtrace::json_escape(rec.ok ? std::string{"ok"} : record_why) +
                (rec.ok && rec.truncated ? " (prefix)" : "") +
                "\",\"record_ahead\":" + std::to_string(rec.ok ? rec.ahead : 0) +
                ",\"dump_state\":\"" + dbtrace::json_escape(dump_why) +
                "\",\"node_dump\":\"" + dbtrace::json_escape(node_why) + "\"}");
    return !queue_.empty() || !nodes_.empty();
}

void WarmRefill::start(bool threads) {
    if (started_) return;
    started_ = true;
    threaded_ = threads;
    const bool any = build_(false);
    seen_clears_ = clears_now_();
    if (!threads) return;
    deferred_.store(any && overlay_now_(), std::memory_order_release);
    if (deferred()) sys_println("{\"warmrefill\":\"deferred\",\"height\":" + std::to_string(built_head_) + "}");
    try {
        if (any && !deferred()) spawn_readers_();
        if (cfg_.recorder != nullptr || deferred()) super_ = std::thread{[this] { super_loop_(); }};
    } catch (...) {
        sys_println("{\"warmrefill\":\"thread_start_failed\"}");
    }
}

void WarmRefill::spawn_readers_() {
    const unsigned n = std::max(1u, cfg_.threads);
    threads_.reserve(n);
    for (unsigned i = 0; i < n; ++i) threads_.emplace_back([this] { refill_loop_(); });
}

void WarmRefill::join_readers_() noexcept {
    for (auto& t : threads_) {
        if (t.joinable()) t.join();
    }
    threads_.clear();
}

void WarmRefill::stop() noexcept {
    if (stopped_.exchange(true)) return;
    stop_.store(true);
    if (super_.joinable()) super_.join();  // before the readers: it is the only other owner of threads_
    join_readers_();
    // The tiers a stop left open: logged once each, the rounds each had done so far.
    for (size_t t = 0; t < kTiers; ++t) maybe_close_tier_(t, /*force=*/true);
    log_nodes_();
}

uint64_t WarmRefill::clears_now_() const noexcept {
    return cache_.clears() + (cfg_.nodes != nullptr ? cfg_.nodes->clears() : 0);
}

bool WarmRefill::rebuild_if_wiped() {
    if (cfg_.recorder == nullptr || stop_.load()) return false;
    const uint64_t c = clears_now_();
    if (c == seen_clears_) return false;
    // A cache being dropped or untagged now: look again when it is served.
    if (cache_.epoch() == 0 || overlay_now_()) return false;
    seen_clears_ = c;
    halt_.store(true);
    join_readers_();
    for (size_t t = 0; t < kTiers; ++t) maybe_close_tier_(t, /*force=*/true);
    log_nodes_();
    halt_.store(false);
    if (stop_.load()) return false;
    rebuilds_.fetch_add(1, std::memory_order_relaxed);
    const bool any = build_(true);
    if (any && threaded_) {
        try {
            spawn_readers_();
        } catch (...) {
            sys_println("{\"warmrefill\":\"thread_start_failed\"}");
        }
    }
    return true;
}

void WarmRefill::super_loop_() noexcept {
#ifdef __linux__
    leave_engine_cpu(cfg_.engine_cpu);
    (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), 19);
    (void)pthread_setname_np(pthread_self(), "z6m-refill-sv");
#endif
    while (!stop_.load(std::memory_order_relaxed)) {
        sleep_ms_(kPollMs);
        try {
            if (deferred()) {
                if (overlay_now_()) continue;
                deferred_.store(false, std::memory_order_release);  // first: a failed spawn is not retried
                spawn_readers_();
                sys_println("{\"warmrefill\":\"start\",\"height\":" +
                            std::to_string(height_.load(std::memory_order_relaxed)) +
                            ",\"keys\":" + std::to_string(queue_.size()) + "}");
            }
            if (cfg_.recorder == nullptr) return;
            const uint64_t now = now_ms_();
            if (last_rebuild_ms_ != 0 && now - static_cast<uint64_t>(last_rebuild_ms_) < cfg_.rebuild_min_ms) continue;
            if (rebuild_if_wiped()) last_rebuild_ms_ = static_cast<int64_t>(now_ms_());
        } catch (...) {
        }
    }
}

size_t WarmRefill::tier_of_(size_t rank) const noexcept {
    size_t t = 0;
    while (t + 1 < bounds_.size() && rank >= bounds_[t + 1]) ++t;
    return t;
}

const char* WarmRefill::tier_name_(size_t tier) const noexcept {
    static const char* const kNames[kTiers] = {"codes", "score16", "score2", "dump", "tail"};
    return tier < kTiers ? kNames[tier] : "?";
}

const char* WarmRefill::stop_name_(Stop s, uint64_t keys) const noexcept {
    switch (s) {
        case Stop::kEmpty:
            return "empty";
        case Stop::kHitRate:  // named with the configured share in maybe_close_tier_
            return "low-absorb";
        case Stop::kStopped:
            return "stopped";
        case Stop::kNoTxn:
            return "no-read-txn";
        case Stop::kDone:
            break;
    }
    return keys == 0 ? "empty" : "done";
}

std::optional<std::pair<size_t, size_t>> WarmRefill::claim_chunk_(size_t max_chunk) {
    const size_t n = queue_.size();
    for (;;) {
        size_t c = claim_.load(std::memory_order_relaxed);
        if (c >= n) return std::nullopt;
        const size_t tier = tier_of_(c);
        // A chunk never crosses a tier's end: the tiers' meters and stops are per tier.
        const size_t end = std::min({c + std::max<size_t>(1, max_chunk), n, bounds_[tier + 1]});
        if (end <= c) {
            return std::nullopt;  // a zero-length tier can only be at c, and tier_of_ skipped it
        }
        if (claim_.compare_exchange_weak(c, end, std::memory_order_relaxed)) {
            std::lock_guard lk{st_mu_};
            TierState& s = tiers_[tier];
            if (s.t0_ns == 0) s.t0_ns = ns_now();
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
    if (halted_()) return;
    const uint64_t h = height_.load(std::memory_order_relaxed);
    {
        std::lock_guard lk{st_mu_};
        const TierState& s = tiers_[tier];
        if (s.closed) return;
        // The cheap door: no verdict until the window's blocks have run.
        if (s.h_eval != kNoHeight && h < s.h_eval + cfg_.stop_window_blocks) return;
    }
    const unsigned t1 = static_cast<unsigned>(tier + 1);
    const uint64_t hits = cache_.refill_hits(t1);
    const uint64_t cold = cache_.block_misses();
    const uint64_t landed = cache_.refill_landed(t1);
    bool stop = false;
    {
        std::lock_guard lk{st_mu_};
        TierState& s = tiers_[tier];
        if (s.closed) return;
        if (s.h_eval == kNoHeight) {  // the first sample opens the window
            s.h_eval = h;
            s.hits_seen = hits;
            s.misses_seen = cold;
            return;
        }
        if (h < s.h_eval + cfg_.stop_window_blocks) return;  // another reader took the window
        // The share of the window's cold reads that the tier's entries answered: how much of the
        // cold-read load the tier absorbed, independent of how many keys it has landed.
        const uint64_t d_hits = hits - s.hits_seen;
        const uint64_t d_cold = cold - s.misses_seen;
        s.h_eval = h;
        s.hits_seen = hits;
        s.misses_seen = cold;
        if (landed >= cfg_.tier_min_keys && d_cold != 0) {
            if (window_low(d_hits, d_cold, cfg_.stop_low_pct)) {
                ++s.low_windows;
                stop = s.low_windows >= cfg_.stop_low_windows;
            } else {
                s.low_windows = 0;
            }
        }
    }
    if (stop) stop_tier_(tier, Stop::kHitRate);
}

bool WarmRefill::tier_stopped_for_test(size_t tier) const {
    std::lock_guard lk{st_mu_};
    return tier < kTiers && tiers_[tier].stop == Stop::kHitRate;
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
        if (s.stop == Stop::kHitRate) {
            char b[32];
            std::snprintf(b, sizeof b, "absorb<%.1f%%", cfg_.stop_low_pct);
            out.stop = b;
        } else {
            out.stop = stop_name_(s.stop, s.keys);
        }
        s.line = out;
        log = true;
    }
    if (log) log_tier_(tier, out);
}

void WarmRefill::maybe_finish_() {
    for (size_t t = 0; t < kTiers; ++t) {
        if (tiers_[t].keys == 0) maybe_close_tier_(t);  // empty tiers close at once; idempotent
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

uint64_t WarmRefill::now_ms_() const noexcept {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}

bool WarmRefill::window_open_() const noexcept {
    if (!cfg_.slot_window) return true;
    const int64_t now = cfg_.wall_ms ? cfg_.wall_ms()
                                     : std::chrono::duration_cast<std::chrono::milliseconds>(
                                           std::chrono::system_clock::now().time_since_epoch()).count();
    const int64_t reply = cfg_.reply_ms != nullptr ? cfg_.reply_ms->load(std::memory_order_relaxed) : 0;
    const int64_t head_ts = static_cast<int64_t>(head_ts_.load(std::memory_order_relaxed)) * 1000;
    return slot_open(cfg_.window, now, head_ts, reply);
}

void WarmRefill::reopen_windows_() {
    std::lock_guard lk{st_mu_};
    for (TierState& s : tiers_) s.h_eval = kNoHeight;
}

bool WarmRefill::gate_(Gate& g) {
    bool paused = false;
    for (;;) {
        if (halted_()) return false;
        if (busy_now_()) {
            sleep_ms_(2);
            continue;
        }
        if (cache_.epoch() == 0 || overlay_now_()) {  // nothing is served (a reorg/apply_diff), or an overlay
            paused = true;
            sleep_ms_(50);
            continue;
        }
        if (std::exchange(paused, false)) reopen_windows_();
        if (!window_open_()) {
            sleep_ms_(5);
            continue;
        }
        CgroupSample s;
        bool have = false;
        try {
            s = cfg_.cgroup ? cfg_.cgroup() : read_cgroup_counters();
            have = true;
        } catch (...) {
        }
        AbsentPacer::Act act = AbsentPacer::Act::kRun;
        act = have ? g.pacer.update(s.ok, s.pgsteal, s.workingset_refault_file, now_ms_())
                     : g.pacer.update(false, 0, 0, now_ms_());
        // The brief's level rule on top of the reclaim counters: inside the headroom is pressure too.
        bool low = false;
        if (have && s.ok && s.max_b != 0 && s.max_b != UINT64_MAX && s.cur_b != 0) {
            const uint64_t hr = s.max_b > s.cur_b ? s.max_b - s.cur_b : 0;
            low = hr < cfg_.headroom_bytes;
        }
        if (low) {
            if (g.hr_pause_since_ms == 0) g.hr_pause_since_ms = now_ms_();
            if (now_ms_() - g.hr_pause_since_ms >= AbsentPacer::kMaxPauseMs) {
                act = AbsentPacer::Act::kSlow;
            } else if (act == AbsentPacer::Act::kRun) {
                act = AbsentPacer::Act::kPause;
            }
        } else {
            g.hr_pause_since_ms = 0;
        }
        if (act == AbsentPacer::Act::kRun) {
            g.trickle = false;
            return true;
        }
        const int64_t t0 = ns_now();
        if (act == AbsentPacer::Act::kPause) {
            sleep_ms_(kPollMs);
            throttled_ms_.fetch_add(static_cast<uint64_t>(std::max<int64_t>(0, (ns_now() - t0) / 1000000)),
                                    std::memory_order_relaxed);
            continue;
        }
        // kSlow: one short chunk per step, the design's <= 4,000 pages a block.
        g.trickle = true;
        sleep_ms_(static_cast<uint32_t>(AbsentPacer::kSlowStepMs));
        throttled_ms_.fetch_add(static_cast<uint64_t>(std::max<int64_t>(0, (ns_now() - t0) / 1000000)),
                                std::memory_order_relaxed);
        return true;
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

WarmRefill::AtTag WarmRefill::open_at_tag_(std::optional<HostDb::Txn>& txn, prefetch::SharedNodeCache::Head& head,
                                           bool nodes) {
    constexpr int kTries = 20;  // x 5 ms: a commit between write-through (tag moved) and its landing
    AtTag r;
    for (int t = 0;; ++t) {
        txn.reset();
        auto rt = db_.begin_read();
        if (!rt) return r;
        txn.emplace(std::move(*rt));
        r.txn = true;
        const Meta m = db_.get_meta(*txn);
        head = prefetch::SharedNodeCache::Head{m.head, m.head_hash};
        const FlatCache::Tag ft = cache_.tag();
        r.flat = ft.valid && ft.number == m.head && ft.hash == m.head_hash;
        r.nodes = nodes && cfg_.nodes->tagged_at(head);
        if (r.flat && (r.nodes || !nodes)) return r;
        if (t + 1 >= kTries || halted_() || busy_now_()) return r;
        txn.reset();
        r.txn = false;
        sleep_ms_(5);
    }
}

bool WarmRefill::node_turn_() const noexcept {
    return nclaim_.load(std::memory_order_relaxed) < nodes_.size() && bounds_.size() > 4 &&
           claim_.load(std::memory_order_relaxed) >= bounds_[4];
}

size_t WarmRefill::node_chunk_(size_t want) {
    size_t c = nclaim_.load(std::memory_order_relaxed), end = 0;
    do {
        if (c >= nodes_.size()) return 0;
        end = std::min(c + std::max<size_t>(1, want), nodes_.size());
    } while (!nclaim_.compare_exchange_weak(c, end, std::memory_order_relaxed));
    std::optional<HostDb::Txn> txn;
    prefetch::SharedNodeCache::Head head;
    size_t i = c;
    uint64_t reads = 0, held = 0;
    if (open_at_tag_(txn, head, true).nodes) {
        for (; i < end; ++i) {
            if (halted_() || busy_now_() || !window_open_()) break;
            const cache_persist::NodeKeyRow& r = nodes_[i];
            if (cfg_.nodes->holds(r.key())) {
                ++held;
                continue;
            }
            uint8_t path[64];
            const std::span<const uint8_t> pos{path, r.path(path)};
            const evmc::bytes32 owner = r.owner();
            std::optional<std::pair<evmc::bytes32, ByteView>> node;
            {
                const CritReadGate::ReadScope unit{cfg_.crit_gate, CritReadGate::Role::kBackground};
                try {
                    node = db_.get_node_at(*txn, owner, pos);
                } catch (...) {
                }
            }
            ++reads;
            // A refused fill with the tag gone: this position again, from a txn at the new head.
            if (node && !cfg_.nodes->fill_at(head, owner, pos, node->first, node->second) &&
                !cfg_.nodes->tagged_at(head)) {
                break;
            }
        }
    } else {
        sleep_ms_(5);
    }
    txn.reset();
    if (i < end) {  // give the unread rest back while nobody claimed past it
        size_t expect = end;
        (void)nclaim_.compare_exchange_strong(expect, i);
    }
    node_reads_.fetch_add(reads, std::memory_order_relaxed);
    node_held_.fetch_add(held, std::memory_order_relaxed);
    reads_.fetch_add(reads, std::memory_order_relaxed);
    return i - c;
}

void WarmRefill::log_nodes_() {
    if (cfg_.nodes == nullptr) return;
    std::lock_guard lk{log_mu_};
    sys_println(std::string{"{\"warmrefill\":\"nodes\",\"positions\":"} + std::to_string(nodes_.size()) +
                ",\"done\":" + std::to_string(std::min(nclaim_.load(), nodes_.size())) +
                ",\"held\":" + std::to_string(node_held_.load()) +
                ",\"reads\":" + std::to_string(node_reads_.load()) +
                ",\"paths\":" + std::to_string(paths_.load()) +
                ",\"path_skips\":" + std::to_string(path_skips_.load()) + "}");
}

size_t WarmRefill::refill_some(size_t max_keys) {
    size_t did = 0;
    Gate gate;  // this reader's own pacing state
    const bool node_on = cfg_.nodes != nullptr && cfg_.nodes->enabled();
    while (did < max_keys && !halted_()) {
        if (!gate_(gate)) break;
        const bool trickle = std::exchange(gate.trickle, false);
        const size_t want = trickle ? std::max<size_t>(1, cfg_.trickle_keys) : kChunk;
        if (node_on && node_turn_()) {  // the stale node dump, after the flat dump tier
            did += node_chunk_(std::min(want, max_keys - did));
            continue;
        }
        const auto chunk = claim_chunk_(std::min(want, max_keys - did));
        if (!chunk) {
            if (node_on && node_turn_()) continue;
            maybe_finish_();
            break;
        }
        const size_t c = chunk->first, end = chunk->second;
        const size_t tier = tier_of_(c);
        uint64_t reads = 0, held = 0;
        size_t processed = 0;
        size_t retry_from = end;
        std::optional<HostDb::Txn> txn;
        FlatCache::Reader reader;
        prefetch::SharedNodeCache::Head head;
        AtTag at;
        const auto open = [&] {
            // The reader's epoch is taken before the read txn it serves (FlatCache's protocol), and the
            // txn's head must be the tag: a txn opened before a write-through's commit landed reads the
            // parent's rows. Epoch unchanged since then = tag unchanged = the txn's head.
            reader = cache_.reader(FlatCache::Src::kRefill);
            reader.set_refill_tier(static_cast<uint8_t>(tier + 1));
            at = open_at_tag_(txn, head, node_on);
            return at.txn;
        };
        bool fatal = false;
        if (!open()) {
            fatal = true;
        } else if (!at.flat) {
            txn.reset();
            retry_from = c;
            sleep_ms_(50);
        } else {
            for (size_t i = c; i < end;) {
                if (halted_()) {
                    retry_from = i;
                    break;
                }
                if (reader.epoch() != cache_.epoch() || !window_open_()) {  // the world moved, or the slot closed
                    txn.reset();
                    retry_from = i;
                    break;
                }
                if (busy_now_()) {
                    txn.reset();  // pins nothing while the payload commits
                    while (busy_now_() && !halted_()) sleep_ms_(2);
                    if (halted_() || cache_.epoch() == 0) {
                        retry_from = i;
                        break;
                    }
                    if (!open()) {
                        fatal = true;
                        retry_from = i;
                        break;
                    }
                    if (!at.flat) {
                        txn.reset();
                        retry_from = i;
                        break;
                    }
                }
                const WarmKey& k = queue_[i].key;
                const bool walk = node_on && (queue_[i].w != 0 || i < path_end_) && k.kind != WarmKey::kCode;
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
                ++i;
                if (is_held) {
                    ++held;
                } else {
                    try {
                        // The value is the store's at this read transaction's head; a fill whose
                        // epoch moved is dropped by FlatCache, never kept for a stale head.
                        const CritReadGate::ReadScope unit{cfg_.crit_gate, CritReadGate::Role::kBackground};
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
                if (walk && !at.nodes) {
                    path_skips_.fetch_add(1, std::memory_order_relaxed);
                } else if (walk) {
                    // The fold's reads: the key's path, account trie or its storage trie, into the node cache.
                    const evmc::address a = k.addr();
                    const auto ah = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{a.bytes, 20}).bytes);
                    size_t n = 0;
                    try {
                        const CritReadGate::ReadScope unit{cfg_.crit_gate, CritReadGate::Role::kBackground};
                        if (k.kind == WarmKey::kAccount) {
                            n = prefetch::warm_path(db_, *txn, evmc::bytes32{}, ah, nullptr, nullptr, cfg_.nodes, &head);
                        } else {
                            const evmc::bytes32 slot = k.word();
                            const auto sh = std::bit_cast<evmc::bytes32>(silkworm::keccak256(ByteView{slot.bytes, 32}).bytes);
                            n = prefetch::warm_path(db_, *txn, ah, sh, nullptr, nullptr, cfg_.nodes, &head);
                        }
                    } catch (...) {
                    }
                    paths_.fetch_add(1, std::memory_order_relaxed);
                    node_reads_.fetch_add(n, std::memory_order_relaxed);
                    if (!cfg_.nodes->tagged_at(head)) {  // its fills may have been refused: this key again
                        retry_from = i - 1;
                        --processed;
                        if (is_held) --held;
                        break;
                    }
                }
                if (!is_held && reader.epoch() != cache_.epoch()) {  // this key's fill may have dropped: read it again
                    retry_from = i - 1;
                    --processed;
                    break;
                }
            }
        }
        if (fatal) {
            {
                std::lock_guard lk{st_mu_};
                if (tiers_[tier].stop == Stop::kDone) tiers_[tier].stop = Stop::kNoTxn;
            }
            stop_.store(true);  // no read transaction now: none for the next key either
        } else if (retry_from < end) {
            // Give the unread rest back while nobody claimed past it; a lost tail is at most one chunk.
            size_t expect = end;
            (void)claim_.compare_exchange_weak(expect, retry_from);
        }
        did += processed;
        if (processed > 0) after_chunk_(tier, processed, reads, held);
    }
    return did;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
