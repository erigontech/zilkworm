// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include "fill_warm.hpp"

#include <algorithm>
#include <cmath>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <new>

#include <fcntl.h>
#include <pthread.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <zilk_core/print.hpp>
#include <zilk_core/node/cache_persist.hpp>  // crc32, le, Fd
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/pipeline_util.hpp>  // leave_engine_cpu, lower_io_priority, read_cgroup_counters
#include <zilk_core/node/warm_recorder.hpp>  // WarmKey::fp

namespace zilkworm::host {

namespace {

constexpr size_t kPage = 4096;
constexpr size_t kTlsBatch = 256;
constexpr size_t kRoundCodes = 4096;
constexpr std::chrono::seconds kPersistEvery{5};
constexpr char kCursorMagic[8] = {'Z', '6', 'M', 'F', 'I', 'L', 'W', '1'};
constexpr size_t kCursorBytes = 48;   //!< the walk position only: the budget is per process start
constexpr size_t kCursorValidAt = 8;
constexpr size_t kCursorKeyAt = 9;
constexpr size_t kCursorCrcAt = 41;
//! Published batches ~512 KiB at 256 codes of 32 B: a producer drops its batch
//! beyond this (counts are hints), so a paused fill cannot grow the queue.
constexpr size_t kMaxPubBatches = 64;

//! One thread's flushed notes, handed to the fill through g_pub.
struct PubBatch {
    PubBatch* next{nullptr};
    std::vector<evmc::bytes32> v;
};

std::atomic<PubBatch*> g_pub{nullptr};    //!< published, the fill drains with exchange(nullptr)
std::atomic<size_t> g_pub_count{0};       //!< batches in flight; kMaxPubBatches caps it

//! A producer: swap the thread's buffer into a fresh PubBatch and push it.
//! Lock-free; a batch beyond the cap is dropped (the counts are hints). No
//! buffer free list: a recycled node's pop is ABA-prone, and one allocation per
//! 256 notes is noise.
void publish(std::vector<evmc::bytes32>& v) noexcept {
    if (v.empty()) return;
    if (g_pub_count.load(std::memory_order_relaxed) >= kMaxPubBatches) return;
    PubBatch* b = new (std::nothrow) PubBatch();
    if (b == nullptr) return;
    try {
        b->v.swap(v);
        g_pub_count.fetch_add(1, std::memory_order_relaxed);
        b->next = g_pub.load(std::memory_order_relaxed);
        // release: the swap above is published to the consumer with the push
        while (!g_pub.compare_exchange_weak(b->next, b, std::memory_order_release)) {
        }
    } catch (...) {
        delete b;
    }
}

//! This thread's executions, flushed to the published stack.
struct TlsFill {
    std::vector<evmc::bytes32> v;
    void flush() noexcept {
        if (v.empty()) return;
        publish(v);
        v.clear();
    }
    ~TlsFill() { flush(); }
};
thread_local TlsFill t_fill;

//! This process's cgroup dir (v2 "0::/path", else the v1 memory controller); empty if unknown.
std::string cgroup_base(const std::string& root) {
    std::ifstream f(root + "/proc/self/cgroup");
    if (!f) return {};
    std::string line;
    std::string v1;
    while (std::getline(f, line)) {
        const auto p1 = line.find(':');
        if (p1 == std::string::npos) continue;
        const auto p2 = line.find(':', p1 + 1);
        if (p2 == std::string::npos) continue;
        if (p1 == 1 && line[0] == '0' && line[p1 + 1] == ':')  // v2 unified: "0::/path"
            return root + "/sys/fs/cgroup" + line.substr(p2 + 1);
        if (v1.empty() && line.substr(p1 + 1, p2 - p1 - 1).find("memory") != std::string::npos)
            v1 = root + "/sys/fs/cgroup/memory" + line.substr(p2 + 1);
    }
    return v1;
}

//! One pressure file's "some avg10", percent; < 0 when unreadable.
double pressure_some10(const std::string& path) {
    std::ifstream f(path);
    std::string line;
    while (f && std::getline(f, line)) {
        if (line.rfind("some ", 0) != 0) continue;
        const auto p = line.find("avg10=");
        if (p == std::string::npos) return -1.0;
        return std::strtod(line.c_str() + p + 6, nullptr);
    }
    return -1.0;
}

//! /proc/meminfo's MemAvailable in bytes; nullopt when unreadable.
std::optional<uint64_t> read_mem_available(const std::string& root) noexcept {
    try {
        std::ifstream f(root + "/proc/meminfo");
        if (!f) return std::nullopt;
        std::string line;
        while (std::getline(f, line)) {
            if (line.rfind("MemAvailable:", 0) != 0) continue;
            const char* p = line.c_str() + 13;
            char* end = nullptr;
            const uint64_t kb = std::strtoull(p, &end, 10);
            if (end == p) return std::nullopt;
            return kb * 1024;
        }
    } catch (...) {
    }
    return std::nullopt;
}

}  // namespace

void fill_note_code_(const evmc::bytes32& h) noexcept {
    TlsFill& b = t_fill;
    try {
        b.v.push_back(h);
        if (b.v.size() >= kTlsBatch) b.flush();
    } catch (...) {
    }
}

std::vector<evmc::bytes32> FillWarm::rank_codes(const std::vector<evmc::bytes32>& recorded,
                                               const std::vector<std::pair<evmc::bytes32, uint64_t>>& executed) {
    std::vector<evmc::bytes32> out;
    out.reserve(recorded.size() + executed.size());
    std::unordered_set<uint64_t> seen;
    seen.reserve((recorded.size() + executed.size()) * 2);
    for (const auto& h : recorded) {
        if (seen.insert(WarmKey::code(h).fp()).second) out.push_back(h);
    }
    std::vector<std::pair<evmc::bytes32, uint64_t>> ex;
    ex.reserve(executed.size());
    for (const auto& [h, n] : executed)
        if (n != 0) ex.push_back({h, n});
    std::sort(ex.begin(), ex.end(), [](const auto& a, const auto& b) {
        if (a.second != b.second) return a.second > b.second;
        return std::memcmp(a.first.bytes, b.first.bytes, 32) < 0;
    });
    for (const auto& [h, n] : ex) {
        if (seen.insert(WarmKey::code(h).fp()).second) out.push_back(h);
    }
    return out;
}

bool FillWarm::headroom_ok(const CgroupSample& s, std::optional<uint64_t> mem_available,
                            uint64_t free_bytes) noexcept {
    if (free_bytes == 0) return true;
    const bool limit = s.max_b != 0 && s.max_b != UINT64_MAX;
    if (limit && s.cur_b != 0) return s.max_b > s.cur_b && s.max_b - s.cur_b >= free_bytes;
    if (mem_available) return *mem_available >= free_bytes;
    return true;  // neither source readable: the flag's opt-in is the only guard
}

FillWarm::FillWarm(HostDb& db, Config cfg, const std::atomic<bool>* busy, const std::atomic<bool>* yield,
                   std::vector<evmc::bytes32> recorded, bool start_thread)
    : db_{db}, cfg_{std::move(cfg)}, busy_{busy}, yield_{yield}, recorded_{std::move(recorded)} {
    started_ = true;
    last_busy_ = now_() - std::chrono::milliseconds(static_cast<int64_t>(cfg_.quiet_s * 1000.0));  // a fresh start is quiet
    load_cursor_();
    g_fill_on.store(true, std::memory_order_relaxed);
    build_priority_();
    if (start_thread) {
        try {
            thread_ = std::thread([this] { run(); });
        } catch (...) {
            sys_println("{\"fillwarm\":\"thread_start_failed\"}");
        }
    }
}

FillWarm::~FillWarm() { stop(); }

void FillWarm::stop() noexcept {
    if (!started_ || stopped_) return;
    stopped_ = true;
    g_fill_on.store(false, std::memory_order_relaxed);
    stop_.store(true, std::memory_order_relaxed);
    {
        std::lock_guard lk{cv_mu_};
    }
    cv_.notify_all();
    if (thread_.joinable()) thread_.join();
    (void)drain_published_();  // the last flushes of threads that outlived the loop
    persist_cursor();
}

void FillWarm::note_code(const evmc::bytes32& h) noexcept {
    try {
        std::lock_guard lk{exec_mu_};
        count_one_(h);
    } catch (...) {
    }
}

void FillWarm::flush_this_thread() { t_fill.flush(); }

void FillWarm::count_one_(const evmc::bytes32& h) noexcept {  // exec_mu_ held
    const uint64_t f = WarmKey::code(h).fp();
    if (exec_.size() >= kMaxExecCodes && exec_.find(f) == exec_.end()) return;
    Exec& e = exec_.try_emplace(f).first->second;
    e.h = h;
    ++e.n;
}

size_t FillWarm::drain_published_() noexcept {
    PubBatch* b = g_pub.exchange(nullptr, std::memory_order_acq_rel);
    size_t n = 0;
    while (b != nullptr) {
        PubBatch* next = b->next;
        try {  // a counting failure (bad_alloc) must not leak the node or its slot
            std::lock_guard lk{exec_mu_};
            for (const auto& h : b->v) {
                const uint64_t f = WarmKey::code(h).fp();
                if (exec_.size() >= kMaxExecCodes && exec_.find(f) == exec_.end()) continue;
                Exec& e = exec_.try_emplace(f).first->second;
                e.h = h;
                ++e.n;
                ++n;
            }
        } catch (...) {
        }
        delete b;
        g_pub_count.fetch_sub(1, std::memory_order_relaxed);
        b = next;
    }
    return n;
}

uint64_t FillWarm::exec_count_for_test(const evmc::bytes32& h) {
    (void)drain_published_();
    std::lock_guard lk{exec_mu_};
    const auto it = exec_.find(WarmKey::code(h).fp());
    return it == exec_.end() ? 0 : it->second.n;
}

FillWarm::Stats FillWarm::stats() const {
    Stats s;
    s.codes = codes_.load(std::memory_order_relaxed);
    s.bytes = bytes_.load(std::memory_order_relaxed);
    s.throttled_ms = throttled_ms_.load(std::memory_order_relaxed);
    s.paused = paused_.load(std::memory_order_relaxed);
    return s;
}

std::string FillWarm::json() const {
    const Stats s = stats();
    const uint64_t spent = budget_spent_.load(std::memory_order_relaxed);
    const uint64_t left = cfg_.max_bytes == 0 ? 0
                          : (spent < cfg_.max_bytes ? (cfg_.max_bytes - spent) >> 20 : 0);
    return ",\"fill\":{\"mib\":" + std::to_string(s.bytes >> 20) + ",\"codes\":" + std::to_string(s.codes) +
           ",\"paused\":" + (s.paused ? "1" : "0") + ",\"throttled_ms\":" + std::to_string(s.throttled_ms) +
           ",\"budget_left_mib\":" + std::to_string(left) + "}";
}

bool FillWarm::headroom_() const {
    if (cfg_.free_bytes == 0) return true;
    const CgroupSample s = cfg_.cgroup ? cfg_.cgroup() : read_cgroup_counters();
    const bool limit = s.max_b != 0 && s.max_b != UINT64_MAX;
    if (limit && s.cur_b != 0) return headroom_ok(s, std::nullopt, cfg_.free_bytes);
    return headroom_ok(s, read_mem_available(cfg_.mem_root), cfg_.free_bytes);
}

//! The node's own cgroup io.pressure "some avg10", percent; /proc/pressure/io
//! as the fallback; nullopt when neither is readable (the caller backs off).
std::optional<double> FillWarm::io_pressure_some10_() const noexcept {
    try {
        const std::string base = cgroup_base(cfg_.mem_root);
        if (!base.empty()) {
            const double v = pressure_some10(base + "/io.pressure");
            if (v >= 0.0) return v;
        }
        const double v = pressure_some10(cfg_.mem_root + "/proc/pressure/io");
        if (v >= 0.0) return v;
    } catch (...) {
    }
    return std::nullopt;
}

bool FillWarm::paused_by_load_(std::chrono::steady_clock::time_point now) {
    if (busy_now_()) {
        last_busy_ = now;
        return true;
    }
    if (cfg_.quiet_s > 0 &&
        now - last_busy_ < std::chrono::milliseconds(static_cast<int64_t>(cfg_.quiet_s * 1000.0)))
        return true;
    if (cfg_.psi_max10 <= 0) return false;
    const auto psi = io_pressure_some10_();
    return !psi.has_value() || *psi > cfg_.psi_max10;  // unreadable: back off, never read blind
}

//! The rate cap: a token bucket of `mibps` bytes a second with a one-second
//! burst. The bucket stops at the burst while paused, so a long pause earns one
//! second of credit, not a free run of the table.
std::chrono::milliseconds FillWarm::rate_wait_(uint64_t bytes,
                                             std::chrono::steady_clock::time_point now) noexcept {
    if (cfg_.mibps <= 0 || bytes == 0) return {};
    const double rate_bps = cfg_.mibps * 1048576.0;
    const double burst = rate_bps;  // one second of the rate
    if (!rate_init_) {
        rate_init_ = true;
        rate_tokens_ = burst;
        rate_last_ = now;
    } else {
        const double refill = rate_bps * std::chrono::duration<double>(now - rate_last_).count();
        rate_tokens_ = std::min(burst, rate_tokens_ + refill);
        rate_last_ = now;
    }
    std::chrono::milliseconds wait{};
    double need = 0.0;
    if (rate_tokens_ >= static_cast<double>(bytes)) {
        rate_tokens_ -= static_cast<double>(bytes);
    } else {
        need = static_cast<double>(bytes) - rate_tokens_;
        wait = std::chrono::milliseconds(static_cast<int64_t>(std::ceil(need / rate_bps * 1000.0)));
    }
    std::chrono::milliseconds slept{0};
    if (wait > std::chrono::milliseconds::zero()) {
        try {
            if (cfg_.sleep) {
                slept = cfg_.sleep(wait);
            } else {  // slices: a stop or a payload cuts the wait short
                for (auto left = wait; left > std::chrono::milliseconds::zero() &&
                                       !stop_.load(std::memory_order_relaxed);) {
                    if (busy_now_()) {
                        last_busy_ = now_();
                        break;
                    }
                    const auto slice = std::min(left, std::chrono::milliseconds(50));
                    std::this_thread::sleep_for(slice);
                    left -= slice;
                    slept += slice;
                }
            }
        } catch (...) {
        }
    }
    if (slept < wait) {  // cut: the remaining deficit carries to the next batch
        rate_tokens_ = -(need - rate_bps * std::chrono::duration<double>(slept).count());
        rate_last_ = now + slept;
    } else if (wait > std::chrono::milliseconds::zero()) {
        rate_tokens_ = 0;
        rate_last_ = now + wait;  // the wait is the refill: the next batch starts from empty
    }
    slept = std::max(std::chrono::milliseconds::zero(), std::min(slept, wait));
    throttled_ms_.fetch_add(static_cast<uint64_t>(slept.count()), std::memory_order_relaxed);
    return slept;
}

bool FillWarm::budget_hit_() noexcept {
    if (cfg_.max_bytes == 0 ||
        budget_spent_.load(std::memory_order_relaxed) < cfg_.max_bytes) return false;
    done_ = true;
    return true;
}

bool FillWarm::in_priority_(const evmc::bytes32& h) const noexcept {
    return !priority_fp_.empty() && priority_fp_.find(WarmKey::code(h).fp()) != priority_fp_.end();
}

void FillWarm::build_priority_() noexcept {
    try {
        (void)drain_published_();
        std::vector<std::pair<evmc::bytes32, uint64_t>> ex;
        {
            std::lock_guard lk{exec_mu_};
            ex.reserve(exec_.size());
            for (const auto& [f, e] : exec_) ex.push_back({e.h, e.n});
        }
        priority_ = rank_codes(recorded_, ex);
        priority_fp_.clear();
        priority_fp_.reserve(priority_.size() * 2);
        for (const auto& h : priority_) priority_fp_.insert(WarmKey::code(h).fp());
        pri_pos_ = 0;
    } catch (...) {
        priority_.clear();
        priority_fp_.clear();
        pri_pos_ = 0;
    }
}

uint64_t FillWarm::touch_pages(const void* base, size_t n) noexcept {
    if (base == nullptr || n == 0) return 0;
    const auto* p = static_cast<const uint8_t*>(base);
    volatile uint8_t sink = 0;  // a view into the map: each page must be read to be touched
    for (size_t i = 0; i < n; i += kPage) sink = static_cast<uint8_t>(sink ^ p[i]);
    sink = static_cast<uint8_t>(sink ^ p[n - 1]);
    return (static_cast<uint64_t>(n) + kPage - 1) / kPage * kPage;
}

FillWarm::Batch FillWarm::priority_batch_(size_t max_keys) {
    Batch b;
    if (max_keys == 0 || pri_pos_ >= priority_.size()) return b;
    auto rt = db_.begin_read();
    if (!rt) return b;
    HostDb::Txn t = std::move(*rt);
    const auto t0 = std::chrono::steady_clock::now();
    while (pri_pos_ < priority_.size() && b.examined < max_keys && !stop_.load(std::memory_order_relaxed)) {
        const bool busy = busy_now_();
        if (busy || budget_hit_()) {
            if (busy) paused_.store(true, std::memory_order_relaxed);
            break;
        }
        const evmc::bytes32 h = priority_[pri_pos_++];
        ++b.examined;
        if (const auto c = db_.get_code(t, h); c && !c->empty()) {
            const uint64_t pages = touch_pages(c->data(), c->size());
            bytes_.fetch_add(pages, std::memory_order_relaxed);
            if (cfg_.max_bytes != 0) budget_spent_.fetch_add(pages, std::memory_order_relaxed);
            codes_.fetch_add(1, std::memory_order_relaxed);
            b.bytes += pages;
            ++b.touched;
            if (on_touch_for_test) on_touch_for_test(h);
        }
        if (std::chrono::steady_clock::now() - t0 >= cfg_.batch) break;
    }
    return b;
}

FillWarm::Batch FillWarm::table_batch_(size_t max_keys) {
    Batch b;
    if (max_keys == 0) return b;
    auto rt = db_.begin_read();
    if (!rt) return b;
    HostDb::Txn t = std::move(*rt);
    MDBX_cursor* c = nullptr;
    if (mdbx_cursor_open(t.raw(), db_.code_dbi(), &c) != MDBX_SUCCESS) return b;

    MDBX_val k{}, d{};
    const bool from_cursor = have_cursor_;
    int rc;
    if (from_cursor) {
        k.iov_base = cursor_key_.bytes;  // the search key: mdbx answers the least key >= it
        k.iov_len = sizeof cursor_key_.bytes;
        rc = mdbx_cursor_get(c, &k, &d, MDBX_SET_LOWERBOUND);
        if (rc == MDBX_SUCCESS && k.iov_len == 32 && std::memcmp(k.iov_base, cursor_key_.bytes, 32) == 0)
            rc = mdbx_cursor_get(c, &k, &d, MDBX_NEXT);
    } else {
        rc = mdbx_cursor_get(c, &k, &d, MDBX_FIRST);
    }
    const auto t0 = std::chrono::steady_clock::now();
    while (rc == MDBX_SUCCESS && b.examined < max_keys && !stop_.load(std::memory_order_relaxed)) {
        const bool busy = busy_now_();
        if (busy || budget_hit_()) {
            if (busy) paused_.store(true, std::memory_order_relaxed);
            break;
        }
        ++b.examined;
        if (k.iov_len == 32) {
            evmc::bytes32 h{};
            std::memcpy(h.bytes, k.iov_base, 32);
            cursor_key_ = h;
            have_cursor_ = true;
            cursor_dirty_ = true;
            if (!in_priority_(h)) {
                const uint64_t pages = touch_pages(d.iov_base, d.iov_len);
                bytes_.fetch_add(pages, std::memory_order_relaxed);
                if (cfg_.max_bytes != 0) budget_spent_.fetch_add(pages, std::memory_order_relaxed);
                codes_.fetch_add(1, std::memory_order_relaxed);
                b.bytes += pages;
                ++b.touched;
                if (on_touch_for_test) on_touch_for_test(h);
                if (std::chrono::steady_clock::now() - t0 >= cfg_.batch) break;
            }
        }
        rc = mdbx_cursor_get(c, &k, &d, MDBX_NEXT);
    }
    if (rc == MDBX_NOTFOUND && (from_cursor || b.examined > 0)) {  // past the end: the next round starts at the top
        have_cursor_ = false;
        cursor_dirty_ = true;
        b.wrapped = true;
    }
    mdbx_cursor_close(c);
    return b;
}

size_t FillWarm::fill_some(size_t max_codes) {
    if (max_codes == 0 || stop_.load(std::memory_order_relaxed)) return 0;
    // Before any return: the producers' batches must not hit the 64-batch cap
    // while the fill is paused through a payload.
    (void)drain_published_();
    if (done_) {
        paused_.store(false, std::memory_order_relaxed);
        return 0;
    }
    if (paused_by_load_(now_()) || !headroom_()) {
        paused_.store(true, std::memory_order_relaxed);
        return 0;
    }
    paused_.store(false, std::memory_order_relaxed);
    size_t did = 0;
    while (did < max_codes && !stop_.load(std::memory_order_relaxed)) {
        if (budget_hit_()) break;
        if (paused_by_load_(now_()) || !headroom_()) {
            paused_.store(true, std::memory_order_relaxed);
            break;
        }
        const size_t n = std::min(max_codes - did, cfg_.batch_keys);  // one bounded read txn
        Batch b;
        if (pri_pos_ < priority_.size()) {
            b = priority_batch_(n);
        } else {
            b = table_batch_(n);
            if (b.wrapped) build_priority_();
        }
        did += b.touched;
        (void)rate_wait_(b.bytes, now_());  // --fill-warm-mibps
        if (b.examined == 0) break;
    }
    maybe_persist_();
    return did;
}

void FillWarm::load_cursor_() noexcept {
    if (cfg_.cursor_path.empty()) return;
    try {
        cache_persist::detail::Fd fd{::open(cfg_.cursor_path.c_str(), O_RDONLY | O_CLOEXEC)};
        if (fd.fd < 0) return;
        uint8_t b[kCursorBytes] = {};
        size_t off = 0;
        while (off < kCursorBytes) {
            const ssize_t r = ::read(fd.fd, b + off, kCursorBytes - off);
            if (r <= 0) break;
            off += static_cast<size_t>(r);
        }
        if (off != kCursorBytes || std::memcmp(b, kCursorMagic, 8) != 0 ||
            cache_persist::detail::get_le32(b + kCursorCrcAt) !=
                cache_persist::detail::crc32(b, kCursorCrcAt))
            return;
        have_cursor_ = b[kCursorValidAt] == 1;
        if (have_cursor_) std::memcpy(cursor_key_.bytes, b + kCursorKeyAt, 32);
    } catch (...) {
    }
}

void FillWarm::persist_cursor() noexcept {
    if (cfg_.cursor_path.empty()) return;
    try {
        std::error_code ec;
        const std::filesystem::path p{cfg_.cursor_path};
        if (p.has_parent_path()) std::filesystem::create_directories(p.parent_path(), ec);
        uint8_t b[kCursorBytes] = {};
        std::memcpy(b, kCursorMagic, 8);
        b[kCursorValidAt] = have_cursor_ ? 1 : 0;
        if (have_cursor_) std::memcpy(b + kCursorKeyAt, cursor_key_.bytes, 32);
        cache_persist::detail::put_le32(b + kCursorCrcAt, cache_persist::detail::crc32(b, kCursorCrcAt));
        const std::string tmp = cfg_.cursor_path + ".tmp";
        cache_persist::detail::Fd fd{::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644)};
        if (fd.fd < 0) return;
        bool ok = cache_persist::detail::write_exact(fd.fd, b, kCursorBytes) == 0 && ::fsync(fd.fd) == 0 &&
                  fd.close_now() == 0;
        if (ok) ok = ::rename(tmp.c_str(), cfg_.cursor_path.c_str()) == 0;
        if (!ok) (void)!::unlink(tmp.c_str());
        cursor_dirty_ = !ok;
    } catch (...) {
    }
}

void FillWarm::maybe_persist_() noexcept {
    if (!cursor_dirty_) return;
    const auto now = std::chrono::steady_clock::now();
    if (now - last_persist_ < kPersistEvery) return;
    last_persist_ = now;
    persist_cursor();
}

void FillWarm::run() noexcept {
    leave_engine_cpu(cfg_.engine_cpu);
#ifdef __linux__
    (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), 19);
    lower_io_priority();
    (void)pthread_setname_np(pthread_self(), "z6m-fillwarm");
#endif
    uint64_t thrown = 0;
    while (!stop_.load(std::memory_order_relaxed)) {
        try {
            const size_t did = fill_some(kRoundCodes);
            std::unique_lock lk{cv_mu_};
            cv_.wait_for(lk, std::chrono::milliseconds(did > 0 ? 10 : 100), [this] { return stop_.load(); });
        } catch (...) {
            ++thrown;  // first and then rarely: a loop that throws every round must not flood the log
            if (thrown == 1 || thrown % 1000 == 0)
                sys_println("{\"fillwarm\":\"exception\",\"n\":" + std::to_string(thrown) + "}");
            std::unique_lock lk{cv_mu_};
            cv_.wait_for(lk, std::chrono::milliseconds(500), [this] { return stop_.load(); });
        }
    }
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
