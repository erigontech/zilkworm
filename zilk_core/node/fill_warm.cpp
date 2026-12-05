// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include "fill_warm.hpp"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>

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
constexpr size_t kCursorBytes = 48;
constexpr size_t kCursorValidAt = 8;
constexpr size_t kCursorKeyAt = 9;
constexpr size_t kCursorCrcAt = 41;

std::atomic<uint64_t> g_gen{0};

//! This thread's executions, flushed to the installed fill under g_fill_mu.
struct TlsFill {
    uint64_t gen{0};
    std::vector<evmc::bytes32> v;
    void flush() noexcept {
        if (v.empty()) return;
        // g_fill_mu makes the pointer load and note_code() safe against stop()+destruction.
        std::lock_guard lk{g_fill_mu};
        FillWarm* f = g_fill_warm.load(std::memory_order_relaxed);
        if (f != nullptr && f->gen() == gen) {
            try {
                for (const auto& h : v) f->note_code(h);
            } catch (...) {
            }
        }
        v.clear();
    }
    ~TlsFill() { flush(); }
};
thread_local TlsFill t_fill;

}  // namespace

void fill_note_code_(const evmc::bytes32& h) noexcept {
    if (g_fill_warm.load(std::memory_order_acquire) == nullptr) return;
    TlsFill& b = t_fill;
    const uint64_t e = g_fill_epoch.load(std::memory_order_relaxed);
    if (b.gen != e) {
        b.v.clear();
        b.gen = e;
    }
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

bool FillWarm::headroom_ok(const CgroupSample& s, uint64_t free_bytes) noexcept {
    if (free_bytes == 0 || s.max_b == 0 || s.max_b == UINT64_MAX) return true;  // no limit to keep
    if (s.cur_b == 0) return false;  // a missing memory.current: refuse rather than guess
    return s.max_b > s.cur_b && s.max_b - s.cur_b >= free_bytes;
}

FillWarm::FillWarm(HostDb& db, Config cfg, const std::atomic<bool>* busy, const std::atomic<bool>* yield,
                   std::vector<evmc::bytes32> recorded, bool start_thread)
    : db_{db}, cfg_{std::move(cfg)}, busy_{busy}, yield_{yield}, gen_{g_gen.fetch_add(1) + 1},
      recorded_{std::move(recorded)} {
    started_ = true;
    load_cursor_();
    {
        std::lock_guard lk{g_fill_mu};
        if (g_fill_warm.load(std::memory_order_relaxed) == nullptr) {
            g_fill_epoch.store(gen_, std::memory_order_relaxed);
            g_fill_warm.store(this, std::memory_order_release);
        } else {
            sys_println("{\"fillwarm\":\"hook_taken\"}");
        }
    }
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
    {
        // A flush mid-note_code() finishes first; after this no hook can still read `this`.
        std::lock_guard lk{g_fill_mu};
        FillWarm* me = this;
        (void)g_fill_warm.compare_exchange_strong(me, nullptr);
    }
    stop_.store(true, std::memory_order_relaxed);
    {
        std::lock_guard lk{cv_mu_};
    }
    cv_.notify_all();
    if (thread_.joinable()) thread_.join();
    persist_cursor();
}

void FillWarm::note_code(const evmc::bytes32& h) noexcept {
    try {
        const uint64_t f = WarmKey::code(h).fp();
        std::lock_guard lk{exec_mu_};
        if (exec_.size() >= kMaxExecCodes && exec_.find(f) == exec_.end()) return;
        Exec& e = exec_.try_emplace(f).first->second;
        e.h = h;
        ++e.n;
    } catch (...) {
    }
}

FillWarm::Stats FillWarm::stats() const {
    Stats s;
    s.codes = codes_.load(std::memory_order_relaxed);
    s.bytes = bytes_.load(std::memory_order_relaxed);
    s.paused = paused_.load(std::memory_order_relaxed);
    return s;
}

std::string FillWarm::json() const {
    const Stats s = stats();
    return ",\"fill\":{\"mib\":" + std::to_string(s.bytes >> 20) + ",\"codes\":" + std::to_string(s.codes) +
           ",\"paused\":" + (s.paused ? "1" : "0") + "}";
}

bool FillWarm::headroom_() const {
    if (cfg_.free_bytes == 0) return true;
    if (cfg_.cgroup) return headroom_ok(cfg_.cgroup(), cfg_.free_bytes);
    return headroom_ok(read_cgroup_counters(), cfg_.free_bytes);
}

bool FillWarm::in_priority_(const evmc::bytes32& h) const noexcept {
    return !priority_fp_.empty() && priority_fp_.find(WarmKey::code(h).fp()) != priority_fp_.end();
}

void FillWarm::build_priority_() noexcept {
    try {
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
        if (busy_now_()) {
            paused_.store(true, std::memory_order_relaxed);
            break;
        }
        const evmc::bytes32 h = priority_[pri_pos_++];
        ++b.examined;
        if (const auto c = db_.get_code(t, h); c && !c->empty()) {
            bytes_.fetch_add(touch_pages(c->data(), c->size()), std::memory_order_relaxed);
            codes_.fetch_add(1, std::memory_order_relaxed);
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
        if (busy_now_()) {
            paused_.store(true, std::memory_order_relaxed);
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
                bytes_.fetch_add(touch_pages(d.iov_base, d.iov_len), std::memory_order_relaxed);
                codes_.fetch_add(1, std::memory_order_relaxed);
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
    if (busy_now_() || !headroom_()) {
        paused_.store(true, std::memory_order_relaxed);
        return 0;
    }
    paused_.store(false, std::memory_order_relaxed);
    size_t did = 0;
    while (did < max_codes && !stop_.load(std::memory_order_relaxed)) {
        if (busy_now_() || !headroom_()) {
            paused_.store(true, std::memory_order_relaxed);
            break;
        }
        const size_t n = std::min(max_codes - did, cfg_.batch_keys);  // one bounded read txn
        if (pri_pos_ < priority_.size()) {
            const Batch b = priority_batch_(n);
            did += b.touched;
            if (b.examined == 0) break;
        } else {
            const Batch b = table_batch_(n);
            did += b.touched;
            if (b.wrapped) build_priority_();
            if (b.examined == 0) break;
        }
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
