// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#ifdef HOST_EXEC

#include "warm_recorder.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdio>
#include <cstdlib>

#include <fcntl.h>
#include <pthread.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <zilk_core/print.hpp>
#include <zilk_core/node/arm_draw.hpp>
#include <zilk_core/node/cache_persist.hpp>  // crc32, le put/get, Fd
#include <zilk_core/node/memory_budget.hpp>
#include <zilk_core/node/pipeline_util.hpp>  // major_faults, leave_engine_cpu

namespace zilkworm::host {

namespace {

namespace cpd = cache_persist::detail;

constexpr char kMagic[8] = {'Z', '6', 'M', 'W', 'R', 'C', '1', 0};
constexpr uint32_t kVersion = 1;
constexpr uint32_t kVersionW = 2;  // v1 + the w bit in the key's pad[0], bit 0
constexpr size_t kHeaderCrcAt = 36;
constexpr size_t kTlsBatch = 1024;
constexpr size_t kMaxPending = size_t{1} << 20;  // notes waiting for the recorder thread (~64 MB)
constexpr uint64_t kMaxFileKeys = uint64_t{1} << 24;

std::atomic<uint64_t> g_gen{0};

uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdull;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ull;
    return x ^ (x >> 33);
}

uint64_t est_bytes(const WarmNote& n) noexcept {
    if (n.key.kind != WarmKey::kCode || n.size == 0) return WarmRecorder::kKeyBytes;
    return (uint64_t{n.size} + 4095) / 4096 * 4096;
}

void put_u64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}
uint64_t get_u64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= uint64_t{p[i]} << (8 * i);
    return v;
}
void put_u32(uint8_t* p, uint32_t v) {
    for (int i = 0; i < 4; ++i) p[i] = static_cast<uint8_t>(v >> (8 * i));
}
uint32_t get_u32(const uint8_t* p) {
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= uint32_t{p[i]} << (8 * i);
    return v;
}

uint32_t ms_since(std::chrono::steady_clock::time_point t0) {
    return static_cast<uint32_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count());
}

struct TlsBuf {
    uint64_t gen{0};
    std::vector<WarmNote> v;
    std::vector<WarmKey> m;  // store misses: the hit-share meters, applied at the flush
    void flush() noexcept {
        if (v.empty() && m.empty()) return;
        // g_warm_mu makes the pointer load and the take()/miss() safe against stop()+destruction.
        std::lock_guard lk{g_warm_mu};
        WarmRecorder* r = g_warm_rec.load(std::memory_order_relaxed);
        if (r != nullptr && r->gen() == gen) {
            try {
                for (const WarmKey& k : m) r->miss(k);
                if (!v.empty()) r->take(std::move(v));
            } catch (...) {
            }
        }
        m.clear();
        v = std::vector<WarmNote>{};
    }
    ~TlsBuf() { flush(); }
};
thread_local TlsBuf t_buf;

}  // namespace

uint64_t WarmKey::fp() const noexcept {
    uint64_t w[7];
    static_assert(sizeof w == sizeof(WarmKey));
    std::memcpy(w, this, sizeof w);
    uint64_t h = 0x9E3779B97F4A7C15ull;
    for (uint64_t x : w) h = mix64(h ^ x);
    return h | 1;
}

void warm_note_(const WarmKey& k, uint32_t size) noexcept {
    if (g_warm_rec.load(std::memory_order_acquire) == nullptr) return;
    TlsBuf& b = t_buf;
    const uint64_t e = g_warm_epoch.load(std::memory_order_relaxed);
    if (b.gen != e) {
        b.v.clear();
        b.m.clear();
        b.gen = e;
    }
    try {
        if (b.v.capacity() == 0) b.v.reserve(kTlsBatch);
        b.v.push_back(WarmNote{k, size});
        if (b.v.size() >= kTlsBatch) b.flush();
    } catch (...) {
    }
}

void warm_miss_(const WarmKey& k) noexcept {
    if (g_warm_rec.load(std::memory_order_acquire) == nullptr) return;
    TlsBuf& b = t_buf;
    const uint64_t e = g_warm_epoch.load(std::memory_order_relaxed);
    if (b.gen != e) {
        b.v.clear();
        b.m.clear();
        b.gen = e;
    }
    try {
        if (b.m.capacity() == 0) b.m.reserve(kTlsBatch);
        b.m.push_back(k);
        if (b.m.size() >= kTlsBatch) b.flush();
    } catch (...) {
    }
}

void WarmRecorder::flush_this_thread() { t_buf.flush(); }

WarmRecorder::WarmRecorder(HostDb& db, Config cfg, const std::atomic<bool>* busy, const std::atomic<bool>* yield)
    : db_{db}, cfg_{std::move(cfg)}, busy_{busy}, yield_{yield}, gen_{g_gen.fetch_add(1) + 1} {}

WarmRecorder::~WarmRecorder() { (void)stop(); }

uint64_t WarmRecorder::budget() const {
    if (cfg_.budget_bytes > 0) return cfg_.budget_bytes;
    const uint64_t total = read_mem_sample(cfg_.mem_root).total;
    return total > 0 ? total / kBudgetDiv : uint64_t{1} << 30;
}

double WarmRecorder::decayed_(const Ent& e, uint64_t h) const noexcept {
    if (h <= e.last || cfg_.halflife_blocks <= 0) return static_cast<double>(e.score);
    return static_cast<double>(e.score) * std::exp2(-static_cast<double>(h - e.last) / cfg_.halflife_blocks);
}

void WarmRecorder::take(std::vector<WarmNote>&& v) {
    std::lock_guard lk{pend_mu_};
    if (pending_notes_ + v.size() > kMaxPending) {
        dropped_.fetch_add(v.size(), std::memory_order_relaxed);
        return;
    }
    pending_notes_ += v.size();
    pending_.push_back(std::move(v));
}

void WarmRecorder::drain() {
    std::vector<std::vector<WarmNote>> got;
    {
        std::lock_guard lk{pend_mu_};
        got.swap(pending_);
        pending_notes_ = 0;
    }
    const uint64_t h = height_.load(std::memory_order_relaxed);
    std::lock_guard lk{map_mu_};
    for (const auto& batch : got) {
        for (const WarmNote& n : batch) {
            if (n.w != 0) {  // a write mark: the entry a read made, not a read
                if (const auto it = map_.find(n.key); it != map_.end()) it->second.w = true;
                continue;
            }
            auto [it, fresh] = map_.try_emplace(n.key);
            Ent& e = it->second;
            e.score = fresh ? 1.0f : static_cast<float>(decayed_(e, h) + 1.0);
            e.last = std::max(e.last, h);
            if (n.size != 0) e.size = n.size;
        }
    }
    if (map_.size() > cfg_.max_keys) prune_(h);
    keys_.store(map_.size(), std::memory_order_relaxed);
}

void WarmRecorder::prune_(uint64_t h) {
    std::vector<double> s;
    s.reserve(map_.size());
    for (const auto& [k, e] : map_) s.push_back(decayed_(e, h));
    const size_t keep = cfg_.max_keys / 2;
    std::nth_element(s.begin(), s.begin() + static_cast<std::ptrdiff_t>(s.size() - keep), s.end());
    const double cut = s[s.size() - keep];
    for (auto it = map_.begin(); it != map_.end();) {
        if (decayed_(it->second, h) < cut && map_.size() > keep) it = map_.erase(it);
        else ++it;
    }
}

//! O_DIRECT: the pwrite's size and offset and the buffer's address are 4096-aligned. EINTR retries the same
//! aligned write; a short write leaves an unaligned remainder, which goes through a plain descriptor at its
//! offset, as does the tail (< 4096 B). The file is byte-identical to the buffered write.
bool WarmRecorder::write_direct_(int fd, const char* path, const uint8_t* buf, size_t n, std::string& why) {
    constexpr size_t kBlock = 4096;
    constexpr size_t kChunkIo = 1u << 20;
    const size_t body = n - n % kBlock;
    const size_t chunk = body == 0 ? kBlock : std::min(kChunkIo, body);
    void* raw = nullptr;
    if (::posix_memalign(&raw, kBlock, chunk) != 0) {
        why = "aligned buffer failed";
        return false;
    }
    auto* p = static_cast<uint8_t*>(raw);
    int plain = -1;  // a short write's remainder and the tail: plain, unaligned offsets are fine here
    bool ok = true;
    for (size_t off = 0; ok && off < body;) {
        const size_t len = std::min(chunk, body - off);
        std::memcpy(p, buf + off, len);
        const ssize_t w = cfg_.snap_direct_fail_at == static_cast<int64_t>(off)  // test: a full disk at this chunk
                              ? (errno = ENOSPC, ssize_t{-1})
                              : ::pwrite(fd, p, len, static_cast<off_t>(off));
        if (w < 0 && errno == EINTR) continue;  // nothing written: the same aligned write again
        if (w == static_cast<ssize_t>(len)) {
            off += len;
            continue;
        }
        if (w > 0) {
            if (plain < 0) plain = ::open(path, O_WRONLY | O_CLOEXEC);
            const size_t rest = len - static_cast<size_t>(w);
            if (plain >= 0 && ::pwrite(plain, p + w, rest, static_cast<off_t>(off + static_cast<size_t>(w))) ==
                                 static_cast<ssize_t>(rest)) {
                off += len;
                continue;
            }
        }
        ok = false;
    }
    if (ok && body < n) {
        if (plain < 0) plain = ::open(path, O_WRONLY | O_CLOEXEC);
        ok = plain >= 0 && ::pwrite(plain, buf + body, n - body, static_cast<off_t>(body)) ==
                                 static_cast<ssize_t>(n - body);
    }
    if (plain >= 0) (void)!::close(plain);
    std::free(raw);
    if (!ok) {
        why = "write failed";
        return false;
    }
    return true;
}

WarmRecorder::Dump WarmRecorder::dump() noexcept {
    Dump d;
    const auto t0 = std::chrono::steady_clock::now();
    const uint64_t at = height_.load(std::memory_order_relaxed);  // the block the snapshot's pressure follows
    d.seq = snap_seq_++;  // every attempt draws and logs, a failed one too
    d.io = cfg_.snap_io == SnapIo::kRandom
           ? (warm_snap_io_arm(d.seq) ? SnapIo::kDirect : SnapIo::kBuffered)
           : cfg_.snap_io;
    try {
        drain();
        const auto head = store_head_();  // the committed head: never ahead of the store
        if (!head) {
            d.why = "no read txn";
            return d;
        }
        d.head = *head;
        const auto rows = ranked_(std::max(height_.load(std::memory_order_relaxed), d.head), SIZE_MAX);
        std::vector<uint8_t> buf(kHeaderBytes + rows.size() * kRecordBytes, 0);
        uint8_t* p = buf.data() + kHeaderBytes;
        for (const auto& [n, score] : rows) {
            std::memcpy(p, &n.key, sizeof(WarmKey));
            if (cfg_.track_writes && n.w != 0) p[offsetof(WarmKey, pad)] = 1;
            put_u32(p + 56, n.size);
            const float f = static_cast<float>(score);
            uint32_t fb;
            std::memcpy(&fb, &f, 4);
            put_u32(p + 60, fb);
            p += kRecordBytes;
        }
        std::memcpy(buf.data(), kMagic, 8);
        // --warm-refill off: v1, which builds before v2 still load (they refuse v2 as "bad header").
        put_u32(buf.data() + 8, cfg_.track_writes ? kVersionW : kVersion);
        put_u32(buf.data() + 12, static_cast<uint32_t>(kRecordBytes));
        put_u64(buf.data() + 16, rows.size());
        put_u64(buf.data() + 24, d.head);
        put_u32(buf.data() + 32, cpd::crc32(buf.data() + kHeaderBytes, buf.size() - kHeaderBytes));
        put_u32(buf.data() + kHeaderCrcAt, cpd::crc32(buf.data(), kHeaderCrcAt));
        std::error_code ec;
        std::filesystem::create_directories(cfg_.dir, ec);
        const auto tmp = file().string() + ".tmp";
        bool wrote = false;
        if (d.io == SnapIo::kDirect) {
            {
                cpd::Fd dfd{::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_DIRECT | O_CLOEXEC, 0644)};
                if (dfd.fd < 0) {
                    d.why = "open failed";
                } else {
                    wrote = write_direct_(dfd.fd, tmp.c_str(), buf.data(), buf.size(), d.why);
                    if (wrote && ::fsync(dfd.fd) != 0) {
                        d.why = "sync failed";
                        wrote = false;
                    }
                    if (wrote && dfd.close_now() != 0) {
                        d.why = "close failed";
                        wrote = false;
                    }
                }
            }
            if (!wrote) {  // no O_DIRECT here or a write error: retry the whole snapshot buffered (same bytes)
                d.io = SnapIo::kBuffered;
                if (snap_io_fallbacks_.fetch_add(1, std::memory_order_relaxed) == 0)
                    sys_println(std::string{"{\"warmrec\":\"snap_io_fallback\",\"why\":\""} + d.why + "\"}");
                d.why.clear();
            }
        }
        if (!wrote && d.io == SnapIo::kBuffered) {
            cpd::Fd fd{::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644)};
            if (fd.fd < 0) {
                d.why = "open " + tmp + " failed";
                return d;
            }
            size_t off = 0;
            while (off < buf.size()) {
                const ssize_t w = ::write(fd.fd, buf.data() + off, buf.size() - off);
                if (w <= 0) {
                    d.why = "write failed";
                    return d;
                }
                off += static_cast<size_t>(w);
            }
            if (::fsync(fd.fd) != 0 || fd.close_now() != 0) {
                d.why = "sync/rename failed";
                return d;
            }
            wrote = true;
        }
        if (!wrote) return d;
        if (::rename(tmp.c_str(), file().c_str()) != 0) {
            d.why = "sync/rename failed";
            return d;
        }
        {  // the rename is only as durable as the directory entry that names the file
            const cpd::Fd dird{::open(cfg_.dir.c_str(), O_RDONLY | O_CLOEXEC)};
            if (dird.fd >= 0) (void)!::fsync(dird.fd);
        }
        d.ok = true;
        d.keys = rows.size();
        d.bytes = buf.size();
        // the mode actually used (a fallback says buffered) and its window, published as one word
        snap_state_.store((at << 2) | static_cast<uint64_t>(d.io), std::memory_order_relaxed);
    } catch (...) {
        d.why = "exception";
    }
    d.ms = ms_since(t0);
    return d;
}

WarmRecordFile read_warm_record(const std::filesystem::path& file, uint64_t store_head, size_t max_rows,
                                uint64_t max_ahead) {
    constexpr size_t kHead = WarmRecorder::kHeaderBytes;
    constexpr size_t kRow = WarmRecorder::kRecordBytes;
    constexpr size_t kRecordBytes = kRow;  // the header names the row size it must match
    constexpr size_t kChunkRows = 16384;  // 1 MiB of records: the file streams, it is not held whole
    WarmRecordFile r;
    try {
        const cpd::Fd fd{::open(file.c_str(), O_RDONLY | O_CLOEXEC)};
        if (fd.fd < 0) {
            r.why = "no record";
            return r;
        }
        struct stat st{};
        if (::fstat(fd.fd, &st) != 0 || st.st_size < static_cast<off_t>(kHead)) {
            r.why = "short header";
            return r;
        }
        uint8_t h[kHead];
        if (int err = cpd::read_exact(fd.fd, h, kHead); err != 0) {
            r.why = std::string{"cannot read the header: "} + std::strerror(err);
            return r;
        }
        const uint32_t version = get_u32(h + 8);
        if (std::memcmp(h, kMagic, 8) != 0 || (version != kVersion && version != kVersionW) ||
            get_u32(h + 12) != kRecordBytes ||
            get_u32(h + kHeaderCrcAt) != cpd::crc32(h, kHeaderCrcAt)) {
            r.why = "bad header";
            return r;
        }
        const uint64_t n = get_u64(h + 16);
        r.head = get_u64(h + 24);
        if (n > kMaxFileKeys || static_cast<uint64_t>(st.st_size) != kHead + n * kRow) {
            r.why = "bad payload";
            return r;
        }
        r.ahead = r.head > store_head ? r.head - store_head : 0;  // an unwound store
        if (r.ahead > max_ahead) {
            r.why = "record head " + std::to_string(r.head) + " ahead of store head " + std::to_string(store_head);
            return r;
        }
        const uint64_t take = std::min<uint64_t>(n, max_rows);
        r.rows.reserve(static_cast<size_t>(take));
        std::vector<uint8_t> buf(kChunkRows * kRow);
        uint32_t crc = 0xFFFFFFFFu;
        uint64_t read_rows = 0;
        while (read_rows < take) {
            const uint64_t block = std::min<uint64_t>(kChunkRows, take - read_rows);
            if (int err = cpd::read_exact(fd.fd, buf.data(), static_cast<size_t>(block * kRow)); err != 0) {
                r.why = "bad payload";
                return r;
            }
            for (uint64_t j = 0; j < block; ++j) {
                const uint8_t* p = buf.data() + j * kRow;
                WarmNote w;
                std::memcpy(&w.key, p, sizeof(WarmKey));
                if (version == kVersionW) w.w = w.key.pad[0] & 1;
                w.key.pad[0] = 0;  // the key's identity has no flag in it
                if (w.key.kind >= WarmKey::kKinds) {
                    r.why = "bad kind";
                    return r;
                }
                w.size = get_u32(p + 56);
                const uint32_t fb = get_u32(p + 60);
                float f;
                std::memcpy(&f, &fb, 4);
                if (!std::isfinite(f) || f < 0) {
                    r.why = "bad score";
                    return r;
                }
                r.rows.push_back({w, f});
            }
            if (take == n) crc = cpd::crc32_update(crc, buf.data(), static_cast<size_t>(block * kRow));
            read_rows += block;
        }
        if (take == n && get_u32(h + 32) != (crc ^ 0xFFFFFFFFu)) {  // the whole payload: the checksum holds
            r.why = "bad payload";
            return r;
        }
        r.truncated = take < n;
        r.ok = true;
    } catch (...) {
        r.why = "exception";
    }
    return r;
}

WarmRecorder::Load WarmRecorder::load() noexcept {
    Load l;
    const auto t0 = std::chrono::steady_clock::now();
    try {
        l.budget = budget();
        const auto head = store_head_();
        if (!head) {
            l.why = "no read txn";
            return l;
        }
        l.store_head = *head;
        const WarmRecordFile rec = read_warm_record(file(), l.store_head, SIZE_MAX, cfg_.record_ahead_max);
        if (!rec.ok) {
            l.why = rec.why;
            return l;
        }
        l.head = rec.head;
        l.keys = rec.rows.size();
        std::vector<WarmNote> plan;
        uint64_t used = 0;
        for (const auto& [w, score] : rec.rows) {
            (void)score;
            const uint64_t b = est_bytes(w);
            if (used + b <= l.budget) {  // past one that does not fit, smaller ones still may
                plan.push_back(w);
                used += b;
            }
        }
        l.planned = plan.size();
        l.planned_bytes = used;
        {
            std::lock_guard lk{map_mu_};
            for (const auto& [w, score] : rec.rows) {
                if (map_.size() >= cfg_.max_keys) break;
                Ent& e = map_[w.key];
                e.score = score;
                e.size = w.size;
                e.last = std::min(l.head, l.store_head);  // last <= head
                e.w = cfg_.track_writes && w.w != 0;
            }
            keys_.store(map_.size(), std::memory_order_relaxed);
        }
        size_t cap = 16;
        while (cap < plan.size() * 2) cap <<= 1;
        std::vector<std::pair<uint64_t, uint32_t>> hit(cap, {0, 0});
        for (size_t i = 0; i < plan.size(); ++i) {
            const uint64_t f = plan[i].key.fp();
            size_t s = f & (cap - 1);
            while (hit[s].first != 0 && hit[s].first != f) s = (s + 1) & (cap - 1);
            if (hit[s].first == 0) hit[s] = {f, static_cast<uint32_t>(i)};
        }
        plan_ = std::move(plan);
        hit_ = std::move(hit);
        l.ok = true;
    } catch (...) {
        l.why = "exception";
    }
    l.ms = ms_since(t0);
    return l;
}

std::optional<uint64_t> WarmRecorder::store_head_() const {
    auto rt = db_.begin_read();
    if (!rt) return std::nullopt;
    return db_.get_meta(*rt).head;
}

int64_t WarmRecorder::rank_of_(uint64_t f) const noexcept {
    if (hit_.empty()) return -1;
    const size_t mask = hit_.size() - 1;
    for (size_t s = f & mask;; s = (s + 1) & mask) {
        if (hit_[s].first == f) return hit_[s].second;
        if (hit_[s].first == 0) return -1;
    }
}

void WarmRecorder::miss(const WarmKey& k) noexcept {
    m_rd_.fetch_add(1, std::memory_order_relaxed);
    if (hit_.empty()) return;  // no plan: the fp is used by nothing
    const int64_t r = rank_of_(k.fp());
    if (r < 0) return;
    m_rec_.fetch_add(1, std::memory_order_relaxed);
    if (static_cast<size_t>(r) < claim_.load(std::memory_order_relaxed)) m_warm_.fetch_add(1, std::memory_order_relaxed);
}

bool WarmRecorder::warm_one_(const HostDb::Txn& t, const WarmKey& k) const noexcept {
    try {
        switch (k.kind) {
            case WarmKey::kAccount:
                return db_.get_account(t, k.addr()).has_value();
            case WarmKey::kSlot:
                return db_.get_storage(t, k.addr(), k.word()).has_value();
            case WarmKey::kCode: {
                const auto c = db_.get_code(t, k.word());
                if (!c || c->empty()) return false;
                volatile uint8_t sink = 0;  // a view into the map: each page must be touched to be read
                for (size_t i = 0; i < c->size(); i += 4096) sink = static_cast<uint8_t>(sink ^ (*c)[i]);
                sink = static_cast<uint8_t>(sink ^ (*c)[c->size() - 1]);
                return true;
            }
            default:
                return false;
        }
    } catch (...) {
        return false;
    }
}

size_t WarmRecorder::rewarm_some(size_t max_keys) {
    size_t did = 0;
    const size_t n = plan_.size();
    uint64_t mf0 = major_faults(false);
    while (did < max_keys && !stop_.load(std::memory_order_relaxed)) {
        const size_t c = claim_.fetch_add(kChunk, std::memory_order_relaxed);
        if (c >= n) break;
        const size_t end = std::min(c + kChunk, n);
        std::optional<HostDb::Txn> t;
        const auto open = [&] {
            auto rt = db_.begin_read();
            if (rt) t.emplace(std::move(*rt));
            return t.has_value();
        };
        if (!open()) break;
        for (size_t i = c; i < end; ++i) {
            if (busy_now_()) {
                t.reset();  // pins no pages while the payload commits
                yields_.fetch_add(1, std::memory_order_relaxed);
                while (busy_now_() && !stop_.load(std::memory_order_relaxed))
                    std::this_thread::sleep_for(std::chrono::milliseconds(2));
                if (!open()) break;
            }
            (void)warm_one_(*t, plan_[i].key);
            done_bytes_.fetch_add(est_bytes(plan_[i]), std::memory_order_relaxed);
            ++did;
            if (done_.fetch_add(1, std::memory_order_relaxed) + 1 == n)
                rewarm_ms_.store(std::max<uint64_t>(1, ms_since(t_start_)), std::memory_order_relaxed);
        }
        const uint64_t mf = major_faults(false);
        majflt_.fetch_add(mf - mf0, std::memory_order_relaxed);
        mf0 = mf;
        if (!t) break;
    }
    return did;
}

std::vector<evmc::bytes32> WarmRecorder::code_keys() const {
    std::vector<evmc::bytes32> out;
    for (const auto& n : plan_)
        if (n.key.kind == WarmKey::kCode) out.push_back(n.key.word());
    return out;
}

WarmRecorder::Load WarmRecorder::start(bool threads) {
    if (started_) return {};
    started_ = true;
    t_start_ = std::chrono::steady_clock::now();
    Load l = load();
    {
        std::lock_guard lk{g_warm_mu};
        if (g_warm_rec.load(std::memory_order_relaxed) == nullptr) {
            g_warm_epoch.store(gen_, std::memory_order_relaxed);
            g_warm_rec.store(this, std::memory_order_release);
        } else {
            sys_println("{\"warmrec\":\"hook_taken\"}");  // one per process
        }
    }
    if (!threads) return l;
    try {
        if (!plan_.empty() && cfg_.page_rewarm) {
            const unsigned t = std::max(1u, cfg_.threads);
            for (unsigned i = 0; i < t; ++i) warmers_.emplace_back([this] { warm_loop_(); });
        }
        rec_ = std::thread([this] { rec_loop_(); });
    } catch (...) {
        sys_println("{\"warmrec\":\"thread_start_failed\"}");
    }
    return l;
}

void WarmRecorder::warm_loop_() noexcept {
#ifdef __linux__
    leave_engine_cpu(cfg_.engine_cpu);
    (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), 19);
    (void)pthread_setname_np(pthread_self(), "z6m-rewarm");
#endif
    try {
        (void)rewarm_some(SIZE_MAX);
    } catch (...) {
    }
}

void WarmRecorder::rec_loop_() noexcept {
#ifdef __linux__
    leave_engine_cpu(cfg_.engine_cpu);
    (void)setpriority(PRIO_PROCESS, static_cast<id_t>(syscall(SYS_gettid)), 19);
    (void)pthread_setname_np(pthread_self(), "z6m-warmrec");
#endif
    auto last = std::chrono::steady_clock::now();
    while (!stop_.load(std::memory_order_relaxed)) {
        {
            std::unique_lock lk{cv_mu_};
            cv_.wait_for(lk, std::chrono::milliseconds(100), [this] { return stop_.load(); });
        }
        if (stop_.load()) break;
        try {
            drain();
            if (cfg_.snapshot_s > 0 && !busy_now_() &&
                std::chrono::steady_clock::now() - last >= std::chrono::seconds(cfg_.snapshot_s)) {
                last = std::chrono::steady_clock::now();
                const Dump d = dump();
                // buffered (the default) keeps the line as it was; the arms name their mode, bytes and ordinal.
                const std::string io = cfg_.snap_io == SnapIo::kBuffered
                                           ? std::string{}
                                           : ",\"io\":\"" + std::string{snap_io_name(d.io)} +
                                                 "\",\"seq\":" + std::to_string(d.seq) + ",\"bytes\":" + std::to_string(d.bytes);
                sys_println(std::string{"{\"warmrec\":\"snapshot\",\"ok\":"} + (d.ok ? "true" : "false") +
                            ",\"head\":" + std::to_string(d.head) + ",\"keys\":" + std::to_string(d.keys) +
                            ",\"mib\":" + std::to_string(d.bytes >> 20) + ",\"ms\":" + std::to_string(d.ms) + io + "}");
            }
        } catch (...) {
        }
    }
}

WarmRecorder::Dump WarmRecorder::stop() noexcept {
    if (!started_ || stopped_) return {};
    stopped_ = true;
    {
        // Take g_warm_mu: a batched flush mid-take()/miss() finishes first; after this no hook can still read `this`.
        std::lock_guard lk{g_warm_mu};
        WarmRecorder* me = this;
        (void)g_warm_rec.compare_exchange_strong(me, nullptr);
    }
    stop_.store(true);
    {
        std::lock_guard lk{cv_mu_};
    }
    cv_.notify_all();
    for (auto& t : warmers_)
        if (t.joinable()) t.join();
    if (rec_.joinable()) rec_.join();
    return dump();
}

WarmRecorder::Stats WarmRecorder::stats() const {
    Stats s;
    s.planned = plan_.size();
    s.done = done_.load(std::memory_order_relaxed);
    s.done_bytes = done_bytes_.load(std::memory_order_relaxed);
    s.majflt = majflt_.load(std::memory_order_relaxed);
    s.keys = keys_.load(std::memory_order_relaxed);
    s.dropped = dropped_.load(std::memory_order_relaxed);
    s.yields = yields_.load(std::memory_order_relaxed);
    s.rewarm_ms = rewarm_ms_.load(std::memory_order_relaxed);
    return s;
}

size_t WarmRecorder::size() const {
    std::lock_guard lk{map_mu_};
    return map_.size();
}

std::vector<std::pair<WarmNote, float>> WarmRecorder::ranked_(uint64_t h, size_t max_rows) {
    std::vector<std::pair<double, WarmNote>> rows;
    {
        std::lock_guard lk{map_mu_};
        rows.reserve(map_.size());
        for (const auto& [k, e] : map_) rows.push_back({decayed_(e, h), WarmNote{k, e.size, e.w ? uint8_t{1} : uint8_t{0}}});
    }
    const auto before = [](const auto& a, const auto& b) {
        if (a.first != b.first) return a.first > b.first;
        return std::memcmp(&a.second.key, &b.second.key, sizeof(WarmKey)) < 0;
    };
    const size_t n = std::min(rows.size(), max_rows);
    std::partial_sort(rows.begin(), rows.begin() + static_cast<std::ptrdiff_t>(n), rows.end(), before);
    std::vector<std::pair<WarmNote, float>> out;
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) out.push_back({rows[i].second, static_cast<float>(rows[i].first)});
    return out;
}

std::vector<std::pair<WarmNote, float>> WarmRecorder::ranked(size_t max_rows) {
    drain();
    return ranked_(height_.load(std::memory_order_relaxed), max_rows);
}

void WarmRecorder::note_written(const BlockWriteSet& ws) {
    if (!cfg_.track_writes) return;
    std::vector<WarmNote> v;
    v.reserve(ws.accounts.size() + ws.storage.size());
    for (const auto& [a, row] : ws.accounts) v.push_back(WarmNote{WarmKey::account(a), 0, 1});
    for (const auto& [a, slot, value] : ws.storage) v.push_back(WarmNote{WarmKey::slot(a, slot), 0, 1});
    if (!v.empty()) take(std::move(v));
}

bool WarmRecorder::written_for_test(const WarmKey& k) {
    std::lock_guard lk{map_mu_};
    const auto it = map_.find(k);
    return it != map_.end() && it->second.w;
}

double WarmRecorder::score_of(const WarmKey& k) {
    const uint64_t h = height_.load(std::memory_order_relaxed);
    std::lock_guard lk{map_mu_};
    const auto it = map_.find(k);
    return it == map_.end() ? 0.0 : decayed_(it->second, h);
}

std::string WarmRecorder::json() {
    const Stats s = stats();
    const uint64_t rd = m_rd_.exchange(0, std::memory_order_relaxed);
    const uint64_t rec = m_rec_.exchange(0, std::memory_order_relaxed);
    const uint64_t warm = m_warm_.exchange(0, std::memory_order_relaxed);
    char pct[16];
    std::snprintf(pct, sizeof pct, "%.1f", s.planned == 0 ? 0.0 : 100.0 * static_cast<double>(s.done) / static_cast<double>(s.planned));
    // --warm-snap-io direct|random: `wsn` names the last snapshot's actual write path on the blocks that follow it.
    std::string wsn;
    if (cfg_.snap_io != SnapIo::kBuffered) {
        const uint64_t st = snap_state_.load(std::memory_order_relaxed);
        const uint64_t h = height_.load(std::memory_order_relaxed);
        const uint64_t at = st >> 2;
        if (st != kSnapIoNone && h > at && h - at <= kWarmSnapIoSpan)
            wsn = std::string{",\"wsn\":\""} + snap_io_name(static_cast<SnapIo>(st & 3)) + "\"";
        const uint64_t fb = snap_io_fallbacks_.load(std::memory_order_relaxed);
        if (fb != 0) wsn += ",\"wsfb\":" + std::to_string(fb);
    }
    return std::string{",\"warmrec\":{\"pct\":"} + pct + ",\"done\":" + std::to_string(s.done) +
           ",\"of\":" + std::to_string(s.planned) + ",\"mib\":" + std::to_string(s.done_bytes >> 20) +
           ",\"mf\":" + std::to_string(s.majflt) + ",\"ms\":" + std::to_string(s.rewarm_ms) +
           ",\"rd\":" + std::to_string(rd) + ",\"rec\":" + std::to_string(rec) + ",\"warm\":" + std::to_string(warm) +
           ",\"keys\":" + std::to_string(s.keys) + ",\"drop\":" + std::to_string(s.dropped) + "}" + wsn;
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
