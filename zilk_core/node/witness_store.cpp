// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "witness_store.hpp"

#ifdef HOST_EXEC

#include <cstdio>
#include <cstring>
#include <system_error>
#include <vector>

#include <zilk_core/print.hpp>

namespace zilkworm::host {

namespace {
    constexpr char kMagic[4] = {'Z', 'W', 'W', '1'};

    void put_u64(uint64_t v, std::FILE* f) {
        uint8_t b[8];
        for (int i = 0; i < 8; ++i) b[i] = static_cast<uint8_t>(v >> (8 * i));
        std::fwrite(b, 1, 8, f);
    }
    void put_u32(uint32_t v, std::FILE* f) {
        uint8_t b[4];
        for (int i = 0; i < 4; ++i) b[i] = static_cast<uint8_t>(v >> (8 * i));
        std::fwrite(b, 1, 4, f);
    }
    bool read_n(std::FILE* f, void* p, size_t n) { return std::fread(p, 1, n, f) == n; }
    bool get_u64(std::FILE* f, uint64_t& out) {
        uint8_t b[8];
        if (!read_n(f, b, 8)) return false;
        out = 0;
        for (int i = 0; i < 8; ++i) out |= static_cast<uint64_t>(b[i]) << (8 * i);
        return true;
    }
    bool get_u32(std::FILE* f, uint32_t& out) {
        uint8_t b[4];
        if (!read_n(f, b, 4)) return false;
        out = 0;
        for (int i = 0; i < 4; ++i) out |= static_cast<uint32_t>(b[i]) << (8 * i);
        return true;
    }
}  // namespace

WitnessStore::WitnessStore(size_t keep, std::filesystem::path dir)
    : keep_{keep == 0 ? 1 : keep}, dir_{std::move(dir)}, file_{dir_ / "witnesses.dat"} {
    std::error_code ec;
    std::filesystem::create_directories(dir_, ec);
    load_last_dump();
}

WitnessStore::WitnessStore(size_t keep, std::filesystem::path dir, bool incremental)
    : keep_{keep == 0 ? 1 : keep}, dir_{std::move(dir)}, file_{dir_ / "witnesses.dat"} {
    incremental_ = incremental;
    std::error_code ec;
    std::filesystem::create_directories(dir_, ec);
    if (incremental_) {
        load_segments();
    } else {
        load_last_dump();
    }
}

WitnessStore::~WitnessStore() {
    // Best effort: a clean shutdown keeps the resident witnesses the next run can
    // serve. A crash falls back to the last periodic dump. Incremental mode has
    // already written every landed witness.
    if (!incremental_) flush();
}

namespace {
    // One record: block (u64), length (u32), the bytes, the length again (u32).
    // The trailing length marks a complete record: a crash mid-append leaves a
    // tail that fails it, and the reader stops there.
    bool read_record(std::FILE* f, uint64_t& b, Bytes& w) {
        uint32_t len = 0, len2 = 0;
        if (!get_u64(f, b) || !get_u32(f, len)) return false;
        w.assign(len, 0);
        if (len != 0 && !read_n(f, w.data(), len)) return false;
        return get_u32(f, len2) && len2 == len;
    }
}  // namespace

void WitnessStore::load_segments() {
    // Read both; the one with the newer last block is the active one.
    uint64_t last[2] = {0, 0};
    size_t count[2] = {0, 0};
    for (int i = 0; i < 2; ++i) {
        std::FILE* f = std::fopen(segment(i).c_str(), "rb");
        if (f == nullptr) continue;
        uint64_t b = 0;
        Bytes w;
        long good = 0;  // end of the last complete record
        while (read_record(f, b, w)) {
            mem_[b] = std::move(w);
            last[i] = std::max(last[i], b);
            ++count[i];
            good = std::ftell(f);
        }
        std::fclose(f);
        // A crash mid-append leaves a torn tail; cut it, or the next append
        // would land behind it where no reader gets to.
        std::error_code ec;
        const auto size = std::filesystem::file_size(segment(i), ec);
        if (!ec && good >= 0 && static_cast<uintmax_t>(good) < size) {
            std::filesystem::resize_file(segment(i), static_cast<uintmax_t>(good), ec);
        }
    }
    while (mem_.size() > keep_) mem_.erase(mem_.begin());
    active_ = last[1] > last[0] ? 1 : 0;
    active_count_ = count[active_];
    if (active_count_ >= keep_) {
        active_ = 1 - active_;
        active_count_ = 0;
        std::FILE* f = std::fopen(segment(active_).c_str(), "wb");
        if (f != nullptr) std::fclose(f);
    }
}

void WitnessStore::persist(uint64_t block) {
    if (!incremental_) return;
    Bytes w;
    {
        std::lock_guard lk{mu_};
        const auto it = mem_.find(block);
        if (it == mem_.end()) return;
        w = it->second;  // copy: get() must not wait on the file
    }
    std::lock_guard lk{log_mu_};
    if (active_count_ >= keep_) {
        active_ = 1 - active_;
        active_count_ = 0;
        std::FILE* t = std::fopen(segment(active_).c_str(), "wb");  // truncate the older segment
        if (t != nullptr) std::fclose(t);
    }
    std::FILE* f = std::fopen(segment(active_).c_str(), "ab");
    if (f == nullptr) {
        sys_println("{\"witness_store\":\"segment open failed\"}");
        return;
    }
    put_u64(block, f);
    put_u32(static_cast<uint32_t>(w.size()), f);
    if (!w.empty()) std::fwrite(w.data(), 1, w.size(), f);
    put_u32(static_cast<uint32_t>(w.size()), f);
    std::fclose(f);
    ++active_count_;
    ++dumps_;
}

size_t WitnessStore::resident() const noexcept {
    std::lock_guard lk{mu_};
    return mem_.size();
}

void WitnessStore::put(uint64_t block, Bytes witness) {
    // Flush outside the lock (stage() has released it): it is file I/O, and
    // get() must not block on it.
    if (stage(block, std::move(witness))) flush();
}

bool WitnessStore::stage(uint64_t block, Bytes witness) {
    std::lock_guard lk{mu_};
    mem_[block] = std::move(witness);
    while (mem_.size() > keep_) mem_.erase(mem_.begin());  // drop the oldest
    if (incremental_) return false;  // persist() writes each block as it lands
    if (++since_flush_ < keep_) return false;
    since_flush_ = 0;
    return true;
}

void WitnessStore::erase(uint64_t block) {
    std::lock_guard lk{mu_};
    mem_.erase(block);
}

std::optional<Bytes> WitnessStore::get(uint64_t block) const {
    {
        std::lock_guard lk{mu_};
        if (auto it = mem_.find(block); it != mem_.end()) return it->second;
    }
    if (incremental_) {
        // Not resident: the older segment may still hold it. Rare; scan.
        for (int i = 0; i < 2; ++i) {
            std::FILE* sf = std::fopen(segment(i).c_str(), "rb");
            if (sf == nullptr) continue;
            uint64_t b = 0;
            Bytes w;
            std::optional<Bytes> hit;
            while (read_record(sf, b, w)) {
                if (b == block) {
                    hit = std::move(w);
                    break;
                }
            }
            std::fclose(sf);
            if (hit) return hit;
        }
        return std::nullopt;
    }
    // Not resident: it may still be in the last dump (up to one keep-window
    // older than what memory holds). Scan the flat file rather than index it --
    // this path is rare and the file is at most `keep` witnesses.
    std::FILE* f = std::fopen(file_.c_str(), "rb");
    if (f == nullptr) return std::nullopt;
    char magic[4];
    uint32_t count = 0;
    std::optional<Bytes> found;
    if (read_n(f, magic, 4) && std::memcmp(magic, kMagic, 4) == 0 && get_u32(f, count)) {
        for (uint32_t i = 0; i < count; ++i) {
            uint64_t b = 0;
            uint32_t len = 0;
            if (!get_u64(f, b) || !get_u32(f, len)) break;
            if (b == block) {
                Bytes w(len, 0);
                if (read_n(f, w.data(), len)) found = std::move(w);
                break;
            }
            if (std::fseek(f, static_cast<long>(len), SEEK_CUR) != 0) break;
        }
    }
    std::fclose(f);
    return found;
}

void WitnessStore::flush() const {
    // Snapshot under the lock, write without it.
    std::vector<std::pair<uint64_t, Bytes>> snap;
    {
        std::lock_guard lk{mu_};
        snap.reserve(mem_.size());
        for (const auto& [b, w] : mem_) snap.emplace_back(b, w);
    }
    if (snap.empty()) return;

    const auto tmp = file_.string() + ".tmp";
    std::FILE* f = std::fopen(tmp.c_str(), "wb");
    if (f == nullptr) {
        sys_println("{\"witness_store\":\"dump open failed\"}");
        return;
    }
    std::fwrite(kMagic, 1, 4, f);
    put_u32(static_cast<uint32_t>(snap.size()), f);
    for (const auto& [b, w] : snap) {
        put_u64(b, f);
        put_u32(static_cast<uint32_t>(w.size()), f);
        if (!w.empty()) std::fwrite(w.data(), 1, w.size(), f);
    }
    std::fflush(f);
    std::fclose(f);
    // Atomic replace: a crash before this leaves the previous dump whole.
    std::error_code ec;
    std::filesystem::rename(tmp, file_, ec);
    if (ec) {
        sys_println("{\"witness_store\":\"dump rename failed\"}");
        std::filesystem::remove(tmp, ec);
        return;
    }
    ++const_cast<WitnessStore*>(this)->dumps_;
}

void WitnessStore::load_last_dump() {
    std::FILE* f = std::fopen(file_.c_str(), "rb");
    if (f == nullptr) return;
    char magic[4];
    uint32_t count = 0;
    if (read_n(f, magic, 4) && std::memcmp(magic, kMagic, 4) == 0 && get_u32(f, count)) {
        for (uint32_t i = 0; i < count; ++i) {
            uint64_t b = 0;
            uint32_t len = 0;
            if (!get_u64(f, b) || !get_u32(f, len)) break;
            Bytes w(len, 0);
            if (len != 0 && !read_n(f, w.data(), len)) break;
            mem_[b] = std::move(w);
        }
        while (mem_.size() > keep_) mem_.erase(mem_.begin());
    }
    std::fclose(f);
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
