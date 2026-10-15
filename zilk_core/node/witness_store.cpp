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

WitnessStore::~WitnessStore() {
    // Best effort: a clean shutdown keeps the resident witnesses the next run can
    // serve. A crash falls back to the last periodic dump.
    flush();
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
