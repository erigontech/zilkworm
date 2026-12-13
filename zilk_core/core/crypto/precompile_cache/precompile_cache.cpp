// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#include <zilk_core/core/crypto/precompile_cache.hpp>

#include <atomic>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace silkworm::precompile_cache {
namespace {

struct Hash {
    using is_transparent = void;
    size_t operator()(std::string_view s) const noexcept { return std::hash<std::string_view>{}(s); }
};

struct Entry {
    std::string out;
    int status;
};

std::atomic<uint64_t> g_min_gas{0};
std::atomic<uint64_t> g_hits{0}, g_hit_gas{0}, g_stores{0};

std::mutex g_mu;
std::unordered_map<std::string, Entry, Hash, std::equal_to<>> g_map;  // guarded by g_mu
std::deque<std::string_view> g_fifo;                                   // keys of g_map, oldest first
size_t g_bytes{0};

constexpr size_t kHeader = 2 + 4 + 8;

// key = index | rev | max_out | input, in a per-thread buffer.
std::string_view make_key(uint16_t index, int rev, size_t max_out, const uint8_t* in, size_t in_size) {
    thread_local std::string buf;
    buf.resize(kHeader + in_size);
    const auto r = static_cast<int32_t>(rev);
    const auto m = static_cast<uint64_t>(max_out);
    std::memcpy(buf.data(), &index, 2);
    std::memcpy(buf.data() + 2, &r, 4);
    std::memcpy(buf.data() + 6, &m, 8);
    if (in_size != 0) std::memcpy(buf.data() + kHeader, in, in_size);
    return buf;
}

}  // namespace

void set_min_gas(uint64_t min_gas) noexcept { g_min_gas.store(min_gas, std::memory_order_relaxed); }
uint64_t min_gas() noexcept { return g_min_gas.load(std::memory_order_relaxed); }

bool lookup(uint16_t index, int rev, size_t max_out, const uint8_t* in, size_t in_size, int64_t gas,
            uint8_t* out, size_t* out_size, int* status) noexcept {
    if (in_size > kMaxInput) return false;
    try {
        const auto key = make_key(index, rev, max_out, in, in_size);
        std::lock_guard lk{g_mu};
        const auto it = g_map.find(key);
        if (it == g_map.end() || it->second.out.size() > max_out) return false;
        if (!it->second.out.empty()) std::memcpy(out, it->second.out.data(), it->second.out.size());
        *out_size = it->second.out.size();
        *status = it->second.status;
    } catch (...) {
        return false;
    }
    g_hits.fetch_add(1, std::memory_order_relaxed);
    g_hit_gas.fetch_add(static_cast<uint64_t>(gas), std::memory_order_relaxed);
    return true;
}

void store(uint16_t index, int rev, size_t max_out, const uint8_t* in, size_t in_size, const uint8_t* out,
           size_t out_size, int status) noexcept {
    if (in_size > kMaxInput || (out_size != 0 && out == nullptr)) return;
    try {
        const auto key = make_key(index, rev, max_out, in, in_size);
        std::lock_guard lk{g_mu};
        if (g_map.find(key) != g_map.end()) return;
        const auto it =
            g_map.try_emplace(std::string{key}, Entry{out_size != 0 ? std::string{reinterpret_cast<const char*>(out), out_size} : std::string{}, status})
                .first;
        g_fifo.push_back(it->first);
        g_bytes += it->first.size() + out_size;
        while (!g_fifo.empty() && (g_map.size() > kMaxEntries || g_bytes > kMaxBytes)) {
            const auto old = g_map.find(g_fifo.front());
            g_bytes -= old->first.size() + old->second.out.size();
            g_fifo.pop_front();
            g_map.erase(old);
        }
    } catch (...) {
        return;
    }
    g_stores.fetch_add(1, std::memory_order_relaxed);
}

Stats stats() noexcept {
    return {g_hits.load(std::memory_order_relaxed), g_hit_gas.load(std::memory_order_relaxed),
            g_stores.load(std::memory_order_relaxed)};
}

void clear() noexcept {
    std::lock_guard lk{g_mu};
    g_fifo.clear();
    g_map.clear();
    g_bytes = 0;
}

}  // namespace silkworm::precompile_cache
