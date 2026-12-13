// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#include <zilk_core/core/crypto/precompile_cache.hpp>

#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <list>
#include <mutex>
#include <random>
#include <string>
#include <string_view>
#include <unordered_map>

namespace silkworm::precompile_cache {
namespace {

constexpr size_t kShards = 16;  // power of two
constexpr size_t kBucketMax = 4;  // full-key compares a lookup may do
constexpr size_t kMaxEntriesShard = kMaxEntries / kShards;
constexpr size_t kMaxBytesShard = kMaxBytes / kShards;
constexpr size_t kHeader = 2 + 4 + 8;

static_assert((kShards & (kShards - 1)) == 0);

inline uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ull;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebull;
    x ^= x >> 31;
    return x;
}

// Keys are chosen by the block's transactions: a per-process seed keeps a crafted block from putting
// thousands of keys in one shard or under one 64-bit hash.
uint64_t seed() noexcept {
    static const uint64_t s = [] {
        uint64_t v = static_cast<uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
        try {
            std::random_device rd;
            v ^= (static_cast<uint64_t>(rd()) << 32) ^ rd();
        } catch (...) {
        }
        return mix64(v) | 1;
    }();
    return s;
}

size_t hash_key(std::string_view k) noexcept {
    uint64_t h = seed();
    size_t i = 0;
    for (; i + 8 <= k.size(); i += 8) {
        uint64_t v;
        std::memcpy(&v, k.data() + i, 8);
        h = mix64(h ^ v);
    }
    if (i < k.size()) {
        uint64_t v = 0;
        std::memcpy(&v, k.data() + i, k.size() - i);
        h = mix64(h ^ v);
    }
    return static_cast<size_t>(mix64(h ^ k.size()));
}

struct Entry {
    uint64_t hash;
    std::string key;
    std::string out;
    int status;
};

struct Bucket {
    Entry* e[kBucketMax]{};
    uint8_t n{0};
    void add(Entry* x) noexcept { e[n++] = x; }
    void remove(const Entry* x) noexcept {
        for (uint8_t i = 0; i < n; ++i) {
            if (e[i] == x) {
                e[i] = e[--n];
                return;
            }
        }
    }
};

struct Shard {
    std::mutex mu;
    std::unordered_map<uint64_t, Bucket> index;  // hash -> its <= kBucketMax entries
    std::list<Entry> fifo;                       // insertion order, oldest first
    size_t bytes{0};
};

std::array<Shard, kShards> g_shards;
std::atomic<uint64_t> g_min_gas{0};
std::atomic<uint64_t> g_hits{0}, g_hit_gas{0}, g_stores{0};

// key = index | rev | max_out | input
void put_key(std::string& k, uint16_t index, int rev, size_t max_out, const uint8_t* in, size_t in_size) {
    k.resize(kHeader + in_size);
    const auto r = static_cast<int32_t>(rev);
    const auto m = static_cast<uint64_t>(max_out);
    std::memcpy(k.data(), &index, 2);
    std::memcpy(k.data() + 2, &r, 4);
    std::memcpy(k.data() + 6, &m, 8);
    if (in_size != 0) std::memcpy(k.data() + kHeader, in, in_size);
}

// Lookup's view: one copy, into a per-thread buffer.
std::string_view make_key(uint16_t index, int rev, size_t max_out, const uint8_t* in, size_t in_size) {
    thread_local std::string buf;
    put_key(buf, index, rev, max_out, in, in_size);
    return buf;
}

}  // namespace

void set_min_gas(uint64_t min_gas) noexcept { g_min_gas.store(min_gas, std::memory_order_relaxed); }
uint64_t min_gas() noexcept { return g_min_gas.load(std::memory_order_relaxed); }

bool lookup(uint16_t index, int rev, size_t max_out, const uint8_t* in, size_t in_size, int64_t gas,
            uint8_t* out, size_t* out_size, int* status) noexcept {
    if (in_size > kMaxInput) return false;
    bool hit = false;
    try {
        const auto key = make_key(index, rev, max_out, in, in_size);
        const uint64_t h = hash_key(key);
        Shard& sh = g_shards[h & (kShards - 1)];
        std::lock_guard lk{sh.mu};
        const auto it = sh.index.find(h);
        if (it != sh.index.end()) {
            for (uint8_t i = 0; i < it->second.n; ++i) {
                const Entry& e = *it->second.e[i];
                if (e.key.size() != key.size() || std::memcmp(e.key.data(), key.data(), key.size()) != 0) continue;
                if (e.out.size() > max_out) return false;
                if (!e.out.empty()) std::memcpy(out, e.out.data(), e.out.size());
                *out_size = e.out.size();
                *status = e.status;
                hit = true;
                break;
            }
        }
    } catch (...) {
        return false;
    }
    if (hit) {
        g_hits.fetch_add(1, std::memory_order_relaxed);
        g_hit_gas.fetch_add(static_cast<uint64_t>(gas), std::memory_order_relaxed);
    }
    return hit;
}

void store(uint16_t index, int rev, size_t max_out, const uint8_t* in, size_t in_size, const uint8_t* out,
           size_t out_size, int status) noexcept {
    if (in_size > kMaxInput || (out_size != 0 && out == nullptr)) return;
    try {
        std::string key;
        put_key(key, index, rev, max_out, in, in_size);  // the one copy: the map owns it
        const uint64_t h = hash_key(key);
        Shard& sh = g_shards[h & (kShards - 1)];
        std::lock_guard lk{sh.mu};
        if (const auto it = sh.index.find(h); it != sh.index.end()) {
            for (uint8_t i = 0; i < it->second.n; ++i) {
                const std::string& k = it->second.e[i]->key;
                if (k.size() == key.size() && std::memcmp(k.data(), key.data(), key.size()) == 0) return;
            }
            if (it->second.n >= kBucketMax) return;
        }
        sh.fifo.emplace_back(Entry{h, std::move(key),
                                    out_size != 0 ? std::string{reinterpret_cast<const char*>(out), out_size} : std::string{}, status});
        Entry& e = sh.fifo.back();
        sh.index[h].add(&e);
        sh.bytes += e.key.size() + e.out.size();
        while (!sh.fifo.empty() && (sh.fifo.size() > kMaxEntriesShard || sh.bytes > kMaxBytesShard)) {
            const Entry& old = sh.fifo.front();
            if (const auto bit = sh.index.find(old.hash); bit != sh.index.end()) {
                bit->second.remove(&old);
                if (bit->second.n == 0) sh.index.erase(bit);
            }
            const size_t used = old.key.size() + old.out.size();
            sh.bytes -= used <= sh.bytes ? used : sh.bytes;
            sh.fifo.pop_front();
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
    for (auto& sh : g_shards) {
        std::lock_guard lk{sh.mu};
        sh.fifo.clear();
        sh.index.clear();
        sh.bytes = 0;
    }
}

}  // namespace silkworm::precompile_cache
