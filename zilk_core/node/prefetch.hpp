// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Parallel readers that pull the pages a serial walk is about to touch into
// the page cache first. The trie is 840 GB on mainnet, every position the fold
// visits is one random 4 KB read, and the walker in the write path issues them
// one at a time with the drive mostly idle. The set of paths is known before
// the walk starts, mdbx read transactions are concurrent, and the drive has
// queue depth: so N readers touch the set first and the walk finds it in
// memory. Pure prefetch -- no effect on any result.

#pragma once

#ifdef HOST_EXEC

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#include <array>
#include <mutex>
#include <string>
#include <unordered_map>

#include <evmc/evmc.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/node_key.hpp>

namespace zilkworm::host::prefetch {

//! A node the prefetch read: its position key and what the store holds there.
struct CachedNode {
    std::string key;  //!< encode_node_key(owner, path)
    evmc::bytes32 hash{};
    Bytes rlp;
};

//! Per-block cache of trie nodes along the touched paths, keyed by position.
//! Filled from the prefetch threads' reads (per-thread vectors merged once),
//! then read-only: the fold's node lookups are served from it instead of
//! mdbx, which with the pages already cached was still ~1 us per lookup,
//! ~16 k lookups per block.
class NodeCache {
  public:
    //! Sharded by key hash so the warming threads insert directly (no
    //! per-thread vectors and no serial merge, which cost ~3 ms per block).
    static constexpr size_t kShards = 64;

    void insert(std::string key, const evmc::bytes32& hash, const Bytes& rlp) {
        auto& sh = shards_[shard_of(key)];
        std::lock_guard lk{sh.mu};
        sh.map.try_emplace(std::move(key), hash, rlp);
    }
    void absorb(std::vector<CachedNode>& v) {
        for (auto& n : v) {
            auto& sh = shards_[shard_of(n.key)];
            std::lock_guard lk{sh.mu};
            sh.map.try_emplace(std::move(n.key), std::move(n.hash), std::move(n.rlp));
        }
        v.clear();
    }
    void reserve(size_t n) {
        for (auto& sh : shards_) sh.map.reserve(n / kShards + 1);
    }
    std::optional<std::pair<evmc::bytes32, ByteView>> get(const evmc::bytes32& owner,
                                                           std::span<const uint8_t> path) const noexcept {
        uint8_t kb[kNodeKeyMax];
        const size_t klen = encode_node_key(owner, path, kb);
        const std::string_view key{reinterpret_cast<const char*>(kb), klen};
        const auto& sh = shards_[shard_of(key)];
        // Read side runs after all inserts (the fold starts once the warming
        // threads are joined), so no lock is taken here.
        auto it = sh.map.find(key);
        if (it == sh.map.end()) return std::nullopt;
        return std::make_pair(it->second.first, ByteView{it->second.second});
    }
    size_t size() const noexcept {
        size_t n = 0;
        for (const auto& sh : shards_) n += sh.map.size();
        return n;
    }

  private:
    struct SvHash {
        using is_transparent = void;
        size_t operator()(std::string_view s) const noexcept { return std::hash<std::string_view>{}(s); }
        size_t operator()(const std::string& s) const noexcept { return std::hash<std::string_view>{}(s); }
    };
    struct SvEq {
        using is_transparent = void;
        bool operator()(std::string_view a, std::string_view b) const noexcept { return a == b; }
    };
    static size_t shard_of(std::string_view key) noexcept {
        return std::hash<std::string_view>{}(key) % kShards;
    }
    struct Shard {
        std::mutex mu;
        std::unordered_map<std::string, std::pair<evmc::bytes32, Bytes>, SvHash, SvEq> map;
    };
    std::array<Shard, kShards> shards_;
};

//! Walk the stored trie `owner` along `key`, reading every node position on
//! the way. Positions are root-relative nibble paths, as the path store keys
//! them; an extension's nibbles are consumed, a branch takes the key's next
//! nibble, a leaf or a divergence ends the walk -- exactly where a fold stops
//! too. Returns how many positions were read.
inline size_t warm_path(const HostDb& db, const HostDb::Txn& rt, const evmc::bytes32& owner,
                        const evmc::bytes32& key, std::vector<CachedNode>* capture = nullptr,
                        NodeCache* cache = nullptr) {
    uint8_t nib[64];
    for (size_t i = 0; i < 32; ++i) {
        nib[2 * i] = key.bytes[i] >> 4;
        nib[2 * i + 1] = key.bytes[i] & 0x0F;
    }
    uint8_t path[64];
    size_t plen = 0, n = 0;
    auto step = [&](uint8_t x) {
        if (plen >= 64 || nib[plen] != x) return false;
        path[plen++] = x;
        return true;
    };
    for (;;) {
        auto node = db.get_node_at(rt, owner, std::span<const uint8_t>{path, plen});
        if (!node) return n;
        ++n;
        if (capture != nullptr || cache != nullptr) {
            uint8_t kb[kNodeKeyMax];
            const size_t klen = encode_node_key(owner, std::span<const uint8_t>{path, plen}, kb);
            if (cache != nullptr) {
                cache->insert(std::string{reinterpret_cast<const char*>(kb), klen}, node->first,
                              Bytes{node->second.begin(), node->second.end()});
            } else {
                capture->push_back(CachedNode{std::string{reinterpret_cast<const char*>(kb), klen}, node->first,
                                              Bytes{node->second.begin(), node->second.end()}});
            }
        }
        ByteView v{node->second};
        const auto h = silkworm::rlp::decode_header(v);
        if (!h || !h->list) return n;
        ByteView payload = v.substr(0, h->payload_length);
        ByteView first{};
        size_t fields = 0;
        while (!payload.empty() && fields < 17) {
            const auto fh = silkworm::rlp::decode_header(payload);
            if (!fh || fh->payload_length > payload.size()) return n;
            if (fields == 0) first = payload.substr(0, fh->payload_length);
            payload.remove_prefix(fh->payload_length);
            ++fields;
        }
        if (fields == 17) {
            if (!step(nib[plen])) return n;
            continue;
        }
        if (fields != 2 || first.empty()) return n;
        const uint8_t flag = first[0] >> 4;
        if (flag & 2) return n;  // leaf
        if ((flag & 1) && !step(first[0] & 0x0F)) return n;
        for (size_t i = 1; i < first.size(); ++i) {
            if (!step(first[i] >> 4) || !step(first[i] & 0x0F)) return n;
        }
    }
}

//! Readers that work through `jobs` a bounded distance ahead of a consumer,
//! so what they pull into the page cache is still there when the consumer
//! reads it. A one-shot warm of a whole range (5 M positions, ~20 GB of pages)
//! was measured to fall out of the cache before the fold reached it, on a
//! machine sharing the cache with a live node; a window of a few hundred
//! thousand positions does not. With window >= jobs.size() it is one-shot.
template <typename Job, typename Read>
class Prefetcher {
  public:
    //! `read(db, txn, job)` performs one job's reads and returns how many.
    Prefetcher(const HostDb& db, std::vector<Job> jobs, unsigned threads, size_t window, Read read)
        : db_{db}, jobs_{std::move(jobs)}, window_{window}, read_{std::move(read)} {
        for (unsigned t = 0; t < threads; ++t) readers_.emplace_back([this] { run(); });
    }
    ~Prefetcher() { finish(); }

    //! The consumer has reached job `pos`; readers may run to pos + window.
    void advance(size_t pos) noexcept { limit_.store(pos + window_); }
    //! Let the readers run to the end and wait for them.
    void finish() {
        limit_.store(jobs_.size());
        for (auto& r : readers_) if (r.joinable()) r.join();
        readers_.clear();
    }
    size_t positions() const noexcept { return positions_.load(); }

  private:
    void run() {
        auto rt = db_.begin_read();
        if (!rt) return;
        constexpr size_t kChunk = 64;
        size_t mine = 0;
        for (;;) {
            size_t j = next_.load();
            if (j >= jobs_.size()) break;
            if (j >= limit_.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
                continue;
            }
            if (!next_.compare_exchange_weak(j, j + kChunk)) continue;
            for (size_t i = j; i < std::min(j + kChunk, jobs_.size()); ++i) {
                mine += read_(db_, *rt, jobs_[i]);
            }
        }
        positions_.fetch_add(mine);
    }

    const HostDb& db_;
    std::vector<Job> jobs_;
    size_t window_;
    Read read_;
    std::atomic<size_t> next_{0}, limit_{0}, positions_{0};
    std::vector<std::thread> readers_;
};

//! (owner, key) trie path.
using PathJob = std::pair<evmc::bytes32, evmc::bytes32>;
inline size_t read_path(const HostDb& db, const HostDb::Txn& rt, const PathJob& j) {
    return warm_path(db, rt, j.first, j.second);
}
using PathPrefetcher = Prefetcher<PathJob, size_t (*)(const HostDb&, const HostDb::Txn&, const PathJob&)>;

//! Exact node position, for a write phase: put_node_at reads the leaf page it
//! is about to dirty, one random read per position.
inline size_t read_position(const HostDb& db, const HostDb::Txn& rt, const BlockWriteSet::NodePut* np) {
    (void)db.get_node_at(rt, np->owner, std::span<const uint8_t>{np->path.data(), np->path_len});
    return 1;
}
using PositionPrefetcher = Prefetcher<const BlockWriteSet::NodePut*,
                                      size_t (*)(const HostDb&, const HostDb::Txn&, const BlockWriteSet::NodePut*)>;

//! Flat-state rows a capture will read.
struct RowJob {
    evmc::address addr{};
    evmc::bytes32 slot{};
    bool is_slot{false};
};
inline size_t read_row(const HostDb& db, const HostDb::Txn& rt, const RowJob& j) {
    if (j.is_slot) (void)db.get_storage(rt, j.addr, j.slot);
    else (void)db.get_account(rt, j.addr);
    return 1;
}
using RowPrefetcher = Prefetcher<RowJob, size_t (*)(const HostDb&, const HostDb::Txn&, const RowJob&)>;

}  // namespace zilkworm::host::prefetch

#endif  // HOST_EXEC
