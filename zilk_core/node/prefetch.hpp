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

#include <evmc/evmc.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/host_types.hpp>

namespace zilkworm::host::prefetch {

//! Walk the stored trie `owner` along `key`, reading every node position on
//! the way. Positions are root-relative nibble paths, as the path store keys
//! them; an extension's nibbles are consumed, a branch takes the key's next
//! nibble, a leaf or a divergence ends the walk -- exactly where a fold stops
//! too. Returns how many positions were read.
inline size_t warm_path(const HostDb& db, const HostDb::Txn& rt, const evmc::bytes32& owner,
                        const evmc::bytes32& key) {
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
