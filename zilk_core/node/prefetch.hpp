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
#include <deque>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#include <array>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

#include <evmc/evmc.hpp>
#include <zilk_core/core/rlp/decode.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/node_key.hpp>
#include <zilk_core/node/thread_pool.hpp>

namespace zilkworm::host::prefetch {

//! A node the prefetch read: its position key and what the store holds there.
struct CachedNode {
    std::string key;  //!< encode_mem_key(owner, path)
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
        uint8_t kb[kMemKeyMax];
        const size_t klen = encode_mem_key(owner, path, kb);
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

//! Trie nodes that outlive a block. The per-block NodeCache above is dropped when
//! its block ends; this one keeps the hot top of the account trie and the storage
//! tries of busy contracts from one block to the next, so warm_path finds them
//! here rather than in mdbx.
//!
//! Invariant: every entry equals what the database holds at that position as of
//! the head the cache is tagged with. Three operations change it, and
//! BlockPipeline is the only caller:
//!   - apply(ws): after the block's transaction has committed successfully.
//!     Overwrites the positions the block wrote, in the order commit_block
//!     writes them (so the last write to a position wins), and moves the tag.
//!   - bind(number, hash): with the database head, before a block executes.
//!     Drops everything unless the cache is already tagged with that head.
//!   - invalidate(): before any database write that is not a block commit
//!     (unwind, apply_diff). Drops everything and stays untagged until bind().
//! Reads and fills are valid only while the database is at the tagged head; the
//! pipeline never runs them across a commit (sync() joins the commit first).
//! lookup() and fill() may run on many threads at once. apply(), bind() and
//! invalidate() take the tag lock and then every shard, and must not overlap a
//! lookup or fill on another thread: BlockPipeline orders them so (sync() joins
//! the commit before any read, and the engine holds its mutex across unwind and
//! apply_diff).
//!
//! Only positions already held are overwritten: apply() never inserts, and an
//! absent position is never recorded. So a later write that creates a position
//! cannot leave a stale "absent" behind, and a miss is always answered by mdbx.
class SharedNodeCache {
  public:
    static constexpr size_t kShards = 64;
    //! Accounted per entry on top of its key and RLP: map node, clock slot, hash
    //! and string header.
    static constexpr size_t kEntryOverhead = 128;

    struct Stats {
        uint64_t hits{0}, misses{0}, fills{0}, overwrites{0}, evictions{0}, clears{0};
    };

    //! `budget_bytes` bounds the accounted size of all entries. Zero disables the
    //! cache: every method then returns at once.
    explicit SharedNodeCache(size_t budget_bytes) noexcept
        : budget_{budget_bytes}, shard_budget_{budget_bytes / kShards} {}

    SharedNodeCache(const SharedNodeCache&) = delete;
    SharedNodeCache& operator=(const SharedNodeCache&) = delete;

    bool enabled() const noexcept { return budget_ > 0; }

    //! A copy of the node at a position, if held. Copies, because the entry may
    //! be evicted by another thread the moment the shard lock is released.
    std::optional<std::pair<evmc::bytes32, Bytes>> lookup(const evmc::bytes32& owner,
                                                          std::span<const uint8_t> path) const {
        if (!enabled() || !valid_.load(std::memory_order_acquire)) return std::nullopt;
        uint8_t kb[kMemKeyMax];
        const size_t klen = encode_mem_key(owner, path, kb);
        const std::string_view key{reinterpret_cast<const char*>(kb), klen};
        Shard& sh = shards_[shard_of(key)];
        std::lock_guard lk{sh.mu};
        const auto it = sh.map.find(key);
        if (it == sh.map.end()) {
            misses_.fetch_add(1, std::memory_order_relaxed);
            return std::nullopt;
        }
        it->second.used = true;
        hits_.fetch_add(1, std::memory_order_relaxed);
        return std::make_pair(it->second.hash, it->second.rlp);
    }

    //! Offers a node that mdbx returned for a position. Inserted only while the
    //! cache is tagged, and only if the position is not already held.
    void fill(const evmc::bytes32& owner, std::span<const uint8_t> path, const evmc::bytes32& hash,
              ByteView rlp) {
        if (!enabled() || !valid_.load(std::memory_order_acquire)) return;
        uint8_t kb[kMemKeyMax];
        const size_t klen = encode_mem_key(owner, path, kb);
        insert_new_(std::string{reinterpret_cast<const char*>(kb), klen}, hash, rlp);
    }

    //! Brings the cache to the head `ws` committed. Call only after the block's
    //! commit has returned success. If the cache was not tagged with the block's
    //! parent, it is dropped instead: an empty cache holds nothing that can
    //! disagree with the database.
    void apply(const BlockWriteSet& ws) {
        if (!enabled()) return;
        std::lock_guard tl{tag_mu_};
        try {
            const bool follows = valid_.load() && tag_number_ + 1 == ws.number &&
                                 tag_hash_ == ws.header.parent_hash;
            if (follows) {
                // Vector order, not a sorted copy: a position written twice in
                // one block ends on its last write, as commit_block's stable sort
                // leaves it.
                for (const auto& np : ws.nodes_put) overwrite_locked(np);
            } else {
                drop_all_locked();
            }
            tag_number_ = ws.number;
            tag_hash_ = ws.block_hash;
            valid_.store(true);
        } catch (...) {
            // A failure part-way leaves entries of unknown age: drop them all.
            drop_all_locked();
            valid_.store(false);
        }
    }

    //! Tags the cache with the database head, dropping what it held unless it was
    //! already tagged with exactly that head.
    void bind(uint64_t number, const evmc::bytes32& hash) {
        if (!enabled()) return;
        std::lock_guard tl{tag_mu_};
        if (valid_.load() && tag_number_ == number && tag_hash_ == hash) return;
        drop_all_locked();
        tag_number_ = number;
        tag_hash_ = hash;
        valid_.store(true);
    }

    //! Drops everything and stays untagged until the next bind().
    void invalidate() {
        if (!enabled()) return;
        std::lock_guard tl{tag_mu_};
        valid_.store(false);
        drop_all_locked();
    }

    //! Offers a node that a dump of a cache tagged with this head holds
    //! (cache_persist.hpp). The key is already encoded, which lookup() and
    //! fill() build from (owner, path) and a dump stores as it is. Everything
    //! else is fill() exactly: inserted only while the cache is tagged, and
    //! only if the position is not already held; accounted, the clock's newest
    //! entry, evicted for room. True if the entry went in.
    bool restore(std::string_view key, const evmc::bytes32& hash, ByteView rlp) {
        if (!enabled() || !valid_.load(std::memory_order_acquire)) return false;
        return insert_new_(std::string{key}, hash, rlp);
    }

    //! The head the cache is tagged with, and whether it is.
    struct Tag {
        bool valid{false};
        uint64_t number{0};
        evmc::bytes32 hash{};
    };
    Tag tag() const noexcept {
        std::lock_guard tl{tag_mu_};
        return Tag{valid_.load(std::memory_order_relaxed), tag_number_, tag_hash_};
    }

    //! Walks every held entry with `visit(key, hash, rlp)`, shard by shard under
    //! that shard's lock. Shards are visited one after another, so the walk is
    //! a snapshot of none of them as a whole: an entry can be filled or evicted
    //! after its shard was visited. Every entry handed out was valid at the
    //! tagged head when it was read, which is all a dump needs (cache_persist.hpp)
    //! -- but a dump that must not mix heads stops the writers first. False if
    //! a visit said stop.
    template <typename Visit>
    bool for_each(Visit&& visit) const {
        for (const auto& sh : shards_) {
            std::lock_guard lk{sh.mu};
            for (const auto& [key, entry] : sh.map) {
                if (!visit(std::string_view{key}, entry.hash, ByteView{entry.rlp})) return false;
            }
        }
        return true;
    }

    Stats stats() const noexcept {
        return Stats{hits_.load(), misses_.load(), fills_.load(), overwrites_.load(),
                     evictions_.load(), clears_.load()};
    }
    //! Entries and accounted bytes held now.
    size_t entries() const {
        size_t n = 0;
        for (auto& sh : shards_) {
            std::lock_guard lk{sh.mu};
            n += sh.map.size();
        }
        return n;
    }
    size_t bytes() const {
        size_t n = 0;
        for (auto& sh : shards_) {
            std::lock_guard lk{sh.mu};
            n += sh.bytes;
        }
        return n;
    }

  private:
    struct KeyHash {
        using is_transparent = void;
        size_t operator()(std::string_view s) const noexcept { return std::hash<std::string_view>{}(s); }
        size_t operator()(const std::string& s) const noexcept { return std::hash<std::string_view>{}(s); }
    };
    struct KeyEq {
        using is_transparent = void;
        bool operator()(std::string_view a, std::string_view b) const noexcept { return a == b; }
    };
    struct Entry {
        evmc::bytes32 hash{};
        Bytes rlp;
        bool used{true};  //!< clock bit: set on use, cleared as the hand passes
    };
    struct Shard {
        mutable std::mutex mu;
        std::unordered_map<std::string, Entry, KeyHash, KeyEq> map;
        //! Every key in `map`, once, in clock order. The pointers are to the
        //! map's own keys, which stay put across rehashing.
        std::deque<const std::string*> clock;
        size_t bytes{0};  //!< accounted size of this shard's entries
    };
    //! What a shard held when it was dropped, until it is freed. Map and clock
    //! go together: the clock points into the map's keys.
    struct Husk {
        std::unordered_map<std::string, Entry, KeyHash, KeyEq> map;
        std::deque<const std::string*> clock;
    };
    using Husks = std::array<Husk, kShards>;
    //! Fewer entries than this are freed on the spot; a thread costs more.
    static constexpr size_t kFreeInlineBelow = 4096;

    static size_t shard_of(std::string_view key) noexcept {
        return std::hash<std::string_view>{}(key) % kShards;
    }
    static size_t entry_bytes(size_t key_len, size_t rlp_len) noexcept {
        return key_len + rlp_len + kEntryOverhead;
    }

    //! What fill() and restore() share: one new entry, locked. True if it went
    //! in (the position was absent, and the cache is tagged).
    bool insert_new_(std::string key, const evmc::bytes32& hash, ByteView rlp) {
        Shard& sh = shards_[shard_of(key)];
        std::lock_guard lk{sh.mu};
        if (sh.map.find(key) != sh.map.end()) return false;
        const auto [it, inserted] =
            sh.map.try_emplace(std::move(key), Entry{hash, Bytes{rlp.begin(), rlp.end()}, true});
        if (!inserted) return false;  // a lost race: the position was filled in between
        sh.clock.push_back(&it->first);
        sh.bytes += entry_bytes(it->first.size(), it->second.rlp.size());
        fills_.fetch_add(1, std::memory_order_relaxed);
        evict_locked(sh);
        return true;
    }

    //! One clock pass: entries used since the hand last saw them get a second
    //! chance, the rest are evicted until the shard is within budget.
    void evict_locked(Shard& sh) {
        while (sh.bytes > shard_budget_ && !sh.clock.empty()) {
            const std::string* key = sh.clock.front();
            sh.clock.pop_front();
            const auto it = sh.map.find(*key);
            if (it == sh.map.end()) continue;  // unreachable: every clock slot is a live key
            if (it->second.used) {
                it->second.used = false;
                sh.clock.push_back(key);
                continue;
            }
            sh.bytes -= entry_bytes(it->first.size(), it->second.rlp.size());
            sh.map.erase(it);
            evictions_.fetch_add(1, std::memory_order_relaxed);
        }
    }

    //! Overwrites the entry for a position the block wrote, if one is held.
    //! Caller holds tag_mu_.
    void overwrite_locked(const BlockWriteSet::NodePut& np) {
        uint8_t kb[kMemKeyMax];
        const size_t klen =
            encode_mem_key(np.owner, std::span<const uint8_t>{np.path.data(), np.path_len}, kb);
        const std::string_view key{reinterpret_cast<const char*>(kb), klen};
        Shard& sh = shards_[shard_of(key)];
        std::lock_guard lk{sh.mu};
        const auto it = sh.map.find(key);
        if (it == sh.map.end()) return;  // absent positions are not cached
        sh.bytes -= entry_bytes(it->first.size(), it->second.rlp.size());
        it->second.hash = node_fp(np.hash);  // what a read from mdbx hands back (schema 3)
        it->second.rlp.assign(np.rlp.begin(), np.rlp.end());
        it->second.used = true;
        sh.bytes += entry_bytes(it->first.size(), it->second.rlp.size());
        overwrites_.fetch_add(1, std::memory_order_relaxed);
        evict_locked(sh);
    }

    //! Empties every shard. Caller holds tag_mu_.
    //!
    //! A full 512 MiB cache is about 1.3 M entries of three heap objects each:
    //! freeing them took ~160 ms, and this runs under the engine's mutex (a
    //! reorg's unwind, a failed fold, a head the cache was not built for), so
    //! the shards are swapped for empty ones and another thread does the
    //! freeing. Nothing here throws: if there is no memory for the swap, or no
    //! thread, the entries are freed in place as they always were.
    void drop_all_locked() {
        std::unique_ptr<Husks> dead;
        try {
            dead = std::make_unique<Husks>();
        } catch (...) {
        }
        size_t held = 0;
        for (size_t i = 0; i < kShards; ++i) {
            Shard& sh = shards_[i];
            std::lock_guard lk{sh.mu};
            if (dead) {
                (*dead)[i].map.swap(sh.map);
                (*dead)[i].clock.swap(sh.clock);
                held += (*dead)[i].map.size();
            } else {
                sh.clock.clear();
                sh.map.clear();
            }
            sh.bytes = 0;
        }
        clears_.fetch_add(1, std::memory_order_relaxed);
        if (!dead || held < kFreeInlineBelow) return;  // `dead` frees what it holds, here
        try {
            // Created by the engine thread, so it starts on the engine's CPU
            // when that is pinned: give the mask back before the long free.
            std::thread{[d = std::move(dead)]() mutable {
                cpus::restore_startup();
                d.reset();
            }}.detach();
        } catch (...) {
            // No thread: the closure, and with it the entries, was destroyed here.
        }
    }

    const size_t budget_;
    const size_t shard_budget_;
    //! True while the cache is tagged, i.e. may serve reads and take fills.
    std::atomic<bool> valid_{false};
    //! Guards the tag and every change to valid_ and to the entries as a whole.
    //! Mutable so tag() can take it on a const cache (a dumper that only reads).
    mutable std::mutex tag_mu_;
    uint64_t tag_number_{0};
    evmc::bytes32 tag_hash_{};
    mutable std::array<Shard, kShards> shards_;
    mutable std::atomic<uint64_t> hits_{0}, misses_{0};
    std::atomic<uint64_t> fills_{0}, overwrites_{0}, evictions_{0}, clears_{0};
};

//! Walk the stored trie `owner` along `key`, reading every node position on
//! the way. Positions are root-relative nibble paths, as the path store keys
//! them; an extension's nibbles are consumed, a branch takes the key's next
//! nibble, a leaf or a divergence ends the walk -- exactly where a fold stops
//! too. Returns how many positions were read.
//!
//! With `shared`, a position the shared cache holds is taken from it instead of
//! mdbx, and a position read from mdbx is offered to it. The walk is the same
//! either way, and so is what lands in the per-block cache: a node is the same
//! node whichever store gave it.
inline size_t warm_path(const HostDb& db, const HostDb::Txn& rt, const evmc::bytes32& owner,
                        const evmc::bytes32& key, std::vector<CachedNode>* capture = nullptr,
                        NodeCache* cache = nullptr, SharedNodeCache* shared = nullptr) {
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
        const size_t at = plen;
        const std::span<const uint8_t> pos{path, plen};
        // An owned copy when the shared cache held the node, which lives for this
        // step; otherwise mdbx answers, and its answer is offered to the cache.
        std::optional<std::pair<evmc::bytes32, Bytes>> held;
        std::optional<std::pair<evmc::bytes32, ByteView>> node;
        if (shared != nullptr) held = shared->lookup(owner, pos);
        if (held) {
            node.emplace(held->first, ByteView{held->second});
        } else {
            HostDb::set_read_site(HostDb::kSitePrefetch);
            node = db.get_node_at(rt, owner, pos);
            HostDb::set_read_site(HostDb::kSiteOther);
            if (!node) return n;
            if (shared != nullptr) shared->fill(owner, pos, node->first, node->second);
        }
        ++n;
        if (capture != nullptr || cache != nullptr) {
            uint8_t kb[kMemKeyMax];
            const size_t klen = encode_mem_key(owner, std::span<const uint8_t>{path, plen}, kb);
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
            // A branch with no nibble left to take (a malformed trie, 64 deep):
            // stop before nib[plen] is evaluated, not inside step().
            if (plen >= 64 || !step(nib[plen])) return n;
            continue;
        }
        if (fields != 2 || first.empty()) return n;
        const uint8_t flag = first[0] >> 4;
        if (flag & 2) return n;  // leaf
        if ((flag & 1) && !step(first[0] & 0x0F)) return n;
        for (size_t i = 1; i < first.size(); ++i) {
            if (!step(first[i] >> 4) || !step(first[i] & 0x0F)) return n;
        }
        // Every node of a real trie moves the walk: a branch takes a nibble, an
        // extension has at least one. One that did not (an extension with an
        // empty path, which only a corrupt row holds) would be read again from
        // the same position, by this thread and by the shared cache, for ever.
        if (plen == at) return n;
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
    const size_t n = warm_path(db, rt, j.first, j.second);
    // A stub leaf's RLP is synthesized into the transaction's scratch; the
    // caches above copied what they wanted, and a warming transaction lives
    // for a whole range, so give the scratch back per path.
    rt.reset_scratch();
    return n;
}
using PathPrefetcher = Prefetcher<PathJob, size_t (*)(const HostDb&, const HostDb::Txn&, const PathJob&)>;

//! Exact node position, for a write phase: put_node_at reads the leaf page it
//! is about to dirty, one random read per position.
inline size_t read_position(const HostDb& db, const HostDb::Txn& rt, const BlockWriteSet::NodePut* np) {
    // Raw: the point is the page fault, not the node, and a stub must not be
    // expanded into a transaction that lives for the whole write phase.
    (void)db.get_node_row_raw(rt, np->owner, std::span<const uint8_t>{np->path.data(), np->path_len});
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
