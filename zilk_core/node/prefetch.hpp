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
#include <zilk_core/node/cache_policy.hpp>
#include <zilk_core/node/host_db.hpp>
#include <zilk_core/node/leaf_stub.hpp>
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
//!   - write_through_nodes(ws): at VALID, before the commit
//!     (--cache-write-through). Like apply, but it also inserts: the write set
//!     is the block's definitive change to its parent state, so a position
//!     not held yet is a position the database will hold once the commit
//!     lands. If the commit fails, the next refresh_head() drops the cache.
//!   - targeted_unwind(records, ...): a reorg (--cache-targeted-unwind): the
//!     positions the rolled-back blocks' undo records name go back to what
//!     the database is restored to, and the tag moves to the head the unwind
//!     leaves.
//!   - bind(number, hash): with the database head, before a block executes.
//!     Drops everything unless the cache is already tagged with that head.
//!   - invalidate(): before any database write that is not a block commit
//!     (unwind, apply_diff). Drops everything and stays untagged until bind().
//! Reads and fills are valid only while the database is at the tagged head; the
//! pipeline never runs them across a commit (sync() joins the commit first).
//! lookup() and fill() may run on many threads at once. The tag's operations
//! take the tag lock and then every shard, and must not overlap a lookup or
//! fill on another thread: BlockPipeline orders them so (sync() joins the
//! commit before any read, and the engine holds its mutex across unwind and
//! apply_diff).
//!
//! apply() overwrites only positions already held, and an absent position is
//! never recorded by it. So a later write that creates a position cannot leave
//! a stale "absent" behind, and a miss is always answered by mdbx.
class SharedNodeCache {
  public:
    static constexpr size_t kShards = 64;
    //! Accounted per entry on top of its key and RLP: map node, clock slot, hash
    //! and string header.
    static constexpr size_t kEntryOverhead = 128;

    struct Stats {
        uint64_t hits{0}, misses{0}, fills{0}, overwrites{0}, evictions{0}, clears{0};
        uint64_t owner_evictions{0};  //!< one owner's nodes taken for its cap
        uint64_t targeted{0};         //!< targeted unwinds applied (nothing dropped)
        uint64_t write_throughs{0};   //!< blocks whose nodes went in at VALID
    };

    //! `budget_bytes` bounds the accounted size of all entries. Zero disables the
    //! cache: every method then returns at once. `policy` picks the eviction;
    //! `owner_cap_bytes` caps one storage contract's share of the cache (0: no
    //! cap, today's behaviour).
    explicit SharedNodeCache(size_t budget_bytes, CachePolicy policy = CachePolicy::kClock,
                             size_t owner_cap_bytes = 0) noexcept
        : budget_{budget_bytes},
          shard_budget_{budget_bytes / kShards},
          small_cap_{shard_budget_ / 10},
          owner_cap_{owner_cap_bytes / kShards},
          policy_{policy} {}

    SharedNodeCache(const SharedNodeCache&) = delete;
    SharedNodeCache& operator=(const SharedNodeCache&) = delete;

    bool enabled() const noexcept { return budget_ > 0; }
    CachePolicy policy() const noexcept { return policy_; }
    bool tracks_owners() const noexcept { return owner_cap_ > 0; }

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
        if (it == sh.map.end() || it->second.dead) {
            misses_.fetch_add(1, std::memory_order_relaxed);
            return std::nullopt;
        }
        it->second.used = true;
        it->second.freq = cache_freq_bump(it->second.freq);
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
        // Write-through brought the cache here at VALID: the block's nodes are
        // already in, the tag is already at this head. Nothing to overwrite.
        if (valid_.load() && tag_number_ == ws.number && tag_hash_ == ws.block_hash) return;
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

    //! The block's written trie nodes go into the cache at VALID, before the
    //! commit (H1's write-through): the next block's fold and the pool's walks
    //! read them hot, and a node held is one random read the commit thread's
    //! page writes cannot evict. Unlike apply() this inserts: a position the
    //! block created is a position the database holds once the commit lands,
    //! and the tag moves at once. The commit-time apply() finds the tag there
    //! and keeps everything; if the commit fails, the next refresh_head()
    //! drops the cache as it always did on a failed commit. The node's hash is
    //! the fingerprint a read from mdbx hands back (schema 3).
    void write_through_nodes(const BlockWriteSet& ws) {
        if (!enabled()) return;
        if (ws.number == 0) return;  // no block: never a tag (a root-writes-only block's empty set)
        std::lock_guard tl{tag_mu_};
        if (valid_.load() && tag_number_ == ws.number && tag_hash_ == ws.block_hash) return;
        const bool follows = valid_.load() && tag_number_ + 1 == ws.number &&
                             tag_hash_ == ws.header.parent_hash;
        if (valid_.load() && !follows) return;  // tagged elsewhere: apply() at the commit will drop it
        try {
            if (!valid_.load()) drop_all_locked();  // an empty cache is what an untagged one is
            // Vector order: a position written twice in one block ends on its
            // last write, as commit_block's stable sort leaves it.
            for (const auto& np : ws.nodes_put) upsert_node_locked(np);
            tag_number_ = ws.number;
            tag_hash_ = ws.block_hash;
            valid_.store(true);
            write_throughs_.fetch_add(1, std::memory_order_relaxed);
        } catch (...) {
            drop_all_locked();
            valid_.store(false);
        }
    }

    //! An unwind of `records` (one per block rolled back, head first) without
    //! dropping the cache: every position the records name is brought back to
    //! what it held before the oldest rolled-back block that touched it -- the
    //! row the unwind puts back into the database, verbatim (a stub stays a
    //! stub) -- or emptied where the position was empty. A miss then reads the
    //! database, which is the truth either way. Only from a tag that matches
    //! the head the unwind starts at; from any other this does nothing and the
    //! next bind() drops the cache. The tag moves to the head the unwind
    //! leaves.
    void targeted_unwind(const std::vector<UndoRecord>& records, uint64_t old_number,
                         const evmc::bytes32& old_hash, uint64_t new_number, const evmc::bytes32& new_hash) {
        if (!enabled() || records.empty()) return;
        std::lock_guard tl{tag_mu_};
        if (!valid_.load() || tag_number_ != old_number || !(tag_hash_ == old_hash)) return;
        try {
            // unwind_to's own order: within one record the oldest value wins, so
            // each record's nodes run back to front, and the records run head
            // first so the last write to a position is the oldest block's.
            for (const auto& u : records) {
                for (auto it = u.nodes.rbegin(); it != u.nodes.rend(); ++it) {
                    unwind_one_locked(*it);
                }
            }
            tag_number_ = new_number;
            tag_hash_ = new_hash;
            valid_.store(true);
            targeted_.fetch_add(1, std::memory_order_relaxed);
        } catch (...) {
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
    //! only if the position is not already held; accounted, the eviction's
    //! newest entry, evicted for room. The entries go in as seen twice
    //! already: a dump is the working set of the run that wrote it, and a dump
    //! that fits the budget must survive the load whole. True if the entry
    //! went in.
    bool restore(std::string_view key, const evmc::bytes32& hash, ByteView rlp) {
        if (!enabled() || !valid_.load(std::memory_order_acquire)) return false;
        return insert_new_(std::string{key}, hash, rlp, 1);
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
                if (entry.dead) continue;  // a shell the targeted unwind erased: not a row of any head
                if (!visit(std::string_view{key}, entry.hash, ByteView{entry.rlp})) return false;
            }
        }
        return true;
    }

    Stats stats() const noexcept {
        // Atomics only: this runs on the engine thread twice per block, and the
        // per-shard walk would cost 64 locks for it. The owner-cap evictions the
        // shards used to count under their lock are one atomic instead.
        return Stats{hits_.load(), misses_.load(), fills_.load(), overwrites_.load(),
                     evictions_.load(), clears_.load(), owner_evictions_.load(),
                     targeted_.load(), write_throughs_.load()};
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
        bool used{true};   //!< clock bit: set on use, cleared as the hand passes
        uint8_t freq{0};   //!< S3-FIFO's two-bit counter, raised on a hit
        uint8_t q{0};      //!< 0 clock, 1 probation, 2 main
        bool dead{false};  //!< erased in place by a targeted unwind; the hand reclaims the shell
    };
    struct Shard {
        mutable std::mutex mu;
        std::unordered_map<std::string, Entry, KeyHash, KeyEq> map;
        //! Every key in `map`, once, in eviction order. The pointers are to the
        //! map's own keys, which stay put across rehashing. A null slot is a
        //! key the owner cap took out of place.
        std::deque<const std::string*> clock;
        std::deque<const std::string*> small;
        std::deque<const std::string*> main;
        size_t bytes{0};     //!< accounted size of this shard's entries
        size_t small_bytes{0};  //!< of `bytes`, what sits in the probation queue
        std::unordered_map<uint64_t, size_t> owner_bytes;  //!< bytes per owner, when the cap is on
    };
    //! What a shard held when it was dropped, until it is freed. Map and clock
    //! go together: the clock points into the map's keys.
    struct Husk {
        std::unordered_map<std::string, Entry, KeyHash, KeyEq> map;
        std::deque<const std::string*> clock;
        std::deque<const std::string*> small;
        std::deque<const std::string*> main;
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
    //! in (the position was absent, and the cache is tagged). `seed_freq` is
    //! what S3-FIFO counts the entry as seen: 0 for a fill (one hit short of a
    //! second chance), 1 for a restore -- a dump's entries were in use when
    //! they were written, and a dump that fits the budget survives whole.
    bool insert_new_(std::string key, const evmc::bytes32& hash, ByteView rlp, uint8_t seed_freq = 0) {
        Shard& sh = shards_[shard_of(key)];
        std::lock_guard lk{sh.mu};
        const size_t cost = entry_bytes(key.size(), rlp.size());
        if (cost > shard_budget_) return false;
        const auto it = sh.map.find(key);
        if (it != sh.map.end()) {
            if (!it->second.dead) return false;
            // A targeted unwind erased this position's node and left the shell
            // for the hand; the fresh node takes the shell's place.
            const uint8_t old_q = it->second.q;
            it->second.hash = hash;
            it->second.rlp.assign(rlp.begin(), rlp.end());
            it->second.used = true;
            it->second.freq = seed_freq;
            it->second.q = old_q;
            it->second.dead = false;
            sh.bytes += cost;
            if (old_q == 1) sh.small_bytes += cost;
            note_owner(sh, it->first, cost);
            fills_.fetch_add(1, std::memory_order_relaxed);
            evict_locked(sh, cost);
            return true;
        }
        const auto [ins, inserted] =
            sh.map.try_emplace(std::move(key), Entry{hash, Bytes{rlp.begin(), rlp.end()}, true, seed_freq, 0, false});
        if (!inserted) return false;  // a lost race: the position was filled in between
        const std::string* key_ptr = &ins->first;
        bool queued = false;
        try {
            if (policy_ == CachePolicy::kS3Fifo) {
                ins->second.q = 1;
                sh.small.push_back(key_ptr);
                sh.small_bytes += cost;
            } else {
                sh.clock.push_back(key_ptr);
            }
            queued = true;
            note_owner(sh, ins->first, cost);
        } catch (...) {
            if (queued) {
                if (policy_ == CachePolicy::kS3Fifo) {
                    sh.small_bytes -= cost;
                    sh.small.pop_back();
                } else {
                    sh.clock.pop_back();
                }
            }
            sh.map.erase(ins);
            throw;
        }
        sh.bytes += cost;
        fills_.fetch_add(1, std::memory_order_relaxed);
        evict_owner_over_locked(sh, key_owner_fp(ins->first));
        evict_locked(sh, cost);
        return true;
    }

    //! One pass: by the policy the cache was built with. A dead shell the hand
    //! reaches is dropped and its map slot reclaimed; its bytes went when it
    //! died. The clock entries used since the hand last saw them get a second
    //! chance; S3-FIFO drains its probation queue and holds the main queue to
    //! the budget.
    void evict_locked(Shard& sh, size_t hint = 0) {
        if (policy_ == CachePolicy::kS3Fifo) {
            const size_t cap = std::max(small_cap_, hint);
            while (sh.small_bytes > cap && !sh.small.empty()) {
                if (!drain_small_one_locked(sh)) break;
            }
            while (sh.bytes > shard_budget_) {
                if (!evict_main_one_locked(sh)) {
                    if (!drain_small_one_locked(sh)) break;
                }
            }
            return;
        }
        while (sh.bytes > shard_budget_ && !sh.clock.empty()) {
            const std::string* key = pop_live_front(sh.clock);
            if (key == nullptr) break;
            const auto it = sh.map.find(*key);
            if (it == sh.map.end()) continue;  // unreachable: every clock slot is a live key
            if (it->second.dead) {
                sh.map.erase(it);
                continue;
            }
            if (over_owner_cap(sh, key_owner_fp(it->first))) {
                erase_node_locked(sh, it, 0);
                owner_evictions_.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            if (it->second.used) {
                it->second.used = false;
                sh.clock.push_back(key);
                continue;
            }
            erase_node_locked(sh, it, 0);
        }
    }

    //! Caller holds sh.mu. Takes one entry out of the probation queue: promoted
    //! to the main queue if it was seen twice, gone if not.
    bool drain_small_one_locked(Shard& sh) {
        const std::string* key = pop_live_front(sh.small);
        if (key == nullptr) return false;
        const auto it = sh.map.find(*key);
        if (it == sh.map.end()) return true;  // a shell the unwind left: bytes already gone
        if (it->second.dead) {
            sh.map.erase(it);
            return true;
        }
        const size_t cost = entry_bytes(it->first.size(), it->second.rlp.size());
        if (over_owner_cap(sh, key_owner_fp(it->first))) {
            erase_node_locked(sh, it, 1);
            owner_evictions_.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        if (it->second.freq > 0) {
            it->second.q = 2;
            sh.small_bytes -= cost;
            sh.main.push_back(key);
            const size_t main_cap = shard_budget_ > small_cap_ ? shard_budget_ - small_cap_ : 0;
            while (sh.bytes - sh.small_bytes > main_cap && !sh.main.empty()) {
                if (!evict_main_one_locked(sh)) break;
            }
        } else {
            erase_node_locked(sh, it, 1);
        }
        return true;
    }

    //! Caller holds sh.mu. The main queue's front: a used entry loses one count
    //! and goes back, a clear one goes.
    bool evict_main_one_locked(Shard& sh) {
        const std::string* key = pop_live_front(sh.main);
        if (key == nullptr) return false;
        const auto it = sh.map.find(*key);
        if (it == sh.map.end()) return true;
        if (it->second.dead) {
            sh.map.erase(it);
            return true;
        }
        if (over_owner_cap(sh, key_owner_fp(it->first))) {
            erase_node_locked(sh, it, 2);
            owner_evictions_.fetch_add(1, std::memory_order_relaxed);
            return true;
        }
        if (it->second.freq > 0) {
            --it->second.freq;
            sh.main.push_back(key);
            return true;
        }
        erase_node_locked(sh, it, 2);
        return true;
    }

    //! Caller holds sh.mu. The front of `queue`, past the slots the owner cap
    //! emptied.
    static const std::string* pop_live_front(std::deque<const std::string*>& queue) noexcept {
        while (!queue.empty()) {
            const std::string* key = queue.front();
            queue.pop_front();
            if (key != nullptr) return key;
        }
        return nullptr;
    }

    //! Caller holds sh.mu. The owner fingerprint of a node key: the first eight
    //! bytes of the owner it starts with. Zero (the account trie) is exempt
    //! from the cap; the cap is off with no owner accounting at all.
    uint64_t key_owner_fp(std::string_view key) const noexcept {
        if (owner_cap_ == 0) return 0;
        uint64_t fp = 0;
        if (key.size() >= sizeof fp) std::memcpy(&fp, key.data(), sizeof fp);
        return fp;
    }
    bool over_owner_cap(const Shard& sh, uint64_t fp) const noexcept {
        if (owner_cap_ == 0 || fp == kOwnerAccountTrie) return false;
        const auto it = sh.owner_bytes.find(fp);
        return it != sh.owner_bytes.end() && it->second > owner_cap_;
    }
    void note_owner(Shard& sh, std::string_view key, size_t cost) noexcept {
        if (owner_cap_ == 0) return;
        const uint64_t fp = key_owner_fp(key);
        if (fp == kOwnerAccountTrie) return;
        try {
            sh.owner_bytes[fp] += cost;
        } catch (...) {
        }
    }
    void unnote_owner(Shard& sh, std::string_view key, size_t cost) noexcept {
        if (owner_cap_ == 0) return;
        const uint64_t fp = key_owner_fp(key);
        if (fp == kOwnerAccountTrie) return;
        const auto it = sh.owner_bytes.find(fp);
        if (it == sh.owner_bytes.end()) return;
        it->second = it->second > cost ? it->second - cost : 0;
        if (it->second == 0) sh.owner_bytes.erase(it);
    }

    //! Caller holds sh.mu. While this owner is over its share, its oldest entry
    //! goes (a bounded scan from the front of the queues, where the oldest sit).
    void evict_owner_over_locked(Shard& sh, uint64_t fp) noexcept {
        if (owner_cap_ == 0 || fp == kOwnerAccountTrie) return;
        for (int i = 0; i < 64 && over_owner_cap(sh, fp); ++i) {
            if (!evict_owner_one_locked(sh, fp)) break;
        }
    }

    //! Caller holds sh.mu. Evicts the oldest entry of one owner, if the bounded
    //! scan finds one. False when it does not.
    bool evict_owner_one_locked(Shard& sh, uint64_t fp) noexcept {
        auto scan = [&](auto& queue, uint8_t q) noexcept -> bool {
            const size_t n = std::min(queue.size(), kOwnerScan);
            for (size_t i = 0; i < n; ++i) {
                const std::string* key = queue[i];
                if (key == nullptr) continue;
                const auto it = sh.map.find(*key);
                if (it == sh.map.end() || it->second.dead) continue;
                if (key_owner_fp(it->first) != fp) continue;
                queue[i] = nullptr;
                erase_node_locked(sh, it, q);
                owner_evictions_.fetch_add(1, std::memory_order_relaxed);
                return true;
            }
            return false;
        };
        if (policy_ == CachePolicy::kS3Fifo) {
            if (scan(sh.main, 2)) return true;
            return scan(sh.small, 1);
        }
        return scan(sh.clock, 0);
    }

    //! Caller holds sh.mu. Erases a live entry: bytes, owner, the counter. `q` is
    //! the queue the caller took it out of; the queue slot itself the caller has
    //! already popped or nulled.
    void erase_node_locked(Shard& sh,
                           const typename std::unordered_map<std::string, Entry, KeyHash, KeyEq>::iterator& it,
                           uint8_t q) noexcept {
        const size_t cost = entry_bytes(it->first.size(), it->second.rlp.size());
        sh.bytes -= cost;
        if (q == 1) sh.small_bytes -= sh.small_bytes >= cost ? cost : sh.small_bytes;
        unnote_owner(sh, it->first, cost);
        sh.map.erase(it);
        evictions_.fetch_add(1, std::memory_order_relaxed);
    }

    //! Caller holds sh.mu. Erases one position in place, for a targeted unwind:
    //! the shell stays in its queue slot, answers nothing, holds no bytes, and
    //! the hand reclaims it when it comes round -- the queue slot must keep
    //! pointing at it, or a fresh entry for the position would be live, charged
    //! and in no queue (unevictable, and S3-FIFO's small_bytes inflated for
    //! good). True if something was erased.
    bool mark_dead_locked(Shard& sh, std::string_view key) noexcept {
        const auto it = sh.map.find(key);
        if (it == sh.map.end() || it->second.dead) return false;
        const uint8_t q = it->second.q;
        const size_t cost = entry_bytes(it->first.size(), it->second.rlp.size());
        sh.bytes -= cost;
        if (q == 1) sh.small_bytes -= sh.small_bytes >= cost ? cost : sh.small_bytes;
        unnote_owner(sh, it->first, cost);
        it->second.dead = true;
        it->second.rlp = Bytes{};  // the shell's row went with it; the hand frees the rest
        return true;
    }

    //! Overwrites the entry for a position the block wrote, if one is held. A
    //! shell the unwind left is brought back to life with the fresh node: the
    //! block rewrote the position the database holds it at again. Caller holds
    //! tag_mu_.
    void overwrite_locked(const BlockWriteSet::NodePut& np) {
        uint8_t kb[kMemKeyMax];
        const size_t klen =
            encode_mem_key(np.owner, std::span<const uint8_t>{np.path.data(), np.path_len}, kb);
        // string_view, not a std::string: apply() runs on the commit thread for
        // every node the block wrote, and a heap key per node is a regression.
        // The lookup is heterogeneous; only an insert (write-through) copies.
        Shard& sh = shards_[shard_of(std::string_view{reinterpret_cast<const char*>(kb), klen})];
        std::lock_guard lk{sh.mu};
        node_put_core_locked(sh, std::string_view{reinterpret_cast<const char*>(kb), klen}, np, false);
    }

    //! The core of overwrite_locked, with inserts allowed for write-through.
    //! Caller holds sh.mu. The node's hash is the fingerprint a read from mdbx
    //! hands back (schema 3).
    void node_put_core_locked(Shard& sh, std::string_view key, const BlockWriteSet::NodePut& np,
                              bool allow_insert) {
        const size_t now = entry_bytes(key.size(), np.rlp.size());
        const auto it = sh.map.find(key);
        if (it == sh.map.end()) {
            if (!allow_insert) return;  // absent positions are not cached by apply()
            if (now > shard_budget_) return;
            const auto [ins, inserted] =
                sh.map.try_emplace(std::string{key},
                                   Entry{node_fp(np.hash), Bytes{np.rlp.begin(), np.rlp.end()},
                                         true, 0, 0, false});
            if (!inserted) return;  // a lost race: the position was filled in between
            const std::string* key_ptr = &ins->first;
            ins->second.q = policy_ == CachePolicy::kS3Fifo ? 1 : 0;
            if (policy_ == CachePolicy::kS3Fifo) {
                sh.small.push_back(key_ptr);
                sh.small_bytes += now;
            } else {
                sh.clock.push_back(key_ptr);
            }
            sh.bytes += now;
            note_owner(sh, ins->first, now);
            fills_.fetch_add(1, std::memory_order_relaxed);
            evict_locked(sh, now);
            return;
        }
        if (it->second.dead) {
            // The bytes went when it died; the fresh node pays again.
            const uint8_t old_q = it->second.q;
            it->second.hash = node_fp(np.hash);
            it->second.rlp.assign(np.rlp.begin(), np.rlp.end());
            it->second.used = true;
            it->second.q = old_q;
            it->second.dead = false;
            sh.bytes += now;
            if (old_q == 1) sh.small_bytes += now;
            note_owner(sh, it->first, now);
            overwrites_.fetch_add(1, std::memory_order_relaxed);
            evict_locked(sh, now);
            return;
        }
        const size_t was = entry_bytes(it->first.size(), it->second.rlp.size());
        unnote_owner(sh, it->first, was);
        sh.bytes -= was;
        if (it->second.q == 1) sh.small_bytes -= sh.small_bytes >= was ? was : sh.small_bytes;
        it->second.hash = node_fp(np.hash);  // what a read from mdbx hands back (schema 3)
        it->second.rlp.assign(np.rlp.begin(), np.rlp.end());
        it->second.used = true;
        sh.bytes += now;
        if (it->second.q == 1) sh.small_bytes += now;
        note_owner(sh, it->first, now);
        overwrites_.fetch_add(1, std::memory_order_relaxed);
        evict_locked(sh, now);
    }

    //! Write-through's upsert: the position the block wrote, held or not.
    //! Caller holds tag_mu_.
    void upsert_node_locked(const BlockWriteSet::NodePut& np) {
        uint8_t kb[kMemKeyMax];
        const size_t klen =
            encode_mem_key(np.owner, std::span<const uint8_t>{np.path.data(), np.path_len}, kb);
        // As overwrite_locked: no heap key unless the insert copies one.
        Shard& sh = shards_[shard_of(std::string_view{reinterpret_cast<const char*>(kb), klen})];
        std::lock_guard lk{sh.mu};
        node_put_core_locked(sh, std::string_view{reinterpret_cast<const char*>(kb), klen}, np, true);
    }

    //! One NodeUndo of a targeted unwind: the position back to what the record
    //! says it held, or gone where it was empty. Held positions only: a miss
    //! reads the database. The row is stored verbatim (fp(8) ‖ payload, a stub
    //! stays a stub), so the fingerprint and the RLP are cut apart here.
    void unwind_one_locked(const UndoRecord::NodeUndo& nu) {
        uint8_t kb[kMemKeyMax];
        const size_t klen = encode_mem_key(nu.owner, std::span<const uint8_t>{nu.path.data(), nu.path_len}, kb);
        const std::string_view key{reinterpret_cast<const char*>(kb), klen};
        Shard& sh = shards_[shard_of(key)];
        std::lock_guard lk{sh.mu};
        const auto it = sh.map.find(key);
        if (it == sh.map.end()) return;
        if (!nu.present) {
            if (!it->second.dead) mark_dead_locked(sh, key);
            return;
        }
        if (nu.raw.size() < kRowHash) return;  // not a row this store could have written
        // A stub row goes back into the database verbatim (unwind_to's
        // put_node_row_raw), but the cache holds what a read of the database
        // hands back, and a read expands a stub from the preimages table --
        // which the record does not carry. So a stub's position is let go: a
        // miss reads the database, which expands it.
        if (is_stub_payload(ByteView{nu.raw.data() + kRowHash, nu.raw.size() - kRowHash})) {
            if (!it->second.dead) mark_dead_locked(sh, key);
            return;
        }
        evmc::bytes32 fp{};
        std::memcpy(fp.bytes, nu.raw.data(), kRowHash);
        const size_t now = entry_bytes(key.size(), nu.raw.size() - kRowHash);
        if (now > shard_budget_) {
            if (!it->second.dead) mark_dead_locked(sh, key);
            return;
        }
        if (it->second.dead) {
            // The bytes went when it died; the restored row pays again.
            const uint8_t old_q = it->second.q;
            it->second.hash = fp;
            it->second.rlp.assign(nu.raw.begin() + kRowHash, nu.raw.end());
            it->second.used = true;
            it->second.q = old_q;
            it->second.dead = false;
            sh.bytes += now;
            if (old_q == 1) sh.small_bytes += now;
            note_owner(sh, it->first, now);
            return;
        }
        const size_t was = entry_bytes(it->first.size(), it->second.rlp.size());
        unnote_owner(sh, it->first, was);
        sh.bytes -= was;
        if (it->second.q == 1) sh.small_bytes -= sh.small_bytes >= was ? was : sh.small_bytes;
        it->second.hash = fp;
        it->second.rlp.assign(nu.raw.begin() + kRowHash, nu.raw.end());
        it->second.used = true;
        sh.bytes += now;
        if (it->second.q == 1) sh.small_bytes += now;
        note_owner(sh, it->first, now);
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
                (*dead)[i].small.swap(sh.small);
                (*dead)[i].main.swap(sh.main);
                held += (*dead)[i].map.size();
            } else {
                sh.clock.clear();
                sh.small.clear();
                sh.main.clear();
                sh.map.clear();
            }
            sh.bytes = 0;
            sh.small_bytes = 0;
            sh.owner_bytes.clear();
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
    const size_t small_cap_;
    const size_t owner_cap_;
    const CachePolicy policy_;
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
    std::atomic<uint64_t> targeted_{0}, write_throughs_{0};
    std::atomic<uint64_t> owner_evictions_{0};  //!< one owner's entries taken for the cap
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
