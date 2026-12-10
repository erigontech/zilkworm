// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Flat state (accounts, storage slots, bytecode) kept across blocks; pure cache, a hit is the answer mdbx would give.
// Design, tag operations and the reader epoch: docs/host-exec/flat-cache.md.

#pragma once

#ifdef HOST_EXEC

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <new>
#include <mutex>
#include <optional>
#include <string_view>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/node/cache_policy.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/thread_pool.hpp>

namespace zilkworm::host {

namespace flat_cache_detail {

constexpr size_t kShards = 64;
//! Warm-refill tiers (flat_cache.hpp Reader's set_refill_tier): codes, score 16, score 2, a stale
//! dump, then the record's single-read tail.
constexpr size_t kRefillTiers = 5;

//! std::hash<std::string_view>, which mixes every byte into every bit: the
//! shard is the hash modulo 64, and a slot key whose only varying byte is its
//! last (the usual slot numbers) must not land in one shard.
inline size_t hash_bytes(const void* p, size_t n) noexcept {
    return std::hash<std::string_view>{}(std::string_view{static_cast<const char*>(p), n});
}

//! A storage row's identity: the account it belongs to, then the slot, as raw bytes (the
//! evmc types are 4- and 8-aligned, so a pair of them has padding that cannot be hashed).
struct SlotKey {
    uint8_t bytes[sizeof(evmc::address::bytes) + sizeof(evmc::bytes32::bytes)];
    SlotKey(const evmc::address& a, const evmc::bytes32& s) noexcept {
        std::memcpy(bytes, a.bytes, sizeof a.bytes);
        std::memcpy(bytes + sizeof a.bytes, s.bytes, sizeof s.bytes);
    }
    evmc::address addr() const noexcept {
        evmc::address a;
        std::memcpy(a.bytes, bytes, sizeof a.bytes);
        return a;
    }
    evmc::bytes32 slot() const noexcept {
        evmc::bytes32 v;
        std::memcpy(v.bytes, bytes + sizeof(evmc::address::bytes), sizeof v.bytes);
        return v;
    }
    friend bool operator==(const SlotKey& a, const SlotKey& b) noexcept {
        return std::memcmp(a.bytes, b.bytes, sizeof a.bytes) == 0;
    }
};
static_assert(sizeof(SlotKey) == 52);

struct KeyHash {
    size_t operator()(const evmc::address& a) const noexcept { return hash_bytes(a.bytes, sizeof a.bytes); }
    size_t operator()(const evmc::bytes32& h) const noexcept { return hash_bytes(h.bytes, sizeof h.bytes); }
    size_t operator()(const SlotKey& k) const noexcept { return hash_bytes(k.bytes, sizeof k.bytes); }
};

//! What the entries of each table hold. `used` is the clock bit: set on a hit,
//! cleared as the hand passes. `freq` is the S3-FIFO counter (kCachePolicy
//! s3fifo): set on a hit, demoted as the main queue's hand passes. `q` names the
//! queue that holds the entry (0 clock, 1 probation, 2 main), so a targeted
//! unwind can take an entry out of the accounting from where it sits. `dead`
//! marks an entry a targeted unwind erased in place: it answers nothing, holds
//! no bytes, and the hand (or the next fill of its key) reclaims the shell.
struct AccountEntry {
    AccountRow row;
    bool present{false};  //!< false: mdbx had no row (an absence is an answer too)
    bool used{true};
    uint8_t freq{0};
    uint8_t q{0};
    bool dead{false};
    bool pool{false};  //!< filled by a pool round (counted when a block reads it); cleared when a commit rewrites it
    uint8_t refill{0};  //!< the warm-refill tier that filled it (0: no refill); cleared when a block reads it
};
struct SlotEntry {
    evmc::bytes32 value{};
    bool present{false};
    bool used{true};
    uint8_t freq{0};
    uint8_t q{0};
    bool dead{false};
    bool pool{false};  //!< filled by a pool round (counted when a block reads it); cleared when a commit rewrites it
    uint8_t refill{0};
};
struct CodeEntry {
    std::shared_ptr<const Bytes> bytes;  //!< shared with whoever was handed it: eviction cannot free it under them
    bool used{true};
    uint8_t freq{0};
    uint8_t q{0};
    bool dead{false};
    bool pool{false};  //!< filled by a pool round (counted when a block reads it); cleared when a commit rewrites it
    uint8_t refill{0};
};

//! The owner a slot row belongs to: the first eight bytes of its address. The
//! per-owner cap counts bytes per owner, so a contract cannot hold more of the
//! slot table than its share. Accounts and code have no owner worth capping
//! (one row per account; content-addressed bodies), so their tables are built
//! without owner tracking.
struct SlotOwner {
    static uint64_t of(const SlotKey& k) noexcept {
        uint64_t fp = 0;
        std::memcpy(&fp, k.bytes, sizeof fp);
        return fp;
    }
};

//! Sharded hash table held to a byte budget by clock (default) or S3-FIFO eviction (also used by SharedNodeCache).
//! `Charge::of(key, entry)` is an entry's cost against its shard's budget; `Observer` hears every insertion and eviction.
//! TrackOwner + `OwnerOf`: optional per-owner byte cap per shard (off by default). A targeted unwind kills entries in place
//! (`mark_dead_locked`); the shell stays queued until the hand reaches it. Details: docs/host-exec/flat-cache.md.
template <typename Key, typename Entry, typename Charge, typename Observer, typename OwnerOf = void,
          typename Hash = KeyHash>
class ClockMap {
  public:
    using Map = std::unordered_map<Key, Entry, Hash>;
    using Node = typename Map::value_type;

    struct alignas(64) Shard {
        mutable std::mutex mu;
        Map map;
        //! Every node of `map`, once, in eviction order. Nodes of an
        //! unordered_map stay where they are across rehashing and other
        //! erasures. The clock holds them for the clock policy; the probation
        //! and main queues for S3-FIFO. A null slot is a node the owner cap
        //! took out of place.
        std::deque<Node*> clock;
        std::deque<Node*> small;
        std::deque<Node*> main;
        size_t bytes{0};
        size_t small_bytes{0};  //!< of `bytes`, what sits in the probation queue
        //! Under `mu`: bytes held per owner (when the cap is on), and the
        //! counters every thread bumps would be one contended line each.
        std::unordered_map<uint64_t, size_t> owner_bytes;
        uint64_t hits{0}, misses{0}, fills{0}, overwrites{0}, evictions{0}, owner_evictions{0};
        uint64_t block_misses{0};   //!< of `misses`, the block reader's: its cold-read load
        uint64_t pool_hits{0};      //!< block-reader hits on an entry a pool round filled
        uint64_t refill_hits[6]{};  //!< block-reader hits on an entry a refill filled, by tier
        uint64_t refill_landed[6]{};  //!< refill fills that went in, by tier
        uint64_t fill_out[3][5]{};  //!< [source][FillOut], under `mu`
    };

    explicit ClockMap(size_t budget, Observer obs = {}, CachePolicy policy = CachePolicy::kClock,
                      size_t owner_cap_bytes = 0)
        : shard_budget_{budget / kShards},
          small_cap_{shard_budget_ / 10},
          owner_cap_{owner_cap_bytes / kShards},
          policy_{policy},
          obs_{obs} {}

    Shard& shard_of(const Key& k) const noexcept { return shards_[Hash{}(k) % kShards]; }
    size_t shard_budget() const noexcept { return shard_budget_; }
    std::array<Shard, kShards>& shards() const noexcept { return shards_; }
    CachePolicy policy() const noexcept { return policy_; }
    bool tracks_owners() const noexcept { return owner_cap_ > 0; }

    //! Caller holds sh.mu. Adds `e` under `k` unless one is held, then evicts
    //! down to the budget; whether it was added. A dead shell of the same key
    //! is revived in place. `seed_freq` is what S3-FIFO counts the entry as
    //! seen (0: a fill, one hit short of a second chance; 1: what a restore
    //! seeds, so a dump that fits the budget survives whole). An entry that
    //! alone exceeds a shard's share is not kept. Throws only std::bad_alloc,
    //! with the shard as it was.
    bool insert_locked(Shard& sh, const Key& k, Entry e, uint8_t seed_freq = 0) {
        const size_t cost = Charge::of(k, e);
        if (cost > shard_budget_) return false;
        auto [it, inserted] = sh.map.try_emplace(k, std::move(e));
        if (!inserted) {
            if (!it->second.dead) return false;
            // A targeted unwind erased this key's value and left the shell for
            // the hand; the fresh answer takes the shell's place, in the queue
            // spot the shell kept for it. The observer hears of the row coming
            // back before any byte is accounted: if it cannot, the shell stays
            // dead and the hand reclaims it, as it would have.
            const uint8_t old_q = it->second.q;
            it->second = std::move(e);
            it->second.used = true;
            it->second.freq = seed_freq;
            it->second.q = old_q;
            it->second.dead = false;
            try {
                obs_.added(it->first, it->second);
            } catch (...) {
                it->second.dead = true;
                throw;
            }
            sh.bytes += cost;
            if (old_q == 1) sh.small_bytes += cost;
            note_owner(sh, it->first, cost);
            ++sh.fills;
            evict_owner_over_locked(sh, key_owner_fp(it->first));
            evict_locked(sh, cost);
            return true;
        }
        Node* node = &*it;
        node->second.used = true;
        node->second.freq = seed_freq;
        bool queued = false;
        try {
            if (policy_ == CachePolicy::kS3Fifo) {
                node->second.q = 1;
                sh.small.push_back(node);
                sh.small_bytes += cost;
            } else {
                sh.clock.push_back(node);
            }
            queued = true;
            obs_.added(it->first, it->second);
            note_owner(sh, it->first, cost);
        } catch (...) {
            if (queued) {
                if (policy_ == CachePolicy::kS3Fifo) {
                    sh.small_bytes -= cost;
                    sh.small.pop_back();
                } else {
                    sh.clock.pop_back();
                }
            }
            sh.map.erase(it);
            throw;
        }
        sh.bytes += cost;
        ++sh.fills;
        evict_owner_over_locked(sh, key_owner_fp(it->first));
        evict_locked(sh, cost);
        return true;
    }

    //! Caller holds sh.mu. Evicts down to the budget, by the policy. `hint` is
    //! the cost of the entry just inserted or overwritten, so the probation
    //! queue's bound (a tenth of the shard) never drops under one entry.
    void evict_locked(Shard& sh, size_t hint = 0) noexcept {
        if (policy_ == CachePolicy::kS3Fifo) evict_s3fifo_locked(sh, hint);
        else evict_clock_locked(sh);
    }

    //! Caller holds sh.mu. One clock pass: entries used since the hand last saw
    //! them get a second chance, the rest are evicted until the shard is within
    //! budget. An over-cap owner's entry goes on the first pass, used or not.
    //! Nothing here throws: an entry that cannot be queued again for lack of
    //! memory is evicted instead. A dead shell the hand reaches is dropped and
    //! its map slot reclaimed; its bytes went when it died.
    void evict_clock_locked(Shard& sh) noexcept {
        while (sh.bytes > shard_budget_ && !sh.clock.empty()) {
            Node* node = pop_live_front(sh.clock);
            if (node == nullptr) break;
            if (node->second.dead) {
                sh.map.erase(node->first);
                continue;
            }
            if (over_owner_cap(sh, key_owner_fp(node->first))) {
                erase_live_locked(sh, node, 0);
                ++sh.owner_evictions;
                continue;
            }
            if (node->second.used) {
                node->second.used = false;
                try {
                    sh.clock.push_back(node);
                    continue;
                } catch (...) {
                }
            }
            erase_live_locked(sh, node, 0);
        }
    }

    //! Caller holds sh.mu. The S3-FIFO passes: the probation queue to size (at
    //! least one entry of the kind just inserted), the main queue to the budget.
    void evict_s3fifo_locked(Shard& sh, size_t hint = 0) noexcept {
        const size_t cap = std::max(small_cap_, hint);
        while (sh.small_bytes > cap && !sh.small.empty()) {
            if (!drain_small_one_locked(sh)) break;
        }
        while (sh.bytes > shard_budget_) {
            if (!evict_main_one_locked(sh)) {
                if (!drain_small_one_locked(sh)) break;  // nothing live is held: the accounting says otherwise
            }
        }
    }

    //! Caller holds sh.mu. Takes one entry out of the probation queue: promoted
    //! to the main queue if it was seen twice, gone if not.
    bool drain_small_one_locked(Shard& sh) noexcept {
        Node* node = pop_live_front(sh.small);
        if (node == nullptr) return false;
        if (node->second.dead) {
            sh.map.erase(node->first);
            return true;
        }
        const size_t cost = Charge::of(node->first, node->second);
        if (over_owner_cap(sh, key_owner_fp(node->first))) {
            erase_live_locked(sh, node, 1);
            ++sh.owner_evictions;
            return true;
        }
        if (node->second.freq > 0) {
            node->second.q = 2;
            sh.small_bytes -= cost;
            try {
                sh.main.push_back(node);
            } catch (...) {
                // No memory for the promotion: the entry leaves the cache, as
                // an eviction would have.
                erase_live_locked(sh, node, 2);
                return true;
            }
            const size_t main_cap = shard_budget_ > small_cap_ ? shard_budget_ - small_cap_ : 0;
            while (sh.bytes - sh.small_bytes > main_cap && !sh.main.empty()) {
                if (!evict_main_one_locked(sh)) break;
            }
        } else {
            erase_live_locked(sh, node, 1);
        }
        return true;
    }

    //! Caller holds sh.mu. The main queue's front: a used entry loses one count
    //! and goes back, a clear one goes.
    bool evict_main_one_locked(Shard& sh) noexcept {
        Node* node = pop_live_front(sh.main);
        if (node == nullptr) return false;
        if (node->second.dead) {
            sh.map.erase(node->first);
            return true;
        }
        if (over_owner_cap(sh, key_owner_fp(node->first))) {
            erase_live_locked(sh, node, 2);
            ++sh.owner_evictions;
            return true;
        }
        if (node->second.freq > 0) {
            --node->second.freq;
            try {
                sh.main.push_back(node);
            } catch (...) {
                erase_live_locked(sh, node, 2);
            }
            return true;
        }
        erase_live_locked(sh, node, 2);
        return true;
    }

    //! Caller holds sh.mu. The owner fingerprint of a key, when the cap is on;
    //! anything when it is off (no table without a cap ever looks).
    uint64_t key_owner_fp(const Key& k) const noexcept {
        if constexpr (std::is_void_v<OwnerOf>) {
            (void)k;
            return 0;
        } else {
            return owner_cap_ > 0 ? OwnerOf::of(k) : 0;
        }
    }

    //! Caller holds sh.mu. Whether this owner holds more than its share (the
    //! account trie's fingerprint, 0, is exempt: it is every account's trie).
    bool over_owner_cap(const Shard& sh, uint64_t fp) const noexcept {
        if (owner_cap_ == 0 || fp == kOwnerAccountTrie) return false;
        const auto it = sh.owner_bytes.find(fp);
        return it != sh.owner_bytes.end() && it->second > owner_cap_;
    }

    //! Caller holds sh.mu. Charges `cost` to the key's owner, when the cap is on.
    void note_owner(Shard& sh, const Key& k, size_t cost) noexcept {
        if (owner_cap_ == 0) return;
        const uint64_t fp = key_owner_fp(k);
        if (fp == kOwnerAccountTrie) return;
        try {
            sh.owner_bytes[fp] += cost;
        } catch (...) {
        }
    }
    void unnote_owner(Shard& sh, const Key& k, size_t cost) noexcept {
        if (owner_cap_ == 0) return;
        const uint64_t fp = key_owner_fp(k);
        if (fp == kOwnerAccountTrie) return;
        const auto it = sh.owner_bytes.find(fp);
        if (it == sh.owner_bytes.end()) return;
        it->second = it->second > cost ? it->second - cost : 0;
        if (it->second == 0) sh.owner_bytes.erase(it);
    }

    //! Caller holds sh.mu. While this owner is over its share, its oldest entry
    //! goes (a bounded scan from the front of the queues, where the oldest
    //! sit). Whatever survives the window is left for the next insert or pass.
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
                Node* node = queue[i];
                if (node == nullptr || node->second.dead) continue;
                if (key_owner_fp(node->first) != fp) continue;
                queue[i] = nullptr;
                erase_live_locked(sh, node, q);
                ++sh.owner_evictions;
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

    //! Caller holds sh.mu. Erases a live entry: bytes, owner, the observer's
    //! ear. `q` is the queue the caller took it out of. The queue slot itself
    //! the caller has already popped or nulled.
    void erase_live_locked(Shard& sh, Node* node, uint8_t q) noexcept {
        const size_t cost = Charge::of(node->first, node->second);
        sh.bytes -= cost;
        if (q == 1) sh.small_bytes -= sh.small_bytes >= cost ? cost : sh.small_bytes;
        unnote_owner(sh, node->first, cost);
        obs_.removed(node->first, node->second);
        sh.map.erase(node->first);
        ++sh.evictions;
    }

    //! Caller holds sh.mu. The front of `queue`, past the slots the owner cap
    //! emptied.
    static Node* pop_live_front(std::deque<Node*>& queue) noexcept {
        while (!queue.empty()) {
            Node* node = queue.front();
            queue.pop_front();
            if (node != nullptr) return node;
        }
        return nullptr;
    }

    //! Caller holds sh.mu. Erases one key in place, for a targeted unwind: the
    //! shell stays in its queue slot, answers nothing, holds no bytes, and the
    //! hand reclaims it when it comes round -- the queue slot must keep
    //! pointing at it, or a fresh entry for the key would be live, charged and
    //! in no queue (unevictable, and S3-FIFO's small_bytes inflated for good).
    //! What `present` said went with the row: the registry was told below, and
    //! no reader of the table may tell it again. True if something was erased.
    bool mark_dead_locked(Shard& sh, const Key& k) noexcept {
        const auto it = sh.map.find(k);
        if (it == sh.map.end() || it->second.dead) return false;
        Node* node = &*it;
        const uint8_t q = it->second.q;
        const size_t cost = Charge::of(node->first, node->second);
        sh.bytes -= cost;
        if (q == 1) sh.small_bytes -= sh.small_bytes >= cost ? cost : sh.small_bytes;
        unnote_owner(sh, node->first, cost);
        obs_.removed(node->first, node->second);
        it->second.dead = true;
        if constexpr (requires { it->second.present; }) it->second.present = false;
        ++sh.evictions;
        return true;
    }

    //! Empties every shard into one object the caller frees when it likes, and
    //! adds the number of entries it holds to `held`. Map and queues go
    //! together: the queues point into the map's nodes. Never throws; if the
    //! object cannot be allocated the entries are freed here, as the cache
    //! always did, and the result is empty.
    std::shared_ptr<void> drop(size_t& held) noexcept {
        std::shared_ptr<Husks> dead;
        try {
            dead = std::make_shared<Husks>();
        } catch (...) {
        }
        for (size_t i = 0; i < kShards; ++i) {
            Shard& sh = shards_[i];
            std::lock_guard lk{sh.mu};
            if (dead) {
                held += sh.map.size();
                (*dead)[i].map.swap(sh.map);
                (*dead)[i].clock.swap(sh.clock);
                (*dead)[i].small.swap(sh.small);
                (*dead)[i].main.swap(sh.main);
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
        return dead;
    }

    size_t entries() const {
        size_t n = 0;
        for (auto& sh : shards_) {
            std::lock_guard lk{sh.mu};
            n += sh.map.size();
        }
        return n;
    }
    //! entries() minus dead shells; walks every shard.
    size_t live_entries() const {
        size_t n = 0;
        for (auto& sh : shards_) {
            std::lock_guard lk{sh.mu};
            for (const auto& kv : sh.map) n += kv.second.dead ? 0 : 1;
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
    struct Husk {
        Map map;
        std::deque<Node*> clock;
        std::deque<Node*> small;
        std::deque<Node*> main;
    };
    using Husks = std::array<Husk, kShards>;

    const size_t shard_budget_;
    const size_t small_cap_;
    const size_t owner_cap_;
    const CachePolicy policy_;
    Observer obs_;
    mutable std::array<Shard, kShards> shards_;
};

struct NoObserver {
    void added(const auto&, const auto&) const noexcept {}
    void removed(const auto&, const auto&) const noexcept {}
};

//! Exact count of PRESENT slot rows per account, so deleting an account scans only when a present row is held;
//! changes are made under the slot shard's lock (docs/host-exec/flat-cache.md). About 60 bytes per account, outside the budget.
class SlotRegistry {
  public:
    //! May throw std::bad_alloc, changing nothing.
    void add(const evmc::address& a) {
        Shard& sh = shard_of(a);
        std::lock_guard lk{sh.mu};
        ++sh.counts[a];
    }
    void sub(const evmc::address& a) noexcept {
        Shard& sh = shard_of(a);
        std::lock_guard lk{sh.mu};
        const auto it = sh.counts.find(a);
        if (it != sh.counts.end() && --it->second == 0) sh.counts.erase(it);
    }
    bool holds(const evmc::address& a) const {
        const Shard& sh = shard_of(a);
        std::lock_guard lk{sh.mu};
        return sh.counts.find(a) != sh.counts.end();
    }
    uint32_t count(const evmc::address& a) const {
        const Shard& sh = shard_of(a);
        std::lock_guard lk{sh.mu};
        const auto it = sh.counts.find(a);
        return it == sh.counts.end() ? 0 : it->second;
    }
    void clear() noexcept {
        for (auto& sh : shards_) {
            std::lock_guard lk{sh.mu};
            sh.counts.clear();
        }
    }
    size_t size() const {
        size_t n = 0;
        for (auto& sh : shards_) {
            std::lock_guard lk{sh.mu};
            n += sh.counts.size();
        }
        return n;
    }

  private:
    struct alignas(64) Shard {
        mutable std::mutex mu;
        std::unordered_map<evmc::address, uint32_t, KeyHash> counts;
    };
    Shard& shard_of(const evmc::address& a) const noexcept { return shards_[KeyHash{}(a) % kShards]; }
    mutable std::array<Shard, kShards> shards_;
};

}  // namespace flat_cache_detail

//! Flat rows that outlive a block: the pipeline asks it first and offers it what mdbx answered; commits update it from the write set.
//! Invariant: every entry equals the database's row as of the tagged head. BlockPipeline is the only caller of apply, write_through,
//! targeted_unwind, bind and invalidate; a Reader is served and fills only while the epoch it noted (before opening its read
//! transaction) is current. Thread safety: lookups and fills from any thread; tag operations serialised by their own lock.
//! Full protocol: docs/host-exec/flat-cache.md.
class FlatCache {
  public:
    static constexpr size_t kShards = flat_cache_detail::kShards;

    //! What one entry costs against the budget on top of its row: the hash node,
    //! its bucket, the clock slot and the allocator's header, rounded up. Measured on
    //! the process heap with 200,000 entries of each kind: 181 bytes per account, 133
    //! per slot, 183 per body beyond its bytes -- so the budget bounds the memory a
    //! full cache holds to within a few percent. The slot registry is outside it: 61
    //! bytes per account that has a slot row held, which on mainnet's access pattern
    //! (about 12 rows per account in the read sets of 46 blocks) is 5 per row.
    static constexpr size_t kAccountCharge = 192;
    static constexpr size_t kSlotCharge = 144;
    static constexpr size_t kCodeOverhead = 192;  //!< plus the bytes of the code
    //! The budget is split between the three tables, in percent: slots are the
    //! most numerous and the most reused, accounts next, and a few thousand
    //! contracts cover the code that is called.
    static constexpr size_t kAccountPercent = 30, kSlotPercent = 50, kCodePercent = 20;

    enum class Kind : uint8_t { kAccount, kSlot, kCode };
    enum class Hit : uint8_t { kMiss, kAbsent, kPresent };
    //! Who a Reader reads for: the block's execution, the txpool's pre-execution rounds, or the warm
    //! refill (--warm-refill). A refill Reader also names its tier (1..kRefillTiers), so a block read
    //! of what it filled is counted for that tier.
    enum class Src : uint8_t { kBlock, kPool, kRefill };
    static constexpr size_t kTiers = flat_cache_detail::kRefillTiers;
    //! What became of a fill: in; dropped (epoch moved or none); in although the epoch moved (keep on, key not
    //! written since); refused although the epoch moved (keep on, key written or no record); key already held.
    enum class FillOut : uint8_t { kLanded, kDropped, kKept, kRejected, kHeld };

    struct Stats {
        struct PerKind {
            uint64_t hits{0}, misses{0};
        };
        PerKind accounts, slots, codes;
        uint64_t fills{0}, overwrites{0}, evictions{0};
        uint64_t owner_evictions{0};  //!< a single owner's entries taken for its cap
        uint64_t wipes{0};   //!< walks of the slot table: a deleted account's, or a targeted unwind's sweep
        uint64_t clears{0};  //!< times everything was dropped
        uint64_t targeted{0};         //!< targeted unwinds applied (nothing dropped)
        uint64_t write_throughs{0};   //!< blocks written into the cache at VALID
        uint64_t block_misses{0};     //!< the block reader's misses: the cold-read load a refill tier absorbs
        //! Fills by [source][kind][FillOut]; block-reader hits on entries a pool round filled, by kind;
        //! the refill's fills and the block reads that found them, by tier.
        uint64_t fill_out[3][3][5]{};
        uint64_t pool_hits[3]{};
        uint64_t refill_hits[6]{};
        uint64_t refill_landed[6]{};
        uint64_t fill(Src s, Kind k, FillOut o) const noexcept {
            return fill_out[static_cast<size_t>(s)][static_cast<size_t>(k)][static_cast<size_t>(o)];
        }
        uint64_t hits() const noexcept { return accounts.hits + slots.hits + codes.hits; }
        uint64_t misses() const noexcept { return accounts.misses + slots.misses + codes.misses; }
    };

    class Reader;

    //! `budget_bytes` bounds the accounted size of all entries. Zero disables the
    //! cache: every method then returns at once and every Reader is inert.
    //! `policy` picks the eviction, for all three tables; `owner_cap_bytes` caps
    //! one contract's share of the slot table (0: no cap, today's behaviour).
    explicit FlatCache(size_t budget_bytes, CachePolicy policy = CachePolicy::kClock,
                       size_t owner_cap_bytes = 0)
        : budget_{budget_bytes},
          policy_{policy},
          accounts_{budget_bytes * kAccountPercent / 100, flat_cache_detail::NoObserver{}, policy},
          slots_{budget_bytes * kSlotPercent / 100, SlotObserver{&slot_registry_}, policy, owner_cap_bytes},
          codes_{budget_bytes * kCodePercent / 100, flat_cache_detail::NoObserver{}, policy} {}

    FlatCache(const FlatCache&) = delete;
    FlatCache& operator=(const FlatCache&) = delete;

    bool enabled() const noexcept { return budget_ > 0; }

    //! A handle for reads that begin NOW. Take it before the read transaction
    //! that will serve the misses is opened (see above); inert when the cache is
    //! off, untagged or being changed.
    Reader reader(Src src = Src::kBlock) noexcept;

    //! --pool-fill-keep: a pool round's fill survives epoch moves of commits that did not write its key. Off: dropped.
    void set_keep_pool_fills(bool on) noexcept { keep_pool_fills_.store(on); }

    //! Brings the cache to the head `ws` committed. Call only after the block's
    //! commit has returned success. If the cache was not tagged with the block's
    //! parent, it is dropped instead: an empty cache holds nothing that can
    //! disagree with the database.
    void apply(const BlockWriteSet& ws) {
        if (!enabled()) return;
        std::lock_guard tl{tag_mu_};
        // Write-through brought the cache here at VALID: the block's writes are
        // already in, the tag is already at this head. Nothing to replay.
        if (tagged_ && tag_number_ == ws.number && tag_hash_ == ws.block_hash) return;
        const bool follows = tagged_ && tag_number_ + 1 == ws.number && tag_hash_ == ws.header.parent_hash;
        auto rec = follows ? make_record(ws) : WriteRecord{};
        epoch_.store(0);
        try {
            if (follows) {
                replay_locked(ws);
            } else {
                drop_all_locked();
            }
            tag_number_ = ws.number;
            tag_hash_ = ws.block_hash;
            tagged_ = true;
            if (follows) push_record(seq_ + 1, std::move(rec));
            epoch_.store(++seq_);
        } catch (...) {
            // A failure part-way leaves entries of unknown age: drop them all.
            drop_all_locked();
            tagged_ = false;
        }
    }

    //! Inserts the block's written rows at VALID, before the commit, so the next block reads them hot. Moves the tag; the
    //! commit-time apply() finds it there. A failed commit leaves a wrong tag and the next refresh_head() drops the cache. Engine thread.
    void write_through(const BlockWriteSet& ws) {
        if (!enabled()) return;
        if (ws.number == 0) return;  // no block: never a tag (a root-writes-only block's empty set)
        std::lock_guard tl{tag_mu_};
        if (tagged_ && tag_number_ == ws.number && tag_hash_ == ws.block_hash) return;  // already here
        // Only a cache tagged with the block's parent (or one not tagged at
        // all, which holds nothing) can take the block's writes.
        const bool follows = tagged_ && tag_number_ + 1 == ws.number && tag_hash_ == ws.header.parent_hash;
        if (tagged_ && !follows) return;  // tagged elsewhere: apply() at the commit will drop it
        auto rec = make_record(ws);
        epoch_.store(0);
        try {
            if (!tagged_) drop_all_locked();  // an empty cache is what an untagged one is
            write_through_locked(ws);
            tag_number_ = ws.number;
            tag_hash_ = ws.block_hash;
            tagged_ = true;
            push_record(seq_ + 1, std::move(rec));
            epoch_.store(++seq_);
            write_throughs_.fetch_add(1);
        } catch (...) {
            // A failure part-way leaves entries of unknown age: drop them all.
            drop_all_locked();
            tagged_ = false;
        }
    }

    //! Unwind of `records` (one per rolled-back block, head first) without dropping the cache: named keys go back to their pre-block
    //! value, the rest is kept (unwind_keys_locked). Only from a tag matching the unwind's start head, else nothing (the
    //! next bind() drops the cache). The tag moves to the head the unwind leaves.
    void targeted_unwind(const std::vector<UndoRecord>& records, uint64_t old_number,
                         const evmc::bytes32& old_hash, uint64_t new_number, const evmc::bytes32& new_hash) {
        if (!enabled() || records.empty()) return;
        std::lock_guard tl{tag_mu_};
        if (!tagged_ || tag_number_ != old_number || !(tag_hash_ == old_hash)) return;
        epoch_.store(0);
        try {
            if (!unwind_keys_locked(records)) {
                // The sweep the records need would walk more of the slot table
                // than the engine should pay for under its mutex: everything
                // goes, and the next bind() re-tags an empty cache.
                drop_all_locked();
                tagged_ = false;
                return;
            }
            tag_number_ = new_number;
            tag_hash_ = new_hash;
            tagged_ = true;
            epoch_.store(++seq_);
            targeted_.fetch_add(1);
        } catch (...) {
            drop_all_locked();
            tagged_ = false;
        }
    }

    //! Tags the cache with the database head, dropping what it held unless it was
    //! already tagged with exactly that head.
    void bind(uint64_t number, const evmc::bytes32& hash) {
        if (!enabled()) return;
        std::lock_guard tl{tag_mu_};
        if (tagged_ && tag_number_ == number && tag_hash_ == hash) return;
        epoch_.store(0);
        drop_all_locked();
        tag_number_ = number;
        tag_hash_ = hash;
        tagged_ = true;
        epoch_.store(++seq_);
    }

    //! Moves the epoch without dropping anything: the entries are as correct
    //! as they were, but a reader that began before this -- a pool round whose
    //! fills straddle the batch's reclaim (catchup_batch.hpp), say -- must not
    //! fill from a read whose world has since been swapped out from under it.
    //! Its fills are dropped (the epoch check), its lookups keep being served.
    void bump_epoch() {
        if (!enabled()) return;
        std::lock_guard tl{tag_mu_};
        epoch_.store(++seq_);
    }

    //! Drops everything and stays untagged until the next bind().
    void invalidate() {
        if (!enabled()) return;
        std::lock_guard tl{tag_mu_};
        epoch_.store(0);
        tagged_ = false;
        drop_all_locked();
    }

    //! The head the cache is tagged with, and whether it is. What a dump labels
    //! its file with: the rows are valid at the tag, not at whatever head the
    //! database has reached.
    struct Tag {
        bool valid{false};
        uint64_t number{0};
        evmc::bytes32 hash{};
    };
    Tag tag() const {
        std::lock_guard tl{tag_mu_};
        return Tag{tagged_, tag_number_, tag_hash_};
    }

    Stats stats() const {
        Stats s;
        s.clears = clears_.load();
        s.wipes = wipes_.load();
        s.targeted = targeted_.load();
        s.write_throughs = write_throughs_.load();
        auto fold = [&](const auto& table, Stats::PerKind& k, size_t kind) {
            for (auto& sh : table.shards()) {
                std::lock_guard lk{sh.mu};
                s.pool_hits[kind] += sh.pool_hits;
                for (size_t src = 0; src < 3; ++src) {
                    for (size_t o = 0; o < 5; ++o) s.fill_out[src][kind][o] += sh.fill_out[src][o];
                }
                for (size_t t = 1; t <= kTiers; ++t) {
                    s.refill_hits[t] += sh.refill_hits[t];
                    s.refill_landed[t] += sh.refill_landed[t];
                }
                k.hits += sh.hits;
                k.misses += sh.misses;
                s.block_misses += sh.block_misses;
                s.fills += sh.fills;
                s.overwrites += sh.overwrites;
                s.evictions += sh.evictions;
                s.owner_evictions += sh.owner_evictions;
            }
        };
        fold(accounts_, s.accounts, 0);
        fold(slots_, s.slots, 1);
        fold(codes_, s.codes, 2);
        return s;
    }

    //! Block reads that found a live entry the refill's `tier` (1..kRefers) filled, and the refill's fills
    //! that went in for it. Cheap enough to poll between refill chunks: one lock per shard, one counter.
    uint64_t refill_hits(unsigned tier) const { return refill_sum_(tier, true); }
    uint64_t refill_landed(unsigned tier) const { return refill_sum_(tier, false); }
    //! The block reader's misses so far: the cold-read load a refill tier's hits are a share of.
    uint64_t block_misses() const {
        uint64_t n = 0;
        const auto fold = [&](const auto& table) {
            for (auto& sh : table.shards()) {
                std::lock_guard lk{sh.mu};
                n += sh.block_misses;
            }
        };
        fold(accounts_);
        fold(slots_);
        fold(codes_);
        return n;
    }
    //! A live entry for the key, present or an absence; counts nothing. What the refill skips.
    bool holds_account(const evmc::address& a) const noexcept {
        const auto& sh = accounts_.shard_of(a);
        std::lock_guard lk{sh.mu};
        const auto it = sh.map.find(a);
        return it != sh.map.end() && !it->second.dead;
    }
    bool holds_slot(const evmc::address& a, const evmc::bytes32& slot) const noexcept {
        const SlotKey key{a, slot};
        const auto& sh = slots_.shard_of(key);
        std::lock_guard lk{sh.mu};
        const auto it = sh.map.find(key);
        return it != sh.map.end() && !it->second.dead;
    }
    bool holds_code(const evmc::bytes32& h) const noexcept {
        const auto& sh = codes_.shard_of(h);
        std::lock_guard lk{sh.mu};
        const auto it = sh.map.find(h);
        return it != sh.map.end() && !it->second.dead;
    }
    //! The eviction policy, and whether a per-owner cap is on.
    CachePolicy policy() const noexcept { return policy_; }
    bool tracks_owners() const noexcept { return slots_.tracks_owners(); }
    //! Bound on the slot-table walk of the targeted unwind's sweep; past it the cache drops whole.
    static constexpr size_t kUnwindScanMaxSlots = size_t{1} << 18;
    //! Entries and accounted bytes held now, in all tables or in one.
    size_t entries() const { return accounts_.entries() + slots_.entries() + codes_.entries(); }
    //! Entries without dead shells (a walk of every table).
    size_t live_entries() const { return accounts_.live_entries() + slots_.live_entries() + codes_.live_entries(); }
    size_t bytes() const { return accounts_.bytes() + slots_.bytes() + codes_.bytes(); }
    size_t entries(Kind k) const {
        return k == Kind::kAccount ? accounts_.entries() : k == Kind::kSlot ? slots_.entries() : codes_.entries();
    }
    size_t bytes(Kind k) const {
        return k == Kind::kAccount ? accounts_.bytes() : k == Kind::kSlot ? slots_.bytes() : codes_.bytes();
    }
    //! The budget of one table.
    size_t budget(Kind k) const noexcept {
        return k == Kind::kAccount ? accounts_.shard_budget() * kShards
               : k == Kind::kSlot  ? slots_.shard_budget() * kShards
                                   : codes_.shard_budget() * kShards;
    }

    //! The epoch now, 0 while nothing is served. For tests and for Reader.
    uint64_t epoch() const noexcept { return epoch_.load(); }
    //! Times everything was dropped (a wipe: --warm-refill rebuilds its queue).
    uint64_t clears() const noexcept { return clears_.load(std::memory_order_relaxed); }

    //! What a reader asks and offers. Each call is for the reader's own epoch: it
    //! is answered from the cache, and a fill is taken, only while that epoch is
    //! current. See the class comment.
    class Reader {
      public:
        Reader() = default;
        bool active() const noexcept { return epoch_ != 0; }
        //! The cache epoch this reader was taken at: compare with FlatCache::epoch() to see whether
        //! its fills are still served (a reorg/apply between the two drops them).
        uint64_t epoch() const noexcept { return epoch_; }
        //! `out` is set only for kPresent. kMiss: ask mdbx, then fill.
        Hit account(const evmc::address& a, AccountRow& out) const noexcept {
            return active() ? cache_->lookup_account(epoch_, src_, a, out) : Hit::kMiss;
        }
        void fill_account(const evmc::address& a, const std::optional<AccountRow>& row) const noexcept {
            if (cache_ != nullptr) cache_->fill_account(epoch_, src_, tier_, a, row);
        }
        //! A refill Reader's tier (1..FlatCache::kRefers): counted for a block read that finds what it filled.
        void set_refill_tier(uint8_t t) noexcept { tier_ = t; }
        Hit storage(const evmc::address& a, const evmc::bytes32& slot, evmc::bytes32& out) const noexcept {
            return active() ? cache_->lookup_slot(epoch_, src_, a, slot, out) : Hit::kMiss;
        }
        void fill_storage(const evmc::address& a, const evmc::bytes32& slot,
                          const std::optional<evmc::bytes32>& value) const noexcept {
            if (cache_ != nullptr) cache_->fill_slot(epoch_, src_, tier_, a, slot, value);
        }
        //! The body held for `code_hash`, shared: it stays valid for as long as the
        //! caller keeps it, whatever is evicted meanwhile. Null: ask mdbx, then fill.
        std::shared_ptr<const Bytes> code(const evmc::bytes32& code_hash) const noexcept {
            return active() ? cache_->lookup_code(epoch_, src_, code_hash) : nullptr;
        }
        //! Copies `body` in and returns the body the cache keeps (null: not kept). An empty body is not kept
        //! (DirectState reads it as a database that lost the code).
        std::shared_ptr<const Bytes> fill_code(const evmc::bytes32& code_hash, ByteView body) const noexcept {
            return cache_ != nullptr && !body.empty() ? cache_->fill_code(epoch_, src_, tier_, code_hash, body)
                                                      : nullptr;
        }

      private:
        friend class FlatCache;
        Reader(FlatCache* c, uint64_t e, Src s) noexcept : cache_{c}, epoch_{e}, src_{s} {}
        FlatCache* cache_{nullptr};
        uint64_t epoch_{0};
        Src src_{Src::kBlock};
        uint8_t tier_{0};
    };

    //! Walks every held entry with the visitor's three calls -- accounts
    //! (address, present, row), slots (address, slot, present, value), code
    //! (hash, body) -- shard by shard under that shard's lock. Shards are
    //! visited one after another, so the walk is a snapshot of none of them as
    //! a whole: an entry can be filled or evicted after its shard was visited.
    //! Every entry handed out was valid at the tagged head when it was read,
    //! which is all a dump needs (cache_persist.hpp) -- but a dump that must
    //! not mix heads stops the writers first. False if a visit said stop.
    template <typename VisitAccount, typename VisitSlot, typename VisitCode>
    bool for_each(VisitAccount&& va, VisitSlot&& vs, VisitCode&& vc) const {
        for (const auto& sh : accounts_.shards()) {
            std::lock_guard lk{sh.mu};
            for (const auto& [k, e] : sh.map) {
                if (e.dead) continue;
                if (!va(k, e.present, e.row)) return false;
            }
        }
        for (const auto& sh : slots_.shards()) {
            std::lock_guard lk{sh.mu};
            for (const auto& [k, e] : sh.map) {
                if (e.dead) continue;
                if (!vs(k.addr(), k.slot(), e.present, e.value)) return false;
            }
        }
        for (const auto& sh : codes_.shards()) {
            std::lock_guard lk{sh.mu};
            for (const auto& [k, e] : sh.map) {
                if (e.dead) continue;
                if (!e.bytes) continue;
                if (!vc(k, ByteView{e.bytes->data(), e.bytes->size()})) return false;
            }
        }
        return true;
    }

    //! Offers what a dump of a cache tagged with this head holds
    //! (cache_persist.hpp): inserted only while the cache is tagged, accounted,
    //! the queues' newest entry, evicted for room, the slot registry kept in
    //! step by the insert itself. The entries go in as seen already (the
    //! clock's bit set, S3-FIFO's counter at one): a dump is the working set of
    //! the run that wrote it, and a dump that fits the budget survives the load
    //! whole. False when the entry did not fit (or the position is already
    //! held); std::bad_alloc goes to the caller, which fails the load -- a
    //! budget cut skips the record, no memory fails it, and the two must not
    //! read the same. True if the entry went in.
    bool restore_account(const evmc::address& a, const std::optional<AccountRow>& row) {
        if (!enabled() || !tagged_) return false;
        std::lock_guard tl{tag_mu_};
        if (!tagged_ || epoch_.load() == 0) return false;
        auto& sh = accounts_.shard_of(a);
        std::lock_guard lk{sh.mu};
        // As seen twice: the freq the entry literal carries is what
        // insert_locked's seed_freq keeps -- 0 would load a dump as
        // one-hit wonders, and a dump that fits the budget would not
        // survive the load.
        return accounts_.insert_locked(sh, a, AccountEntry{row ? *row : AccountRow{}, row.has_value(), true, 1}, 1);
    }
    bool restore_slot(const evmc::address& a, const evmc::bytes32& slot, const std::optional<evmc::bytes32>& value) {
        if (!enabled() || !tagged_) return false;
        std::lock_guard tl{tag_mu_};
        if (!tagged_ || epoch_.load() == 0) return false;
        const SlotKey key{a, slot};
        auto& sh = slots_.shard_of(key);
        std::lock_guard lk{sh.mu};
        return slots_.insert_locked(sh, key, SlotEntry{value ? *value : evmc::bytes32{}, value.has_value(), true, 1}, 1);
    }
    bool restore_code(const evmc::bytes32& h, ByteView body) {
        if (!enabled() || !tagged_ || body.empty()) return false;
        std::lock_guard tl{tag_mu_};
        if (!tagged_ || epoch_.load() == 0) return false;
        auto bytes = std::make_shared<const Bytes>(body.begin(), body.end());
        auto& sh = codes_.shard_of(h);
        std::lock_guard lk{sh.mu};
        return codes_.insert_locked(sh, h, CodeEntry{std::move(bytes), true, 1}, 1);
    }

  private:
    using AccountEntry = flat_cache_detail::AccountEntry;
    using SlotEntry = flat_cache_detail::SlotEntry;
    using CodeEntry = flat_cache_detail::CodeEntry;
    using SlotKey = flat_cache_detail::SlotKey;
    using KeyHash = flat_cache_detail::KeyHash;

    struct AccountCharge {
        static size_t of(const evmc::address&, const AccountEntry&) noexcept { return kAccountCharge; }
    };
    struct SlotCharge {
        static size_t of(const SlotKey&, const SlotEntry&) noexcept { return kSlotCharge; }
    };
    struct CodeCharge {
        static size_t of(const evmc::bytes32&, const CodeEntry& e) noexcept {
            return kCodeOverhead + e.bytes->size();
        }
    };

    //! Keeps the slot registry in step with the rows that enter and leave the table.
    struct SlotObserver {
        flat_cache_detail::SlotRegistry* reg{nullptr};
        void added(const SlotKey& k, const SlotEntry& e) const {
            if (e.present) reg->add(k.addr());
        }
        void removed(const SlotKey& k, const SlotEntry& e) const noexcept {
            if (e.present) reg->sub(k.addr());
        }
    };

    using Accounts = flat_cache_detail::ClockMap<evmc::address, AccountEntry, AccountCharge,
                                                 flat_cache_detail::NoObserver>;
    using Slots = flat_cache_detail::ClockMap<SlotKey, SlotEntry, SlotCharge, SlotObserver,
                                              flat_cache_detail::SlotOwner>;
    using Codes = flat_cache_detail::ClockMap<evmc::bytes32, CodeEntry, CodeCharge,
                                              flat_cache_detail::NoObserver>;

    //! Fewer entries than this are freed on the spot; a thread costs more.
    static constexpr size_t kFreeInlineBelow = 4096;

    uint64_t refill_sum_(unsigned tier, bool hits) const {
        if (tier == 0 || tier > kTiers) return 0;
        uint64_t n = 0;
        const auto fold = [&](const auto& table) {
            for (auto& sh : table.shards()) {
                std::lock_guard lk{sh.mu};
                n += hits ? sh.refill_hits[tier] : sh.refill_landed[tier];
            }
        };
        fold(accounts_);
        fold(slots_);
        fold(codes_);
        return n;
    }

    // ---- reads: the shard lock covers the epoch check and the access ------------

    Hit lookup_account(uint64_t ep, Src src, const evmc::address& a, AccountRow& out) noexcept {
        auto& sh = accounts_.shard_of(a);
        std::lock_guard lk{sh.mu};
        if (epoch_.load() != ep) return Hit::kMiss;  // not asked of this cache: no miss counted
        const auto it = sh.map.find(a);
        if (it == sh.map.end() || it->second.dead) {
            ++sh.misses;
            if (src == Src::kBlock) ++sh.block_misses;
            return Hit::kMiss;
        }
        it->second.used = true;
        it->second.freq = cache_freq_bump(it->second.freq);
        ++sh.hits;
        note_pool_hit_locked(sh, src, it->second);
        if (!it->second.present) return Hit::kAbsent;
        out = it->second.row;
        return Hit::kPresent;
    }

    Hit lookup_slot(uint64_t ep, Src src, const evmc::address& a, const evmc::bytes32& slot, evmc::bytes32& out) noexcept {
        const SlotKey key{a, slot};
        auto& sh = slots_.shard_of(key);
        std::lock_guard lk{sh.mu};
        if (epoch_.load() != ep) return Hit::kMiss;
        const auto it = sh.map.find(key);
        if (it == sh.map.end() || it->second.dead) {
            ++sh.misses;
            if (src == Src::kBlock) ++sh.block_misses;
            return Hit::kMiss;
        }
        it->second.used = true;
        it->second.freq = cache_freq_bump(it->second.freq);
        ++sh.hits;
        note_pool_hit_locked(sh, src, it->second);
        if (!it->second.present) return Hit::kAbsent;
        out = it->second.value;
        return Hit::kPresent;
    }

    std::shared_ptr<const Bytes> lookup_code(uint64_t ep, Src src, const evmc::bytes32& h) noexcept {
        auto& sh = codes_.shard_of(h);
        std::lock_guard lk{sh.mu};
        if (epoch_.load() != ep) return nullptr;
        const auto it = sh.map.find(h);
        if (it == sh.map.end() || it->second.dead) {
            ++sh.misses;
            if (src == Src::kBlock) ++sh.block_misses;
            return nullptr;
        }
        it->second.used = true;
        it->second.freq = cache_freq_bump(it->second.freq);
        ++sh.hits;
        note_pool_hit_locked(sh, src, it->second);
        return it->second.bytes;
    }

    // ---- fills: what mdbx answered, taken only if the key is not held ------------
    // None of them throws: a cache that cannot grow is a cache that does not.

    //! Shard lock held. A block-reader hit clears the pool and refill bits: one count per filled entry
    //! whose read it saved (the refill's per its tier).
    template <typename Shard, typename Entry>
    static void note_pool_hit_locked(Shard& sh, Src src, Entry& e) noexcept {
        if (src != Src::kBlock) return;
        if (e.pool) {
            e.pool = false;
            ++sh.pool_hits;
        }
        if (e.refill != 0) {
            ++sh.refill_hits[e.refill];
            e.refill = 0;
        }
    }

    //! Shard lock held. Whether the fill may go in: its epoch is current, or (pool source, --pool-fill-keep) every commit since
    //! the reader's epoch left the key alone. `key`/`addr`: the fill's hashes for the write log (null: a code body, which
    //! is content-addressed and never stale). `stale` is set when the epoch had moved. Counts the refusals.
    template <typename Shard>
    bool admit_locked(Shard& sh, uint64_t ep, Src src, const uint64_t* key, const uint64_t* addr, bool& stale) noexcept {
        stale = false;
        const uint64_t cur = epoch_.load();
        const auto out = [&](FillOut o) { ++sh.fill_out[static_cast<size_t>(src)][static_cast<size_t>(o)]; };
        if (ep != 0 && cur == ep) return true;
        if (ep != 0 && cur != 0 && src == Src::kPool && keep_pool_fills_.load(std::memory_order_relaxed)) {
            if (key == nullptr || unwritten_since(ep, cur, *key, addr)) {
                stale = true;
                return true;
            }
            out(FillOut::kRejected);
            return false;
        }
        out(FillOut::kDropped);
        return false;
    }

    //! Shard lock held. Not inserted: held if a live entry sits there, else too big for the shard (not counted).
    template <typename Shard, typename Key>
    static void note_fill_locked(Shard& sh, Src src, const Key& k, bool inserted, bool stale,
                                uint8_t tier = 0) noexcept {
        FillOut o = stale ? FillOut::kKept : FillOut::kLanded;
        if (!inserted) {
            const auto it = sh.map.find(k);
            if (it == sh.map.end() || it->second.dead) return;
            o = FillOut::kHeld;
        }
        ++sh.fill_out[static_cast<size_t>(src)][static_cast<size_t>(o)];
        if (src == Src::kRefill && o != FillOut::kHeld && tier != 0 && tier <= flat_cache_detail::kRefillTiers) {
            ++sh.refill_landed[tier];
        }
    }

    //! Under a shard lock (log_mu_ is taken last, and its holders take no shard lock). Every move after the reader's epoch
    //! must have a record; the move into its epoch and the two before are checked too when held (the database may lag the tag),
    //! and a record dropped from the ring within that window refuses.
    bool unwritten_since(uint64_t ep, uint64_t cur, uint64_t key, const uint64_t* addr) const noexcept {
        std::lock_guard lk{log_mu_};
        if (log_lost_ != 0 && log_lost_ + kLogBack >= ep) return false;  // a record the lag window needs is gone
        uint64_t need = ep + 1;
        for (const auto& r : log_) {
            if (r.seq + kLogBack < ep || r.seq > cur) continue;
            if (r.seq > ep && r.seq != need++) return false;  // a gap: a move with no record
            if (std::binary_search(r.keys.begin(), r.keys.end(), key)) return false;
            if (addr != nullptr && std::binary_search(r.wiped.begin(), r.wiped.end(), *addr)) return false;
        }
        return need == cur + 1;
    }

    void fill_account(uint64_t ep, Src src, uint8_t tier, const evmc::address& a, const std::optional<AccountRow>& row) noexcept {
        try {
            const bool hashed = src == Src::kPool && keep_pool_fills_.load(std::memory_order_relaxed);
            const uint64_t h = hashed ? KeyHash{}(a) : 0;
            auto& sh = accounts_.shard_of(a);
            std::lock_guard lk{sh.mu};
            bool stale = false;
            if (!admit_locked(sh, ep, src, &h, nullptr, stale)) return;
            AccountEntry e{row ? *row : AccountRow{}, row.has_value(), true};
            e.pool = src == Src::kPool;
            e.refill = src == Src::kRefill ? tier : 0;
            note_fill_locked(sh, src, a, accounts_.insert_locked(sh, a, std::move(e)), stale, tier);
        } catch (...) {
        }
    }

    void fill_slot(uint64_t ep, Src src, uint8_t tier, const evmc::address& a, const evmc::bytes32& slot,
                   const std::optional<evmc::bytes32>& value) noexcept {
        try {
            const SlotKey key{a, slot};
            const bool hashed = src == Src::kPool && keep_pool_fills_.load(std::memory_order_relaxed);
            const uint64_t h = hashed ? KeyHash{}(key) : 0, ah = hashed ? KeyHash{}(a) : 0;
            auto& sh = slots_.shard_of(key);
            std::lock_guard lk{sh.mu};
            bool stale = false;
            if (!admit_locked(sh, ep, src, &h, &ah, stale)) return;
            SlotEntry e{value ? *value : evmc::bytes32{}, value.has_value(), true};
            e.pool = src == Src::kPool;
            e.refill = src == Src::kRefill ? tier : 0;
            note_fill_locked(sh, src, key, slots_.insert_locked(sh, key, std::move(e)), stale, tier);
        } catch (...) {
        }
    }

    //! Copies `body` in and returns the body the cache keeps for the hash: what it held, or the copy it just made. Null:
    //! nothing was kept (an inert reader, a refused admit, no memory).
    std::shared_ptr<const Bytes> fill_code(uint64_t ep, Src src, uint8_t tier, const evmc::bytes32& h,
                                            ByteView body) noexcept {
        try {
            auto& sh = codes_.shard_of(h);
            if (ep == 0) {  // an inert reader: counted, and the body is not copied
                std::lock_guard lk{sh.mu};
                bool stale = false;
                admit_locked(sh, ep, src, nullptr, nullptr, stale);
                return nullptr;
            }
            std::lock_guard lk{sh.mu};
            bool stale = false;
            if (!admit_locked(sh, ep, src, nullptr, nullptr, stale)) return nullptr;
            const auto it = sh.map.find(h);
            if (it != sh.map.end() && !it->second.dead) {
                // Held: an epoch move makes the reader miss its own entries, and the
                // body is already cached -- a second ~6 KiB copy would be discarded.
                note_fill_locked(sh, src, h, false, stale, tier);
                return it->second.bytes;
            }
            auto bytes = std::make_shared<const Bytes>(body.data(), body.size());
            CodeEntry e{bytes, true};
            e.pool = src == Src::kPool;
            e.refill = src == Src::kRefill ? tier : 0;
            note_fill_locked(sh, src, h, codes_.insert_locked(sh, h, std::move(e)), stale, tier);
            return bytes;
        } catch (...) {
        }
        return nullptr;
    }

    // ---- the write log: what each epoch move wrote, for --pool-fill-keep ----------

    //! Hashes of the keys one block wrote, sorted: accounts and slots together (a collision only refuses a fill), and the
    //! accounts it deleted (their slots are gone).
    struct WriteRecord {
        uint64_t seq{0};
        bool ok{true};  //!< false: not built (no memory); pushed as a lost record
        std::vector<uint64_t> keys, wiped;
    };
    static constexpr size_t kLogDepth = 8;  //!< epoch moves remembered
    static constexpr uint64_t kLogBack = 2;  //!< moves before a reader's epoch also checked: the database may lag the tag

    //! Built before the epoch goes to 0, so the stall does not pay for it. Empty with the flag off.
    WriteRecord make_record(const BlockWriteSet& ws) const noexcept {
        WriteRecord r;
        if (!keep_pool_fills_.load(std::memory_order_relaxed)) return r;
        try {
            r.keys.reserve(ws.accounts.size() + ws.storage.size());
            for (const auto& [addr, row] : ws.accounts) {
                r.keys.push_back(KeyHash{}(addr));
                if (!row) r.wiped.push_back(KeyHash{}(addr));
            }
            for (const auto& [addr, slot, value] : ws.storage) {
                (void)value;
                r.keys.push_back(KeyHash{}(SlotKey{addr, slot}));
            }
            std::sort(r.keys.begin(), r.keys.end());
            std::sort(r.wiped.begin(), r.wiped.end());
        } catch (...) {
            r = WriteRecord{};
            r.ok = false;
        }
        return r;
    }

    //! tag_mu_ held, just before the epoch `seq` is published: the record is there as soon as a reader can see the epoch.
    void push_record(uint64_t seq, WriteRecord&& r) noexcept {
        if (!keep_pool_fills_.load(std::memory_order_relaxed)) return;
        std::lock_guard lk{log_mu_};
        try {
            if (!r.ok) throw std::bad_alloc{};
            r.seq = seq;
            log_.push_back(std::move(r));
            while (log_.size() > kLogDepth) {
                log_lost_ = log_.front().seq;
                log_.pop_front();
            }
        } catch (...) {
            log_lost_ = seq;  // no record: later fills see a gap (or the lost mark) and are refused
        }
    }

    // ---- the tag's side: tag_mu_ held, epoch_ == 0 ---------------------------

    //! The same writes as replay_locked, with inserts allowed: the write set is
    //! the block's definitive change to its parent state, so a row not held yet
    //! is a row the database will hold once the commit lands -- and the tag
    //! moves at once. A deleted account is held as an absence, exactly what the
    //! database answers after del_account; its other held slots are wiped, as
    //! del_account took them (commit_block's order: accounts, then storage).
    void write_through_locked(const BlockWriteSet& ws) {
        std::vector<evmc::address> deleted;
        for (const auto& [addr, row] : ws.accounts) {
            auto& sh = accounts_.shard_of(addr);
            {
                std::lock_guard lk{sh.mu};
                const auto it = sh.map.find(addr);
                if (it == sh.map.end()) {
                    accounts_.insert_locked(sh, addr, AccountEntry{row ? *row : AccountRow{}, row.has_value(), true});
                } else if (!it->second.dead) {
                    it->second.row = row ? *row : AccountRow{};
                    it->second.present = row.has_value();
                    it->second.used = true;
                    it->second.pool = false;
                    it->second.refill = 0;
                    ++sh.overwrites;
                } else {
                    accounts_.insert_locked(sh, addr, AccountEntry{row ? *row : AccountRow{}, row.has_value(), true});
                }
            }
            if (!row) deleted.push_back(addr);
        }
        // del_account takes the account's storage with it, and every delete runs
        // before the first slot is put.
        if (!deleted.empty()) wipe_slots_locked(deleted);
        for (const auto& [addr, slot, value] : ws.storage) {
            const SlotKey key{addr, slot};
            auto& sh = slots_.shard_of(key);
            std::lock_guard lk{sh.mu};
            // put_storage stores a zero as no row at all.
            const bool now = !evmc::is_zero(value);
            const auto it = sh.map.find(key);
            if (it == sh.map.end()) {
                slots_.insert_locked(sh, key, SlotEntry{value, now, true});
            } else if (!it->second.dead) {
                if (now && !it->second.present) {
                    slot_registry_.add(addr);
                } else if (!now && it->second.present) {
                    slot_registry_.sub(addr);
                }
                it->second.present = now;
                it->second.value = value;
                it->second.used = true;
                it->second.pool = false;
                it->second.refill = 0;
                ++sh.overwrites;
            } else {
                slots_.insert_locked(sh, key, SlotEntry{value, now, true});
            }
        }
        // ws.code: put_code never replaces a row. A body not held goes in:
        // content-addressed, it is the code the database now holds.
        for (const auto& [h, body] : ws.code) {
            if (body.empty()) continue;
            auto bytes = std::make_shared<const Bytes>(body.begin(), body.end());
            auto& sh = codes_.shard_of(h);
            std::lock_guard lk{sh.mu};
            const auto it = sh.map.find(h);
            if (it == sh.map.end()) {
                codes_.insert_locked(sh, h, CodeEntry{std::move(bytes), true});
            } else if (it->second.dead) {
                codes_.insert_locked(sh, h, CodeEntry{std::move(bytes), true});
            }
        }
    }

    //! Every key the undo records name, back to what the database holds at the head the unwind leaves.
    //! - Records apply head first into one batch: a key named twice ends on the oldest block's value (unwind_to's order).
    //! - Accounts and slots get their exact pre-values, each visited where it sits.
    //! - Unnamed slots keep answering: a block's storage writes are all in its record, and a delete it made was wiped at apply.
    //! - Exception: an account some record names with no pre-row is del_account'ed by unwind_to (all its storage goes). Its
    //!   held present slots that no record vouches for are erased (sweep, a walk of the slot table); past
    //!   kUnwindScanMaxSlots false comes back and the caller drops the cache whole. Empty in practice: such an account's
    //!   present rows are its unwound blocks' writes, all named.
    bool unwind_keys_locked(const std::vector<UndoRecord>& records) {
        using AddrSet = std::unordered_set<evmc::address, flat_cache_detail::KeyHash>;
        struct Batch {
            std::unordered_map<evmc::address, std::optional<AccountRow>, flat_cache_detail::KeyHash> accounts;
            std::unordered_map<SlotKey, evmc::bytes32, flat_cache_detail::KeyHash> storage;
            AddrSet erased;  //!< no pre-row in some record: unwind_to deletes its storage
        } batch;
        for (const auto& u : records) {
            for (const auto& [addr, row] : u.accounts) {
                batch.accounts.insert_or_assign(addr, row);
                if (!row) batch.erased.insert(addr);
            }
            for (const auto& [addr, slot, value] : u.storage) batch.storage.insert_or_assign(SlotKey{addr, slot}, value);
        }
        // A fill admitted before the epoch went to 0 may still hold its shard: the registry is final after this.
        if (!batch.erased.empty()) {
            for (auto& sh : slots_.shards()) {
                std::lock_guard lk{sh.mu};
            }
        }
        for (const auto& [addr, pre] : batch.accounts) {
            auto& sh = accounts_.shard_of(addr);
            std::lock_guard lk{sh.mu};
            const auto it = sh.map.find(addr);
            if (it == sh.map.end() || it->second.dead) continue;
            it->second.row = pre ? *pre : AccountRow{};
            it->second.present = pre.has_value();
            it->second.used = true;
            it->second.pool = false;
            ++sh.overwrites;
        }
        // put_storage's rule: a zero is no row at all.
        std::unordered_map<evmc::address, uint32_t, flat_cache_detail::KeyHash> vouched;  // erased accounts' present named rows
        for (const auto& [key, value] : batch.storage) {
            auto& sh = slots_.shard_of(key);
            std::lock_guard lk{sh.mu};
            const auto it = sh.map.find(key);
            if (it == sh.map.end() || it->second.dead) continue;
            const bool now = !evmc::is_zero(value);
            if (now && !it->second.present) {
                slot_registry_.add(key.addr());
            } else if (!now && it->second.present) {
                slot_registry_.sub(key.addr());
            }
            it->second.present = now;
            it->second.value = value;
            it->second.used = true;
            it->second.pool = false;
            ++sh.overwrites;
            if (now && batch.erased.count(key.addr()) != 0) ++vouched[key.addr()];
        }
        AddrSet sweep;
        for (const auto& a : batch.erased) {
            const auto v = vouched.find(a);
            if (slot_registry_.count(a) > (v == vouched.end() ? 0u : v->second)) sweep.insert(a);
        }
        if (!sweep.empty()) {
            if (slots_.entries() > kUnwindScanMaxSlots) return false;
            for (auto& sh : slots_.shards()) {
                std::lock_guard lk{sh.mu};
                for (auto& [key, entry] : sh.map) {
                    if (entry.dead || !entry.present) continue;
                    if (sweep.count(key.addr()) == 0) continue;
                    if (batch.storage.count(key) != 0) continue;  // vouched: the point-update set it
                    slots_.mark_dead_locked(sh, key);
                }
            }
            slot_registry_scan_note();
        }
        // Code is content-addressed; account rows carry their storage roots.
        return true;
    }

    //! Marked for a later meter: the slot-table walk this unwind made (the sweep
    //! for the named accounts that had present rows held) counts on the wipes_
    //! counter beside wipe_slots_locked's scans, so the line can compare.
    void slot_registry_scan_note() { wipes_.fetch_add(1); }

    //! HostDb::commit_block's writes to the flat tables, applied to what is held.
    void replay_locked(const BlockWriteSet& ws) {
        std::vector<evmc::address> deleted;
        for (const auto& [addr, row] : ws.accounts) {
            auto& sh = accounts_.shard_of(addr);
            {
                std::lock_guard lk{sh.mu};
                if (const auto it = sh.map.find(addr); it != sh.map.end() && !it->second.dead) {
                    it->second.row = row ? *row : AccountRow{};
                    it->second.present = row.has_value();
                    it->second.used = true;
                    it->second.pool = false;
                    it->second.refill = 0;
                    ++sh.overwrites;
                }
            }
            if (!row) deleted.push_back(addr);
        }
        // del_account takes the account's storage with it, and every delete runs
        // before the first slot is put.
        if (!deleted.empty()) wipe_slots_locked(deleted);
        for (const auto& [addr, slot, value] : ws.storage) {
            const SlotKey key{addr, slot};
            auto& sh = slots_.shard_of(key);
            std::lock_guard lk{sh.mu};
            if (const auto it = sh.map.find(key); it != sh.map.end() && !it->second.dead) {
                // put_storage stores a zero as no row at all. A dead shell has no
                // row to speak of: its registry count went when it died, and a
                // live write takes the fresh entry insert makes.
                const bool now = !evmc::is_zero(value);
                if (now && !it->second.present) {
                    slot_registry_.add(addr);
                } else if (!now && it->second.present) {
                    slot_registry_.sub(addr);
                }
                it->second.present = now;
                it->second.value = value;
                it->second.used = true;
                it->second.pool = false;
                it->second.refill = 0;
                ++sh.overwrites;
            }
        }
        // ws.code: put_code never replaces a row, and a body not held is not inserted.
    }

    //! Every held slot of these accounts is now what mdbx answers for a row that
    //! is not there. Left in the table rather than erased: same size, same clock.
    void wipe_slots_locked(const std::vector<evmc::address>& deleted) {
        // A fill that began before the epoch went to 0 may still be inside its shard's
        // lock: wait for each, so that the registry is final when it is asked.
        for (auto& sh : slots_.shards()) {
            std::lock_guard lk{sh.mu};
        }
        std::unordered_set<evmc::address> with_rows;
        for (const auto& a : deleted) {
            if (slot_registry_.holds(a)) with_rows.insert(a);
        }
        if (with_rows.empty()) return;
        wipes_.fetch_add(1);
        for (auto& sh : slots_.shards()) {
            std::lock_guard lk{sh.mu};
            for (auto& [key, entry] : sh.map) {
                if (!entry.present || entry.dead) continue;  // a dead shell's count went when it died
                const evmc::address owner = key.addr();
                if (with_rows.count(owner) != 0) {
                    slot_registry_.sub(owner);
                    entry.present = false;
                    entry.value = evmc::bytes32{};
                    entry.pool = false;
                    entry.refill = 0;
                    ++sh.overwrites;
                }
            }
        }
    }

    //! Empties every table. Caller holds tag_mu_ and has made the epoch 0, so no fill
    //! can add to what is being emptied.
    //!
    //! A full 512 MiB cache is millions of entries of three heap objects each, and freeing
    //! them took ~160 ms in SharedNodeCache's case; this runs under the engine's mutex (a
    //! reorg's unwind, a failed block, a head the cache was not built for), so the shards are
    //! swapped for empty ones and another thread does the freeing. Nothing here throws: if
    //! there is no thread, the entries are freed in place as they always were.
    void drop_all_locked() noexcept {
        std::vector<std::shared_ptr<void>> dead;
        size_t held = 0;
        try {
            dead.reserve(3);
        } catch (...) {
        }
        for (const auto& d : {accounts_.drop(held), slots_.drop(held), codes_.drop(held)}) {
            try {
                dead.push_back(d);
            } catch (...) {
            }  // `d` frees what it holds, here
        }
        slot_registry_.clear();
        clears_.fetch_add(1);
        if (held < kFreeInlineBelow) return;  // `dead` frees what it holds, here
        try {
            // Created by the engine thread, so it starts on the engine's CPU when that is
            // pinned: give the mask back before the long free.
            std::thread{[d = std::move(dead)]() mutable {
                cpus::restore_startup();
                d.clear();
            }}.detach();
        } catch (...) {
            // No thread: the closure, and with it the entries, was destroyed here.
        }
    }

    const size_t budget_;
    const CachePolicy policy_;
    //! Declared before the slot table, whose observer points at it.
    flat_cache_detail::SlotRegistry slot_registry_;
    Accounts accounts_;
    Slots slots_;
    Codes codes_;
    //! 0 while nothing is served; otherwise the number readers noted.
    std::atomic<uint64_t> epoch_{0};
    //! Guards the tag, seq_ and every change to the entries as a whole.
    //! Mutable so tag() can take it on a const cache (a dumper that only reads).
    mutable std::mutex tag_mu_;
    uint64_t seq_{0};
    bool tagged_{false};
    uint64_t tag_number_{0};
    evmc::bytes32 tag_hash_{};
    std::atomic<uint64_t> wipes_{0}, clears_{0}, targeted_{0}, write_throughs_{0};
    std::atomic<bool> keep_pool_fills_{false};
    mutable std::mutex log_mu_;  //!< taken under a shard lock, never the other way
    std::deque<WriteRecord> log_;
    uint64_t log_lost_{0};  //!< newest seq whose record is gone (ring overflow or not built), 0: none
};

inline FlatCache::Reader FlatCache::reader(Src src) noexcept {
    return enabled() ? Reader{this, epoch_.load(), src} : Reader{};
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
