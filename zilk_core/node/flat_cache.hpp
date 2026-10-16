// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// Flat state (accounts, storage slots, bytecode) kept across blocks: the flat
// counterpart of prefetch::SharedNodeCache. A block's speculative workers, its
// serial pass, the pool's rounds between blocks and the early key prefetch each
// ask mdbx for the rows they need -- a row several workers share is read once
// per worker -- and the busy contracts, routers and wallets are the same rows
// block after block. A row held here costs one hash lookup under one of 64
// locks instead of a B-tree descent through the mapped file, and a page the
// kernel evicted is not faulted back in for it. Pure cache: a hit is the answer
// mdbx would give, byte for byte.

#pragma once

#ifdef HOST_EXEC

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>
#include <zilk_core/node/host_types.hpp>
#include <zilk_core/node/thread_pool.hpp>

namespace zilkworm::host {

namespace flat_cache_detail {

constexpr size_t kShards = 64;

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
//! cleared as the hand passes.
struct AccountEntry {
    AccountRow row;
    bool present{false};  //!< false: mdbx had no row (an absence is an answer too)
    bool used{true};
};
struct SlotEntry {
    evmc::bytes32 value{};
    bool present{false};
    bool used{true};
};
struct CodeEntry {
    std::shared_ptr<const Bytes> bytes;  //!< shared with whoever was handed it: eviction cannot free it under them
    bool used{true};
};

//! A sharded hash table held to a byte budget by a clock (second chance), the
//! eviction SharedNodeCache uses: an entry used since the hand last passed it is
//! kept once more, the rest go. Entries are fixed-size apart from code, so the
//! accounting is exact. `Charge::of(key, entry)` is what one costs against its
//! shard's share of the budget; `Observer` hears of every insertion and every
//! eviction (the slot table counts rows per account with it).
template <typename Key, typename Entry, typename Charge, typename Observer>
class ClockMap {
  public:
    using Map = std::unordered_map<Key, Entry, KeyHash>;
    using Node = typename Map::value_type;

    struct alignas(64) Shard {
        mutable std::mutex mu;
        Map map;
        //! Every node of `map`, once, in clock order. Nodes of an unordered_map
        //! stay where they are across rehashing and other erasures.
        std::deque<Node*> clock;
        size_t bytes{0};
        //! Under `mu`: a counter every thread bumps would be one contended line.
        uint64_t hits{0}, misses{0}, fills{0}, overwrites{0}, evictions{0};
    };

    explicit ClockMap(size_t budget, Observer obs = {}) : shard_budget_{budget / kShards}, obs_{obs} {}

    Shard& shard_of(const Key& k) const noexcept { return shards_[KeyHash{}(k) % kShards]; }
    size_t shard_budget() const noexcept { return shard_budget_; }
    std::array<Shard, kShards>& shards() const noexcept { return shards_; }

    //! Caller holds sh.mu. Adds `e` under `k` unless one is held, then evicts down to
    //! the budget; whether it was added. An entry that alone exceeds a shard's share is
    //! not kept. Throws only std::bad_alloc, with the shard as it was.
    bool insert_locked(Shard& sh, const Key& k, Entry e) {
        const size_t cost = Charge::of(k, e);
        if (cost > shard_budget_) return false;
        auto [it, inserted] = sh.map.try_emplace(k, std::move(e));
        if (!inserted) return false;
        bool queued = false;
        try {
            sh.clock.push_back(&*it);
            queued = true;
            obs_.added(it->first, it->second);
        } catch (...) {
            if (queued) sh.clock.pop_back();
            sh.map.erase(it);
            throw;
        }
        sh.bytes += cost;
        ++sh.fills;
        evict_locked(sh);
        return true;
    }

    //! Caller holds sh.mu. One clock pass: entries used since the hand last saw
    //! them get a second chance, the rest are evicted until the shard is within
    //! budget. Nothing here throws: an entry that cannot be queued again for lack
    //! of memory is evicted instead.
    void evict_locked(Shard& sh) noexcept {
        while (sh.bytes > shard_budget_ && !sh.clock.empty()) {
            Node* node = sh.clock.front();
            sh.clock.pop_front();
            if (node->second.used) {
                node->second.used = false;
                try {
                    sh.clock.push_back(node);
                    continue;
                } catch (...) {
                }
            }
            sh.bytes -= Charge::of(node->first, node->second);
            obs_.removed(node->first, node->second);
            sh.map.erase(node->first);
            ++sh.evictions;
        }
    }

    //! Empties every shard into one object the caller frees when it likes, and
    //! adds the number of entries it holds to `held`. Map and clock go together:
    //! the clock points into the map's nodes. Never throws; if the object cannot be
    //! allocated the entries are freed here, as the cache always did, and the result
    //! is empty.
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
            } else {
                sh.clock.clear();
                sh.map.clear();
            }
            sh.bytes = 0;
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
    };
    using Husks = std::array<Husk, kShards>;

    const size_t shard_budget_;
    Observer obs_;
    mutable std::array<Shard, kShards> shards_;
};

struct NoObserver {
    void added(const auto&, const auto&) const noexcept {}
    void removed(const auto&, const auto&) const noexcept {}
};

//! How many PRESENT slot rows the slot table holds for each account, exactly: the
//! slot table's observer keeps it, and FlatCache's own changes of a row between
//! present and absent. A deleted account's slots must go (mdbx's del_account takes
//! them), and without this every deletion would scan the whole table; with it a scan
//! is made only for an account that has a present row held -- a row held as an
//! absence is already what the delete leaves, so an account created and destroyed in
//! one transaction, the usual deletion, costs none. Every change is made under the
//! lock of the slot shard the row is in, so a count is never behind its rows.
//! Memory: about 60 bytes per account with a row held, outside the budget.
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

//! Flat rows that outlive a block. The pipeline's reads of accounts, storage
//! slots and bytecode ask it first and offer it what mdbx answered; each commit
//! updates it from the block's write set.
//!
//! Invariant: every entry equals what the database holds for its key as of the
//! head the cache is tagged with. Three operations change entries, and
//! BlockPipeline is the only caller:
//!   - apply(ws): after the block's transaction has committed successfully.
//!     Replays what HostDb::commit_block did to the flat tables, in its order:
//!     the account puts and deletes in vector order, then the storage puts in
//!     vector order (a delete of an account also removes every slot it had, so a
//!     slot put after it re-creates the row), and moves the tag.
//!   - bind(number, hash): with the database head, before a block executes.
//!     Drops everything unless the cache is already tagged with that head.
//!   - invalidate(): before any database write that is not a block commit
//!     (unwind, apply_diff), and when a block is run again after a failed check.
//!     Drops everything and stays untagged until bind().
//!
//! Only rows already held are updated: apply() never inserts, so an entry that
//! was not read since it was last evicted cannot be wrong, and a miss is always
//! answered by mdbx. (A block writes only rows it read -- writing one requires
//! reading it -- so after a commit the rows it changed are the ones held, and
//! current.) Code is content-addressed and immutable, so a held body needs no
//! update, and an absent one is never recorded: a later commit may add it.
//!
//! Which reads may use it: a Reader. A reader notes the cache's epoch when it is
//! taken, which must be BEFORE the reader opens its read transaction; the cache
//! serves it and takes its fills only while that epoch is current, i.e. while
//! nothing has changed under the cache since. A fill from a reader that began
//! before a commit would otherwise put a pre-commit value back after apply() had
//! moved on. apply(), bind() and invalidate() make the epoch 0 (nothing is served,
//! nothing is taken) before they touch an entry and publish a new one when they are
//! done; every lookup and fill checks the epoch under the lock of the shard it
//! touches, so an apply cannot interleave with a fill of the same shard. A reader
//! taken while one of them runs is inert for good. A reader that is still running
//! when the cache moves on (a pool round across a commit) just stops being served.
//!
//! Thread safety: lookups and fills (through a Reader) are safe from any number of
//! threads, at any time. apply(), bind() and invalidate() are serialised by a lock
//! of their own and may overlap readers, which they stop as above.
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

    struct Stats {
        struct PerKind {
            uint64_t hits{0}, misses{0};
        };
        PerKind accounts, slots, codes;
        uint64_t fills{0}, overwrites{0}, evictions{0};
        uint64_t wipes{0};   //!< scans of the slot table that a deleted account made necessary
        uint64_t clears{0};  //!< times everything was dropped
        uint64_t hits() const noexcept { return accounts.hits + slots.hits + codes.hits; }
        uint64_t misses() const noexcept { return accounts.misses + slots.misses + codes.misses; }
    };

    class Reader;

    //! `budget_bytes` bounds the accounted size of all entries. Zero disables the
    //! cache: every method then returns at once and every Reader is inert.
    explicit FlatCache(size_t budget_bytes)
        : budget_{budget_bytes},
          accounts_{budget_bytes * kAccountPercent / 100},
          slots_{budget_bytes * kSlotPercent / 100, SlotObserver{&slot_registry_}},
          codes_{budget_bytes * kCodePercent / 100} {}

    FlatCache(const FlatCache&) = delete;
    FlatCache& operator=(const FlatCache&) = delete;

    bool enabled() const noexcept { return budget_ > 0; }

    //! A handle for reads that begin NOW. Take it before the read transaction
    //! that will serve the misses is opened (see above); inert when the cache is
    //! off, untagged or being changed.
    Reader reader() noexcept;

    //! Brings the cache to the head `ws` committed. Call only after the block's
    //! commit has returned success. If the cache was not tagged with the block's
    //! parent, it is dropped instead: an empty cache holds nothing that can
    //! disagree with the database.
    void apply(const BlockWriteSet& ws) {
        if (!enabled()) return;
        std::lock_guard tl{tag_mu_};
        const bool follows = tagged_ && tag_number_ + 1 == ws.number && tag_hash_ == ws.header.parent_hash;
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
            epoch_.store(++seq_);
        } catch (...) {
            // A failure part-way leaves entries of unknown age: drop them all.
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

    //! Drops everything and stays untagged until the next bind().
    void invalidate() {
        if (!enabled()) return;
        std::lock_guard tl{tag_mu_};
        epoch_.store(0);
        tagged_ = false;
        drop_all_locked();
    }

    Stats stats() const {
        Stats s;
        s.clears = clears_.load();
        s.wipes = wipes_.load();
        auto fold = [&](const auto& table, Stats::PerKind& k) {
            for (auto& sh : table.shards()) {
                std::lock_guard lk{sh.mu};
                k.hits += sh.hits;
                k.misses += sh.misses;
                s.fills += sh.fills;
                s.overwrites += sh.overwrites;
                s.evictions += sh.evictions;
            }
        };
        fold(accounts_, s.accounts);
        fold(slots_, s.slots);
        fold(codes_, s.codes);
        return s;
    }
    //! Entries and accounted bytes held now, in all tables or in one.
    size_t entries() const { return accounts_.entries() + slots_.entries() + codes_.entries(); }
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

    //! What a reader asks and offers. Each call is for the reader's own epoch: it
    //! is answered from the cache, and a fill is taken, only while that epoch is
    //! current. See the class comment.
    class Reader {
      public:
        Reader() = default;
        bool active() const noexcept { return epoch_ != 0; }

        //! `out` is set only for kPresent. kMiss: ask mdbx, then fill.
        Hit account(const evmc::address& a, AccountRow& out) const noexcept {
            return active() ? cache_->lookup_account(epoch_, a, out) : Hit::kMiss;
        }
        void fill_account(const evmc::address& a, const std::optional<AccountRow>& row) const noexcept {
            if (active()) cache_->fill_account(epoch_, a, row);
        }
        Hit storage(const evmc::address& a, const evmc::bytes32& slot, evmc::bytes32& out) const noexcept {
            return active() ? cache_->lookup_slot(epoch_, a, slot, out) : Hit::kMiss;
        }
        void fill_storage(const evmc::address& a, const evmc::bytes32& slot,
                          const std::optional<evmc::bytes32>& value) const noexcept {
            if (active()) cache_->fill_slot(epoch_, a, slot, value);
        }
        //! The body held for `code_hash`, shared: it stays valid for as long as the
        //! caller keeps it, whatever is evicted meanwhile. Null: ask mdbx, then fill.
        std::shared_ptr<const Bytes> code(const evmc::bytes32& code_hash) const noexcept {
            return active() ? cache_->lookup_code(epoch_, code_hash) : nullptr;
        }
        //! Copies `body` in. An empty body is not kept (DirectState reads it as a
        //! database that lost the code).
        void fill_code(const evmc::bytes32& code_hash, ByteView body) const noexcept {
            if (active() && !body.empty()) cache_->fill_code(epoch_, code_hash, body);
        }

      private:
        friend class FlatCache;
        Reader(FlatCache* c, uint64_t e) noexcept : cache_{c}, epoch_{e} {}
        FlatCache* cache_{nullptr};
        uint64_t epoch_{0};
    };

  private:
    using AccountEntry = flat_cache_detail::AccountEntry;
    using SlotEntry = flat_cache_detail::SlotEntry;
    using CodeEntry = flat_cache_detail::CodeEntry;
    using SlotKey = flat_cache_detail::SlotKey;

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
    using Slots = flat_cache_detail::ClockMap<SlotKey, SlotEntry, SlotCharge, SlotObserver>;
    using Codes = flat_cache_detail::ClockMap<evmc::bytes32, CodeEntry, CodeCharge,
                                              flat_cache_detail::NoObserver>;

    //! Fewer entries than this are freed on the spot; a thread costs more.
    static constexpr size_t kFreeInlineBelow = 4096;

    // ---- reads: the shard lock covers the epoch check and the access ------------

    Hit lookup_account(uint64_t ep, const evmc::address& a, AccountRow& out) noexcept {
        auto& sh = accounts_.shard_of(a);
        std::lock_guard lk{sh.mu};
        if (epoch_.load() != ep) return Hit::kMiss;  // not asked of this cache: no miss counted
        const auto it = sh.map.find(a);
        if (it == sh.map.end()) {
            ++sh.misses;
            return Hit::kMiss;
        }
        it->second.used = true;
        ++sh.hits;
        if (!it->second.present) return Hit::kAbsent;
        out = it->second.row;
        return Hit::kPresent;
    }

    Hit lookup_slot(uint64_t ep, const evmc::address& a, const evmc::bytes32& slot, evmc::bytes32& out) noexcept {
        const SlotKey key{a, slot};
        auto& sh = slots_.shard_of(key);
        std::lock_guard lk{sh.mu};
        if (epoch_.load() != ep) return Hit::kMiss;
        const auto it = sh.map.find(key);
        if (it == sh.map.end()) {
            ++sh.misses;
            return Hit::kMiss;
        }
        it->second.used = true;
        ++sh.hits;
        if (!it->second.present) return Hit::kAbsent;
        out = it->second.value;
        return Hit::kPresent;
    }

    std::shared_ptr<const Bytes> lookup_code(uint64_t ep, const evmc::bytes32& h) noexcept {
        auto& sh = codes_.shard_of(h);
        std::lock_guard lk{sh.mu};
        if (epoch_.load() != ep) return nullptr;
        const auto it = sh.map.find(h);
        if (it == sh.map.end()) {
            ++sh.misses;
            return nullptr;
        }
        it->second.used = true;
        ++sh.hits;
        return it->second.bytes;
    }

    // ---- fills: what mdbx answered, taken only if the key is not held ------------
    // None of them throws: a cache that cannot grow is a cache that does not.

    void fill_account(uint64_t ep, const evmc::address& a, const std::optional<AccountRow>& row) noexcept {
        try {
            auto& sh = accounts_.shard_of(a);
            std::lock_guard lk{sh.mu};
            if (epoch_.load() != ep) return;
            accounts_.insert_locked(sh, a, AccountEntry{row ? *row : AccountRow{}, row.has_value(), true});
        } catch (...) {
        }
    }

    void fill_slot(uint64_t ep, const evmc::address& a, const evmc::bytes32& slot,
                   const std::optional<evmc::bytes32>& value) noexcept {
        try {
            const SlotKey key{a, slot};
            auto& sh = slots_.shard_of(key);
            std::lock_guard lk{sh.mu};
            if (epoch_.load() != ep) return;
            slots_.insert_locked(sh, key, SlotEntry{value ? *value : evmc::bytes32{}, value.has_value(), true});
        } catch (...) {
        }
    }

    void fill_code(uint64_t ep, const evmc::bytes32& h, ByteView body) noexcept {
        try {
            // Built before the lock: a copy of up to 24 KiB is not done under it.
            auto bytes = std::make_shared<const Bytes>(body.data(), body.size());
            auto& sh = codes_.shard_of(h);
            std::lock_guard lk{sh.mu};
            if (epoch_.load() != ep) return;
            codes_.insert_locked(sh, h, CodeEntry{std::move(bytes), true});
        } catch (...) {
        }
    }

    // ---- the tag's side: tag_mu_ held, epoch_ == 0 ---------------------------

    //! HostDb::commit_block's writes to the flat tables, applied to what is held.
    void replay_locked(const BlockWriteSet& ws) {
        std::vector<evmc::address> deleted;
        for (const auto& [addr, row] : ws.accounts) {
            auto& sh = accounts_.shard_of(addr);
            {
                std::lock_guard lk{sh.mu};
                if (const auto it = sh.map.find(addr); it != sh.map.end()) {
                    it->second.row = row ? *row : AccountRow{};
                    it->second.present = row.has_value();
                    it->second.used = true;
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
            if (const auto it = sh.map.find(key); it != sh.map.end()) {
                // put_storage stores a zero as no row at all.
                const bool now = !evmc::is_zero(value);
                if (now && !it->second.present) {
                    slot_registry_.add(addr);
                } else if (!now && it->second.present) {
                    slot_registry_.sub(addr);
                }
                it->second.present = now;
                it->second.value = value;
                it->second.used = true;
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
                if (!entry.present) continue;
                const evmc::address owner = key.addr();
                if (with_rows.count(owner) != 0) {
                    slot_registry_.sub(owner);
                    entry.present = false;
                    entry.value = evmc::bytes32{};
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
    //! Declared before the slot table, whose observer points at it.
    flat_cache_detail::SlotRegistry slot_registry_;
    Accounts accounts_;
    Slots slots_;
    Codes codes_;
    //! 0 while nothing is served; otherwise the number readers noted.
    std::atomic<uint64_t> epoch_{0};
    //! Guards the tag, seq_ and every change to the entries as a whole.
    std::mutex tag_mu_;
    uint64_t seq_{0};
    bool tagged_{false};
    uint64_t tag_number_{0};
    evmc::bytes32 tag_hash_{};
    std::atomic<uint64_t> wipes_{0}, clears_{0};
};

inline FlatCache::Reader FlatCache::reader() noexcept {
    return enabled() ? Reader{this, epoch_.load()} : Reader{};
}

}  // namespace zilkworm::host

#endif  // HOST_EXEC
