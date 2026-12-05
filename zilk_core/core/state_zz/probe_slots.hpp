// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

//! Flat per-block store for the host path's DB-answered probe state (--rebase-acct). Per address a
//! leaf of (key -> pre-block value, overlay value) entries -- two inline, more in one flat vector with
//! an open-addressed key index -- and one open-addressed index over the addresses. One entry per
//! (address, key) carries the probed mark, the pre-block value and the overlay value that the nested
//! db_probed_slots_/db_initial_slots_/overflow_slots_ keep in three node-based containers. Inserting
//! allocates only when a buffer doubles; clear() keeps the two indexes and the leaf array (a spilled
//! leaf's buffers are dropped with its leaf).

#include <bit>
#include <cstdint>
#include <cstring>
#include <memory>  // std::assume_aligned
#include <utility>
#include <vector>

#include <zilk_core/core/common/hash_maps.hpp>

#include <evmc/evmc.hpp>

namespace zilkworm {

using ::silkworm::FlatHashMap;

namespace flat {

inline uint64_t mix(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ull;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebull;
    return x ^ (x >> 31);
}

//! The hash of a key, all of its words: the home bucket only, equality is compared on the bytes.
//! A rotate-xor accumulate (cheap per word) and one finalizer.
template <std::size_t Words>
inline uint64_t key8(const uint8_t* b) noexcept {
    uint64_t h = 0x9e3779b97f4a7c15ull;
    for (std::size_t i = 0; i < Words; ++i) {
        uint64_t w;
        std::memcpy(&w, b + 8 * i, 8);
        h = std::rotl(h, 23) ^ w;
    }
    return mix(h);
}

//! A 20-byte address zero-padded to 24: a multiple of 8, the index's word compare.
struct Key24 {
    uint8_t b[24];
};

inline Key24 addr_key(const evmc::address& a) noexcept {
    Key24 k;
    std::memcpy(k.b, a.bytes, 20);
    std::memset(k.b + 20, 0, 4);
    return k;
}

//! Open-addressed key -> u32 (entry index + 1, or 1 for a set). 0 marks an empty bucket.
template <std::size_t KeySize>
class ProbeIndex {
  public:
    ProbeIndex() noexcept = default;
    ProbeIndex(const ProbeIndex&) = delete;
    ProbeIndex& operator=(const ProbeIndex&) = delete;
    ProbeIndex(ProbeIndex&& o) noexcept
        : buckets_(std::move(o.buckets_)), used_(std::move(o.used_)),
          capacity_(o.capacity_), mask_(o.mask_), size_(o.size_) {
        o.capacity_ = 0;
        o.mask_ = 0;
        o.size_ = 0;
    }
    ProbeIndex& operator=(ProbeIndex&& o) noexcept {
        buckets_ = std::move(o.buckets_);
        used_ = std::move(o.used_);
        capacity_ = o.capacity_;
        mask_ = o.mask_;
        size_ = o.size_;
        o.capacity_ = 0;  // the source indexes an empty vector: it must grow before its next insert
        o.mask_ = 0;
        o.size_ = 0;
        return *this;
    }

    void clear() noexcept {
        for (const uint32_t i : used_) buckets_[i] = Bucket{};
        used_.clear();
        size_ = 0;
    }

    uint32_t find(const uint8_t (&key)[KeySize]) const noexcept {
        if (size_ == 0) return 0;
        uint32_t i = home_(key);
        for (uint32_t probes = 0; probes < capacity_; ++probes) {
            const Bucket& b = buckets_[i];
            if (b.value == 0) return 0;
            if (key_eq_(b.key, key)) return b.value;
            i = (i + 1) & mask_;
        }
        return 0;
    }

    //! The value already under `key`, or 0 with the key claimed for `value`: one probe sequence.
    uint32_t find_or_insert(const uint8_t (&key)[KeySize], uint32_t value) noexcept {
        if ((static_cast<uint64_t>(size_) + 1) * 2 > capacity_) grow_();
        uint32_t i = home_(key);
        for (;;) {
            Bucket& b = buckets_[i];
            if (b.value == 0) {
                claim_(b, key, value);
                used_.push_back(i);
                ++size_;
                return 0;
            }
            if (key_eq_(b.key, key)) return b.value;
            i = (i + 1) & mask_;
        }
    }

    //! Insert or overwrite; the previous value (0: none).
    uint32_t insert(const uint8_t (&key)[KeySize], uint32_t value) noexcept {
        if ((static_cast<uint64_t>(size_) + 1) * 2 > capacity_) grow_();
        uint32_t i = home_(key);
        for (;;) {
            Bucket& b = buckets_[i];
            if (b.value == 0) {
                claim_(b, key, value);
                used_.push_back(i);
                ++size_;
                return 0;
            }
            if (key_eq_(b.key, key)) {
                const uint32_t old = b.value;
                b.value = value;
                return old;
            }
            i = (i + 1) & mask_;
        }
    }

    uint32_t size() const noexcept { return size_; }

  private:
    static constexpr uint32_t kMinCapacity = 8;  // one free bucket always: the probes terminate

    struct alignas(8) Bucket {
        uint8_t key[KeySize];
        uint32_t value{0};
    };
    static_assert(sizeof(Bucket) % 8 == 0);

    static bool key_eq_(const uint8_t* bucket_key, const uint8_t* probe_key) noexcept {
        const uint8_t* const bk = std::assume_aligned<8>(bucket_key);
        uint64_t acc = 0;
        for (std::size_t o = 0; o < KeySize; o += 8) {
            uint64_t a, b;
            std::memcpy(&a, bk + o, 8);
            std::memcpy(&b, probe_key + o, 8);
            acc |= a ^ b;
        }
        return acc == 0;
    }

    static void claim_(Bucket& b, const uint8_t* key, uint32_t value) noexcept {
        uint8_t* const bk = std::assume_aligned<8>(b.key);
        for (std::size_t o = 0; o < KeySize; o += 8) {
            uint64_t w;
            std::memcpy(&w, key + o, 8);
            std::memcpy(bk + o, &w, 8);
        }
        b.value = value;
    }

    uint32_t home_(const uint8_t* key) const noexcept {
        return static_cast<uint32_t>(key8<KeySize / 8>(key) & mask_);
    }

    void grow_() noexcept {
        std::vector<Bucket> old = std::move(buckets_);
        capacity_ = capacity_ == 0 ? kMinCapacity : capacity_ * 2;
        mask_ = capacity_ - 1;
        buckets_.assign(capacity_, Bucket{});
        used_.clear();
        used_.reserve(size_ + 1);
        for (const Bucket& b : old) {
            if (b.value == 0) continue;
            uint32_t i = home_(b.key);
            while (buckets_[i].value != 0) i = (i + 1) & mask_;
            claim_(buckets_[i], b.key, b.value);
            used_.push_back(i);
        }
    }

    std::vector<Bucket> buckets_;
    std::vector<uint32_t> used_;  // claimed buckets, what clear() has to reset
    uint32_t capacity_{0};
    uint32_t mask_{0};
    uint32_t size_{0};
};

inline bool key_eq(const evmc::bytes32& a, const evmc::bytes32& b) noexcept {
    return std::memcmp(a.bytes, b.bytes, 32) == 0;
}

}  // namespace flat

//! One address's probe entries: the key's probed mark, pre-block value and overlay value.
class ProbeLeaf {
  public:
    struct Entry {
        evmc::bytes32 key;
        evmc::bytes32 initial;
        evmc::bytes32 overflow;
        bool has_initial{false};
        bool has_overflow{false};
        bool probed{false};
        bool live{true};
    };

    static constexpr uint32_t kInline = 2;

    Entry* find(const evmc::bytes32& key) noexcept {
        if (!spilled_) {
            for (uint32_t i = 0; i < n_; ++i) {
                if (in_[i].live && flat::key_eq(in_[i].key, key)) return &in_[i];
            }
            return nullptr;
        }
        const uint32_t e = index_.find(key.bytes);
        if (e == 0) return nullptr;
        Entry& entry = spill_[e - 1];
        return entry.live ? &entry : nullptr;
    }

    const Entry* find(const evmc::bytes32& key) const noexcept {
        if (!spilled_) {
            for (uint32_t i = 0; i < n_; ++i) {
                if (in_[i].live && flat::key_eq(in_[i].key, key)) return &in_[i];
            }
            return nullptr;
        }
        const uint32_t e = index_.find(key.bytes);
        if (e == 0) return nullptr;
        const Entry& entry = spill_[e - 1];
        return entry.live ? &entry : nullptr;
    }

    Entry& upsert(const evmc::bytes32& key) noexcept {
        if (!spilled_) {
            for (uint32_t i = 0; i < n_; ++i) {
                if (in_[i].live && flat::key_eq(in_[i].key, key)) return in_[i];
            }
            if (n_ < kInline) {
                Entry& e = in_[n_++];
                e.key = key;
                return e;
            }
            spilled_ = true;
            spill_.assign(in_, in_ + kInline);
            for (uint32_t i = 0; i < kInline; ++i) index_.insert(in_[i].key.bytes, i + 1);
        } else {
            const uint32_t e = index_.find_or_insert(key.bytes, static_cast<uint32_t>(spill_.size()) + 1);
            if (e != 0) {
                Entry& entry = spill_[e - 1];
                if (entry.live) return entry;
            } else {
                spill_.push_back(Entry{});  // find_or_insert claimed its index
                Entry& entry = spill_.back();
                entry.key = key;
                ++n_;
                return entry;
            }
        }
        spill_.push_back(Entry{});  // a dead entry's key: a fresh entry, the index repointed
        Entry& entry = spill_.back();
        entry.key = key;
        ++n_;
        index_.insert(key.bytes, static_cast<uint32_t>(spill_.size()));
        return entry;
    }

    void set_initial(Entry& e, const evmc::bytes32& v) noexcept {
        if (!e.has_initial) {
            e.has_initial = true;
            ++initial_n_;
        }
        e.initial = v;
    }

    void set_overflow(Entry& e, const evmc::bytes32& v) noexcept {
        if (!e.has_overflow) {
            e.has_overflow = true;
            ++overflow_n_;
        }
        e.overflow = v;
    }

    //! The first touch of a slot the database answered `initial` for: marks it probed, records the
    //! pre-block value, and the overlay value when non-zero. False: it was probed before.
    bool probe(const evmc::bytes32& key, const evmc::bytes32& initial) noexcept {
        Entry& e = upsert(key);
        if (e.probed) return false;
        e.probed = true;
        set_initial(e, initial);
        if (!evmc::is_zero(initial)) set_overflow(e, initial);
        return true;
    }

    //! Marks the key probed; false when it already was.
    bool mark_probed(const evmc::bytes32& key) noexcept {
        Entry& e = upsert(key);
        if (e.probed) return false;
        e.probed = true;
        return true;
    }

    //! False: it held no overlay value.
    bool erase_overflow(const evmc::bytes32& key) noexcept {
        Entry* const e = find(key);
        if (e == nullptr || !e->has_overflow) return false;
        e->has_overflow = false;
        --overflow_n_;
        if (!e->probed && !e->has_initial) e->live = false;  // a written-only slot: the entry has nothing left
        return true;
    }

    void erase_overflow() noexcept {
        for (uint32_t i = 0; i < n_; ++i) {
            Entry* const e = at(i);
            if (!e->live || !e->has_overflow) continue;
            e->has_overflow = false;
            --overflow_n_;
            if (!e->probed && !e->has_initial) e->live = false;
        }
    }

    uint32_t initial_n() const noexcept { return initial_n_; }
    uint32_t overflow_n() const noexcept { return overflow_n_; }
    uint32_t count() const noexcept { return n_; }
    Entry* at(uint32_t i) noexcept { return spilled_ ? &spill_[i] : &in_[i]; }
    const Entry* at(uint32_t i) const noexcept { return spilled_ ? &spill_[i] : &in_[i]; }

    void clear() noexcept {
        for (uint32_t i = 0; i < n_; ++i) *at(i) = Entry{};
        n_ = 0;
        initial_n_ = 0;
        overflow_n_ = 0;
        spilled_ = false;
        spill_.clear();
        index_.clear();
    }

  private:
    Entry in_[kInline];
    std::vector<Entry> spill_;
    flat::ProbeIndex<32> index_;  // the spilled entries, by key
    uint32_t n_{0};
    uint32_t initial_n_{0};
    uint32_t overflow_n_{0};
    bool spilled_{false};
};

//! The block's probe state: address -> ProbeLeaf.
class ProbeStore {
  public:
    using Entry = ProbeLeaf::Entry;

    void clear() noexcept {
        index_.clear();
        leaves_.clear();
    }

    ProbeLeaf* leaf(const evmc::address& a) noexcept {
        const flat::Key24 k = flat::addr_key(a);
        const uint32_t id = index_.find(k.b);
        return id == 0 ? nullptr : &leaves_[id - 1];
    }
    const ProbeLeaf* leaf(const evmc::address& a) const noexcept {
        const flat::Key24 k = flat::addr_key(a);
        const uint32_t id = index_.find(k.b);
        return id == 0 ? nullptr : &leaves_[id - 1];
    }
    ProbeLeaf& leaf_for(const evmc::address& a) noexcept {
        const flat::Key24 k = flat::addr_key(a);
        uint32_t id = index_.find(k.b);
        if (id == 0) {
            leaves_.push_back(ProbeLeaf{});
            id = static_cast<uint32_t>(leaves_.size());
            index_.insert(k.b, id);
        }
        return leaves_[id - 1];
    }

    //! The first touch of a slot the database answered `initial` for: marks it probed, records the
    //! pre-block value, and the overlay value when non-zero. False: it was probed before.
    bool probe(const evmc::address& a, const evmc::bytes32& key, const evmc::bytes32& initial) noexcept {
        return leaf_for(a).probe(key, initial);
    }

    bool probed(const evmc::address& a, const evmc::bytes32& key) const noexcept {
        const Entry* const e = find(a, key);
        return e != nullptr && e->probed;
    }

    //! False: it was probed before.
    bool mark_probed(const evmc::address& a, const evmc::bytes32& key) noexcept {
        return leaf_for(a).mark_probed(key);
    }

    const evmc::bytes32* initial(const evmc::address& a, const evmc::bytes32& key) const noexcept {
        const Entry* const e = find(a, key);
        return e != nullptr && e->has_initial ? &e->initial : nullptr;
    }
    void set_initial(const evmc::address& a, const evmc::bytes32& key, const evmc::bytes32& v) noexcept {
        ProbeLeaf& leaf = leaf_for(a);
        leaf.set_initial(leaf.upsert(key), v);
    }

    const evmc::bytes32* overflow(const evmc::address& a, const evmc::bytes32& key) const noexcept {
        const Entry* const e = find(a, key);
        return e != nullptr && e->has_overflow ? &e->overflow : nullptr;
    }
    void set_overflow(const evmc::address& a, const evmc::bytes32& key, const evmc::bytes32& v) noexcept {
        ProbeLeaf& leaf = leaf_for(a);
        leaf.set_overflow(leaf.upsert(key), v);
    }
    //! False: the slot held no overlay value.
    bool erase_overflow(const evmc::address& a, const evmc::bytes32& key) noexcept {
        ProbeLeaf* const leaf = this->leaf(a);
        return leaf != nullptr && leaf->erase_overflow(key);
    }
    void erase_overflow_address(const evmc::address& a) noexcept {
        if (ProbeLeaf* const leaf = this->leaf(a)) leaf->erase_overflow();
    }
    bool overflow_empty(const evmc::address& a) const noexcept {
        const ProbeLeaf* const leaf = this->leaf(a);
        return leaf == nullptr || leaf->overflow_n() == 0;
    }
    uint32_t initial_n(const evmc::address& a) const noexcept {
        const ProbeLeaf* const leaf = this->leaf(a);
        return leaf == nullptr ? 0 : leaf->initial_n();
    }
    uint32_t overflow_n(const evmc::address& a) const noexcept {
        const ProbeLeaf* const leaf = this->leaf(a);
        return leaf == nullptr ? 0 : leaf->overflow_n();
    }
    bool has_address(const evmc::address& a) const noexcept { return this->leaf(a) != nullptr; }

  private:
    Entry* find(const evmc::address& a, const evmc::bytes32& key) noexcept {
        ProbeLeaf* const leaf = this->leaf(a);
        return leaf == nullptr ? nullptr : leaf->find(key);
    }
    const Entry* find(const evmc::address& a, const evmc::bytes32& key) const noexcept {
        const ProbeLeaf* const leaf = this->leaf(a);
        return leaf == nullptr ? nullptr : leaf->find(key);
    }

    flat::ProbeIndex<24> index_;
    std::vector<ProbeLeaf> leaves_;
};

//! Addresses, as a set.
class ProbeAddrSet {
  public:
    void clear() noexcept { index_.clear(); }
    bool insert(const evmc::address& a) noexcept {
        const flat::Key24 k = flat::addr_key(a);
        return index_.insert(k.b, 1) == 0;
    }
    bool contains(const evmc::address& a) const noexcept {
        const flat::Key24 k = flat::addr_key(a);
        return index_.find(k.b) != 0;
    }

  private:
    flat::ProbeIndex<24> index_;
};

//! A read-only view of the slots of one address: the nested map (--rebase-acct off) or one of the flat
//! store's two faces (on): the pre-block values of the probed slots, or the overlay's written slots.
class SlotPairs {
  public:
    using Map = FlatHashMap<evmc::bytes32, evmc::bytes32>;
    enum Kind : uint8_t { kInitial, kOverflow };

    SlotPairs() noexcept = default;
    explicit SlotPairs(const ProbeStore& store, const evmc::address& addr, Kind kind) noexcept
        : leaf_{store.leaf(addr)}, kind_{kind} {}
    explicit SlotPairs(const Map* map) noexcept : map_{map} {}

    explicit operator bool() const noexcept { return leaf_ != nullptr || map_ != nullptr; }
    bool empty() const noexcept {
        if (leaf_ != nullptr) return (kind_ == kInitial ? leaf_->initial_n() : leaf_->overflow_n()) == 0;
        return map_ == nullptr || map_->empty();
    }
    size_t size() const noexcept {
        if (leaf_ != nullptr) return kind_ == kInitial ? leaf_->initial_n() : leaf_->overflow_n();
        return map_ == nullptr ? 0 : map_->size();
    }
    const evmc::bytes32* get(const evmc::bytes32& key) const noexcept {
        if (leaf_ != nullptr) {
            const ProbeLeaf::Entry* const e = leaf_->find(key);
            if (e == nullptr) return nullptr;
            return kind_ == kInitial ? (e->has_initial ? &e->initial : nullptr) : (e->has_overflow ? &e->overflow : nullptr);
        }
        if (map_ == nullptr) return nullptr;
        const auto it = map_->find(key);
        return it == map_->end() ? nullptr : &it->second;
    }
    bool contains(const evmc::bytes32& key) const noexcept { return get(key) != nullptr; }

    class const_iterator {
      public:
        using value_type = std::pair<evmc::bytes32, evmc::bytes32>;

        const_iterator() noexcept = default;
        explicit const_iterator(const SlotPairs& view, uint32_t i) noexcept : view_{&view}, i_{i} { skip_(); }
        explicit const_iterator(const Map& map, Map::const_iterator it) noexcept : map_{&map}, map_it_{it} {}

        value_type operator*() const noexcept {
            if (map_ != nullptr) return {map_it_->first, map_it_->second};
            const ProbeLeaf::Entry* const e = view_->leaf_->at(i_);
            return {e->key, view_->kind_ == SlotPairs::kInitial ? e->initial : e->overflow};
        }
        const_iterator& operator++() noexcept {
            if (map_ != nullptr) {
                ++map_it_;
                return *this;
            }
            ++i_;
            skip_();
            return *this;
        }
        bool operator!=(const const_iterator& o) const noexcept {
            if (map_ == nullptr) return i_ != o.i_;
            return !(map_it_ == o.map_it_);
        }

      private:
        void skip_() noexcept {
            if (map_ != nullptr) return;
            while (view_->leaf_ != nullptr && i_ < view_->leaf_->count() && !view_->shown(i_)) ++i_;
        }

        const SlotPairs* view_{nullptr};
        const Map* map_{nullptr};
        uint32_t i_{0};
        Map::const_iterator map_it_{};
    };

    //! The flat entry at i has a value for the view's face.
    bool shown(uint32_t i) const noexcept {
        const ProbeLeaf::Entry* const e = leaf_->at(i);
        if (!e->live) return false;
        return kind_ == kInitial ? e->has_initial : e->has_overflow;
    }

    const_iterator begin() const noexcept {
        if (leaf_ != nullptr) return const_iterator{*this, 0};
        return map_ == nullptr ? const_iterator{} : const_iterator{*map_, map_->begin()};
    }
    const_iterator end() const noexcept {
        if (leaf_ != nullptr) return const_iterator{*this, leaf_->count()};
        return map_ == nullptr ? const_iterator{} : const_iterator{*map_, map_->end()};
    }

  private:
    const ProbeLeaf* leaf_{nullptr};
    const Map* map_{nullptr};
    Kind kind_{kInitial};
};

}  // namespace zilkworm
