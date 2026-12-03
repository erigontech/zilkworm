// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#pragma once

// --hot-warm key-stable accounting: per warmed contract, which slot buckets
// (the slot's first 2 bytes, 65536 of them) execution read or wrote. Unlike page
// numbers, a bucket survives mdbx copy-on-write. The table is insert-only and
// lock-free to read: HostDb::get_storage / put_storage look a contract up per row.

#include <atomic>
#include <bit>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

#include <evmc/evmc.hpp>

namespace zilkworm::host {

class SlotTrack {
  public:
    static constexpr size_t kBuckets = 65536;
    static constexpr size_t kWords = kBuckets / 64;
    static constexpr size_t kTable = 4096;  // open-addressing slots, at most half used
    static constexpr size_t kMaxContracts = kTable / 2;

    struct Entry {
        evmc::address addr{};
        std::atomic<uint64_t> bits[kWords]{};
    };

    static uint32_t bucket_of(const uint8_t* slot) noexcept { return uint32_t{slot[0]} << 8 | slot[1]; }

    SlotTrack() : table_(new Slot[kTable]()) {}

    //! Warmer thread: the contract's entry, made on first use; null: the table is full.
    Entry* add(const evmc::address& a) {
        std::lock_guard lk{mu_};
        if (Entry* e = find(a)) return e;
        if (owned_.size() >= kMaxContracts) return nullptr;
        owned_.push_back(std::make_unique<Entry>());
        Entry* e = owned_.back().get();
        e->addr = a;
        for (size_t i = home(a);; i = (i + 1) % kTable) {
            if (table_[i].tag.load(std::memory_order_relaxed) == 0) {
                table_[i].e.store(e, std::memory_order_relaxed);
                table_[i].tag.store(tag(a), std::memory_order_release);  // published: a reader of the tag sees e
                return e;
            }
        }
    }

    //! Any thread, lock-free: null when the contract is not tracked.
    Entry* find(const evmc::address& a) const noexcept {
        const uint64_t t = tag(a);
        for (size_t i = home(a);; i = (i + 1) % kTable) {
            const uint64_t g = table_[i].tag.load(std::memory_order_acquire);
            if (g == 0) return nullptr;
            if (g != t) continue;  // a different address: the Entry is not chased
            Entry* e = table_[i].e.load(std::memory_order_relaxed);
            if (std::memcmp(e->addr.bytes, a.bytes, 20) == 0) return e;
        }
    }

    void touch(const evmc::address& a, const uint8_t* slot) noexcept {
        Entry* e = find(a);
        if (e == nullptr) return;
        const uint32_t b = bucket_of(slot);
        std::atomic<uint64_t>& w = e->bits[b / 64];
        const uint64_t m = uint64_t{1} << (b % 64);
        if ((w.load(std::memory_order_relaxed) & m) == 0) w.fetch_or(m, std::memory_order_relaxed);
    }

    static bool test(const Entry& e, uint32_t b) noexcept {
        return (e.bits[b / 64].load(std::memory_order_relaxed) >> (b % 64) & 1) != 0;
    }
    static uint32_t count(const Entry& e) noexcept {
        uint32_t n = 0;
        for (const auto& w : e.bits) n += static_cast<uint32_t>(std::popcount(w.load(std::memory_order_relaxed)));
        return n;
    }
    //! Touched buckets as inclusive runs of consecutive bucket numbers.
    static std::vector<std::pair<uint32_t, uint32_t>> runs(const Entry& e) {
        std::vector<std::pair<uint32_t, uint32_t>> out;
        for (uint32_t b = 0; b < kBuckets; ++b) {
            if (!test(e, b)) continue;
            if (!out.empty() && out.back().second + 1 == b) out.back().second = b;
            else out.emplace_back(b, b);
        }
        return out;
    }

  private:
    struct Slot {
        std::atomic<uint64_t> tag{0};  //!< 0: free; else tag(addr), stored after e
        std::atomic<Entry*> e{nullptr};
    };
    static uint64_t mixed(const evmc::address& a) noexcept {
        uint64_t x;
        std::memcpy(&x, a.bytes + 12, 8);
        return x * 0x9E3779B97F4A7C15ull;
    }
    static uint64_t tag(const evmc::address& a) noexcept { return mixed(a) | 1; }
    static size_t home(const evmc::address& a) noexcept { return static_cast<size_t>(mixed(a) >> 52) % kTable; }

    std::unique_ptr<Slot[]> table_;
    std::mutex mu_;
    std::vector<std::unique_ptr<Entry>> owned_;
};

//! Process-wide hook HostDb calls (null: --hot-warm off, one relaxed load).
inline std::atomic<SlotTrack*> g_slot_track{nullptr};
//! `slot` points at 32 slot bytes.
inline void slot_touch(const evmc::address& a, const uint8_t* slot) noexcept {
    if (SlotTrack* t = g_slot_track.load(std::memory_order_relaxed)) t->touch(a, slot);
}
inline void slot_touch(const evmc::address& a, const evmc::bytes32& slot) noexcept { slot_touch(a, slot.bytes); }

}  // namespace zilkworm::host
