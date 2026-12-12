// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// --warm-join-meter, step 0 of design/replan-1212.md §2.2: what each warm worker holds at the pre-root join,
// its us past the stop, and the fold/root reads that hit the node-cache fills it made after the stop.
// Atomics only: the join takes no lock and does no I/O.

#pragma once

#include <algorithm>
#include <array>
#include <chrono>
#include <atomic>
#include <cstdint>

namespace zilkworm::host::prefetch {

//! One block's join meter. A worker wraps each warm item (a --chain-warm transaction or one drain key) in
//! begin()/end(); the join calls stop() once; the engine thread reads snapshot() after the fold and root check.
//! A slot keeps the last kItemsPerSlot items written in turn, so a drain begun just after the stop does not overwrite
//! the item that was in hand at it. `probe` (the item's handle) tags its post-stop node-cache fills; every later
//! fold/root hit calls note_use().
class WarmJoinMeter {
  public:
    enum Kind : uint32_t { kNone = 0, kChainWarm = 1, kDrainWr = 2, kDrainRo = 3 };
    static constexpr unsigned kMaxSlots = 256;
    static constexpr unsigned kItemsPerSlot = 2;
    using Handle = uint32_t;  // 1 + slot * kItemsPerSlot + record; 0: none

    struct Item {
        uint32_t kind{0};
        uint64_t gas{0};   // chain_warm: the transaction's gas limit
        uint32_t us{0};    // past the stop
        uint32_t uses{0};  // fold/root hits on its post-stop fills
        uint32_t used{0};  // uses > 0
    };
    struct Snapshot {
        uint32_t n{0};        // items that ran past the stop
        uint32_t us{0};       // their us, summed (workers overlap: a sum, not the wall)
        uint32_t free_us{0};  // the part in items no fold/root read used
        uint32_t free_n{0};
        uint32_t wall_us{0};      // the longest item: the join's warm wall
        uint32_t wall_free_us{0};  // the longest of the items no read used
        uint32_t tail_us{0};       // the join wall after the last USED item's end: what a detach saves
        std::array<Item, 4> top{};  // the four longest, by us
    };

    //! One item record, written by the worker and the join's thread only.
    struct Rec {
        std::atomic<uint32_t> kind{kNone};  // the item; kept after it ends
        std::atomic<uint32_t> in_hand{0};   // 1 while it runs
        std::atomic<uint32_t> post{0};      // 1 if it was in hand at the stop or began after it
        std::atomic<uint32_t> probe{0};     // handle while its fills are tagged
        std::atomic<uint64_t> gas{0};
        std::atomic<int64_t> start_ns{0}, end_ns{0};
        std::atomic<uint32_t> uses{0};
    };
    struct Slot {
        std::array<Rec, kItemsPerSlot> recs;
        std::atomic<uint32_t> next{0};  // the next record to write
        std::atomic<uint32_t> last{0};  // the record written last: the item in hand
    };

    //! The workers this block starts; the engine thread calls it in launch(), before any worker.
    void size(unsigned n) noexcept { n_slots_ = std::min(n, kMaxSlots); }

    Handle begin(unsigned t, Kind k, uint64_t gas = 0) noexcept {
        if (t >= n_slots_ || t >= kMaxSlots) return 0;
        Slot& s = slots_[t];
        const uint32_t seq = s.next.fetch_add(1, std::memory_order_relaxed);
        const unsigned ri = seq % kItemsPerSlot;
        s.last.store(ri, std::memory_order_relaxed);
        Rec& r = s.recs[ri];
        r.end_ns.store(0, std::memory_order_relaxed);
        r.gas.store(gas, std::memory_order_relaxed);
        r.post.store(0, std::memory_order_relaxed);
        r.start_ns.store(now_ns(), std::memory_order_relaxed);
        r.kind.store(k, std::memory_order_relaxed);
        r.in_hand.store(1, std::memory_order_relaxed);
        if (stop_ns_.load(std::memory_order_relaxed) != 0) mark_post(r, handle_of(t, ri));
        return handle_of(t, ri);
    }
    void end(Handle h) noexcept {
        Rec* r = rec(h);
        if (r == nullptr) return;
        if (r->in_hand.exchange(0, std::memory_order_relaxed) == 0) return;  // never began, or already ended
        r->end_ns.store(now_ns(), std::memory_order_relaxed);
        r->probe.store(0, std::memory_order_relaxed);
    }

    //! The item's probe, for the warming to offer with its node-cache fills.
    Rec* rec(Handle h) noexcept {
        if (h == 0) return nullptr;
        const uint32_t i = h - 1;
        const unsigned t = i / kItemsPerSlot;
        if (t >= n_slots_ || t >= kMaxSlots) return nullptr;
        return &slots_[t].recs[i % kItemsPerSlot];
    }

    //! The join's stop, once per block: every item in hand is post-stop from here on.
    void stop() noexcept {
        const int64_t now = now_ns();
        int64_t expected = 0;
        if (!stop_ns_.compare_exchange_strong(expected, now, std::memory_order_relaxed)) return;  // a re-run's second join
        const unsigned slots = std::min(n_slots_, kMaxSlots);
        for (unsigned i = 0; i < slots; ++i) {
            Slot& s = slots_[i];
            const unsigned ri = s.last.load(std::memory_order_relaxed);
            Rec& r = s.recs[ri];
            if (r.in_hand.load(std::memory_order_relaxed) == 0) continue;
            mark_post(r, handle_of(i, ri));
            // An item that ended in between: its fills are done, nothing to tag.
            if (r.in_hand.load(std::memory_order_relaxed) == 0) r.probe.store(0, std::memory_order_relaxed);
        }
    }

    //! A fold/root hit on a fill tagged with handle `probe`.
    void note_use(uint32_t probe) const noexcept {
        if (probe == 0) return;
        const uint32_t i = probe - 1;
        const unsigned t = i / kItemsPerSlot;
        if (t >= n_slots_ || t >= kMaxSlots) return;
        slots_[t].recs[i % kItemsPerSlot].uses.fetch_add(1, std::memory_order_relaxed);
    }

    //! After the fold and root check: what ran past the stop and what of it was read.
    Snapshot snapshot() const noexcept {
        Snapshot s;
        const int64_t stop = stop_ns_.load(std::memory_order_relaxed);
        const int64_t now = now_ns();
        int64_t join_end = stop;
        int64_t last_used_end = stop;
        const unsigned slots = std::min(n_slots_, kMaxSlots);
        for (unsigned i = 0; i < slots; ++i) {
            for (const Rec& sl : slots_[i].recs) {
                if (sl.post.load(std::memory_order_relaxed) == 0) continue;
                const int64_t start = sl.start_ns.load(std::memory_order_relaxed);
                int64_t end = sl.end_ns.load(std::memory_order_relaxed);
                if (end == 0) end = now;  // in hand at the read: no join happened (nothing to detach)
                const int64_t from = stop > start ? stop : start;
                if (end <= from) continue;
                const uint32_t us = static_cast<uint32_t>(
                    std::min<int64_t>((end - from) / 1000, static_cast<int64_t>(UINT32_MAX)));
                const uint32_t uses = sl.uses.load(std::memory_order_relaxed);
                if (end > join_end) join_end = end;
                if (uses != 0 && end > last_used_end) last_used_end = end;
                ++s.n;
                s.us += us;
                if (us > s.wall_us) s.wall_us = us;
                if (uses == 0) {
                    s.free_us += us;
                    ++s.free_n;
                    if (us > s.wall_free_us) s.wall_free_us = us;
                }
                const Item it{sl.kind.load(std::memory_order_relaxed), sl.gas.load(std::memory_order_relaxed), us,
                                uses, uses != 0 ? 1u : 0u};
                for (size_t k = 0; k < s.top.size(); ++k) {
                    if (us > s.top[k].us) {
                        for (size_t m = s.top.size() - 1; m > k; --m) s.top[m] = s.top[m - 1];
                        s.top[k] = it;
                        break;
                    }
                }
            }
        }
        if (join_end > stop) {
            s.wall_us = static_cast<uint32_t>(
                std::min<int64_t>((join_end - stop) / 1000, static_cast<int64_t>(UINT32_MAX)));
            s.tail_us = static_cast<uint32_t>(
                std::min<int64_t>((join_end - last_used_end) / 1000, static_cast<int64_t>(UINT32_MAX)));
        }
        return s;
    }

  private:
    static Handle handle_of(unsigned t, unsigned ri) noexcept { return t * kItemsPerSlot + ri + 1; }
    static void mark_post(Rec& r, Handle h) noexcept {
        r.post.store(1, std::memory_order_relaxed);
        r.probe.store(h, std::memory_order_relaxed);
    }
    static int64_t now_ns() noexcept {
        return std::chrono::steady_clock::now().time_since_epoch().count();
    }
    mutable std::array<Slot, kMaxSlots> slots_;  // mutable: note_use() counts hits on a const meter
    std::atomic<int64_t> stop_ns_{0};
    unsigned n_slots_{0};
};

}  // namespace zilkworm::host::prefetch
