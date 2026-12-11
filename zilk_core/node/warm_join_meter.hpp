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
//! `probe` is the slot's id + 1 while the item ran past the stop: the node cache tags the fills made under it
//! and calls note_use() on every later fold/root hit.
class WarmJoinMeter {
  public:
    enum Kind : uint32_t { kNone = 0, kChainWarm = 1, kDrainWr = 2, kDrainRo = 3 };
    static constexpr unsigned kMaxSlots = 256;

    struct Item {
        uint32_t kind{0};
        uint64_t gas{0};   // chain_warm: the transaction's gas limit
        uint32_t us{0};    // past the stop
        uint32_t uses{0};  // fold/root hits on its post-stop fills
    };
    struct Snapshot {
        uint32_t n{0};        // items that ran past the stop
        uint32_t us{0};       // their us, summed (workers overlap: a sum, not the wall)
        uint32_t free_us{0};  // the part in items no fold/root read used
        uint32_t free_n{0};
        uint32_t wall_us{0};      // the longest item: the join's warm wall
        uint32_t wall_free_us{0};  // the longest of the items no read used
        std::array<Item, 4> top{};  // the four longest, by us
    };

    //! A worker's item, written by the worker and the join's thread only.
    struct Slot {
        std::atomic<uint32_t> kind{kNone};  // the item; kept after it ends
        std::atomic<uint32_t> in_hand{0};   // 1 while it runs
        std::atomic<uint32_t> post{0};      // 1 if it was in hand at the stop or began after it
        std::atomic<uint32_t> probe{0};     // id + 1 while its fills are tagged
        std::atomic<uint64_t> gas{0};
        std::atomic<int64_t> start_ns{0}, end_ns{0};
        std::atomic<uint32_t> uses{0};
    };

    //! The workers this block starts; the engine thread calls it in launch(), before any worker.
    void size(unsigned n) noexcept { n_slots_ = std::min(n, kMaxSlots); }
    //! Worker `t`'s slot, for the probe the warming hands the node cache.
    Slot* slot(unsigned t) noexcept { return t < n_slots_ ? &slots_[t] : nullptr; }

    void begin(unsigned t, Kind k, uint64_t gas = 0) noexcept {
        Slot& s = slots_[t];
        s.end_ns.store(0, std::memory_order_relaxed);
        s.gas.store(gas, std::memory_order_relaxed);
        s.post.store(0, std::memory_order_relaxed);
        s.start_ns.store(now_ns(), std::memory_order_relaxed);
        s.kind.store(k, std::memory_order_relaxed);
        s.in_hand.store(1, std::memory_order_relaxed);
        if (stop_ns_.load(std::memory_order_relaxed) != 0) mark_post(s, t);
    }
    void end(unsigned t) noexcept {
        Slot& s = slots_[t];
        if (s.in_hand.exchange(0, std::memory_order_relaxed) == 0) return;  // never began, or already ended
        s.end_ns.store(now_ns(), std::memory_order_relaxed);
        s.probe.store(0, std::memory_order_relaxed);
    }

    //! The join's stop, once per block: every item in hand is post-stop from here on.
    void stop() noexcept {
        const int64_t now = now_ns();
        int64_t expected = 0;
        if (!stop_ns_.compare_exchange_strong(expected, now, std::memory_order_relaxed)) return;  // a re-run's second join
        for (unsigned i = 0; i < n_slots_; ++i) {
            Slot& s = slots_[i];
            if (s.in_hand.load(std::memory_order_relaxed) == 0) continue;
            mark_post(s, i);
            // An item that ended in between: its fills are done, nothing to tag.
            if (s.in_hand.load(std::memory_order_relaxed) == 0) s.probe.store(0, std::memory_order_relaxed);
        }
    }

    //! A fold/root hit on a fill tagged with slot `probe - 1`.
    void note_use(uint32_t probe) const noexcept {
        if (probe == 0 || probe > n_slots_) return;
        slots_[probe - 1].uses.fetch_add(1, std::memory_order_relaxed);
    }

    //! After the fold and root check: what ran past the stop and what of it was read.
    Snapshot snapshot() const noexcept {
        Snapshot s;
        const int64_t stop = stop_ns_.load(std::memory_order_relaxed);
        const int64_t now = now_ns();
        for (unsigned i = 0; i < n_slots_; ++i) {
            const Slot& sl = slots_[i];
            if (sl.post.load(std::memory_order_relaxed) == 0) continue;
            const int64_t start = sl.start_ns.load(std::memory_order_relaxed);
            int64_t end = sl.end_ns.load(std::memory_order_relaxed);
            if (end == 0) end = now;  // in hand at the read: no join happened (nothing to detach)
            const int64_t from = stop > start ? stop : start;
            if (end <= from) continue;
            const uint32_t us = static_cast<uint32_t>(
                std::min<int64_t>((end - from) / 1000, static_cast<int64_t>(UINT32_MAX)));
            const uint32_t uses = sl.uses.load(std::memory_order_relaxed);
            ++s.n;
            s.us += us;
            if (us > s.wall_us) s.wall_us = us;
            if (uses == 0) {
                s.free_us += us;
                ++s.free_n;
                if (us > s.wall_free_us) s.wall_free_us = us;
            }
            const Item it{sl.kind.load(std::memory_order_relaxed), sl.gas.load(std::memory_order_relaxed), us, uses};
            for (size_t k = 0; k < s.top.size(); ++k) {
                if (us > s.top[k].us) {
                    for (size_t m = s.top.size() - 1; m > k; --m) s.top[m] = s.top[m - 1];
                    s.top[k] = it;
                    break;
                }
            }
        }
        return s;
    }

  private:
    static void mark_post(Slot& s, unsigned i) noexcept {
        s.post.store(1, std::memory_order_relaxed);
        s.probe.store(i + 1, std::memory_order_relaxed);
    }
    static int64_t now_ns() noexcept {
        return std::chrono::steady_clock::now().time_since_epoch().count();
    }
    mutable std::array<Slot, kMaxSlots> slots_;  // mutable: note_use() counts hits on a const meter
    std::atomic<int64_t> stop_ns_{0};
    unsigned n_slots_{0};
};

}  // namespace zilkworm::host::prefetch
