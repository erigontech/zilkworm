// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
//
// What the cross-block caches (FlatCache, prefetch::SharedNodeCache) share about keeping to a budget: the eviction policy and the
// per-owner cap; each map owns its queues.
//
// Two policies, chosen per cache at construction:
//   - kClock   second chance: a hit sets a bit, the hand clears it, an entry the hand finds clear goes. Default.
//   - kS3FIFO  (SOSP 2023, "FIFO queues are all you need"): a probation queue of a tenth of the budget takes every new entry; a key seen
//     once leaves through it without displacing anything, a key seen twice is promoted to the main queue, which evicts from its front,
//     demoting a used entry (two-bit counter) before evicting it. No ghost list (the paper re-admits an evicted key straight to main;
//     here it goes through probation again): the first thing to add if this policy is measured again.
//
// Per-owner cap: no storage owner (one contract's storage trie or one account's slots) may hold more than a share of the cache; beyond
// it that owner's own oldest entries go first. The account trie (owner 0) is exempt: its hot top is what every block walks.

#pragma once

#ifdef HOST_EXEC

#include <cstddef>
#include <cstdint>

namespace zilkworm::host {

//! Which eviction the bounded caches use. kClock is what they shipped with.
enum class CachePolicy : uint8_t {
    kClock,   //!< second chance per shard (today's behaviour)
    kS3Fifo,  //!< probation queue of 10 %, main queue, two-bit counters
};

//! A hit raises the two-bit counter, never past 3. The clock's bit lives beside
//! it in the entry; both are set on a hit, and each policy reads its own.
inline uint8_t cache_freq_bump(uint8_t f) noexcept { return f >= 3 ? f : static_cast<uint8_t>(f + 1); }

//! The owner fingerprint that means "no storage owner": the account trie. Its
//! nodes are one trie every block walks, and a cap on it would be a cap on the
//! cache's hottest tenth.
inline constexpr uint64_t kOwnerAccountTrie = 0;

//! A bounded scan when an over-cap owner's oldest entries are looked for in the
//! queue: the front of the queue is where they are (the queues are FIFO), and
//! the bound keeps one contract's churn O(1) per insert. If the window finds
//! nothing of that owner, the cap is left exceeded until the next insert or the
//! next eviction pass finds them.
inline constexpr size_t kOwnerScan = 256;

}  // namespace zilkworm::host

#endif  // HOST_EXEC