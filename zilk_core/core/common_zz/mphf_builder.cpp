// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "mphf_builder.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <span>
#include <vector>

#include <zilk_core/print.hpp>

namespace zilkworm {

namespace {

inline constexpr uint32_t kLambda = 4u;
inline constexpr uint32_t kMaxDisplacement = 1u << 20;
inline constexpr uint32_t kMaxSeedRetries = 32u;
inline constexpr uint32_t kNoKey = UINT32_MAX;  // slot_owner: slot holds no key
// Displacement trials screened per block: the first key of the bucket is probed
// for all trials of a block with branch-free arithmetic, and only trials whose
// first slot is free take the full check. Order of evaluation is unchanged.
inline constexpr uint32_t kBatch = 32u;

// Displacement factor of trial d under seed attempt seed_try (formula fixed by the format).
[[gnu::always_inline]] inline uint64_t disp_factor(uint64_t seed_try, uint64_t d) noexcept {
    return ((seed_try ^ d ^ kMphfGoldenRatio) - seed_try) * kMphfGoldenRatio;
}

// Returns true even with non-empty spill; spilled keys resolve via sidecar.
//
// Output contract (the prover reads this layout): the result is a pure function
// of distinct_keys (ascending) and the retry/displacement limits. Buckets are
// processed in size-descending, index-ascending order; keys inside a bucket are
// in ascending key index; each bucket takes the smallest displacement d that
// places all its keys on free, distinct slots; failed buckets spill, and the
// attempt with the fewest spilled keys is kept (first one on ties).
bool chd_solve(std::span<const uint64_t> distinct_keys,
               uint32_t& n_buckets_out,
               std::vector<uint64_t>& displacement_factors_out,
               uint64_t& seed_out,
               uint64_t& seed_factor_out,
               std::vector<uint32_t>& idx_for_key_out,
               std::vector<uint32_t>& spilled_keys_out,
               uint32_t max_retries_override,
               uint32_t max_displacement_override) {
    spilled_keys_out.clear();
    const uint32_t n_keys = static_cast<uint32_t>(distinct_keys.size());
    if (n_keys == 0) {
        n_buckets_out = 1;
        displacement_factors_out.assign(1, 0);
        seed_out = 0;
        seed_factor_out = 0;
        idx_for_key_out.clear();
        return true;
    }

    const uint32_t n_buckets = std::max(uint32_t{1}, (n_keys + kLambda - 1) / kLambda);
    n_buckets_out = n_buckets;
    const uint64_t max_d = max_displacement_override ? max_displacement_override : kMaxDisplacement;
    const uint64_t max_retries = max_retries_override ? max_retries_override : kMaxSeedRetries;

    // Scratch reused across seed attempts (no per-attempt allocation).
    std::vector<uint64_t> z1(n_keys);             // z1 = key + seed_factor, per key index
    std::vector<uint32_t> bucket_of(n_keys);      // bucket of each key index
    std::vector<uint32_t> bstart(n_buckets + 1);  // CSR: keys of bucket b are bkeys[bstart[b]..bstart[b+1])
    std::vector<uint32_t> cursor(n_buckets);
    std::vector<uint32_t> bkeys(n_keys);          // key indices, ascending within each bucket
    std::vector<uint32_t> size_pos;               // counting sort of buckets by size
    std::vector<uint32_t> order;                  // non-empty buckets: size desc, index asc
    std::vector<uint32_t> slot_owner(n_keys);     // slot_owner[pos] = key index placed there, kNoKey if free
    std::vector<uint8_t> taken(n_keys);           // taken[p] != 0 iff slot_owner[p] != kNoKey
    std::vector<uint64_t> zb;                     // z1 of the bucket under placement
    std::vector<uint64_t> dtab;                   // disp_factor(seed_try, d), grown on demand
    std::array<uint32_t, kBatch> pos0{};          // first-slot positions of the current block
    std::vector<uint64_t> dfac(n_buckets);
    std::vector<uint32_t> idx(n_keys);            // idx[key index] = slot
    std::vector<uint32_t> spilled;
    std::vector<uint32_t> tp;                     // trial positions of the bucket under placement

    struct Attempt {
        bool set = false;
        uint64_t seed_try = 0;
        uint64_t seed_factor = 0;
        std::vector<uint64_t> displacement_factors;
        std::vector<uint32_t> idx_for_key;
        std::vector<uint32_t> spilled_keys;
    };
    Attempt best;

    for (uint64_t seed_try = 0; seed_try < max_retries; ++seed_try) {
        const uint64_t seed_factor = seed_try * kMphfGoldenRatio;

        // (1) Bucket the keys with a counting sort. Filling in ascending key
        //     index keeps every bucket's keys in ascending order.
        std::fill(bstart.begin(), bstart.end(), 0u);
        for (uint32_t i = 0; i < n_keys; ++i) {
            const uint64_t z1_i = distinct_keys[i] + seed_factor;
            z1[i] = z1_i;
            const uint32_t b = fast_mod_u32(static_cast<uint32_t>(mix64_body(z1_i)), n_buckets);
            bucket_of[i] = b;
            ++bstart[b + 1];
        }
        uint32_t max_size = 0;
        for (uint32_t b = 0; b < n_buckets; ++b) {
            max_size = std::max(max_size, bstart[b + 1]);
            bstart[b + 1] += bstart[b];
        }
        std::copy(bstart.begin(), bstart.end() - 1, cursor.begin());
        for (uint32_t i = 0; i < n_keys; ++i) bkeys[cursor[bucket_of[i]]++] = i;

        // (2) Bucket order: size descending, then bucket index ascending (stable
        //     counting sort). Empty buckets never touch the table and keep
        //     displacement 0, so they are left out.
        size_pos.assign(max_size + 2u, 0u);
        for (uint32_t b = 0; b < n_buckets; ++b) {
            const uint32_t s = bstart[b + 1] - bstart[b];
            if (s != 0) ++size_pos[max_size - s + 1u];
        }
        for (uint32_t k = 0; k <= max_size; ++k) size_pos[k + 1u] += size_pos[k];
        order.resize(size_pos[max_size + 1u]);
        for (uint32_t b = 0; b < n_buckets; ++b) {
            const uint32_t s = bstart[b + 1] - bstart[b];
            if (s != 0) order[size_pos[max_size - s]++] = b;
        }

        // (3) Per-attempt tables.
        std::fill(slot_owner.begin(), slot_owner.end(), kNoKey);
        std::fill(taken.begin(), taken.end(), uint8_t{0});
        std::fill(dfac.begin(), dfac.end(), uint64_t{0});
        spilled.clear();
        tp.assign(max_size, 0u);
        zb.assign(max_size, uint64_t{0});

        // (4) Displacement search. The factor of trial d depends only on (seed_try, d),
        //     so it is tabulated once per attempt and shared by all buckets.
        dtab.clear();
        for (uint32_t bi : order) {
            const uint32_t kb = bstart[bi + 1] - bstart[bi];
            const uint32_t* bk = bkeys.data() + bstart[bi];
            for (uint32_t t = 0; t < kb; ++t) zb[t] = z1[bk[t]];
            const uint64_t z0 = zb[0];

            bool placed = false;
            for (uint64_t d0 = 0; d0 <= max_d && !placed; d0 += kBatch) {
                const uint32_t cnt = static_cast<uint32_t>(std::min<uint64_t>(kBatch, max_d - d0 + 1u));
                while (dtab.size() < d0 + cnt) dtab.push_back(disp_factor(seed_try, dtab.size()));
                uint32_t cand = 0;  // trials in this block whose first slot is free
                for (uint32_t j = 0; j < cnt; ++j) {
                    const uint32_t p = fast_mod_u32(
                        static_cast<uint32_t>(mix64_body(z0 + dtab[d0 + j])), n_keys);
                    pos0[j] = p;
                    cand |= static_cast<uint32_t>(taken[p] == 0) << j;
                }
                while (cand != 0) {
                    const uint32_t j = static_cast<uint32_t>(std::countr_zero(cand));
                    cand &= cand - 1u;
                    const uint64_t d_factor = dtab[d0 + j];
                    // Branch-free full check: all slots free and pairwise distinct. The
                    // first slot was hashed and screened free by the batch filter above.
                    tp[0] = pos0[j];
                    uint32_t bad = 0;
                    for (uint32_t t = 1; t < kb; ++t) {
                        const uint32_t pos = fast_mod_u32(
                            static_cast<uint32_t>(mix64_body(zb[t] + d_factor)), n_keys);
                        tp[t] = pos;
                        bad |= static_cast<uint32_t>(taken[pos]);
                        for (uint32_t u = 0; u < t; ++u) bad |= static_cast<uint32_t>(tp[u] == pos);
                    }
                    if (bad == 0) {
                        for (uint32_t t = 0; t < kb; ++t) {
                            slot_owner[tp[t]] = bk[t];
                            taken[tp[t]] = 1;
                            idx[bk[t]] = tp[t];
                        }
                        dfac[bi] = d_factor;
                        placed = true;
                        break;
                    }
                }
            }
            if (!placed) {
                // Bucket overflow: spill its keys; runtime resolves via sidecar memcmp fallback.
                dfac[bi] = 0;
                for (uint32_t t = 0; t < kb; ++t) {
                    const uint32_t key_idx = bk[t];
                    const uint32_t pos = fast_mod_u32(static_cast<uint32_t>(mix64_body(z1[key_idx])), n_keys);
                    idx[key_idx] = pos;
                    spilled.push_back(key_idx);
                }
            }
        }

        // Sidecar invariant: slot_offsets[index_lookup(key)] == 0 for every key
        // whose body lives in the sidecar.
        //
        // A spilled bucket keeps displacement factor 0, so its keys probe the
        // very index index_lookup() reproduces at runtime — an index a placed
        // key may already own. MphfMap::find() treats an occupied slot whose
        // embedded key fails memcmp as a definitive miss and consults the
        // sidecar only from an empty slot, so such a spilled key would be
        // unreachable. Spill the slot's owner as well: finalize() writes no
        // slot for a sidecar body, so the slot stays 0 and both keys resolve
        // through the sidecar. Placement is injective (slot_owner rejects
        // taken positions), so clearing the owner frees the index for good.
        for (size_t si = 0; si < spilled.size(); ++si) {
            const uint32_t pos = idx[spilled[si]];
            const uint32_t owner = slot_owner[pos];
            if (owner == kNoKey) continue;  // free slot, or its owner already co-spilled
            slot_owner[pos] = kNoKey;
            spilled.push_back(owner);
        }

        if (spilled.empty()) {
            displacement_factors_out.assign(dfac.begin(), dfac.end());
            idx_for_key_out.assign(idx.begin(), idx.end());
            seed_out = seed_try;
            seed_factor_out = seed_factor;
            spilled_keys_out.clear();
            return true;
        }

        if (!best.set || spilled.size() < best.spilled_keys.size()) {
            best.set = true;
            best.seed_try = seed_try;
            best.seed_factor = seed_factor;
            best.displacement_factors.assign(dfac.begin(), dfac.end());
            best.idx_for_key.assign(idx.begin(), idx.end());
            best.spilled_keys.assign(spilled.begin(), spilled.end());
        }
    }

    if (best.set) {
        sys_println(
            "MphfBuilder: CHD exhausted retry budget, spilling keys into "
            "collision sidecar (best seed attempt)");
        displacement_factors_out = std::move(best.displacement_factors);
        idx_for_key_out = std::move(best.idx_for_key);
        seed_out = best.seed_try;
        seed_factor_out = best.seed_factor;
        spilled_keys_out = std::move(best.spilled_keys);
        return true;
    }

    sys_println("MphfBuilder: CHD solve failed within retry budget");
    return false;
}

struct KeySeq {
    uint64_t key;
    uint32_t seq;  // arrival index of the add() call
};

// Orders records by (key, arrival index): equal keys end up in arrival order.
inline bool key_seq_less(const KeySeq& x, const KeySeq& y) noexcept {
    return x.key != y.key ? x.key < y.key : x.seq < y.seq;
}

// One MSD scatter on the top 11 key bits (stable, so arrival order survives inside
// each bucket), then a small insertion sort per bucket; large buckets (skewed keys)
// fall back to std::sort. Result is identical to a stable sort by key.
void sort_by_key_stable(std::vector<KeySeq>& a) {
    constexpr unsigned kTopBits = 11;
    constexpr size_t kBuckets = size_t{1} << kTopBits;
    constexpr size_t kInsertionMax = 32;
    const size_t n = a.size();
    if (n < 256) {
        std::sort(a.begin(), a.end(), key_seq_less);
        return;
    }
    std::vector<size_t> start(kBuckets + 1, 0);
    for (const KeySeq& e : a) ++start[static_cast<size_t>(e.key >> (64 - kTopBits)) + 1];
    for (size_t b = 0; b < kBuckets; ++b) start[b + 1] += start[b];
    std::vector<size_t> cur(start.begin(), start.end() - 1);
    std::vector<KeySeq> out(n);
    for (const KeySeq& e : a) out[cur[static_cast<size_t>(e.key >> (64 - kTopBits))]++] = e;
    for (size_t b = 0; b < kBuckets; ++b) {
        const size_t lo = start[b];
        const size_t hi = start[b + 1];
        if (hi - lo < 2) continue;
        if (hi - lo <= kInsertionMax) {
            for (size_t k = lo + 1; k < hi; ++k) {
                const KeySeq v = out[k];
                size_t m = k;
                while (m > lo && key_seq_less(v, out[m - 1])) {
                    out[m] = out[m - 1];
                    --m;
                }
                out[m] = v;
            }
        } else {
            std::sort(out.begin() + static_cast<std::ptrdiff_t>(lo),
                      out.begin() + static_cast<std::ptrdiff_t>(hi), key_seq_less);
        }
    }
    a.swap(out);
}

}  // namespace

template <size_t KeySize>
void MphfBuilder<KeySize>::add(uint64_t key, ByteView body) {
    if (arena_.capacity() == 0) arena_.reserve(16u << 20);
    if (entries_.capacity() == 0) entries_.reserve(16384u);
    Range r{static_cast<uint32_t>(arena_.size()), static_cast<uint32_t>(body.size())};
    arena_.insert(arena_.end(), body.begin(), body.end());
    entries_.push_back(Entry{key, r});
}

template <size_t KeySize>
void MphfBuilder<KeySize>::add_ref(uint64_t key, ByteView head, ByteView tail) {
    if (entries_.capacity() == 0) entries_.reserve(16384u);
    if (ext_.capacity() == 0) ext_.reserve(16384u);
    ext_.push_back(ExtBody{head.data(), static_cast<uint32_t>(head.size()),
                           tail.data(), static_cast<uint32_t>(tail.size())});
    Range r{static_cast<uint32_t>(ext_.size() - 1u),
            static_cast<uint32_t>(head.size() + tail.size()), true};
    entries_.push_back(Entry{key, r});
}

template <size_t KeySize>
std::vector<uint8_t> MphfBuilder<KeySize>::finalize() && {
    // (a) Group the add() records by key. Collision pushes are reconstructed in
    //     the exact order add() would have produced them: the second call for a
    //     key moves the first body to the collision list (if non-empty) and then
    //     pushes its own; every later call pushes its own body. Ordering key is
    //     (arrival index of the pushing call, 0 for the moved first body, 1 otherwise).
    struct Event {
        uint64_t order;
        uint64_t key;
        Range r;
    };
    const size_t n_entries = entries_.size();
    std::vector<KeySeq> ks(n_entries);
    for (size_t i = 0; i < n_entries; ++i) ks[i] = KeySeq{entries_[i].key, static_cast<uint32_t>(i)};
    sort_by_key_stable(ks);

    std::vector<uint64_t> distinct_keys;
    std::vector<Range> main_body;  // per distinct key, in ascending key order; len 0 = no main slot
    std::vector<Event> add_events;
    distinct_keys.reserve(n_entries);
    main_body.reserve(n_entries);
    for (size_t g = 0; g < n_entries;) {
        size_t h = g + 1;
        while (h < n_entries && ks[h].key == ks[g].key) ++h;
        const uint64_t key = ks[g].key;
        const Range first = entries_[ks[g].seq].r;
        distinct_keys.push_back(key);
        if (h - g == 1) {
            main_body.push_back(first);
        } else {
            main_body.push_back(Range{});
            const uint64_t second_seq = ks[g + 1].seq;
            if (first.len != 0) {
                add_events.push_back(Event{second_seq << 1, key, first});
            }
            for (size_t j = g + 1; j < h; ++j) {
                add_events.push_back(Event{(static_cast<uint64_t>(ks[j].seq) << 1) | 1u, key,
                                           entries_[ks[j].seq].r});
            }
        }
        g = h;
    }
    std::sort(add_events.begin(), add_events.end(),
              [](const Event& x, const Event& y) { return x.order < y.order; });

    const uint32_t n_keys = static_cast<uint32_t>(distinct_keys.size());
    uint32_t n_buckets = 1;
    std::vector<uint64_t> dfacs;
    uint64_t seed = 0, seed_factor = 0;
    std::vector<uint32_t> idx_for_key;
    std::vector<uint32_t> spilled;
    if (!chd_solve(distinct_keys, n_buckets, dfacs, seed, seed_factor,
                   idx_for_key, spilled,
                   max_retries_override_, max_displacement_override_)) {
        return {};
    }

    // Collision bodies: add()-time pushes first, then CHD-spilled distinct keys
    // in spill order. Their data-section order follows this sequence.
    std::vector<Event> coll = std::move(add_events);
    for (uint32_t i : spilled) {
        if (main_body[i].len != 0) {
            coll.push_back(Event{0, distinct_keys[i], main_body[i]});
            main_body[i] = Range{};
        }
    }

    auto entry_size = [](size_t body_len) noexcept -> uint32_t {
        return mphf_align8(static_cast<uint32_t>(8u + body_len));
    };

    uint32_t data_size = 8;  // reserved [0..8) so slot_offsets[idx]==0 means sidecar
    for (uint32_t i = 0; i < n_keys; ++i) {
        if (main_body[i].len != 0) data_size += entry_size(main_body[i].len);
    }
    for (const auto& ev : coll) {
        data_size += entry_size(ev.r.len);
    }

    const uint32_t n_collisions = static_cast<uint32_t>(coll.size());
    const uint32_t collisions_size = n_collisions * static_cast<uint32_t>(sizeof(MphfCollisionEntry));

    uint32_t off = mphf_align8(static_cast<uint32_t>(sizeof(MphfMapHeader)));
    const uint32_t displacement_offset = off;
    off += mphf_align8(n_buckets * static_cast<uint32_t>(sizeof(uint64_t)));
    const uint32_t slot_offsets_offset = off;
    off += mphf_align8(n_keys * static_cast<uint32_t>(sizeof(uint32_t)));
    const uint32_t collisions_offset = off;
    off += mphf_align8(collisions_size);
    const uint32_t data_offset = off;
    off += mphf_align8(data_size);
    const uint32_t total_size = off;

    // Layout pass: data offsets of every entry, in the order the data section is written.
    std::vector<uint32_t> main_off(n_keys, 0u);
    uint32_t data_cur = 8;
    for (uint32_t i = 0; i < n_keys; ++i) {
        if (main_body[i].len == 0) continue;  // sidecar-resolved; slot stays zero
        main_off[i] = data_cur;
        data_cur += entry_size(main_body[i].len);
    }
    std::vector<MphfCollisionEntry> collision_keys(n_collisions);
    for (uint32_t j = 0; j < n_collisions; ++j) {
        collision_keys[j] = MphfCollisionEntry{coll[j].key, data_cur};
        data_cur += entry_size(coll[j].r.len);
    }
    // stable_sort: same-key collisions keep insertion order so the data-section
    // offsets they were just assigned stay consistent with the sorted index.
    std::ranges::stable_sort(collision_keys, {}, &MphfCollisionEntry::key);

    // Emit the blob front to back: every byte is written once, nothing is zero-filled first.
    std::vector<uint8_t> blob;
    blob.reserve(total_size);
    const auto append = [&blob](const void* src, size_t n) {
        const auto* p = static_cast<const uint8_t*>(src);
        blob.insert(blob.end(), p, p + n);
    };
    const auto pad_to = [&blob](size_t target) {
        blob.insert(blob.end(), target - blob.size(), uint8_t{0});
    };
    const auto append_body = [&](const Range& r) {
        if (!r.ext) {
            append(arena_.data() + r.off, r.len);
        } else {
            const ExtBody& x = ext_[r.off];
            append(x.head, x.head_len);
            append(x.tail, x.tail_len);
        }
    };

    MphfMapHeader hdr{};
    hdr.magic               = magic_;
    hdr.version             = version_;
    hdr.n_keys              = n_keys;
    hdr.n_buckets           = n_buckets;
    hdr.seed                = seed;
    hdr.seed_factor         = seed_factor;
    hdr.collisions_offset   = collisions_offset;
    hdr.collisions_size     = collisions_size;
    hdr.displacement_offset = displacement_offset;
    hdr.slot_offsets_offset = slot_offsets_offset;
    hdr.data_offset         = data_offset;
    hdr.data_size           = data_size;
    append(&hdr, sizeof hdr);

    pad_to(displacement_offset);
    append(dfacs.data(), static_cast<size_t>(n_buckets) * sizeof(uint64_t));

    pad_to(slot_offsets_offset);
    {
        std::vector<uint32_t> slot_offsets(n_keys, 0u);
        for (uint32_t i = 0; i < n_keys; ++i) {
            if (main_body[i].len != 0) slot_offsets[idx_for_key[i]] = main_off[i];
        }
        append(slot_offsets.data(), static_cast<size_t>(n_keys) * sizeof(uint32_t));
    }

    pad_to(collisions_offset);
    if (n_collisions > 0) append(collision_keys.data(), collisions_size);

    pad_to(data_offset);
    {
        const uint64_t reserved = 0;  // [0..8) of the data region
        append(&reserved, 8);
    }
    for (uint32_t i = 0; i < n_keys; ++i) {
        const Range r = main_body[i];
        if (r.len == 0) continue;
        const uint64_t body_len = r.len;
        append(&body_len, 8);
        append_body(r);
        pad_to(blob.size() + (entry_size(r.len) - 8u - r.len));
    }
    for (uint32_t j = 0; j < n_collisions; ++j) {
        const Event& ev = coll[j];
        const uint64_t body_len = ev.r.len;
        append(&body_len, 8);
        append_body(ev.r);
        pad_to(blob.size() + (entry_size(ev.r.len) - 8u - ev.r.len));
    }
    pad_to(total_size);

    return blob;
}

template void MphfBuilder<20>::add(uint64_t, ByteView);
template void MphfBuilder<20>::add_ref(uint64_t, ByteView, ByteView);
template void MphfBuilder<32>::add_ref(uint64_t, ByteView, ByteView);
template void MphfBuilder<32>::add(uint64_t, ByteView);
template std::vector<uint8_t> MphfBuilder<20>::finalize() &&;
template std::vector<uint8_t> MphfBuilder<32>::finalize() &&;

}  // namespace zilkworm
