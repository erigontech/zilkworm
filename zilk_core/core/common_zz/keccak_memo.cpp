// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include "keccak_memo.hpp"

#include <array>
#include <bit>
#include <cstring>
#include <memory>
#include <vector>

#include <evmone_precompiles/keccak4.hpp>

namespace zilkworm {

namespace {

    static_assert(std::endian::native == std::endian::little);

    struct KeccakSlot {
        uint64_t size;  // 0 marks an empty slot
        uint8_t data[32];
        uint8_t hash[32];
    };
    static_assert(sizeof(KeccakSlot) == 72);
    static_assert(alignof(KeccakSlot) == 8);

#if defined(AIRBENDER)
    // 65536 slots (4.7 MB of .bss, which costs nothing there: the guest's RAM reads as zero and is not
    // cleared). A block hashes a few thousand distinct keys, and at 8192 slots the keys evicted and hashed
    // again cost about 70 keccak permutations per block, each ~4,200 cycles' worth of proving time. On the
    // 76-block corpus, 16384 slots save 31 of them and 65536 slots 54.
    inline constexpr size_t kKeccakMemoSlots{65536};
#else
    inline constexpr size_t kKeccakMemoSlots{8192};
#endif
    static_assert(std::has_single_bit(kKeccakMemoSlots));
    // Table index = top log2(slots) bits of the mixed key.
    inline constexpr unsigned kKeccakMemoShift{64 - std::countr_zero(kKeccakMemoSlots)};

#if defined(NO_THREAD_LOCAL) || defined(SP1) || defined(QEMU_DEBUG) || defined(AIRBENDER)
    // Single-threaded guest: thread_local would emit an emutls call per access.
    constinit std::array<KeccakSlot, kKeccakMemoSlots> keccak_memo_{};
#else
    thread_local constinit std::array<KeccakSlot, kKeccakMemoSlots> keccak_memo_{};
#endif

    // u64 load from 8-aligned p.
    inline uint64_t ld8_a8(const uint8_t* p) noexcept {
        uint64_t v;
        std::memcpy(&v, std::assume_aligned<8>(p), sizeof v);
        return v;
    }

    // u32 load from 4-aligned p.
    inline uint32_t ld4_a4(const uint8_t* p) noexcept {
        uint32_t v;
        std::memcpy(&v, std::assume_aligned<4>(p), sizeof v);
        return v;
    }

    // Keeps the hit path frameless; caller has already stored size + data words.
    [[gnu::noinline]] ethash::hash256 keccak_memo_fill(const uint8_t* data, size_t size,
                                                       KeccakSlot& slot) noexcept {
        const ethash::hash256 out{ethash::keccak256(data, size)};
        std::memcpy(slot.hash, out.bytes, 32);
        return out;
    }

}  // namespace

#if defined(ZISK)
[[gnu::always_inline]]
#endif
ethash::hash256 keccak256_memo(const uint8_t* data, size_t size) noexcept {
    uint64_t w0, w1, w2, w3;
    const auto pa{reinterpret_cast<uintptr_t>(data)};
    if (size == 32) [[likely]] {
        if ((pa % 8) == 0) [[likely]] {
            w0 = ld8_a8(data);
            w1 = ld8_a8(data + 8);
            w2 = ld8_a8(data + 16);
            w3 = ld8_a8(data + 24);
        } else {
            alignas(8) uint8_t buf[32];
            std::memcpy(buf, data, 32);
            w0 = ld8_a8(buf);
            w1 = ld8_a8(buf + 8);
            w2 = ld8_a8(buf + 16);
            w3 = ld8_a8(buf + 24);
        }
    } else if (size == 20) [[likely]] {
        if ((pa & 7) == 0) [[likely]] {
            w0 = ld8_a8(data);
            w1 = ld8_a8(data + 8);
            w2 = ld4_a4(data + 16);
        } else {
            alignas(8) uint8_t buf[24];
            std::memcpy(buf, data, 20);
            w0 = ld8_a8(buf);
            w1 = ld8_a8(buf + 8);
            w2 = ld4_a4(buf + 16);
        }
        w3 = 0;
    } else {
        alignas(8) uint8_t buf[32]{};
        std::memcpy(buf, data, size);
        w0 = ld8_a8(buf);
        w1 = ld8_a8(buf + 8);
        w2 = ld8_a8(buf + 16);
        w3 = ld8_a8(buf + 24);
    }
    const uint64_t mix{(w0 ^ w1 ^ w2 ^ w3) * 0x9E3779B97F4A7C15};
    KeccakSlot& slot{keccak_memo_[mix >> kKeccakMemoShift]};
    const uint8_t* d{slot.data};
    // Early-exit compare: SP1 costs executed instructions.
    if (slot.size == size && ld8_a8(d) == w0 && ld8_a8(d + 8) == w1 && ld8_a8(d + 16) == w2 &&
        ld8_a8(d + 24) == w3) [[likely]] {
        ethash::hash256 out;
        std::memcpy(out.bytes, slot.hash, 32);
        return out;
    }
    slot.size = size;
    std::memcpy(slot.data, &w0, 8);
    std::memcpy(slot.data + 8, &w1, 8);
    std::memcpy(slot.data + 16, &w2, 8);
    std::memcpy(slot.data + 24, &w3, 8);
    return keccak_memo_fill(data, size, slot);
}

#ifdef HOST_EXEC
void keccak256_memo_batch(
    const uint8_t* const* data, const size_t* size, ethash::hash256* out, size_t n) noexcept {
    // The keys as four words each, once: the memo probe compares them and a
    // miss stores them. The word extraction matches keccak256_memo exactly.
    struct Key {
        uint64_t w0, w1, w2, w3;
    };
    thread_local std::vector<Key> keys{};
    thread_local std::vector<uint32_t> misses{};
    if (keys.size() < n) keys.resize(n);
    if (keys.capacity() < n || misses.capacity() < n) {
        const size_t want{n < 64 ? 64 : n};
        keys.reserve(want);
        misses.reserve(want);
    }

    for (size_t i = 0; i < n; ++i) {
        const uint8_t* d{data[i]};
        const size_t sz{size[i]};
        uint64_t w0, w1, w2, w3;
        const auto pa{reinterpret_cast<uintptr_t>(d)};
        if (sz == 32) [[likely]] {
            if ((pa % 8) == 0) [[likely]] {
                w0 = ld8_a8(d);
                w1 = ld8_a8(d + 8);
                w2 = ld8_a8(d + 16);
                w3 = ld8_a8(d + 24);
            } else {
                alignas(8) uint8_t buf[32];
                std::memcpy(buf, d, 32);
                w0 = ld8_a8(buf);
                w1 = ld8_a8(buf + 8);
                w2 = ld8_a8(buf + 16);
                w3 = ld8_a8(buf + 24);
            }
        } else if (sz == 20) [[likely]] {
            if ((pa & 7) == 0) [[likely]] {
                w0 = ld8_a8(d);
                w1 = ld8_a8(d + 8);
                w2 = ld4_a4(d + 16);
            } else {
                alignas(8) uint8_t buf[24];
                std::memcpy(buf, d, 20);
                w0 = ld8_a8(buf);
                w1 = ld8_a8(buf + 8);
                w2 = ld4_a4(buf + 16);
            }
            w3 = 0;
        } else {
            alignas(8) uint8_t buf[32]{};
            std::memcpy(buf, d, sz);
            w0 = ld8_a8(buf);
            w1 = ld8_a8(buf + 8);
            w2 = ld8_a8(buf + 16);
            w3 = ld8_a8(buf + 24);
        }
        keys[i] = {w0, w1, w2, w3};
        const uint64_t mix{(w0 ^ w1 ^ w2 ^ w3) * 0x9E3779B97F4A7C15};
        KeccakSlot& slot{keccak_memo_[mix >> kKeccakMemoShift]};
        const uint8_t* s{slot.data};
        if (slot.size == sz && ld8_a8(s) == w0 && ld8_a8(s + 8) == w1 && ld8_a8(s + 16) == w2 &&
            ld8_a8(s + 24) == w3) [[likely]] {
            std::memcpy(out[i].bytes, slot.hash, 32);
        } else {
            misses.push_back(static_cast<uint32_t>(i));
        }
    }

    // Misses: 4-way batches of equal size (the callers hash same-size runs --
    // addresses, then slots), scalar hashes for what does not fill a batch.
    const uint8_t* bp[4];
    size_t bs[4];
    ethash::hash256 bh[4];
    size_t i = 0;
    while (i < misses.size()) {
        const size_t sz{size[misses[i]]};
        size_t j = i;
        while (j < misses.size() && j - i < 4 && size[misses[j]] == sz) ++j;
        if (j - i == 4) {
            for (unsigned l = 0; l < 4; ++l) {
                bp[l] = data[misses[i + l]];
                bs[l] = sz;
            }
            ethash::keccak256_x4(bp, bs, bh);
            for (unsigned l = 0; l < 4; ++l) out[misses[i + l]] = bh[l];
        } else {
            for (size_t k = i; k < j; ++k)
                out[misses[k]] = ethash::keccak256(data[misses[k]], sz);
        }
        // Fill the memo slots after hashing, in the slot each probe used.
        for (size_t k = i; k < j; ++k) {
            const uint32_t m{misses[k]};
            const Key& kw{keys[m]};
            const uint64_t mix{(kw.w0 ^ kw.w1 ^ kw.w2 ^ kw.w3) * 0x9E3779B97F4A7C15};
            KeccakSlot& slot{keccak_memo_[mix >> kKeccakMemoShift]};
            slot.size = size[m];
            std::memcpy(slot.data, &kw, sizeof(Key));
            std::memcpy(slot.hash, out[m].bytes, 32);
        }
        i = j;
    }
    misses.clear();
}
#endif  // HOST_EXEC

}  // namespace zilkworm
