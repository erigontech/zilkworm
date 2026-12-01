// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>

#include <evmone_precompiles/keccak.hpp>
#include <zilk_core/core/common_zz/mphf_map.hpp>

// Keccak states of a trie branch's leading 136-byte blocks, resumed when it is rehashed after an update.
// Invariant: tag_orig[i] != null => pool[i] holds the state after 136 * tag_sb[i] bytes of the hash-verified node at tag_orig[i].
// Never stale: a tag names a node by its bytes' address, and those bytes never change while the pool or table lives.
namespace zilkworm::kprefix {

inline constexpr size_t kRows = 128;
static_assert((kRows & (kRows - 1)) == 0, "rows are picked by masking a grid depth");
inline constexpr size_t kNodeSize = 3 + 16 * 33 + 1;  // A full branch with an empty value.
inline constexpr size_t kBlock = 136;
inline constexpr unsigned kNoSlot = 16;  // For first_blocks(): no snapshot wanted.
/// SnapRequest::row of a node-store walk: the state goes to DirectState's table, in the row of the node's address.
inline constexpr size_t kAddrRow = ~size_t{0};
/// DirectState's table: 4096 rows of 256 bytes. A block's walks verify a few thousand full branches, and the folds
/// of check_root come after all of them; a much smaller table would lose most states before they are used.
inline constexpr unsigned kAddrBits = 12;
inline constexpr size_t kAddrRows = size_t{1} << kAddrBits;

/// A row of DirectState's table, laid out as one of the pool.
struct alignas(256) StateRow {
    uint64_t lanes[32];
};
static_assert(sizeof(StateRow) == 256);

/// The table row of the node at `node`: a multiplicative hash of its address (bodies are 8-aligned).
[[gnu::always_inline]] inline size_t addr_row(const uint8_t* node) noexcept {
    return (static_cast<uint32_t>(reinterpret_cast<uintptr_t>(node) >> 3) * 0x9E3779B1u) >> (32 - kAddrBits);
}

/// A saved state a fold resumes from: the first `blocks` blocks (0: none) of a node, in `state`.
struct Resume {
    uint64_t* state;
    unsigned blocks;
};

// The same condition as rlp_sw.hpp's static_buffer: one pool per thread on the host, a plain
// global on the guests.
#if defined(__cpp_threadsafe_static_init) && !defined(NO_THREAD_LOCAL) && !defined(SP1) && !defined(QEMU_DEBUG) && !defined(AIRBENDER)
#define ZILK_KPREFIX_TLS thread_local
#else
#define ZILK_KPREFIX_TLS
#endif

// 32 lanes a row: the delegation reads and writes 31 and wants the state 256-byte aligned.
alignas(256) inline ZILK_KPREFIX_TLS uint64_t pool[kRows][32];
inline ZILK_KPREFIX_TLS const uint8_t* tag_orig[kRows];
inline ZILK_KPREFIX_TLS uint8_t tag_sb[kRows];
#undef ZILK_KPREFIX_TLS

// Unrolled: as a loop it becomes a memset call, and the guest's memset is the BigInt delegation.
inline void clear_tags() noexcept {
#pragma GCC unroll 128
    for (size_t i = 0; i < kRows; ++i) tag_orig[i] = nullptr;
}

/// What a lookup asks for when it verifies a full branch: the lowest slot of it the caller will change
/// (kNoSlot if none), and the pool row for the state saved before that slot's blocks.
struct SnapRequest {
    unsigned slot;
    size_t row;
};

/// The whole blocks before slot `j` of a full branch: its hash bytes start at 4 + 33 j. A slot
/// that straddles a block boundary (8 and 12) counts as the block it starts in. kNoSlot gives 0.
[[gnu::always_inline]] inline unsigned first_blocks(unsigned j) noexcept {
    static constexpr uint8_t kTable[17] = {0, 0, 0, 0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 0};
    return kTable[j];
}

/// The whole blocks of the branch node at `node` (`size` bytes, at least kBlock) before the first byte an update of
/// slot `j` can rewrite (0 for kNoSlot): for a full branch the slot's hash, first_blocks(); for any other branch the
/// slot's item, at the offset the items before it take (a hash reference 33 bytes, an empty slot 1, an embedded node
/// its own length), as encode_branch() rewrites a slot of a copy of the node. At most size / kBlock.
/// The node is not verified when this runs. That is harmless: the count only picks how many of the node's leading
/// blocks the state saved while hashing it covers, the state is that of those bytes whatever they hold, and a fold
/// resumes from it only when its own test, on the verified node, allows that many blocks.
inline unsigned blocks_before_slot(const uint8_t* node, size_t size, unsigned j) noexcept {
    if (size == kNodeSize) return first_blocks(j);
    if (j >= 16) return 0;
    const uint8_t b0 = node[0];
    if (b0 != 0xf8 && b0 != 0xf9) return 0;  // a list of 136 to 65535 bytes has one or two length bytes
    size_t off = b0 == 0xf8 ? 2 : 3;
    for (unsigned i = 0; i < j && off < size; ++i) {
        const unsigned c = node[off];
        off += c == 0xa0u ? 33u : (c >= 0xc0u && c <= 0xf7u) ? 1u + (c - 0xc0u) : 1u;
    }
    return static_cast<unsigned>((off < size ? off : size) / kBlock);
}

/// The slots of a full branch whose hash bytes begin inside the first `blocks` blocks (136 bytes each): slot i
/// has its bytes from 4 + 33 i, so the slots before the first with 4 + 33 i >= 136 * blocks, a slot that
/// straddles the boundary (8 for 2 blocks, 12 for 3) included. A state saved for `blocks` blocks is good for a
/// node as long as none of them changed.
inline constexpr uint16_t kHeadSlots[4] = {0, 0x000f, 0x01ff, 0x1fff};
static_assert([] {
    for (unsigned blocks = 1; blocks <= 3; ++blocks) {
        unsigned first = 0;
        while (4 + 33 * first < kBlock * blocks) ++first;
        if (kHeadSlots[blocks] != (1u << first) - 1) return false;
    }
    return true;
}());

/// Whether the keccak of the `size` bytes at `node` (8-byte aligned, at least 136 * `blocks` of them) is
/// `want`, saving the state after its first `blocks` blocks in `state`, and the tag `tag` and `sb` of that
/// row, when it is. Out of line: its tag stores would otherwise add to the registers unfold_slot() keeps
/// live around the lookup.
[[gnu::noinline]] inline bool verify_and_snap(const uint8_t* node, size_t size, uint64_t* state, const uint8_t*& tag,
                                              uint8_t& sb, unsigned blocks, const uint8_t* want) noexcept {
    // The row is about to be overwritten, whatever the compare says: a node that fails it must not
    // leave the tag of the node before it over its bytes' state.
    tag = nullptr;
    const auto h = ethash_keccak256_snap(node, size, blocks, state);
    if (!bytes_equal<32>(h.bytes, want)) [[unlikely]] return false;
    tag = node;
    sb = static_cast<uint8_t>(blocks);
    return true;
}

/// verify_and_snap() of the full branch at `node` into row `row` of the pool.
inline bool verify_and_snap(const uint8_t* node, size_t row, unsigned blocks, const uint8_t* want) noexcept {
    return verify_and_snap(node, kNodeSize, pool[row], tag_orig[row], tag_sb[row], blocks, want);
}

}  // namespace zilkworm::kprefix
