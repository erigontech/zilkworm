// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <array>
#include <bit>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>
#include <evmone_precompiles/keccak.hpp>
#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
// Backend forward-decls + the ActiveState alias only: GridMPT's node-store calls here are on a
// dependent const StateT*, so no complete state type is needed; grid_mpt.cpp, where the members
// are monomorphised, includes the concrete backend headers.
#include <zilk_core/core/state_zz/active_state.hpp>
#include <zilk_core/print.hpp>

#include "mpt.hpp"
#include "rlp_sw.hpp"

namespace zilkworm {

#if (defined(AIRBENDER) && defined(__riscv) && __riscv_xlen == 32) || defined(EVMONE_RV32_DISPATCH_TEST)
// Copies 32 bytes from src (any alignment: witness bytes) to the word-aligned dst. Kept out of line
// like memcpy: inlined into unfold_slot it makes GCC move the lookup state onto s0-s6, costing seven
// callee-saved saves and restores per call. Source words are read aligned-down (no misaligned access),
// so the first word holds src[0] and the last one src[31]; like the guest memcpy it never touches a
// word that holds none of the 32 bytes. The phase branch is needed: nx << 32 is undefined.
// EVMONE_RV32_DISPATCH_TEST builds it on the host for testing (little-endian, like the guest).
[[gnu::noinline]] inline void copy32_to_aligned(unsigned char* dst, const uint8_t* src) noexcept {
    typedef uint32_t __attribute__((may_alias)) w32;
    w32* const dw = reinterpret_cast<w32*>(dst);
    const auto a = reinterpret_cast<uintptr_t>(src);
    const w32* const sw = reinterpret_cast<const w32*>(a & ~uintptr_t{3});
    if ((a & 3) == 0) {
#pragma GCC unroll 8
        for (int k = 0; k < 8; ++k) dw[k] = sw[k];
        return;
    }
    const unsigned sh = static_cast<unsigned>(a & 3) * 8;
    uint32_t prev = sw[0];
#pragma GCC unroll 8
    for (int k = 0; k < 8; ++k) {
        const uint32_t nx = sw[k + 1];
        dw[k] = (prev >> sh) | (nx << (32 - sh));
        prev = nx;
    }
}
#endif

// rlp helpers live in silkworm::rlp; alias for local readability.
namespace rlp = ::silkworm::rlp;

[[gnu::always_inline]] inline rlp::Header fast_decode_header(ByteView& from) noexcept {
    if (from.size() < 8) [[unlikely]] {
        return {false, from.size()};
    }
#if (defined(AIRBENDER) && defined(__riscv) && __riscv_xlen == 32) || defined(EVMONE_RV32_DISPATCH_TEST)
    // Only bytes 0..3 are read below. Strict alignment turns the 8-byte memcpy into byte copies through the
    // stack; one word load does for a word-aligned payload, and a misaligned one copies just the four bytes.
    typedef uint32_t __attribute__((may_alias)) w32;
    uint32_t word;
    if ((reinterpret_cast<uintptr_t>(from.data()) & 3) == 0) [[likely]] {
        word = *reinterpret_cast<const w32*>(from.data());
    } else {
        std::memcpy(&word, from.data(), 4);
    }
#else
    uint64_t word;
    std::memcpy(&word, from.data(), 8);
#endif
    uint8_t first = word & 0xFF;

    if (first < 0x80) return {false, 1};

    bool is_list = first >= 0xC0;
    uint8_t offset = first & 0x3Fu;
    // 4..8 length bytes (first byte 0xBB..0xBF or 0xFB..0xFF): a payload of 16 MiB or more. No trie
    // node is that large (a full branch is 532 bytes, two length bytes), and the shift below would
    // be by a negative amount. Not a list, so the caller rejects the node.
    if (offset > 58) [[unlikely]] return {false, 0};

    from.remove_prefix(1);
    if (offset <= 55) return {is_list, offset};

    size_t len_bytes = offset - 55;
    size_t length = ((word >> 8) & 0xFF) << 16 | ((word >> 16) & 0xFF) << 8 | ((word >> 24) & 0xFF);
    length >>= (8 * (3 - len_bytes));
    from.remove_prefix(len_bytes);
    return {is_list, length};
}

// Here lies an optimized code for stateless Merkle Patricia Trie
// The core idea is processing nodes in a stack/grid where
// a node is inserted, processed and moved on to the next slot/node
// The core idea is based on the fact that if updates are sorted
// by keys, you never have to visit the left sub-tree at any height
// of any branch once you are done processing that.

// Decode an MPT node from its into a GridLine and push onto grid
// Returns false on failure and true on success
template <bool DeletionEnabled, class StateT>
bool GridMPT<DeletionEnabled, StateT>::unfold_node_from_rlp(ByteView payload, unsigned parent_slot_index, unsigned parent_depth) {
    // Use the inline fast_decode_header — every ext-child unfold and every
    // direct unfold call lands here, so an out-of-line .cpp call would charge
    // ~256 (3T+C) of jal/jalr per node read.
    const uint8_t* const node_begin = payload.data();
    auto hh{fast_decode_header(payload)};
    if (!hh.list) [[unlikely]] {
        failed_ = true;
        sys_println(("ERROR: unfold_node_from_rlp Invalid Payload Header, parent_slot_index: "
            + std::to_string(parent_slot_index) 
            + " parent_depth: " + std::to_string(parent_depth)).c_str());
        return false;
    }
    auto list{payload.substr(0, hh.payload_length)};

    bool is_leaf = false;
    uint8_t plen = 0;
    ByteView second{};

    GridLine* line_ptr = emplace_line(kBranch, parent_slot_index, parent_depth, 1u);
    if (!line_ptr) [[unlikely]] return false;
    GridLine& line = *line_ptr;

    // A leaf or extension path is decoded straight into the line (both nodes start with their nibbles64
    // path); decode_node writes no branch field for those.
    Kind kind = decode_node(list, line.branch, is_leaf, line.leaf.path.nib, plen, second);
    if (kind == kBranch) {
        // emplace_line initializes no union member and decode_node writes only the pre-existing BranchNode fields:
        // reset the origin fields explicitly.
        line.branch.orig = nullptr;
        line.branch.dirty = 0;
        const auto node_size = static_cast<size_t>(list.data() + list.size() - node_begin);
        if (node_size >= 32 && node_size <= UINT16_MAX) {
            line.branch.orig = node_begin;
            line.branch.orig_size = static_cast<uint16_t>(node_size);
            line.branch.orig_child_len = line.branch.child_len;
        }
        return true;
    }
    if (kind == kInvalid) [[unlikely]] {
        failed_ = true;
        pop_back();
        return false;
    }
    // transform_line of the branch line emplace_line made, in place: its consumed is the parent's plus 1.
    const unsigned parent_consumed = line.consumed - 1u;
    // Keys are 64 nibbles: a leaf's path ends its key, and an extension's leaves at least one nibble for
    // the branch below it. A witness node is bound only to the hash that referenced it (a storage trie is
    // walked before the account trie checks its root), and the leaf split in calc_root_from_updates relies
    // on this: a shorter leaf path wraps old_leaf.path.len there.
    if (is_leaf ? parent_consumed + plen != 64 : (plen == 0 || parent_consumed + plen > 63)) [[unlikely]] {
        failed_ = true;
        pop_back();
        return false;
    }
    line.leaf.path.len = plen;
    if (is_leaf) {
        line.leaf.parent_slot = static_cast<uint8_t>(parent_slot_index);
        line.leaf.value = second;
        line.consumed = static_cast<uint8_t>(parent_consumed);
        line.kind = kLeaf;
    } else {
        // Reject an oversized child that would overflow child (a 32-byte bytes32).
        if (second.size() > sizeof(line.ext.child.bytes)) {
            failed_ = true;
            pop_back();
            return false;
        }
        std::copy(second.cbegin(), second.cend(), line.ext.child.bytes);
        line.ext.child_len = static_cast<uint8_t>(second.size());
        line.consumed = static_cast<uint8_t>(plen + parent_consumed);
        line.kind = kExt;
    }
    return true;
}

// Deletes leaf towards the end of the stack at the given depth
// Swaps the last child with this position, if of the same parent
// Use it only if grid_.back() has the current parent
template <bool DeletionEnabled, class StateT>
void GridMPT<DeletionEnabled, StateT>::delete_leaf(unsigned depth) {
    if (depth > 0) {
        GridLine& grid_line = grid_[depth];
        GridLine& parent = grid_[grid_line.parent_depth];
        unsigned parent_slot = grid_line.parent_slot;
        parent.branch.delete_child(parent_slot);
        parent.child_depth[parent_slot] = 0;  // clear

        // Compact easily if it's in the middle and shares parent with the last one
        if (depth != grid_.size() - 1 && grid_.back().parent_depth == grid_line.parent_depth) {
            grid_line = grid_.back();
            parent.child_depth[grid_line.parent_slot] = depth;
            depth = grid_.size() - 1;
        }
    }
    delete_line(depth);
}

template <bool DeletionEnabled, class StateT>
void GridMPT<DeletionEnabled, StateT>::pop_back() {
    grid_.pop_back();
    depth_ = grid_.size() - 1;
}

// Soft delete a line in the middle, hard-delete from the end
template <bool DeletionEnabled, class StateT>
inline void GridMPT<DeletionEnabled, StateT>::delete_line(unsigned depth) {
    if (depth == grid_.size() - 1) {
        grid_.pop_back();
    } else {
        grid_[depth].parent_depth = 0xff;
    }
}
template <bool DeletionEnabled, class StateT>
inline unsigned GridMPT<DeletionEnabled, StateT>::cascade_delete(unsigned depth) {
    while (is_empty(grid_[depth])) {
        auto& grid_line = grid_[depth];
        if (grid_.size() > 1 && depth > 0) {
            auto parent_depth = grid_line.parent_depth;
            auto& parent = grid_[parent_depth];
            switch (parent.kind) {
                case kBranch:
                    parent.branch.delete_child(grid_line.parent_slot);
                    parent.child_depth[grid_line.parent_slot] = 0;  // clear
                    parent.modified = true;
                    break;
                case kExt:
                    parent.ext.delete_child();
                    parent.child_depth[grid_line.parent_slot] = 0;  // clear
                    parent.modified = true;
                    break;
                default:
                    std::unreachable();
            }
            delete_line(depth);
            depth = parent_depth;
        } else {
            // An empty root has no line left below it: drop the deleted ones above it too, or the walk would go
            // on from a root marked deleted.
            grid_.clear();
            return 0;
        }
    }
    return depth;
}

// Fold line at a given depth and make it phantom or deleted
template <bool DeletionEnabled, class StateT>
inline void GridMPT<DeletionEnabled, StateT>::fold_line(unsigned depth) {
    auto& grid_line = grid_[depth];
#ifdef HOST_EXEC
    // The load-bearing case for unit 17: a line being folded has diverged from
    // the current search key, so its path is exactly what search_nibbles_ can
    // no longer tell us. Checked before the fold mutates the grid.
    if (grid_line.parent_depth != 0xFF) check_path_(depth);
#endif
    if (grid_line.parent_depth == 0xFF) {  // Phantom line
        // Popped once it is the last line (see delete_line); one in the middle stays until then, as popping
        // here would take a live line from the end.
        if (depth == grid_.size() - 1) {
            grid_.pop_back();
        }
        return;
    }
    if constexpr (DeletionEnabled) {
        if (is_empty(grid_line)) {
            cascade_delete(depth);
            return;
        }
        if (grid_line.kind == kBranch && grid_line.branch.has_single_child()) {  // Should get absorbed into an extension
            unsigned non_empty_nib = grid_line.branch.first_set_bit();
            depth_ = depth;
            ExtensionNode ext{nibbles64{1, {static_cast<uint8_t>(non_empty_nib)}}};
            if (unfold_slot(non_empty_nib) != UnfoldResult::kSuccess) {  // Needed because if it's a leaf this will get extended.
                failed_ = true;
                sys_println("Error: fold_line unexpected error unfolding non_emtpy_nib");
                // No child to absorb: the line folds as the branch it is.
            } else if (grid_.back().kind == kBranch) {
                if (grid_.back().branch.child_count() < 2) [[unlikely]] {  // no read walked this sibling
                    failed_ = true;
                    sys_println("Error: fold_line collapse onto a branch with fewer than two children");
                }
                auto clen = grid_line.branch.child_len[non_empty_nib];
                const uint8_t* src = (clen == 32 && grid_line.branch.child_ptr[non_empty_nib])
                                         ? grid_line.branch.child_ptr[non_empty_nib]
                                         : grid_line.branch.child[non_empty_nib].bytes;
                ext.child_len = clen;
                ext.set_child(ByteView{src, clen});
                transform_line(grid_line, std::move(ext));
                grid_line.modified = true;
                grid_line.child_depth[non_empty_nib] = 0;
                grid_.pop_back();
                // The extension folds into the parent below, in this call. A seek pass folds the parent right after
                // this line, and an extension left behind merged into it only once the parent had gone with the
                // reference it held before (a delete in this branch, then an insert splitting the extension above).
            } else {
                transform_line(grid_line, std::move(ext));

                fold_line(grid_line.child_depth[non_empty_nib]);  // The extension would get absorbed, if needed, in the next recursion
                // An empty child (a witness leaf without a value) goes with every line it leaves empty, this
                // extension included, as it has no child reference of its own yet.
                if (depth >= grid_.size() || grid_line.parent_depth == 0xFF) {
                    return;
                }
            }
        }

        if (grid_.size() > 1) {
            GridLine& parent = grid_[grid_line.parent_depth];

            // Note: the following isn't code duplication
            // We are applying parent br transformation here to avoid having to store hashed entry to be unfolded again
            // single-child br -> ext
            if (parent.kind == kBranch && parent.branch.has_single_child()) {
                unsigned kept_nib = parent.branch.first_set_bit();
                ExtensionNode ext{nibbles64{1, {static_cast<uint8_t>(kept_nib)}}};
                auto clen = parent.branch.child_len[kept_nib];
                const uint8_t* src = (clen == 32 && parent.branch.child_ptr[kept_nib])
                                         ? parent.branch.child_ptr[kept_nib]
                                         : parent.branch.child[kept_nib].bytes;
                ext.set_child(ByteView{src, clen});
                transform_line(parent, std::move(ext));
                parent.modified = true;
            }

            // ext -> ext = ext
            if (grid_line.kind == kExt && parent.kind == kExt) {
                // nibbles64::append carries [[assume(len + other.len <= 64)]], so
                // overflowing it is UB rather than a truncation. A trie key is 64
                // nibbles, so this cannot exceed it -- check anyway, because the
                // assume makes the failure mode unbounded.
                if (parent.ext.path.len + grid_line.ext.path.len > 64) [[unlikely]] {
                    failed_ = true;
                    sys_println("{\"err\":\"ext_merge_overflow\"}");
                    // The line goes, as the merge below would take it: left on the grid, the closing loop of
                    // calc_root_impl() would fold it again and again (its exit on failed() is the host's alone).
                    parent.child_depth[grid_line.parent_slot] = 0;
                    delete_line(depth);
                    return;
                }
                // An extension's own contribution to `consumed` is its path length, so growing the path must advance consumed by the same amount
                // (consumed(d) == consumed(parent) + own(d)). A stale value never corrupted a root (the line was folded straight after) but could
                // mis-position a seek: seek_with_last_insert derives search_nib_cursor_ from consumed. The leaf->ext merge below routes through
                // transform_line, which recomputes it.
                parent.consumed =
                    static_cast<uint8_t>(parent.consumed + grid_line.ext.path.len);
                parent.ext.path.append(grid_line.ext.path);
                parent.ext.child = grid_line.ext.child;  // Todo only copy up to child_len
                parent.ext.child_len = grid_line.ext.child_len;
                parent.child_depth[grid_line.parent_slot] = 0;
                parent.modified = true;
                delete_line(depth);
                return;
            }

            // ext -> leaf = leaf
            if (grid_line.kind == kLeaf && parent.kind == kExt) {
                nibbles64 new_path{parent.ext.path};
                new_path.append(grid_line.leaf.path);
                grid_line.leaf.path = new_path;
                grid_line.leaf.parent_slot = parent.parent_slot;
                transform_line(parent, std::move(grid_line.leaf));
                parent.modified = true;
                delete_line(depth);
                return;
            }
        }
    }

    if (!grid_line.modified) {
        if (grid_.size() > 1) {
            // Clear parent's pointer; otherwise restructures follow a dangling depth.
            grid_[grid_line.parent_depth].child_depth[grid_line.parent_slot] = 0;
            delete_line(depth);
        }
        return;
    }
    // The root has no parent to take its reference: calc_root_from_updates() encodes and hashes it.
    if (grid_.size() <= 1) {
        return;
    }

    const unsigned slot = grid_line.parent_slot;
    auto& parent = grid_[grid_line.parent_depth];
#ifdef HOST_EXEC
    // Collecting the node write set: each new node of 32 bytes or more goes to the sink with its encoding,
    // and the reference it replaces is unlinked, so the fold takes the plain path -- encode, hash, write the
    // reference -- rather than the hash-only ones below; the hash is the same keccak of the same encoding.
    if (node_sink_ != nullptr) {
        AcctMeter::Hash hash_meter;  // the node's encoding and its keccak
        StorMeter::Hash stor_hash_meter;
        const ByteView encoded = encode_line(grid_line);
        bytes32 hash;
        ByteView node_ref;
        if (encoded.size() >= 32) {
            hash = keccak_bytes(encoded);
            // Only >= 32 bytes reaches the sink: shorter nodes are embedded in the
            // parent and have no row of their own (I-9). The sink copies -- encoded
            // aliases a static buffer the next fold overwrites.
            // Valid here: path_to walks parents, and this runs before any parent
            // slot is rewritten below.
            if (const auto pos = path_to(depth)) {
                node_sink_->put(owner_, std::span<const uint8_t>{pos->nib.data(), pos->len},
                                hash, encoded);
            } else {
                failed_ = true;
                sys_println("{\"err\":\"fold_path_unresolved\"}");
            }
            node_ref = ByteView{hash.bytes, 32};
        } else {
            node_ref = encoded;
        }
        hash_meter.stop();
        // The reference this write replaces. Emitted before the parent slot is
        // overwritten, or the old hash is already gone.
        if (const auto old_ref = child_hash_at(parent, slot)) {
            if (*old_ref != hash) node_sink_->unlink(*old_ref);
        }
        parent.modified = true;
        switch (parent.kind) {
            case kBranch:
                parent.branch.set_child(slot, node_ref);
                parent.child_depth[slot] = 0;  // clear
                break;
            case kExt:
                parent.ext.set_child(node_ref);
                parent.child_depth[slot] = 0;  // clear
                break;
            default:
                std::unreachable();
        }
        delete_line(depth);
        return;
    }
#endif
    parent.modified = true;
    parent.child_depth[slot] = 0;  // clear
    // A full branch that differs from its witness node only in hash references is hashed from that
    // node and its new hashes, with no encoding: before the line goes, as the hash reads it. If the
    // lookup saved the keccak state of the node's leading blocks and this update left them as they
    // were, the hash resumes from that state: saved by check_root's walk in the line's row of the pool,
    // or by an execution-time walk in DirectState's table (a node is verified once, so by one of them).
    if (grid_line.kind == kBranch && hashes_from_witness(grid_line.branch)) {
        const kprefix::Resume r = take_resume_full(grid_line.branch, depth & (kprefix::kRows - 1));
        switch (parent.kind) {
            case kBranch:
                parent.branch.set_child_hash_of(slot, grid_line.branch, r.state, r.blocks);
                break;
            case kExt:
                parent.ext.set_child_hash_of(grid_line.branch, r.state, r.blocks);
                break;
            default:
                std::unreachable();
        }
        delete_line(depth);
        return;
    }
    // Any other branch whose encoding is a copy of its witness node with the dirty slots patched resumes the
    // same way, from a state of the node's blocks before its first dirty slot (take_resume_encoded()).
    const kprefix::Resume r = grid_line.kind == kBranch ? take_resume_encoded(grid_line.branch, depth & (kprefix::kRows - 1))
                                                        : kprefix::Resume{nullptr, 0};
#ifdef HOST_EXEC
    AcctMeter::Hash encode_meter;  // the encoding only: set_child_hash() times its own keccak
    StorMeter::Hash stor_encode_meter;
#endif
    const ByteView encoded = encode_line(grid_line);
#ifdef HOST_EXEC
    encode_meter.stop();
    stor_encode_meter.stop();
#endif
    // The line goes before its reference is written into the parent (its encoding is in
    // static_buffer, and the parent does not move): the keccak of an encoding of 32 bytes or more,
    // which returns straight into the parent's slot, then ends fold_line() with nothing live across it.
    delete_line(depth);
    switch (parent.kind) {
        case kBranch:
            if (encoded.size() >= 32) {
                parent.branch.set_child_hash(slot, encoded, r);
            } else {
                parent.branch.set_child(slot, encoded);
            }
            break;
        case kExt:
            if (encoded.size() >= 32) {
                parent.ext.set_child_hash(encoded, r);
            } else {
                parent.ext.set_child(encoded);
            }
            break;
        default:
            std::unreachable();
    }
}

// The saved state the full branch b (hashes_from_witness()) of the line in pool row `row` resumes from, taken
// out of the pool or of DirectState's table; {.., 0} if neither holds one for b's node that covers only blocks
// with no dirty slot.
template <bool DeletionEnabled, class StateT>
[[gnu::always_inline]] inline kprefix::Resume GridMPT<DeletionEnabled, StateT>::take_resume_full(const BranchNode& b, size_t row) {
    if (const unsigned blocks = take_resumable_blocks(b, row); blocks != 0) return {kprefix::pool[row], blocks};
#if USE_HASH_KEY
    return state_->take_walk_state(b.orig, full_branch_clean_blocks(b));
#else
    return {nullptr, 0};
#endif
}

// The saved state a branch b that encode_branch() copies from its witness node and patches resumes from, taken
// out of the pool row `row` of its line or DirectState's table: one for b's node that covers no byte of a dirty
// slot (same_layout_clean_blocks()). The copy is at the node's phase modulo 32 (static_buffer), so it is 8-aligned
// as the resume wants when the node is, as every node a state is saved for is. {nullptr, 0} if there is none.
// Called only for a branch hashes_from_witness() does not take: fold_line() hashes those through
// take_resume_full(), from the node itself.
template <bool DeletionEnabled, class StateT>
inline kprefix::Resume GridMPT<DeletionEnabled, StateT>::take_resume_encoded(const BranchNode& b, size_t row) {
    if (b.mask == 0 || b.orig == nullptr || (reinterpret_cast<uintptr_t>(b.orig) & 7) != 0 ||
        b.orig_size < kprefix::kBlock || !b.same_layout_as_orig()) {
        return {nullptr, 0};
    }
    const unsigned allowed = same_layout_clean_blocks(b);
    if (allowed == 0) return {nullptr, 0};
    if (kprefix::tag_orig[row] == b.orig) {
        const unsigned blocks = kprefix::tag_sb[row];
        if (blocks == 0 || blocks > allowed) return {nullptr, 0};
        kprefix::tag_orig[row] = nullptr;
        return {kprefix::pool[row], blocks};
    }
#if USE_HASH_KEY
    return state_->take_walk_state(b.orig, allowed);
#else
    return {nullptr, 0};
#endif
}

// Make a leaf of path after cursor of current search key
template <bool DeletionEnabled, class StateT>
inline LeafNode GridMPT<DeletionEnabled, StateT>::make_cur_leaf(ByteView value_rlp) {
    LeafNode l{};
    l.parent_slot = search_nibbles_[search_nib_cursor_];
    l.path.len = 64 - (search_nib_cursor_ + 1);
    std::memcpy(l.path.nib.data(),
                search_nibbles_.nib.data() + search_nib_cursor_ + 1,
                l.path.len);
    l.value = value_rlp;
    return l;
}

// Displaces the subtree chain starting at from_depth by cascading swaps along
// first-child pointers. Frees the slot at from_depth (marked phantom) and
// returns the new depth where the original node ended up.
template <bool DeletionEnabled, class StateT>
unsigned GridMPT<DeletionEnabled, StateT>::move_line(unsigned from_depth) {
    GridLine cache{grid_[from_depth]};
    grid_[from_depth].parent_depth = 0xFF;  // Mark slot as phantom

    unsigned result_depth = 0;
    bool first = true;
    unsigned prev_depth = 0;
    unsigned prev_slot = 0;

    while (true) {
        unsigned next_depth = 0;
        unsigned child_slot = 0;
        if (cache.kind != kLeaf) {
            for (unsigned i = 0; i < 16; i++) {
                if (cache.child_depth[i] != 0) {
                    next_depth = cache.child_depth[i];
                    child_slot = i;
                    break;
                }
            }
        }

        if (next_depth != 0) {
            std::swap(grid_[next_depth], cache);

            if (first) {
                result_depth = next_depth;
                first = false;
            } else {
                grid_[prev_depth].child_depth[prev_slot] = next_depth;
            }

            // Update other children's parent_depth to the new position
            auto& placed = grid_[next_depth];
            for (unsigned i = 0; i < 16; i++) {
                if (placed.child_depth[i] != 0 && placed.child_depth[i] != next_depth) {
                    grid_[placed.child_depth[i]].parent_depth = next_depth;
                }
            }

            cache.parent_depth = next_depth;
            prev_depth = next_depth;
            prev_slot = child_slot;
        } else {
            grid_.push_back(cache);
            auto pushed = static_cast<unsigned>(grid_.size() - 1);

            if (first) {
                result_depth = pushed;
            } else {
                grid_[prev_depth].child_depth[prev_slot] = pushed;
            }
            break;
        }
    }
    return result_depth;
}

template <bool DeletionEnabled, class StateT>
template <typename NodeType>
inline bool GridMPT<DeletionEnabled, StateT>::insert_line(unsigned parent_slot, unsigned parent_depth, NodeType&& node) {
    Kind kind;
    unsigned consumed;
    if constexpr (std::is_same_v<std::decay_t<NodeType>, LeafNode>) {
        kind = kLeaf;
        consumed = 0u;
    } else if constexpr (std::is_same_v<std::decay_t<NodeType>, ExtensionNode>) {
        kind = kExt;
        consumed = node.path.len;  // read before the move below
    } else {  // BranchNode
        kind = kBranch;
        consumed = 1u;
    }
    GridLine* l = emplace_line(kind, parent_slot, parent_depth, consumed);
    if (!l) return false;  // parent_slot out of range
    if constexpr (std::is_same_v<std::decay_t<NodeType>, LeafNode>) {
        l->leaf = std::forward<NodeType>(node);
    } else if constexpr (std::is_same_v<std::decay_t<NodeType>, ExtensionNode>) {
        l->ext = std::forward<NodeType>(node);
    } else {  // BranchNode
        l->branch = std::forward<NodeType>(node);
    }
    return true;
}

template <bool DeletionEnabled, class StateT>
inline void GridMPT<DeletionEnabled, StateT>::link_to_parent(GridLine& line, unsigned depth, unsigned parent_slot, unsigned parent_depth) {
    if (depth > 0) {
        auto& parent = grid_[parent_depth];
        line.consumed += parent.consumed;
        parent.child_depth[parent_slot] = static_cast<uint8_t>(depth);
        if (parent.kind == kBranch && parent.branch.child_len[parent_slot] == 0) {
            parent.branch.mask |= 1 << parent_slot;
            parent.branch.child_len[parent_slot] = 1;  // Placeholder, update during fold_line
            parent.branch.dirty |= static_cast<uint16_t>(1u << parent_slot);
        }
        if (parent.kind == kExt && parent.ext.child_len == 0) {
            parent.ext.child_len = 1;  // Placeholder, update during fold_line
        }
    }
}

template <bool DeletionEnabled, class StateT>
inline GridLine* GridMPT<DeletionEnabled, StateT>::emplace_line(Kind kind, unsigned parent_slot, unsigned parent_depth, unsigned consumed_init) {
    if (parent_slot >= 16) {
        failed_ = true;
        return nullptr;
    }
    // The grid never outgrows its allocation, which is kMaxLines (see grid_).
    if (grid_.size() >= kMaxLines) [[unlikely]] {
        failed_ = true;
        sys_println("{\"err\":\"grid full\"}");
        return nullptr;
    }
    grid_.emplace_back(kind, parent_slot, parent_depth, consumed_init);
    depth_ = grid_.size() - 1;
    if (depth_ > 0) link_to_parent(grid_.back(), depth_, parent_slot, parent_depth);
    return &grid_.back();
}

template <bool DeletionEnabled, class StateT>
inline bool GridMPT<DeletionEnabled, StateT>::has_room(unsigned lines) {
    if (grid_.size() + lines <= kMaxLines) [[likely]] {
        return true;
    }
    failed_ = true;
    sys_println("{\"err\":\"grid full\"}");
    return false;
}

/// Create and insert a new line at the given target_depth
template <bool DeletionEnabled, class StateT>
template <typename NodeType>
inline bool GridMPT<DeletionEnabled, StateT>::insert_line_at(unsigned target_depth, unsigned parent_slot, unsigned parent_depth, NodeType&& node) {
    if (parent_slot >= 16) {
        failed_ = true;
        return false;
    }

    if (target_depth == grid_.size()) {
        // Same as insert_line — append to back
        return insert_line(parent_slot, parent_depth, std::forward<NodeType>(node));
    }

    // Overwrite an existing (phantom) slot
    auto& line = grid_[target_depth];
    if constexpr (std::is_same_v<std::decay_t<NodeType>, LeafNode>) {
        line = GridLine(kLeaf, parent_slot, parent_depth, 0u);
        line.leaf = std::forward<NodeType>(node);
    } else if constexpr (std::is_same_v<std::decay_t<NodeType>, ExtensionNode>) {
        line = GridLine(kExt, parent_slot, parent_depth, node.path.len);
        line.ext = std::forward<NodeType>(node);
    } else {  // BranchNode
        line = GridLine(kBranch, parent_slot, parent_depth, 1u);
        line.branch = std::forward<NodeType>(node);
    }
    depth_ = target_depth;
    link_to_parent(line, target_depth, parent_slot, parent_depth);
    return true;
}

template <bool DeletionEnabled, class StateT>
template <typename NodeType>
// Cast a given GridLine to a node of NodeType
inline bool GridMPT<DeletionEnabled, StateT>::transform_line(GridLine& line, NodeType&& node) {
    // extract parent_consumed info from existing line's consumed var
    unsigned parent_consumed = line.consumed;  // cumulative
    if (line.kind == kExt) {
        parent_consumed = parent_consumed - line.ext.path.len;
    } else if (line.kind == kBranch) {
        parent_consumed = parent_consumed - 1;
    }

    Kind kind;
    unsigned consumed;
    if constexpr (std::is_same_v<std::decay_t<NodeType>, LeafNode>) {
        kind = kLeaf;
        consumed = 0;
        line.leaf = std::move(node);
    } else if constexpr (std::is_same_v<std::decay_t<NodeType>, ExtensionNode>) {
        kind = kExt;
        consumed = node.path.len;
        line.ext = std::move(node);
        if (consumed + parent_consumed > 255) {
            failed_ = true;
            sys_println("{\"err\":\"cast_overflow\"}");
        }
    } else {
        kind = kBranch;
        consumed = 1;
        line.branch = std::move(node);
        if (consumed + parent_consumed > 255) {
            failed_ = true;
            sys_println("{\"err\":\"cast_overflow\"}");
        }
    }
    line.consumed = static_cast<uint8_t>(consumed + parent_consumed);
    line.kind = kind;
    return true;
}

// Unfolds the node at the given slot of the branch at depth_
// Returns kEmpty when the slot is empty - 0x80 (caller should insert here),
// kMissing when a 32-byte hash ref has no entry in the node store
// (witness incomplete — caller should hard-fail), kSuccess otherwise.
// During the descent for an update, search_nibbles_ at search_nib_cursor_ is the slot being unfolded, and a
// full branch verified here keeps the keccak state of its blocks before the slot the key goes through in it,
// for fold_line() to resume from. Updates come in key order, so no later update changes a slot before that
// one, whether this update reads the key or writes it: the slot is the next nibble of the key (which ends
// after nibble 63). A branch first reached by a read and changed by a later update resumes as well. Where
// the cursor is not this update's (the folds of a seek unfold the last child of a branch), the slot is a
// guess like any other: fold_line() uses a state only if no slot in the blocks it covers changed. A walk whose
// updates only read (snap_ clear: check_root's walk of an unmodified account's storage) saves none, as no
// fold of it hashes anything.
template <bool DeletionEnabled, class StateT>
inline UnfoldResult GridMPT<DeletionEnabled, StateT>::unfold_slot(unsigned slot) {
    if (slot > 15) [[unlikely]] {
        failed_ = true;
        sys_println("{\"err\":\"slot > 15\"}");
        return UnfoldResult::kUndefined;
    }
    if (depth_ >= grid_.size()) [[unlikely]] {
        failed_ = true;
        sys_println("{\"err\":\"depth >= grid_size\"}");
        return UnfoldResult::kUndefined;
    }
    if (grid_[depth_].kind != kBranch)  [[unlikely]] {
        failed_ = true;
        sys_println("{\"err\":\"unfold_not_branch\"}");
        return UnfoldResult::kUndefined;
    }

    auto& grid_line = grid_[depth_];
    if (auto s = grid_line.child_depth[slot]; s) {  // Unfolded child exists
        if (s >= grid_.size()) [[unlikely]] {
            failed_ = true;
            sys_println("{\"err\":\"child_depth past the grid\"}");
            return UnfoldResult::kUndefined;
        }
        depth_ = s;
        return UnfoldResult::kSuccess;
    }

    auto child_len = grid_line.branch.child_len[slot];
    auto& child = grid_line.branch.child[slot];

    if (child_len == 0 || 
        (child_len == 1 && child.bytes[0] == 0x80)) {  // empty, nothing to "unfold"
        return UnfoldResult::kEmpty;
    }

    ByteView rlp;
    if (child_len == 32) {
        // Hash ref
        // Plain bytes, not a bytes32: handed to the keccak compare out of line, a bytes32 gets its
        // zero initialization emitted again here.
        alignas(8) uint8_t ck[32];
        const uint8_t* hs = grid_line.branch.child_ptr[slot] ? grid_line.branch.child_ptr[slot] : child.bytes;
#if (defined(AIRBENDER) && defined(__riscv) && __riscv_xlen == 32) || defined(EVMONE_RV32_DISPATCH_TEST)
        copy32_to_aligned(ck, hs);
#else
        std::memcpy(ck, hs, 32);
#endif
#ifdef HOST_EXEC
        std::expected<ByteView, TrieFault> rlp_opt;
        if (host_store_()) {
            check_path_(depth_);
            const uint8_t slot_nib = static_cast<uint8_t>(slot);
            bytes32 child_hash;
            std::memcpy(child_hash.bytes, ck, 32);
            rlp_opt = fetch_child_(child_hash, depth_, &slot_nib, 1);
        } else if (auto v = state_->find_node_rlp(ck, [this]() noexcept {
                       return kprefix::SnapRequest{snap_ && search_nib_cursor_ < 63 ? search_nibbles_[search_nib_cursor_ + 1]
                                                                                    : kprefix::kNoSlot,
                                                   grid_.size() & (kprefix::kRows - 1)};
                   })) {
            // A witness: the guest's lookup, snapshot request and all.
            rlp_opt = *v;
        } else {
            rlp_opt = std::unexpected(TrieFault::absent);
        }
#else
        auto v_opt = state_->find_node_rlp(ck, [this]() noexcept {
            return kprefix::SnapRequest{snap_ && search_nib_cursor_ < 63 ? search_nibbles_[search_nib_cursor_ + 1]
                                                                         : kprefix::kNoSlot,
                                        grid_.size() & (kprefix::kRows - 1)};
        });
        std::expected<ByteView, TrieFault> rlp_opt =
            v_opt ? std::expected<ByteView, TrieFault>{*v_opt} : std::unexpected(TrieFault::absent);
#endif
        if (!rlp_opt) [[unlikely]] {
            // No row answered for this hash: absence proper, not a row that is
            // there and decodes to nothing usable.
            ++missing_count_;
            note_fault_(rlp_opt.error());
            failed_ = true;
#ifdef HOST_EXEC
            // A missing node localises to a trie and a path; without those the
            // hash alone says nothing about which subtree diverged.
            {
                bytes32 missing;
                std::memcpy(missing.bytes, ck, 32);
                report_missing_(missing, slot);
            }
#endif
            sys_println("{\"err\":\"node_store_get_rlp_failed\"}");
            return UnfoldResult::kMissing;
        }
        if (rlp_opt->size() < 32) [[unlikely]] {  // a node under 32 bytes is embedded, never hashed
            note_fault_(TrieFault::corrupt);  // the row is there and is not a hashable node
            failed_ = true;
            sys_println("{\"err\":\"hash ref to a node short enough to embed\"}");
            return UnfoldResult::kUndefined;
        }
        rlp = *rlp_opt;
    } else {
        // Must move this outside of this object
        embedded_rlp_copies_.emplace_back(child);
        rlp = ByteView{embedded_rlp_copies_.back().bytes, child_len};
    }
    if (rlp.size() == 0) [[unlikely]] {
        note_fault_(TrieFault::corrupt);  // the row is there and holds no node
        failed_ = true;
        sys_println("{\"err\":\"rlp_size_0\"}");
        return UnfoldResult::kMissing;
    }
#ifdef HOST_EXEC
    const AcctMeter::Unfold unfold_meter;  // the read's bytes into a grid line
    const StorMeter::Unfold stor_unfold_meter;
#endif
    bool success = unfold_node_from_rlp(rlp, slot, depth_);
    if (success)
        grid_line.child_depth[slot] = depth_;
    else {
        note_fault_(TrieFault::corrupt);
        failed_ = true;  // unfold_node_from_rlp already flags; explicit for the sentinel
    }
    return success ? UnfoldResult::kSuccess : UnfoldResult::kMissing;
}

}  // namespace zilkworm
