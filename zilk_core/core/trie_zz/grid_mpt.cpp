// Copyright 2026 The Zilkworm Authors
// SPDX-License-Identifier: Apache-2.0

#include <algorithm>
#include <array>
#include <bit>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <memory>
#include <optional>
#include <utility>
#include <vector>

#include <evmc/evmc.hpp>
#include <format>
#include <string>

#include <evmone_precompiles/keccak.hpp>
#include <zilk_core/core/common/bytes.hpp>
#include <zilk_core/core/common/empty_hashes.hpp>
#include <zilk_core/core/common/util.hpp>
#include <zilk_core/core/rlp/encode.hpp>
#include <zilk_core/core/state_zz/direct_state.hpp>
// The HashState fold (GridMPT<*, HashState>) is emitted when that backend is selected (Z6M_HASH_STATE)
// or on a host build (!__riscv), where its unit test links; the DirectState guests pull in neither
// hash_state.hpp nor the instantiation.
#if defined(Z6M_HASH_STATE) || !defined(__riscv)
#include <zilk_core/core/state_zz/hash_state.hpp>
#endif
#include <zilk_core/print.hpp>

#include "fold_unfold.hpp"

//------------------------- GRID_MPT -----------------------------
// Here lies an optimized code for stateless Merkle Patricia Trie
// The core idea is processing nodes in a stack/grid where
// a node is inserted, processed and moved on to the next slot/node
// Now if updates are sorted by keys, you never have to visit the
// left sub-tree at any height of any branch once you are done processing that.
//
// ---------------------------------------------------------------
namespace zilkworm {

// LCP byte length; assumes little-endian host for ctzll byte index.
[[gnu::always_inline]] inline size_t lcp_nibbles(const uint8_t* a, const uint8_t* b, size_t max) noexcept {
    size_t i = 0;
    while (i + 8 <= max) {
        uint64_t wa, wb;
        std::memcpy(&wa, a + i, sizeof(wa));
        std::memcpy(&wb, b + i, sizeof(wb));
        const uint64_t diff = wa ^ wb;
        if (diff != 0) {
            return i + static_cast<size_t>(__builtin_ctzll(diff)) / 8u;
        }
        i += 8;
    }
    while (i < max && a[i] == b[i]) ++i;
    return i;
}
#if defined(AIRBENDER) && defined(__riscv) && __riscv_xlen == 32
// lcp_nibbles(a, b + off, max) for 4-aligned a and b with off + max <= 64 (nibbles64 arrays): on this
// strict-alignment target lcp_nibbles' uint64_t loads are 8 lbu + 8 sb each. Compares a's words with
// b's words funnel-shifted by off % 4 bytes; the word after the last one compared stays within b[0..63].
[[gnu::always_inline]] inline size_t lcp_nibbles_aligned(const uint8_t* a, const uint8_t* b, size_t off,
                                                          size_t max) noexcept {
    typedef uint32_t __attribute__((may_alias)) w32;
    const w32* const wa = reinterpret_cast<const w32*>(std::assume_aligned<4>(a));
    const w32* const ea = wa + max / 4;
    const w32* pa = wa;
    const w32* pb = reinterpret_cast<const w32*>(std::assume_aligned<4>(b)) + off / 4;
    const unsigned sh = 8 * static_cast<unsigned>(off % 4);
    if (sh == 0) {
#pragma GCC unroll 4
        for (; pa != ea && *pa == *pb; ++pa, ++pb) {}
    } else {
        uint32_t lo = *pb++;
#pragma GCC unroll 4
        for (; pa != ea; ++pa, ++pb) {
            const uint32_t hi = *pb;
            if (*pa != ((lo >> sh) | (hi << (32 - sh)))) break;
            lo = hi;
        }
    }
    size_t k = 4 * static_cast<size_t>(pa - wa);  // the differing word's first byte, or the tail's
#pragma GCC unroll 1
    for (; k < max && a[k] == b[off + k]; ++k) {}
    return k;
}
#endif
// Find the least common path of current key from the top, with the last key as reference
// (search_nibbles_ still holds the expansion of prev's key, or of whatever key came last when prev is null).
template <bool DeletionEnabled, class StateT>
inline void GridMPT<DeletionEnabled, StateT>::seek_with_last_insert(const TrieNodeFlat& cur, const TrieNodeFlat* prev) {
    //================================================
    // The last leaf must have been inserted to a branch, or deleted from it
    //  --> lcp: lowest common point (between the last inserted and new_nibbles) <--
    //  --> (note: lcp starts at 0 index, parent_consumed is a counter starting at 1) <--
    // 3 cases arise:
    // 1. If parent_consumed - 1 < lcp, the new leaf shares path, have to split
    // 2. if lcp == parent_consumed - 1, we are at common parent branch
    // 3. if lcp < parent_consumed - 1, fold the children and possibly more
    //
    // Tip: When we are searching for the next nibble, we don't need more than
    // the first level of children from the common branch, ever again
    //================================================
    if (grid_.size() <= 1 || depth_ == 0) {
        if (grid_.size() > 0 && is_empty(grid_[0])) {
            grid_.clear();  // with every deleted line above the root, as cascade_delete() does
        }
        return;
    }

    unsigned cur_parent_depth;
    if constexpr (DeletionEnabled) {
        if (last_was_delete_) {
            cur_parent_depth = cascade_delete(depth_);
        } else {
            cur_parent_depth = grid_[depth_].parent_depth;
        }
    } else {
        cur_parent_depth = grid_[depth_].parent_depth;
    }
    if (cur_parent_depth == 0) {
        depth_ = 0;
        return;
    }
    auto& parent = grid_[cur_parent_depth];
    if (parent.kind != kBranch) {
        failed_ = true;
        sys_println("{\"err\":\"seek: parent not branch\"}");
        depth_ = 0;
        return;
    }
    unsigned parent_consumed = parent.consumed;
    size_t lcp;
    if (prev != nullptr && parent_consumed <= 64) [[likely]] {
        lcp = std::min<size_t>(key_lcp_nibbles(cur, *prev), parent_consumed);
    } else {
        // The first update of a call never gets here (depth_ is 0 after reset() or construction), nor does a
        // well-formed trie have a branch past nibble 64: compare the expanded keys as before.
        const nibbles64 new_nibbles = nibbles64::from_bytes32(cur.key);
        lcp = lcp_nibbles(new_nibbles.nib.data(), search_nibbles_.nib.data(), parent_consumed);
    }

    if (lcp >= parent_consumed) {
        if constexpr (DeletionEnabled) {
            if (last_was_delete_) {
                depth_ = cur_parent_depth;
                search_nib_cursor_ = parent_consumed - 1;
                return;
            }
        }
        // If last was not delete, the logic of splitting a leaf is there in the main loop for updates
    } else if (cur_parent_depth > 0) {
        unsigned next_parent_depth = grid_[cur_parent_depth].parent_depth;
        parent_consumed = grid_[next_parent_depth].consumed;  // For the next parent
        while (parent_consumed > lcp && cur_parent_depth > 0) {
            for (auto i = grid_.size() - 1; i > cur_parent_depth; --i) {
                if (grid_[i].parent_depth >= cur_parent_depth) {
                    // Deletes line i alone: only an empty line takes more lines with it (cascade_delete deletes
                    // the ancestors it leaves empty), which would leave i and the lines this loop climbs to
                    // stale, and none gets here. A deletion's empty lines go in the cascade above, before any
                    // fold; a read of an absent key inserts no leaf; decode_node() rejects a leaf without a value.
                    fold_line(i);
                }
            }
            cur_parent_depth = next_parent_depth;
            next_parent_depth = grid_[cur_parent_depth].parent_depth;
            parent_consumed = grid_[next_parent_depth].consumed;
        }
        depth_ = cur_parent_depth;
    } else {
        depth_ = cur_parent_depth;
    }

    if (depth_ == 0) {
        search_nib_cursor_ = 0;  // No parent of 0'th element
    } else {
        search_nib_cursor_ = parent_consumed;
    }
    if (search_nib_cursor_ > 63) {
        failed_ = true;
        sys_println("{\"err\":\"nib_cursor > 63\"}");
    }
}

// A key the walk inserts is absent from the pre-state trie, so its claimed pre-value must say so: none for a
// created account or slot, 0x80 (zero) for a slot read as absent. Anything else is a value the block executed
// with that no leaf binds. A read-only update inserts nothing, so at each insertion point this check comes
// before its exit: the check is all that binds the claim of a read.
// Out of line: insertions are rare (about 51K over the 200-block corpus), and inlined at the four insertion
// sites the check cost the descent loop 3.4M cycles in register allocation and code layout.
template <bool DeletionEnabled, class StateT>
[[gnu::noinline]] bool GridMPT<DeletionEnabled, StateT>::claims_absent(const TrieNodeFlat& u) {
    const ByteView v = u.initial_value();
    if (v.empty() || (v.size() == 1 && v[0] == 0x80)) [[likely]] {
        return true;
    }
    failed_ = true;
    sys_println("Pre value claimed for a key absent from the trie");
    return false;
}

namespace {
[[gnu::always_inline]] inline const TrieNodeFlat& deref_update(const TrieNodeFlat& u) noexcept { return u; }
[[gnu::always_inline]] inline const TrieNodeFlat& deref_update(const TrieNodeFlat* u) noexcept { return *u; }
}  // namespace

template <bool DeletionEnabled, class StateT>
template <typename It>
bytes32 GridMPT<DeletionEnabled, StateT>::calc_root_impl(It updates_it, const It updates_end) {
    if (root_pending_) {
        root_pending_ = false;
        // Updates come in key order and a read changes nothing: the first slot of the root they change is the first
        // nibble of the first key written. The scan stops there; a trie that is only read is scanned to its end.
        unsigned first_slot = kprefix::kNoSlot;
        for (It it = updates_it; it != updates_end; ++it) {
            const TrieNodeFlat& u = deref_update(*it);
            if (u.current_value().size() != 0) {
                first_slot = u.key.bytes[0] >> 4;
                break;
            }
        }
        snap_ = first_slot != kprefix::kNoSlot;
        init_from_root(prev_root_, first_slot);
    }
    if (failed_) [[unlikely]] {
        return {};  // the root node could not be read: there is no trie to walk
    }
    // The update search_nibbles_ was last expanded from: the seek compares the keys themselves, and expanding
    // the new key straight into search_nibbles_ skips a zeroed temporary and its copy.
    const TrieNodeFlat* prev = nullptr;
    for (; updates_it != updates_end; ++updates_it) {
        const TrieNodeFlat& trie_upd = deref_update(*updates_it);

        search_nib_cursor_ = 0;

        if (!grid_.empty() && search_nibbles_.len > 0) {
            // At this point a previous leaf exists on the grid,
            // and it's in a branch, or just a leaf, or nothing (can't be ext -> leaf)
            seek_with_last_insert(trie_upd, prev);
        }
        search_nibbles_.assign_bytes32(trie_upd.key);
        prev = &trie_upd;

        if (grid_.empty()) {
            // Either the very first update, or the preceding deletes emptied
            // the whole trie (seek pops the last line then). Descending the
            // main loop would read grid_[0] out of bounds; this key simply
            // (re)seeds the trie as a single full-path leaf.
            if (!claims_absent(trie_upd)) [[unlikely]] {
                return {};
            }
            if (trie_upd.current_value().empty()) {
                continue;  // a read of a key the empty trie does not have: nothing to insert, see below
            }
            last_was_delete_ = false;
            root_unfolded_ = false;
            LeafNode l{search_nibbles_, 0, trie_upd.current_value()};
            insert_line(0, 0, std::move(l));
            continue;
        }

        last_was_delete_ = false;

        // MAIN LOOP
        // Every step goes down at least one nibble of the key, and only a leaf is reached with all 64 of them
        // consumed (a branch reads the nibble at the cursor). The bound is the key's, not the grid's: depth_ is
        // a line index, and the grid holds up to kMaxLines lines. Leaving the walk here would drop the update
        // unseen, so a node past nibble 63 that is not a leaf fails it.
        while (true) {  // Searching down
            if (!(search_nib_cursor_ < 64 || grid_[depth_].kind == kLeaf)) [[unlikely]] {
                failed_ = true;
                sys_println("{\"err\":\"descent past nibble 63\"}");
                return {};
            }
            auto& grid_line = grid_[depth_];
            if (grid_line.kind == kBranch) {
                unsigned nib = search_nibbles_[search_nib_cursor_];
                auto unfold_res = unfold_slot(nib);
                if (unfold_res == UnfoldResult::kEmpty) {
                    // Child is empty - insert here
                    if (!claims_absent(trie_upd)) [[unlikely]] {
                        return {};
                    }
                    if (trie_upd.current_value().empty()) {
                        // A read of a key absent from the trie, which reaching this empty slot shows: nothing to
                        // insert. An empty leaf would fold away again, but the cascade that deletes it can take
                        // lines the seek still climbs through, and leave a branch with a single child the walk
                        // folded already, whose new hash the witness cannot unfold. The next seek starts from
                        // this branch, as after a deletion from it.
                        last_was_delete_ = true;
                        break;
                    }
                    auto l = make_cur_leaf(trie_upd.current_value());
                    if (!has_room(1)) {
                        return {};
                    }
                    insert_line(l.parent_slot, depth_, std::move(l));
                    grid_[depth_].modified = true;
                    break;
                } else if (unfold_res == UnfoldResult::kMissing || unfold_res == UnfoldResult::kUndefined) {
                    failed_ = true;
#ifdef HOST_EXEC
                    // A host walk over our own database has no witness to be incomplete: this is either
                    // no row for the ref or a row that is not a node (unfold_slot says which, and
                    // report_missing_ has just named the hash and the path). The guest's wording, which
                    // is true of a witness, stays below.
                    sys_println("ERROR: missing hash ref in node store (no usable node row)");
#else
                    sys_println("ERROR: missing hash ref in node store (witness incomplete)");
#endif
                    return {};
                }
                search_nib_cursor_++;
                continue;
            } else if (grid_line.kind == kExt) {
                // go down till the first divergence point
                unsigned m = 0;
                while (m < grid_line.ext.path.len && (search_nib_cursor_ + m) < 64 && grid_line.ext.path[m] == search_nibbles_[search_nib_cursor_ + m]) ++m;
                search_nib_cursor_ += m;
                unsigned last_nib = grid_line.ext.path[grid_line.ext.path.len - 1];
                unsigned old_child_depth{grid_line.child_depth[last_nib]};

                if (m == grid_line.ext.path.len) {
                    // Full match -> unfold child
                    if (old_child_depth == 0) {
                        ByteView rlp;
                        if (grid_line.ext.child_len < 32) {
                            embedded_rlp_copies_.emplace_back(grid_line.ext.child);
                            rlp = ByteView{embedded_rlp_copies_.back().bytes, grid_line.ext.child_len};
                        } else {
#ifdef HOST_EXEC
                            std::expected<ByteView, TrieFault> rlp_opt;
                            if (host_store_()) {
                                check_path_(depth_);
                                rlp_opt = fetch_child_(grid_line.ext.child, depth_,
                                                       grid_line.ext.path.nib.data(),
                                                       grid_line.ext.path.len);
                            } else if (auto v = state_->find_node_rlp(grid_line.ext.child)) {
                                rlp_opt = *v;
                            } else {
                                rlp_opt = std::unexpected(TrieFault::absent);
                            }
#else
                            auto v_opt = state_->find_node_rlp(grid_line.ext.child);
                            std::expected<ByteView, TrieFault> rlp_opt =
                                v_opt ? std::expected<ByteView, TrieFault>{*v_opt}
                                     : std::unexpected(TrieFault::absent);
#endif
                            if (!rlp_opt) [[unlikely]] {
                                ++missing_count_;
                                note_fault_(rlp_opt.error());
                                failed_ = true;
#ifdef HOST_EXEC
                                // The hash and the path to it, as a branch child's miss reports:
                                // an ext child sits at the ext path's end, in no branch slot.
                                report_missing_(grid_line.ext.child, 16);
                                // A host walk over our own database has no witness to be incomplete;
                                // the guest's wording, which is right there, stays below.
                                sys_println("ERROR: missing ext child rlp in node store (no row for the hash)");
#else
                                sys_println("ERROR: missing ext child rlp in node store (witness incomplete)");
#endif
                                return {};
                            }
                            rlp = *rlp_opt;
                        }
#ifdef HOST_EXEC
                        const AcctMeter::Unfold unfold_meter;  // the read's bytes into a grid line
                        const StorMeter::Unfold stor_unfold_meter;
#endif
                        if (!unfold_node_from_rlp(rlp, grid_line.ext.path[m - 1], depth_)) [[unlikely]] {
                            // Counted with the missing refs (the walk has no node to go on with), but the row is there.
                            ++missing_count_;
                            note_fault_(TrieFault::corrupt);
                            failed_ = true;
                            sys_println("ERROR: malformed ext child rlp in node store");
                            return {};
                        }
                    }
                    continue;
                }

                if (!claims_absent(trie_upd)) [[unlikely]] {
                    return {};
                }
                if (trie_upd.current_value().empty()) {
                    // A read of a key absent from the trie: it leaves the extension inside its path. Nothing to
                    // insert, as for an empty slot; the next seek starts from the parent branch.
                    depth_ = grid_line.parent_depth;
                    last_was_delete_ = true;
                    break;
                }
                auto old_ext_line{grid_line};  // cache the value;
                auto new_ext_len = old_ext_line.ext.path.len - m - 1;
                unsigned d1{}, d2{};
                // The split appends up to five lines: the old child moved twice, a branch, an extension, the leaf.
                if (!has_room(5)) {
                    return {};
                }
                if (m > 0 || new_ext_len > 0) {
                    d1 = depth_ + 1;
                    while (d1 < grid_.size() && grid_[d1].parent_depth != 0xFF) ++d1;
                }
                if (new_ext_len > 0 && m > 0) {
                    d2 = d1 + 1;
                    while (d2 < grid_.size() && grid_[d2].parent_depth != 0xFF) ++d2;
                }

                if (old_child_depth != 0) {
                    if (d1 > old_child_depth) {
                        d1 = old_child_depth;
                        old_child_depth = move_line(old_child_depth);
                    }
                    if (d2 > old_child_depth) {
                        d2 = old_child_depth;
                        old_child_depth = move_line(old_child_depth);
                    }
                }

                if (m > 0) {  // orig_ext -> new_br -> (new_ext) -> old_child
                    grid_line.consumed = grid_line.consumed - 1 - new_ext_len;
                    grid_line.ext.child_len = 1;
                    grid_line.ext.path.len = m;
                    grid_[depth_].modified = true;
                    const unsigned new_slot = grid_line.ext.path[m - 1];
                    insert_line_at(d1, new_slot, depth_, BranchNode{});
                    grid_[d1].modified = true;
                    d1 = 0;  // Used up
                    // insert_line_at wrote child_depth[new_slot]; clearing last_nib when they alias would orphan the new branch.
                    if (last_nib != new_slot) {
                        grid_line.child_depth[last_nib] = 0;
                    }
                } else {     // new_br -> (new_ext) -> old_child
                    transform_line(grid_line, BranchNode{});
                    grid_line.modified = true;
                    grid_line.child_depth[last_nib] = 0;  // Reset unfolded child
                }

                auto br_depth = depth_;
                if (new_ext_len > 0) {  // (orig_ext) -> new_br -> new_ext -> old_child
                    ExtensionNode ext_mplus1{};
                    ext_mplus1.path.len = new_ext_len;
                    std::memcpy(ext_mplus1.path.nib.data(),
                                old_ext_line.ext.path.nib.data() + m + 1,
                                new_ext_len);
                    ext_mplus1.set_child(ByteView{old_ext_line.ext.child.bytes, old_ext_line.ext.child_len});
                    if (d1 == 0) {  // To check if we need d2 slot
                        d1 = d2;
                    }
                    insert_line_at(d1, old_ext_line.ext.path[m], depth_, std::move(ext_mplus1));
                    grid_[d1].modified = true;
                } else {  // () -> new_br -> old_child
                    grid_[depth_].branch.set_child(last_nib, ByteView{old_ext_line.ext.child.bytes, old_ext_line.ext.child_len});
                }

                if (old_child_depth != 0) {
                    grid_[old_child_depth].parent_depth = depth_;
                    grid_[depth_].child_depth[grid_[old_child_depth].parent_slot] = old_child_depth;
                }
                auto l = make_cur_leaf(trie_upd.current_value());
                insert_line(l.parent_slot, br_depth, std::move(l));
                grid_[depth_].modified = true;
                break;  // insertion complete
            } else {
                // It's a leaf:
                // Find common path and create extension and push

                size_t cp;
#if defined(AIRBENDER) && defined(__riscv) && __riscv_xlen == 32
                if (search_nib_cursor_ + grid_line.leaf.path.len <= 64) {
                    cp = lcp_nibbles_aligned(grid_line.leaf.path.nib.data(), search_nibbles_.nib.data(),
                                             search_nib_cursor_, grid_line.leaf.path.len);
                } else
#endif
                {
                    cp = lcp_nibbles(grid_line.leaf.path.nib.data(),
                                     search_nibbles_.nib.data() + search_nib_cursor_,
                                     grid_line.leaf.path.len);
                }
                if (search_nib_cursor_ + cp == 64) {  // All 64 matched - this is the insertion leaf
                    // Pre-value bind + read-only short-circuit: DirectState only. HashState's update set
                    // carries no initial_value and no read-only entries; its reads are bound to prev_root
                    // at build time (state_keeps_prevalue_check<HashState> == false, hash_state.hpp).
                    if constexpr (state_keeps_prevalue_check<StateT>) {
                        // check pre-value matches
#if (defined(AIRBENDER) && defined(__riscv) && __riscv_xlen == 32) || defined(EVMONE_RV32_DISPATCH_TEST)
                        const ByteView initial = trie_upd.initial_value();
                        const bool pre_value_ok = grid_line.leaf.value.size() == initial.size() &&
                                                  bytes_equal_any(grid_line.leaf.value.data(), initial.data(),
                                                                  initial.size());
#else
                        const bool pre_value_ok = grid_line.leaf.value == trie_upd.initial_value();
#endif
                        if (!pre_value_ok) {
                            failed_ = true;
                            sys_println("Pre value mismatch in existing leaf");
                            return {};
                        }
                        if (trie_upd.current_value().size() == 0) {
                            break;  // read-only check
                        }
                    }
                    if constexpr (DeletionEnabled) {
                        if (trie_upd.current_value() == ByteView{{0x80}}) {
                            auto parent_depth = grid_line.parent_depth;
                            delete_leaf(depth_);
                            last_was_delete_ = true;
                            depth_ = parent_depth;
                            if (!grid_.empty()) {  // deleting a root leaf empties the grid
                                grid_[depth_].modified = true;
                            }
                            break;  // delete complete
                        }
                    }
                    if (grid_line.leaf.value != trie_upd.current_value()) {
                        grid_line.leaf.value = trie_upd.current_value();
                        grid_line.modified = true;
                    }
                    break;  // update complete
                }

                if (!claims_absent(trie_upd)) [[unlikely]] {
                    return {};
                }
                if (trie_upd.current_value().empty()) {
                    break;  // a read of a key absent from the trie, which leaves this leaf's path: nothing to insert
                }
                LeafNode old_leaf{grid_[depth_].leaf};
                BranchNode bn;

                if (!has_room(3)) {  // the branch and both leaves
                    return {};
                }
                if (cp > 0) {  // Need to put an extension before the branch
                    ExtensionNode ext_common{};
                    std::memcpy(ext_common.path.nib.data(), grid_[depth_].leaf.path.nib.data(), cp);
                    ext_common.path.len = cp;

                    // Make the line an extension and insert a branch with this extension as the parent
                    unsigned ext_last_nib = ext_common.path[cp - 1];
                    transform_line(grid_[depth_], std::move(ext_common));
                    search_nib_cursor_ += cp;
                    insert_line(ext_last_nib, depth_, std::move(bn));  // sets the depth_ at the branch after
                } else {
                    // Make the line a branch
                    transform_line(grid_[depth_], std::move(bn));
                }
                old_leaf.path.len = old_leaf.path.len - cp - 1;  // cp: extension, 1: branch
                old_leaf.parent_slot = old_leaf.path[cp];

                // Shift the nibble array left by cp + 1
                if (old_leaf.path.len > 0) {
                    std::memmove(old_leaf.path.nib.data(),
                                 old_leaf.path.nib.data() + cp + 1,
                                 static_cast<size_t>(old_leaf.path.len));
                }
                // Insert the leaves to the branch (which is at depth_ now) as parent
                auto parent_depth = depth_;
                auto l = make_cur_leaf(trie_upd.current_value());  // sets parent_slot too at l, with first nib
                insert_line(old_leaf.parent_slot, parent_depth, std::move(old_leaf));
                grid_[depth_].modified = true;
                insert_line(l.parent_slot, parent_depth, std::move(l));
                grid_[depth_].modified = true;
                break;  // insertion complete
            }
        }
    }

#ifdef HOST_EXEC
    if (part_mark_) {
        if (part_seek_ && prev != nullptr && !grid_.empty() && search_nibbles_.len > 0 && !failed_) {
            TrieNodeFlat next{prev->key};
            next.key.bytes[0] ^= 0x80;  // any key of another first nibble: the lcp is 0, as at the next run's first key
            seek_with_last_insert(next, prev);
        }
        if (node_sink_ != nullptr) node_sink_->mark();
    }
#endif
    while (grid_.size() > 1) {
        fold_line(grid_.size() - 1);
#ifdef HOST_EXEC
        // A fold_line that fails (the node a collapse had to unfold is missing) returns
        // without taking its line off the grid, so this loop would never end. A node that
        // cannot be read does happen -- a database that lacks it, a worker thread's
        // transaction that fails where the engine's does not -- and has to come back as a
        // failure, not as a thread that never does.
        if (failed_) [[unlikely]] return {};
#endif
    }

    if (grid_.size() == 0) {
        return kEmptyRoot;
    }
    fold_line(0);
    if (grid_.empty()) {
        return kEmptyRoot;
    }
#ifdef HOST_EXEC
    // Collecting the node write set: the root has no parent to fold into, so fold_line never emitted it, and
    // the sink needs its encoding -- encoded and hashed in full here, ahead of the hash-only paths below
    // (the same root: an unmodified root re-encodes to the node that hashed to prev_root_).
    if (node_sink_ != nullptr) {
        // A failed walk puts no root row and reports no root, as the gate the code these host paths came from
        // had (its callers check failed() as well).
        if (failed_) [[unlikely]] return {};
        // An unchanged root is the row the store already holds, the one its account leaf binds, but only where the root row is bound
        // (root_row_bound_): a fold that changed no node (a read-only proof, a claim of absence) must not put it again, which rewrote an identical row
        // (an undo record for nothing) and, with the hash-node table on, linked one more reference than anything will unlink. When the fold read the
        // root from the hash-keyed table instead (the row at the empty path absent or stale, see init_from_root) the put is what repairs the position,
        // and skipping it made every later fold pay the fallback. The no-sink paths below keep their shortcut: nothing there writes.
        if (root_unfolded_ && !grid_[0].modified && root_row_bound_) {
            return prev_root_;
        }
#ifdef HOST_EXEC
        const AcctMeter::Hash hash_meter;  // the root's encoding and its keccak
        const StorMeter::Hash stor_hash_meter;
#endif
        const auto encoded = encode_line(grid_[0]);
        const bytes32 root = keccak_bytes(encoded);
        if (encoded.size() >= 32) {
            node_sink_->put(owner_, {}, root, encoded);  // the root sits at the empty path
        }
        return root;
    }
#endif
    // An unmodified root is the node verified to hash to prev_root_.
    if (root_unfolded_ && !grid_[0].modified) {
        return prev_root_;
    }
    // As fold_line() hashes such a branch, resumed from the state init_from_root() saved in row 0, the root's line,
    // or a walk saved in DirectState's table.
    if (grid_[0].kind == kBranch && hashes_from_witness(grid_[0].branch)) {
        const kprefix::Resume r = take_resume_full(grid_[0].branch, 0);
        return std::bit_cast<bytes32>(grid_[0].branch.full_branch_hash(r.state, r.blocks));
    }
    const kprefix::Resume r =
        grid_[0].kind == kBranch ? take_resume_encoded(grid_[0].branch, 0) : kprefix::Resume{nullptr, 0};
#ifdef HOST_EXEC
    const AcctMeter::Hash hash_meter;  // the root's encoding and its keccak
    const StorMeter::Hash stor_hash_meter;
#endif
    auto encoded = encode_line(grid_[0]);
    if (r.blocks != 0) {
        return std::bit_cast<bytes32>(ethash_keccak256_resume(r.state, r.blocks, encoded.data(), encoded.size()));
    }
    return keccak_bytes(encoded);
}

template <bool DeletionEnabled, class StateT>
void GridMPT<DeletionEnabled, StateT>::init_from_root(bytes32 previous_root_hash, unsigned first_slot) {
    root_unfolded_ = false;
#ifdef HOST_EXEC
    root_row_bound_ = false;
#endif
    if (previous_root_hash != kEmptyRoot) {
#ifdef HOST_EXEC
        // A host store: no keccak-prefix snapshot, its nodes come from the DB unhashed. A witness: the guest's
        // lookup, as below. The host's read of the root is a position read -- the root's own position, the
        // empty path (fetch_child_ at depth 0) -- and whether the row it found binds this root decides what
        // the unchanged-root shortcut in calc_root_impl may skip: a row that is absent or stale sends the
        // read to the hash-keyed table (find_node_at's fallback), and only a put repairs the position, so
        // root_row_bound_ stays false. A witness node is bound where the sink's rows go all the same.
        TrieFault root_fault = TrieFault::none;
        std::optional<ByteView> rlp;
        if constexpr (std::is_same_v<StateT, DirectState>) {
            if (state_->host_backed()) {
                const auto src0 = state_->node_source_stats();
                if (auto fr = fetch_child_(previous_root_hash, 0, nullptr, 0)) {
                    rlp = *fr;
                    root_row_bound_ = state_->node_source_stats().path_hits > src0.path_hits;
                } else {
                    root_fault = fr.error();
                }
            } else {
                rlp = state_->find_node_rlp(previous_root_hash, [first_slot]() noexcept {
                    return kprefix::SnapRequest{first_slot, 0};
                });
                root_row_bound_ = rlp.has_value();
            }
        } else {
            rlp = state_->find_node_rlp(previous_root_hash, [first_slot]() noexcept {
                return kprefix::SnapRequest{first_slot, 0};
            });
        }
#else
        // Row 0: the grid is empty, and the root's line is grid_[0].
        auto rlp = state_->find_node_rlp(previous_root_hash,
                                         [first_slot]() noexcept { return kprefix::SnapRequest{first_slot, 0}; });
        const TrieFault root_fault = TrieFault::none;
#endif
        if (!rlp) [[unlikely]] {
            // Counted like any other node ref: a root we cannot unfold is a store
            // fault, not an invalid block, and callers use missing_count()/fault() to tell those apart.
            ++missing_count_;
            note_fault_(root_fault == TrieFault::none ? TrieFault::absent : root_fault);
            failed_ = true;
#ifdef HOST_EXEC
            // The root's own position is the empty path; name the root that is gone.
            report_missing_(previous_root_hash, 0);
#endif
            sys_println("{\"err\":\"no_rlp\"}");
            return;
        }
#ifdef HOST_EXEC
        const AcctMeter::Unfold unfold_meter;  // the read's bytes into a grid line
        const StorMeter::Unfold stor_unfold_meter;
#endif
        root_unfolded_ = unfold_node_from_rlp(*rlp, 0, 0);
        if (!root_unfolded_) [[unlikely]] {
            note_fault_(TrieFault::corrupt);  // the row is there and is no node
            failed_ = true;
            sys_println("{\"err\":\"init_from_root: malformed root rlp\"}");
        }
    }
}

#ifdef HOST_EXEC
template <bool DeletionEnabled, class StateT>
void GridMPT<DeletionEnabled, StateT>::report_missing_(const bytes32& child_hash, unsigned slot) const {
    std::string path;
    path.reserve(64);
    for (unsigned i = 0; i < search_nib_cursor_ && i < search_nibbles_.len; ++i) {
        path.push_back("0123456789abcdef"[search_nibbles_.nib[i] & 0xF]);
    }
    sys_println(std::format(
        "{{\"missing\":\"{}\",\"trie\":\"{}\",\"prev_root\":\"{}\",\"depth\":{},"
        "\"slot\":{},\"consumed\":{},\"path\":\"{}\",\"key\":\"{}\"}}",
        silkworm::to_hex(child_hash), trie_label_, silkworm::to_hex(prev_root_), depth_, slot,
        search_nib_cursor_, path,
        silkworm::to_hex(ByteView{search_nibbles_.nib.data(), 32})));
}
#endif

template <bool DeletionEnabled, class StateT>
bytes32 GridMPT<DeletionEnabled, StateT>::calc_root_from_updates(std::span<const TrieNodeFlat> updates_sorted) {
    return calc_root_impl(updates_sorted.begin(), updates_sorted.end());
}

template <bool DeletionEnabled, class StateT>
bytes32 GridMPT<DeletionEnabled, StateT>::calc_root_from_updates(std::span<const TrieNodeFlat* const> updates_sorted) {
    return calc_root_impl(updates_sorted.begin(), updates_sorted.end());
}

#ifdef HOST_EXEC
template <bool DeletionEnabled, class StateT>
std::optional<nibbles64> GridMPT<DeletionEnabled, StateT>::path_to(unsigned depth) const noexcept {
    // Collected bottom-up, so nibbles come out reversed and are flipped at the
    // end. A branch parent contributes one nibble (the child's slot); an
    // extension parent contributes its whole path, since reaching its only
    // child consumes all of it.
    uint8_t rev[64];
    unsigned n = 0;
    unsigned d = depth;

    for (unsigned guard = 0; d != 0; ++guard) {
        if (guard > 66 || d >= grid_.size()) return std::nullopt;
        const GridLine& line = grid_[d];
        const unsigned p = line.parent_depth;
        // Must strictly ascend, or the walk cannot terminate.
        if (p >= d) return std::nullopt;
        const GridLine& parent = grid_[p];

        if (parent.kind == kExt) {
            const nibbles64& ep = parent.ext.path;
            if (ep.len == 0 || n + ep.len > 64) return std::nullopt;
            for (unsigned i = ep.len; i-- > 0;) rev[n++] = ep.nib[i];
        } else if (parent.kind == kBranch) {
            if (n + 1 > 64) return std::nullopt;
            // parent_slot 16 is the branch's own value, not a child position.
            if (line.parent_slot > 15) return std::nullopt;
            rev[n++] = line.parent_slot;
        } else {
            return std::nullopt;  // a leaf has no children
        }
        d = p;
    }

    nibbles64 out;
    out.len = static_cast<uint8_t>(n);
    for (unsigned i = 0; i < n; ++i) out.nib[i] = rev[n - 1 - i];
    return out;
}

template <bool DeletionEnabled, class StateT>
std::expected<ByteView, TrieFault> GridMPT<DeletionEnabled, StateT>::fetch_child_(
    const bytes32& child_hash, unsigned depth, const uint8_t* extra, unsigned extra_len) const {
    if constexpr (!std::is_same_v<StateT, DirectState>) {
        // Only DirectState reads a host store by position; GridMPT<*, HashState> is instantiated on every
        // host build all the same, so it takes the hash lookup.
        (void)depth;
        (void)extra;
        (void)extra_len;
        if (auto v = state_->find_node_rlp(child_hash)) return *v;
        return std::unexpected(TrieFault::absent);
    } else {
        const auto base = path_to(depth);
        if (!base || base->len + extra_len > 64) {
            // No usable position. Fall back to the hash so a path defect degrades to
            // the old behaviour rather than failing a block outright.
            if (auto v = state_->find_node_rlp(child_hash)) return *v;
            return std::unexpected(TrieFault::absent);
        }
        uint8_t buf[64];
        std::memcpy(buf, base->nib.data(), base->len);
        if (extra_len != 0) std::memcpy(buf + base->len, extra, extra_len);
        const size_t bad_before = state_->node_source_stats().path_hash_bad;
        auto out = state_->find_node_at(owner_, std::span<const uint8_t>{buf, base->len + extra_len},
                                        child_hash);
        // Pair a stale position with the root this fold descended from. If they
        // disagree, the trie the store holds is not the trie the caller asked for,
        // and every read below the divergence lands on the wrong version.
        if (state_->node_source_stats().path_hash_bad != bad_before) {
            sys_println(std::format(
                "{{\"stale_ctx\":{{\"trie\":\"{}\",\"prev_root\":\"{}\",\"owner\":\"{}\"}}}}",
                trie_label_, silkworm::to_hex(prev_root_), silkworm::to_hex(owner_)));
        }
        return out;
    }
}

template <bool DeletionEnabled, class StateT>
void GridMPT<DeletionEnabled, StateT>::check_path_(unsigned depth) const noexcept {
    if (depth >= grid_.size()) return;
    const GridLine& line = grid_[depth];
    ++path_stats_.checks;

    const auto p = path_to(depth);
    if (!p) {
        ++path_stats_.bad_walk;
        return;
    }

    // `consumed` is cumulative *through* a node: the parent's cumulative plus
    // what the node itself consumes -- 1 for a branch, the whole path for an
    // extension, 0 for a leaf (a leaf's own path lives in leaf.path and is not
    // counted). See insert_line / transform_line, which derive it the same way.
    // So the path *to* a node is its consumed minus its own contribution.
    unsigned own = 0;
    if (line.kind == kExt) own = line.ext.path.len;
    else if (line.kind == kBranch) own = 1;

    if (line.consumed < own || p->len != line.consumed - own) {
        // Two very different faults reach here, and conflating them would have
        // let a stale counter masquerade as a broken walk. Discriminate using
        // the fold's own recurrence, consumed(d) == consumed(parent) + own(d):
        // if that fails, `consumed` contradicts its own parent and is the stale
        // value; the walk, which is derived from the parent chain, is not.
        const bool consumed_self_consistent =
            depth == 0 ? (line.consumed == own)
                       : (line.parent_depth < depth &&
                          line.consumed == grid_[line.parent_depth].consumed + own);
        if (!consumed_self_consistent) {
            ++path_stats_.consumed_drift;
        } else {
            ++path_stats_.walk_bad;
        }
        ++path_stats_.len_mismatch;
        if (path_stats_.len_mismatch <= 8) {
            // Dump the whole ancestor chain, not just the failing line: the walk
            // is a product of that chain, so the disagreement is only
            // diagnosable with each link's kind, parent and own contribution.
            std::string chain;
            for (unsigned d = depth, guard = 0; guard < 70; ++guard) {
                const GridLine& l = grid_[d];
                unsigned lown = 0;
                if (l.kind == kExt) lown = l.ext.path.len;
                else if (l.kind == kBranch) lown = 1;
                chain += std::format(
                    "{{\"d\":{},\"kind\":{},\"pd\":{},\"ps\":{},\"cons\":{},\"own\":{}}}",
                    d, static_cast<unsigned>(l.kind), l.parent_depth, l.parent_slot,
                    l.consumed, lown);
                if (d == 0) break;
                chain += ',';
                const unsigned np = l.parent_depth;
                if (np >= d) { chain += "\"BAD_PARENT\""; break; }
                d = np;
            }
            sys_println(std::format(
                "{{\"path_len_mismatch\":{{\"trie\":\"{}\",\"depth\":{},\"walk\":{},"
                "\"consumed\":{},\"own\":{},\"kind\":{},\"gridsz\":{},\"blame\":\"{}\","
                "\"chain\":[{}]}}}}",
                trie_label_, depth, p->len, line.consumed, own,
                static_cast<unsigned>(line.kind), grid_.size(),
                consumed_self_consistent ? "walk" : "consumed", chain));
        }
        return;
    }

    // Stronger, and external rather than self-consistent: every account and
    // storage key is exactly 64 nibbles, so a leaf's position plus its own
    // remaining path must total 64. This checks the nibble count end to end
    // instead of comparing the walk against another of the fold's own counters.
    if (line.kind == kLeaf && p->len + line.leaf.path.len != 64) {
        ++path_stats_.key_len_bad;
        if (path_stats_.key_len_bad <= 8) {
            sys_println(std::format(
                "{{\"leaf_key_len\":{{\"trie\":\"{}\",\"depth\":{},\"walk\":{},"
                "\"leaf_path\":{}}}}}",
                trie_label_, depth, p->len, line.leaf.path.len));
        }
    }
}
#endif

// Explicit template instantiations. DirectState is named rather than left to the StateT default, so
// these emit GridMPT<*, DirectState> whichever backend Z6M_HASH_STATE selects; a defaulted trailing
// template argument is omitted from the Itanium mangling, so the symbols are those of GridMPT<*>.
template class GridMPT<false, DirectState>;
template class GridMPT<true, DirectState>;

#if defined(Z6M_HASH_STATE) || !defined(__riscv)
template class GridMPT<false, HashState>;
template class GridMPT<true, HashState>;
#endif

}  // namespace zilkworm
