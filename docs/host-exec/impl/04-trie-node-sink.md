# 04 — GridMPT node source and sink

`zilk_core/core/trie_zz/node_sink.hpp`, edits to `mpt.hpp` / `fold_unfold.hpp` / `grid_mpt.cpp`
· depends on 00, 01 · consumed by 05, 06, 08

`GridMPT` gains no knowledge of where nodes come from or go. It gets two nullable pointers.

## 4.1 Read side

Today `GridMPT` holds `const DirectState* state_` and calls `state_->find_node_rlp(hash)` from
three sites: `init_from_root` (`grid_mpt.cpp:393`), the extension-child path
(`grid_mpt.cpp:207`), and `unfold_slot` (`fold_unfold.hpp:568`).

Minimal change: keep `find_node_rlp` as the single call, and put the branch inside it rather
than at the three call sites.

```cpp
// direct_state.hpp
[[gnu::always_inline]] inline std::optional<ByteView>
DirectState::find_node_rlp(const evmc::bytes32& h) const noexcept {
    if (auto b = node_store_map_.find<32, 0, &hash_key8>(h.bytes))
        return ByteView{b->data() + FlatKv::kPayloadOffset, b->size() - FlatKv::kPayloadOffset};
#ifdef HOST_EXEC
    if (db_ != nullptr) {
        if (auto v = db_->get_node(*reader_, h)) {
            recorder_->note_node(h, *v);          // pre-block node: witness material
            return *v;
        }
    }
#endif
    return std::nullopt;
}
```

The blob lookup runs first and misses instantly when the map is empty (which it always is under
the flag), so there is no need to reorder. In the guest the `#ifdef` disappears and the function
is byte-identical to today's.

**Why recording here and not in `unfold_slot` is the whole point.** A node fetched from the DB is
by construction a *pre-block* node: once a node is created during this block it is folded into
its parent as a hash and never unfolded from the store again. So "every DB node read" is exactly
"every pre-block node the trie walk needed" — no filtering, no set difference, no post-pass.

## 4.2 Write side

`GridMPT` gains one member:

```cpp
#ifdef HOST_EXEC
    NodeSink* node_sink_{nullptr};
#endif
    void set_node_sink(NodeSink* s) noexcept;   // no-op without the flag
```

The hook goes in `fold_line` (`fold_unfold.hpp:189`), at the point where a modified line is
encoded and hashed, and in the root encode at `grid_mpt.cpp:387`.

```cpp
    const auto& encoded = encode_line(grid_line);
    bytes32 hash; ByteView node_ref;
    if (encoded.size() >= 32) {
        hash = keccak_bytes(encoded);
#ifdef HOST_EXEC
        if (node_sink_) node_sink_->put(hash, encoded);
#endif
        node_ref = ByteView{hash.bytes, 32};
    } else {
        node_ref = encoded;                      // embedded; never enters the store
    }
    if (grid_.size() > 1) {
        auto& parent = grid_[grid_line.parent_depth];
#ifdef HOST_EXEC
        if (node_sink_) {
            if (auto old = child_hash_at(parent, grid_line.parent_slot))
                node_sink_->unlink(*old);        // the ref this write replaces
        }
#endif
        parent.modified = true;
        switch (parent.kind) { ... }             // unchanged
    }
```

`child_hash_at(parent, slot)` is a new small helper in `mpt.hpp`:

```cpp
inline std::optional<bytes32> child_hash_at(const GridLine& p, unsigned slot) noexcept {
    if (p.kind == kBranch) {
        if (p.branch.child_len[slot] != 32) return std::nullopt;   // empty or embedded
        const uint8_t* src = p.branch.child_ptr[slot] ? p.branch.child_ptr[slot]
                                                      : p.branch.child[slot].bytes;
        return std::bit_cast<bytes32>(*reinterpret_cast<const uint8_t(*)[32]>(src));
    }
    if (p.kind == kExt && p.ext.child_len == 32) return p.ext.child;
    return std::nullopt;
}
```

It must read `child_ptr` when set, because `unfold_node_from_rlp` points children at the source
RLP rather than copying — reading `child[slot]` alone would return stale bytes for an unfolded
node. This is the easiest thing in the unit to get wrong.

**I-9** `put` is emitted for every node with `encoded.size() >= 32`, and only those. Embedded
nodes must never reach the sink, or unit 02's refcounts will reference rows that do not exist.

**I-10** `unlink` is emitted only for a 32-byte child reference that is being *replaced*.
Structural rewrites do not emit unlinks for the subtrees they drop — that is the accounted leak
in unit 02 §2.4, not an oversight to fix here.

## 4.3 The three implementations

```cpp
class DbNodeSource final : public NodeSource {         // read: mdbx + recorder tee
    host::HostDb& db_; host::HostDb::Reader& r_; WitnessRecorder* rec_;
};

class CollectingNodeSink final : public NodeSink {     // write: into a BlockWriteSet
    std::vector<std::pair<bytes32, Bytes>>& puts_;     // owns copies: the grid buffer is reused
    std::vector<bytes32>&                   unlinks_;
    void put(const bytes32& h, ByteView rlp) override {
        if (!seen_.insert(h).second) return;           // dedup within the block
        puts_.emplace_back(h, Bytes{rlp});
    }
    void unlink(const bytes32& h) override { unlinks_.push_back(h); }
    FlatHashSet<bytes32> seen_;
};
```

`put` **must copy**. `encode_line` returns a reference to a `static_buffer` that the very next
fold overwrites (`trie_zz/rlp_sw.hpp:166`, `static_buffer.clear()`). Holding a `ByteView` past
the call is a use-after-free that will look like random trie corruption. Same reasoning applies
to `WitnessRecorder::note_node`, whose argument is a live mdbx view.

The dedup in `put` matters: a storage trie and the account trie can both be folded in the same
`check_root`, and `GridMPT::reset` reuses one instance across accounts, so the same node can be
emitted twice in a block.

## 4.4 Wiring

`check_root` (unit 05) constructs two `GridMPT<true>` instances — one for storage, reset per
account, one for the account trie. Both get the same sink, so a single `BlockWriteSet` collects
account-trie and every storage-trie node.

```cpp
    mpt::GridMPT<true> storage_trie{direct_state, kEmptyRoot};
    mpt::GridMPT<true> acc_trie{direct_state, prev_root};
#ifdef HOST_EXEC
    storage_trie.set_node_sink(sink); acc_trie.set_node_sink(sink);
#endif
```

`missing_count()` already exists on `GridMPT` and increments whenever an unfold hits a hash the
source cannot supply. Under the flag, a non-zero `missing_count()` after `calc_root_from_updates`
is `kTrieNodeMissing` on a host-backed trie — the node store lost a hash a parent referenced —
and must be checked (in release the existing code relies purely on the final root compare, which
is right for the guest and too late for the node, since we want the *cause* logged). A witness
sourced fold keeps `kWitnessIncomplete` (unit 03 §3.8).

## 4.5 Tests

- **unit** — `child_hash_at` returns the unfolded child for a branch whose `child_ptr` is set,
  and `nullopt` for empty and embedded slots. Table-driven over hand-built `GridLine`s.
- **unit** — a fold that produces a 31-byte node emits no `put` (I-9); a 32-byte node does.
- **unit** — `CollectingNodeSink::put` survives a subsequent `encode_line` call (copy, not view).
- **integration** — for a fixture block, run `check_root` twice: once with a `BlobNodeSource` and
  no sink, once with a `DbNodeSource` over a `HostDb` preloaded with the same nodes and a
  `CollectingNodeSink`. Assert identical roots, and assert the recorder's node set equals the
  blob's node set exactly. **This is the mechanical proof of design §5.2** and belongs in CI.
- **integration** — after committing the sink's output, assert every hash in `nodes_put` is
  readable via `get_node`, and every hash in `nodes_unlink` either has refcount ≥ 0 or is absent.
