# 02 — Node store: truncated keys and refcount GC

`zilk_core/node/host_db_gc.{hpp,cpp}` · depends on 01 · consumed by 04, 09

The `nodes` table and its garbage collector. This unit owns the two decisions from design §7.4
and §6.3: an 8-byte key with the full hash recovered by rehashing, and a deferred refcount
sweep.

## 2.1 Row format

```
key   : hash[0..8]                     (MDBX_DUPSORT)
value : refcount:u32 ‖ rlp[...]
```

The remaining 24 bytes of the hash are **not stored**. `keccak(rlp)` recovers the full hash, so
the same operation that disambiguates a duplicate also verifies the node's integrity. This is
`hash_key8` + `FlatKv` (`types_zz/flat_kv.hpp`) applied one layer down, so the host store and
the witness store agree on what a node key is.

## 2.2 `get_node` — read with disambiguation

```
get_node(r, full_hash) -> optional<ByteView>:
    k8 = load_u64_le(full_hash[0..8])              # same as zilkworm::hash_key8
    cur = cursor(nodes); if !cur.set_key(k8): return nullopt
    n = cur.count()
    if n == 1:                                     # >= 99.99% of lookups
        return payload(cur.value())                # NO rehash: see below
    do:                                            # duplicate key, rare
        v = payload(cur.value())
        if keccak(v) == full_hash: return v
    while cur.next_dup()
    return nullopt
```

**The singleton fast path deliberately skips the rehash.** Verifying every node read would cost
a keccak per unfold (~200 ns × a few thousand per block ≈ 1 ms/block — affordable, but pointless
here): the node store is *our own* durable state, not an untrusted witness, and a wrong node
surfaces immediately as a root mismatch in unit 05. Verification belongs where the data is
untrusted, which is `DirectState::sanitize()` in the guest. A `--verify-nodes` option turns the
rehash on for debugging a suspected corruption.

Collision statistics, from design §7.4: 2.18 B rows in 2⁶⁴ gives ≈0.13 expected colliding pairs,
so about a **12 % chance one pair exists anywhere in the store**. The `n > 1` branch is
therefore cold but reachable, and must be covered by a forced test (§2.7).

## 2.3 `node_store_apply` — link and unlink

Called from `commit_block` with the sink's output.

```
node_store_apply(w, puts, unlinks):
    for (h, rlp) in puts:                          # link
        k8 = key8(h)
        if let e = find_exact(w, k8, h):           # already present (shared subtree)
            e.refcount += 1; overwrite_header(e)
        else:
            put_dup(nodes, k8, u32(1) ‖ rlp)
    for h in unlinks:                              # unlink
        if let e = find_exact(w, k8(h), h):
            if e.refcount > 0: e.refcount -= 1; overwrite_header(e)
            if e.refcount == 0: put_dup(gc, w.block_num, k8(h))
        # a miss is normal: the old child may be a node this node has never stored
        # (embedded, or from a block older than the last compaction)
```

`find_exact` is `get_node`'s walk plus a keccak when the key has duplicates. Both loops touch a
few thousand rows per block.

**Ordering matters.** Puts run before unlinks. A block that rewrites a node to the same value
(possible: a value written and reverted within the block) would otherwise decrement to zero and
schedule a live node for deletion.

**I-5** `refcount` is a *lower bound* on the true reference count, never an upper bound. §2.4
explains why that asymmetry is the safe direction and where it leaks.

## 2.4 The leak, stated precisely

`fold_line` (`trie_zz/fold_unfold.hpp:189`) emits an `unlink` for the child hash it overwrites
in a parent slot. It does **not** emit unlinks for nodes dropped by structural rewrites:

- `cascade_delete` removes an entire subtree; only its root is visited.
- branch→extension absorption (`fold_line`, the `has_single_child()` path) discards the branch
  and re-parents one child; the branch is unlinked, its unvisited siblings are already gone.
- ext→ext merging and ext→leaf absorption drop the intermediate node.

In every case the dropped node's *descendants* keep a refcount they will never lose. Those rows
leak. Two consequences to hold onto:

- It is **never a correctness bug.** A leaked node is unreachable from any root; it occupies
  pages and nothing else. A refcount that is too *low*, by contrast, would delete a live node —
  hence I-5.
- It is unbounded over time, so it needs the compaction in §2.6, not just the sweeper.

Deliberately **not** attempted: walking the dropped subtree to decrement it properly. That turns
an O(1) fold into an O(subtree) traversal with DB reads for nodes nobody asked for, on the
block's critical path, to reclaim space a monthly compaction reclaims for free.

## 2.5 The sweeper

Runs on a low-priority thread, one batch per wake-up, in its own write transaction between
blocks (mdbx is single-writer, so it must not run concurrently with the pipeline — it takes the
same writer mutex and yields on contention).

```
sweep_once(head):
    horizon = head - retention                     # default 512
    for block b in gc where b <= horizon:          # ascending, INTEGERKEY cursor
        for k8 in dup_values(gc, b):
            for e in dups(nodes, k8):
                if e.refcount == 0: del(e)         # refcount may have recovered: skip
        del(gc, b)
        if budget_exhausted(): break               # bounded batch, resume next wake
```

Three properties this relies on:

- **Recovery check.** A hash unlinked at block *b* can be re-linked at block *b+3* — two accounts
  with identical storage subtries genuinely share nodes on mainnet. The candidate list is a hint;
  the refcount at sweep time is the decision.
- **Retention.** Nothing is deleted inside the reorg/witness window, so unit 01 §1.5's "unwind
  does not touch nodes" holds, and unit 12 can re-execute any in-window block.
- **Bounded batches.** `budget_exhausted()` caps deletions per wake (default 200 k rows) so a
  backlog never blocks a block commit for long.

## 2.6 Compaction = export + reimport

The leak in §2.4 has no incremental answer, so the store gets rebuilt periodically. Unit 09's
export walks the live trie from the head root, which by construction visits only reachable
nodes; reimporting produces a store with zero garbage and perfectly accurate refcounts.

Trigger: `db_size / estimated_live > 1.6`, where `estimated_live` is tracked incrementally as
`Σ(puts) − Σ(swept)` in `meta`. Emit it as a metric from day one — design §12 R3 is that this
is the risk most likely to be discovered late.

## 2.7 Tests

- **unit** — key8 agreement: `key8(h) == zilkworm::hash_key8(h)` for random hashes, so the host
  store and the witness MPHF cannot drift apart.
- **unit, forced collision** — construct two distinct node RLPs whose keccak shares the first 8
  bytes by brute-forcing a short RLP payload (feasible: 2³² tries for a birthday hit on 8 bytes
  is too many, so instead inject a `--test-key8-mask` that truncates to **2 bytes**, making
  collisions trivially producible, and run the whole `get_node`/`find_exact`/sweeper suite under
  it). This is the only practical way to cover the `n > 1` branch and it must be in CI.
- **unit** — refcount arithmetic over a scripted link/unlink sequence including re-link after
  unlink-to-zero within the retention window.
- **integration** — 1 000 blocks of synthetic trie churn; assert every node reachable from the
  head root is present, and that `db_size` growth per block converges rather than diverging once
  the sweeper catches up.
- **integration** — the leak is *characterised*, not asserted away: run a workload with heavy
  selfdestructs/cascade deletes, measure leaked rows, and record the number in the test as a
  regression baseline so a future change that makes it worse is visible.
