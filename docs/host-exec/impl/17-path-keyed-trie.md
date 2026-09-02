# Unit 17 — Path-keyed trie store, and accounts resolved from the trie

Supersedes the node-store keying in design §6.3 and the flat-accounts table in §7.2.
Motivated by the churn measured in design §6.3.1: 93% of node writes replace a node
the same block unlinks, and persisting 536 nodes of net-new state costs 7,622 random
inserts — 14x write amplification that GC cannot remove.

## 17.1 What changes, and what deliberately does not

| | before | after |
|---|---|---|
| node store key | `hash[0..7]` + full hash in value | `owner(6) ‖ packed_path ‖ len(1)` |
| account data | flat `AccountRow`, duplicated in the trie leaf | trie leaf only |
| accounts table | `addr(20) -> AccountRow(~26 B)` | `addr_key8(8) -> addr_rem(12) ‖ owner(6) ‖ depth(1)` |
| witness format | hash-keyed MPHF blob | **unchanged** |
| guest `find_node_rlp(hash)` | MPHF lookup | **unchanged** |

The last two rows are the constraint that shapes everything else. The guest resolves
nodes out of a hash-keyed MPHF blob with no room for a path, and the MFBD format is
what the prover consumes. So path-keying is a **host-DB-only** concern: the path
parameters exist under `#ifdef HOST_EXEC` and feed only the DB fallback. A node the
guest finds in the blob never consults a path.

This is also why the change is safe to make incrementally — every stage below is
verifiable against real mainnet blocks with the witness service, because the witness
side is untouched.

## 17.2 Why the account must be resolved *from* the trie

Today the account exists twice: as an `AccountRow` in the accounts table, and as RLP
inside its trie leaf. Nothing enforces agreement. That is seam D, and it is the seam
that produced the two worst defects of the build so far — `account_storage_root()`
rebuilding from touched slots only (§8.3), and the native-endian balance mismatch that
a test comparing my code against my own fixture could not see (§8.1).

Making the leaf the single copy removes the seam by construction: there is no second
value to disagree. `storage_root` in particular becomes unforgeable — it is whatever
the leaf says, and the leaf is what the root commits to.

The cost is that a plain account read becomes a trie read plus an RLP decode instead of
a memcpy. §17.6 covers why that is affordable.

## 17.3 The node key

```
owner_id : 6 bytes, big-endian.  0 = the account trie.
packed   : path nibbles, 2 per byte, high nibble first.  ceil(len/2) bytes.
len      : 1 byte, nibble count 0..64.
```

Key length is `7 + ceil(len/2)`, so 12 bytes at a typical depth of 9 and 39 bytes at the
64-nibble worst case.

**Ordering is path-major on purpose.** `len` goes last, not first, so all nodes under a
common prefix sort together and a subtree is one contiguous range. That gives:

- dropping a deleted account's storage trie = one range delete on the `owner_id` prefix,
  which is exactly the operation refcounting could never do correctly (§2.4's leak);
- the live-set walk in §2.6 becomes a sequential scan instead of 330M random reads;
- a fold writes a root-to-leaf path, whose keys share a prefix and land on adjacent
  pages rather than scattered across the whole keyspace.

`len` also disambiguates the pack: path `[1]` and path `[1,0]` both pack to `0x10`.

### Why an owner id rather than the address hash

Keying storage nodes by `addr_hash(32) ‖ path` costs 32 bytes of key on every storage
node. At §7's ~1.4 nodes/slot and ~1.3 B slots that is ~1.8 B nodes, so ~58 GB of pure
key overhead against ~11 GB for 6-byte ids — a 47 GB difference for one indirection.

An 8-byte fingerprint is **not** an option here: two accounts colliding would share a
storage namespace and silently corrupt state. At 330M accounts the birthday probability
is ~0.3%, which is not a risk worth taking to save 2 bytes. Ids are exact.

Ids come from a monotone counter in `Meta`, allocated on an account's first storage
write and held in the accounts index. A deleted account's id is **retired, never
reused** — reuse would resurrect stale nodes if a range delete were ever incomplete.
6 bytes gives 2.8e14 ids, so retirement is free.

**Deferred to stage 3, deliberately.** Ids need a counter, an allocation point, a
retirement rule and a second lookup, and stage 3 is already rewriting the accounts table
that will hold them. So stage 2 uses `keccak(address)` directly as a 32-byte owner:
exact, collision-free, needs no allocation, and keeps stage 2 about whether path-keying
is *correct* rather than about how small it can be. The 47 GB is a size win claimed in
stage 3, not a correctness precondition for stage 2.

## 17.4 Reconstructing a node's path

The three read sites need the path of the node being fetched:

| site | path |
|---|---|
| `grid_mpt.cpp:400` root | empty |
| `fold_unfold.hpp:579` branch child | `path_to(line) ‖ [child_nibble]` |
| `grid_mpt.cpp:211` extension child | `path_to(line) ‖ ext.path` |

`path_to(depth)` needs no new state. The grid is a stack along one root-to-leaf path and
every line already records how it was reached:

```
path_to(d) = path_to(line[d].parent_depth) ‖ transition(parent -> d)
transition = parent.kind == kBranch ? [line[d].parent_slot]
                                    : parent.ext.path        // whole ext path
```

Walking up from `d` costs O(depth), about 9 steps, and terminates at depth 0.

**The dangerous alternative, rejected.** `search_nibbles_[0 .. line.consumed)` looks like
a free answer and is wrong exactly where it matters. `seek_with_last_insert` folds lines
that have *diverged* from the current search key, so during a fold those lines' paths
follow the previous key while `search_nibbles_` holds the new one. Any scheme reading the
path out of `search_nibbles_` is correct on inserts and silently wrong on the cascade
folds that produced last night's absent-slot investigation. `consumed` is still useful as a cross-check, but **not** as
`path_to(d).len == consumed` -- that relation is wrong, and the check found it
immediately. `consumed` is cumulative *through* a node: the parent's cumulative plus
what the node itself consumes, which is 1 for a branch, `ext.path.len` for an extension,
and 0 for a leaf (a leaf's own remaining path lives in `leaf.path` and is not counted).
`insert_line` and `transform_line` both derive it that way. So the correct invariant is

```
path_to(d).len == grid_[d].consumed - own(d)      own = 1 | ext.path.len | 0
```

Leaves also admit a check against something outside the fold's own bookkeeping, which is
worth more than any self-consistency test: every account and storage key is exactly 64
nibbles, so

```
path_to(leaf).len + leaf.path.len == 64
```

**Measured, and one real disagreement found.** Over a 1,397-block soak the leaf
64-nibble check never failed, but the `consumed` cross-check disagreed **twice** — once
each in blocks 25797362 and 25797735, out of ~22k and ~30k checks in those blocks. Both
blocks still produced the correct state root. An earlier 32-block sample showed zero,
which is exactly how a 1-in-25,000 event hides.

Both had the same shape: the line is an extension, and the walk was longer than
`consumed - own` by exactly 1. Dumping the ancestor chain settled it:

```
d=3 ext    pd=2 ps=10 cons=4 own=2   <- flagged
d=2 branch pd=1 ps=2   cons=3 own=1
d=1 branch pd=0 ps=2   cons=2 own=1
d=0 branch pd=0 ps=0   cons=1 own=1
```

`d=2` is a branch at path-length 2, so it consumes nibble index 2 and its child at slot
10 *must* begin at nibble 3 — which is what the walk returns. For `consumed(d=3) = 4`
with `own = 2` to be right, the extension would sit at nibble 2, the same position as its
own parent. Impossible. The fold's own recurrence agrees:
`consumed(d) == consumed(parent) + own(d)` gives `3 + 2 = 5`, not 4.

**So the walk is right and `consumed` is stale by one.** That recurrence is now the
discriminator the check itself applies, rather than a judgement made once by hand: a
disagreement where `consumed` contradicts its own parent is counted as `consumed_drift`,
and only a disagreement where `consumed` is self-consistent counts as `walk_bad`. Both
observed cases report `blame: consumed`, and `walk_bad` is zero. Conflating them would
have let a stale counter masquerade as a broken walk, or worse, let a genuinely broken
walk hide behind "we looked at one of these once and it was fine".

**The drift was a real bug, now fixed.** Three occurrences and the ancestor-chain dump
localised it exactly. In every case each ancestor satisfied
`consumed(d) == consumed(parent) + own(d)` and only the extension line did not, and in
every case that extension had `path.len == 2` while its `consumed` reflected 1.

The cause is the extension→extension merge in `fold_line`:

```cpp
if (grid_line.kind == kExt && parent.kind == kExt) {
    parent.ext.path.append(grid_line.ext.path);   // path grows by N
    // ... parent.consumed never advanced
```

An extension's own contribution to `consumed` *is* its path length, so absorbing N
nibbles has to advance `consumed` by N. It never did. The leaf→extension merge
immediately below is correct only incidentally: it routes through `transform_line`, which
recomputes `consumed` from scratch.

Why it never corrupted a root: the stale line was always folded immediately afterwards,
so nothing read the bad value. But it is not cosmetic — `seek_with_last_insert` bounds an
LCP with `consumed` and derives `search_nib_cursor_` from it, so a stale value that did
survive to a seek could mis-position it. The path cross-check disagreed roughly once per
700 mainnet blocks, which is how a latent bug of this shape stays invisible: it is far too
rare for a fixture, it produces correct output every time, and only a second independent
computation of the same quantity exposes it.

Fixed by advancing `consumed` with the append, plus a bounds check —
`nibbles64::append` carries `[[assume(len + other.len <= 64)]]`, so overflowing it is
undefined behaviour rather than truncation. Verified by replaying the three blocks that
drifted: all now report `drift=0`, all still VALID, and their `hash`/`pos` node counts are
unchanged, confirming the fix altered bookkeeping and not trie structure.

§17.4 is validated for its own purpose: stage 2 can key the store off `path_to`. The
end-to-end confirmation arrives with stage 2 itself, where a row is read back by path and
its stored hash compared against the reference the walk followed — a check that needs no
second counter to agree with.

## 17.5 Staging, and how each stage proves itself

The load-bearing assumption is §17.4 — that the reconstructed path always names the node
actually being read. Stage 1 exists to falsify that before anything is built on it.

**Stage 1 — path plumbing, store unchanged.  DONE, validated.** Compute `(owner, path)` at all three read
sites and at the sink. Store every node under **both** its hash key and its path key. Read
by path, then verify `keccak(value) == expected_hash`.

That dual-keying *is* the test, and it is a good one: a path-reconstruction bug cannot
hide, because a wrong path either misses (falls back to the hash key, counted) or returns
a node whose hash disagrees. Both are loud, and both are exercised by 7,622 node writes
and comparable reads on every real mainnet block the service already processes. A
synthetic test cannot reach the fold shapes that matter here; the live chain does, ~500
blocks an hour.

Exit criterion: several hundred consecutive blocks with zero path misses and zero hash
mismatches. Then the hash key comes out.

**Stage 2 — read and write by position.  DONE, validated.** Every node read now goes
through `DirectState::find_node_at(owner, path, expected_hash)`, in the order blob ->
path row -> hash row, and the importer writes rows at their real positions by walking
down from the state root (`witness::for_each_node`). Three GridMPT read sites feed it
through one helper, `fetch_child_`, so they cannot disagree about what a node's position
is: a branch child adds one slot nibble, an extension child adds the whole extension
path, the root adds nothing.

Measured over 26 consecutive mainnet blocks: **288,201 path-keyed reads, 0 hash
fallbacks, 0 position mismatches**, every block VALID.

This is the check §17.5 was really after, and it is much stronger than the `consumed`
cross-check: every read compares the *content* found at a position against the hash the
walk was following. A wrong path cannot survive it — it either finds no row or finds the
wrong node, and both were counted separately and both are zero. 288k content checks
settle §17.4 in a way no length comparison could.

It also caught a real bug that roots alone would never have surfaced. `path_hash_bad`
initially came back at ~2% of reads, tracking the number of accounts holding storage
almost exactly (156 bad against 426 accounts). Cause: `set_owner` was called *after*
`reset()`, but `reset()` calls `init_from_root`, which reads the trie's root node — so
every storage trie's root read was issued in the *previous* account's namespace. It
resolved through the hash-keyed fallback, so every root stayed correct and every block
stayed VALID. Only the counter showed it. That is exactly the class of defect the
migration fallback was there to absorb, and exactly why the fallback had to be counted
rather than merely present.

With fallbacks at zero the hash-keyed node table is now dead weight for the trie walk,
and dropping it is mechanical.

**Stage 2b — drop the hash key.** Node rows keyed by path alone; the hash stays in the
value as the integrity check. Refcounts, the sweeper, and block-tagged GC all delete —
an in-place update has no garbage to collect. Verify by replaying the same blocks.

**Stage 3a — read an account from the trie, and check it against the flat row. DONE.**
`lookup_trie` descends the path-keyed store to a key's leaf, checking every row's stored
hash against the reference its parent held, so a wrong position cannot be mistaken for a
hit. `DbHostBackend::get_account` now performs that descent alongside its normal flat
read and compares all four account fields; the flat row is still the answer.

Over 25 consecutive mainnet blocks: **18,787 agreements, 0 value disagreements, 0
presence disagreements, 4 unresolved.** Comparing two independent sources on real chain
data is the only check that can catch a systematic error in either — a fixture I wrote
would agree with a reader I wrote for the same wrong reason.

### The 4 unresolved lookups, and why they reorder the plan

All four were `missing_node` on accounts the flat table also reports absent, three rows
down. Two causes were possible: Erigon's witness omits the node, or the path-keyed import
skipped a node it did have. These are cheaply separable, because the hash-keyed table
holds *every* node in the witness — so the check asks it. All four came back
`in_hash_table: false`.

So the witness genuinely does not contain them, and it is right not to: a *read* of an
absent account that leads to no write needs no trie evidence, because the trie does not
change at that position and the root computation never visits it. Nothing materialises
that subtree. The flat table sidesteps the question by simply having no row.

That is benign here but it inverts the remaining order. **A witness-fed store cannot make
the trie leaf authoritative for accounts**: an absent-account lookup would return
"missing node" where it must return "absent", and no amount of care in the reader fixes
missing data. Only a full state store can answer absence by descent.

So stage 3b (the new `addr_key8` index, owner ids, and retiring the flat account row)
depends on **unit 09**, rather than preceding it as §17.5 originally had it. Unit 09 comes
next. The witness-fed service keeps its flat table permanently — which is consistent with
§15.7: that configuration is the only one where an incomplete store is exercised at all,
and it earns its keep by finding exactly this class of thing.

**Stage 3b — accounts from the trie (needs unit 09).** New accounts index, owner-id allocation, account
reads resolved through the leaf. Verify against stage 2 on the same blocks: identical
roots, and the flat table removed only once they agree.

**Stage 4 — unit 09** on the stage-3 schema.

Stages 1 and 2 are pure host-DB work and cannot affect the guest. Stage 3 touches
`DirectState`'s read path, which is shared, so it needs the ABI guard discipline of §3.1.

## 17.6 Cost of the extra indirection

An account read becomes: index lookup (8-byte key, one page) -> path from
`depth` + `keccak(addr)` -> node read (one page) -> RLP decode. Two page touches instead
of one, plus a decode of a ~70-byte RLP list.

Three things make that affordable. The index is small enough to stay resident — 330M x
~35 B is ~12 GB, against ~360 GB of nodes. The stored `depth` makes the node read
**direct**: one read, not a 9-deep descent, which is strictly better than what unfolding
does today. And every account the block touches is read by the trie walk anyway, so for
the execution path the node is already warm; the index read is the only addition.

The maintenance obligation is the real cost: `depth` changes whenever an insert pushes a
leaf deeper or a delete lifts it. GridMPT knows when it moves a leaf, so the update is
local, but **a missed update is a wrong `depth`, which is a missing account** — a
consensus fault, not a slow read. Mitigation: `depth` is a hint, not an authority. A read
at the hinted depth that finds no leaf falls back to a full descent and repairs the hint.
That makes a stale hint a performance bug and keeps correctness resting on the trie
alone.

## 17.7 What this removes

Deleted outright once stage 2 lands: the refcount column, the unlink accounting, the
deferred sweeper, block-tagged GC, and the periodic export/reimport compaction — roughly
all of design §6.3 and §2.4-§2.6. The `NodeSink::unlink` interface goes with them; the
comment on it describing the permanent leak stops describing anything real.

That is the strongest argument for the change. It is not the 47 GB or the write
amplification — it is that an entire subsystem, whose known-incorrect corner was
documented and accepted, stops needing to exist.


## 17.8 The hash-keyed table is not redundant: it is the reorg history

§17.7 claimed refcounts, the sweeper and block-tagged GC could all be deleted once
positions are correct, on the reasoning that an in-place update has no garbage to
collect. That is true and it is not sufficient.

Dropping the per-block hash-keyed write was tried, on good evidence: `find_node_at`
counts every fallback and the count is zero across hundreds of thousands of reads
on both mainnet and hoodi. Every test that executes a chain *forward* passed. The
test that unwinds one aborted:

```
{"missing_node":"de92b136…"}  {"err":"no_rlp"}
Assertion `!storage_trie.failed()' failed
```

A path-keyed row is overwritten in place, so the superseded node is **gone**. The
hash-keyed row is what keeps it retrievable, until the sweeper drops it past the
retention horizon. Unwinding restores flat state from the undo journal and then
rebuilds the trie — and the nodes it needs no longer exist.

So the hash-keyed table has quietly been doing a second job all along. An in-place
update has no garbage, but it also has no *history*, and a reorg needs history.

The cost is real and worth removing eventually: `node_link` is a read-modify-write
per node to maintain the refcount, and a node following mainnet measured **86,669
write IOPS at 96% device utilisation**. But removing it requires an undo journal
for node rows first — recording `(owner, path, old_hash, old_rlp)` for each
superseded position, pruned on the same retention horizon — so that unwind has
somewhere to restore from. That is a single write per superseded node instead of a
read, a delete and a write, and it prunes by range rather than by refcount.

Until that exists, the write stays. §17.7's list was wrong to include the
refcount machinery without naming what would replace the guarantee it provides.


## 17.9 Unresolved: the path store is not self-consistent across blocks

Dropping the per-block hash-keyed write a second time — this time with the node
undo journal in place, so the reorg objection of §17.8 was answered — broke
something else, and the something else is more serious.

On a **freshly imported, root-verified** mainnet database (computed root equals
`f3f31fdd…`, 2,786,178,242 rows), six blocks of chained execution failed:

```
{"node_gap":{"row":"stale","owner":"dd65bac4…","path":"f65","want":"87dca704…"}}
{"node_gap":{"row":"stale","owner":"f0ea12d4…","path":"401","want":"e2fdb314…"}}
catchup: block 25804094 not valid
```

**Stale, not absent.** The position had a row; it held a different node than the
trie being descended referenced. So this is not a missing write — something is
written at that position, just from a different version of that account's storage
trie than the root the fold started from.

That points at the flat `storage_root` disagreeing with the nodes actually
stored, which is the seam-D class of bug this unit was partly meant to eliminate
(§17.2) and evidently has not, rather than anything about path keying itself.

**Why it was invisible until now.** The witness service gives every block a
freshly imported store, so a cross-block inconsistency cannot arise there — which
is where all 288k of the zero-fallback reads in §17.5 were measured. And the
chained mainnet run that executed 49,400 blocks did so with the hash-keyed table
present, where `find_node_at` silently fell through to it and produced the right
answer by a slower route. The fallback counter was the only witness, and it is
not surfaced by `z6m_node`.

**Restored the write.** It is load-bearing for two distinct reasons now: reorg
history (§17.8) and this. Removing it is still worth doing — it is a
read-modify-write per node and the largest single item in the 99x write
amplification of design §6.3.3 — but the gap has to be found first, and finding
it means answering one question: at the moment a stale position is read, does the
account's flat `storage_root` match the root of the trie actually stored under
that owner? If not, the write set is updating one and not the other.


## 17.10 Correction: the gap is real but rare, and it did not cause the failure

§17.9 drew its conclusion from a database that had been advanced five blocks by a
binary with the hash-keyed write removed, so nodes those blocks created existed
only as path rows. That contamination came from the experiment itself, and
reading it as a property of path keying was wrong.

`z6m_import --unwind-to` rolled that database back to the verified import block —
restoring the exact state root `f3f31fdd…` from the node undo journal, on real
mainnet data, which is incidentally the strongest test that journal has had. The
clean re-run says something different:

| over 100 mainnet blocks | |
|---|---|
| reads served by position | **1,141,507** |
| stale positions | **60** |
| hash-keyed fallbacks | **69** |
| blocks failed | **0** |

So the gap is real — 69 in 1.14 M reads, 0.006% — but it is nothing like the
outright breakage §17.9 described, and it was not what stopped the earlier run.
The hash-keyed table still cannot be dropped, and the reason is now a specific,
small thing to hunt rather than a structural doubt about path keying.

What the unit tests in this round establish is that the common paths are sound:
restructuring under churn, import-vs-fold layout agreement over 3,000 leaves,
seam D after every block, and destroy/recreate at the same address all hold with
zero fallbacks. Whatever produces those 60 positions is outside all four.

## 17.11 The write fixes work

Same 100 blocks, against the baseline in design §6.3.3:

| | before | after |
|---|---|---|
| blocks/min | 4.80 | **7.89** |
| MB written per block | 187.6 | **143.4** |

Mainnet produces ~5.6 blocks a minute, so the node has gone from losing 0.8 a
minute to gaining 2.3 — a catch-up that diverged now converges. The remaining
amplification is still ~75x, and the largest single item left is the hash-keyed
write, which §17.10's 60 stale positions currently block.

## 17.12 Resolved: the sink deduped by hash, and a path store cannot

§17.10 left 60 stale positions in 1.14 M reads as "a specific, small thing to
hunt". This is the hunt.

### Turning it into a measurement

The counter said reads went wrong; it could not say what the store held. So
`z6m_dbstat --walk` descends one owner's trie from its root row in a single read
transaction — a consistent MVCC snapshot, not a tear across an advancing node —
and checks every parent's child reference against the node stored at the child's
position. On hoodi at 3542412, freshly imported, 2,118 blocks in:

| | positions | stale | absent |
|---|---|---|---|
| account trie | 61,739,298 | 0 | 0 |
| one storage trie | 190,660 | 65 | 206 |

and **every one of those 271 wanted nodes was in the hash-keyed table**. Nothing
was lost. Position was.

That the account trie is spotless over 61.7 M positions while a storage trie is
not was the discriminator that mattered.

### Three hypotheses died first

Each is a test now, because a dead hypothesis with a test is worth more than a
live one without.

- **A collapse relocates a subtree.** No. In a radix trie a node's path *is* its
  key prefix, so removing an ancestor deletes intermediate nodes without moving
  the survivors. Nothing is relocated, so nothing can be left behind by
  relocation. (`path_store_test.cpp`, eight rounds of deletions forcing branch
  collapse and extension merge, zero bad positions.)
- **The import's position coverage has holes.** No. A 3,000-slot trie spanning
  inlined and stored leaves imports with complete coverage.
- **Blocks execute twice**, so a fold reads rows the earlier execution already
  advanced. No: 72 blocks, 72 distinct roots.
- **The sweep deletes live path rows.** No: it only touches the hash-keyed table.

### The cause

`CollectingNodeSink` dropped any node whose **hash** it had already seen in that
block.

That is correct for a hash-keyed store, where one row serves every position that
references it. It is wrong for a path-keyed one, where the position *is* the key.
Two contracts with the same storage layout — the same token, the same proxy,
anything deployed twice — emit the same node under two owners, and the second was
dropped, leaving that position with no row at all. Account leaves are unique per
address, which is exactly why the account trie could never hit this and why the
symptom only ever appeared in storage.

The reproduction is exact: two owners with identical tries emit **336 puts across
334 positions, and hash dedup keeps 167** — half the rows, the second owner's
root included.

The sink now keys its dedup on `(owner, path)` and a repeat overwrites in place,
so "the last emission wins" still holds without leaning on `commit_block`'s
`stable_sort` to recover it.

### Confirmed in the field

274 blocks after the fix, on the live node:

| | before | after |
|---|---|---|
| new bad positions per 274 blocks | ~9 expected | **0** |
| stale reads | 0.032/block | 1 total |

Zero new positions is the structural measure; the read counter merely agrees.

### What it costs, measured properly

`du` on the mdbx file answers a different question — the file is preallocated, so
it does not move when the data inside it does. Pages in use do:

| table | rows | MB |
|---|---|---|
| `nodes_p` | 442,573,317 | 130,982 |
| `storage` | 280,123,031 | 15,861 |
| `code` | 4,845,766 | 6,928 |
| `accounts` | 44,605,018 | 1,966 |
| `nodes` | 1,749,499 | 851 |
| total | | 157,168 |

The path store is 83% of the database. And the hash-keyed table is 1.7 M rows
against 442 M positions, because the sweep prunes it to live nodes plus recent
history — so the "fallback" that masked all of this was never a complete store.
It covers recent nodes. That a missing position's node is always found there
means the node was written recently, not that the table is a safety net.

### Why the write still cannot just be deleted

A bad row is never repaired in place: a position is only rewritten when a fold
descends through it *and* the node there changes. So the 275 positions this
database already carries outlive the fix, and `--no-hash-nodes` would turn all
275 into failures at once.

The order is therefore: stop the accrual (done), round-trip the database through
its own export to rebuild every trie from flat state (`hoodi-selfheal.sh` — a
repair rather than a resync, since flat state was never the part that was wrong),
walk to confirm zero, then flip the flag. `z6m_dbstat --walk` is the gate on that
last step and it is a real gate.

### The write is off

Running with `--no-hash-nodes` from block 3543591 on hoodi.

What made it safe to try, beyond the counter: every node read under `HOST_EXEC`
goes through `fetch_child_`, which builds the position from `path_to` and calls
`find_node_at`. The two remaining hash-only call sites — one in `grid_mpt.cpp`,
one in `fold_unfold.hpp` — are both inside `#else` branches for the guest path,
which reads an in-memory node store and never touches the database. So there is
no read left without a position to try first, and the only route to a hash
lookup is a `path_to` failure, which is a defect that should fail loudly rather
than be answered by content.

The evidence that cleared it:

- the import writes **no** hash-keyed rows at all, so the entire catch-up after
  the self-heal already ran with no fallback available;
- ~250,000 position reads, 0 stale, 0 by hash;
- the trie that carried 64 stale and 211 absent walks clean;
- the mechanism is understood and has a reproduction test.

It is reversible by restarting without the flag, and the pre-heal database is
kept, so the cost of being wrong is a restart rather than a resync.

### What it bought

Two 15-minute windows on the live hoodi node, `write_bytes` from `/proc/<pid>/io`
divided by blocks executed:

| | blocks | written | per block |
|---|---|---|---|
| hash-keyed write on | 66 | 607 MB | **9 MB** |
| hash-keyed write off | 73 | 278 MB | **3 MB** |

A third of the write volume, which is a much larger effect than block-size
variation across ~70-block samples can account for, and `write_bytes` counts the
log too — so the real ratio is if anything better than 3:1.

Worth being clear about which resource this saved. The hash-keyed table was 851
MB against `nodes_p`'s 130,982 MB, so it was never a storage problem; the sweep
kept it to live nodes plus recent history. What it cost was a read-modify-write
per node per block, and that is what went. Design §6.3.3's amplification figure
should be re-measured against this.

**The rows already there are frozen, not reclaimed.** `commit_block` skips
`node_link` *and* `node_unlink` under the flag, so existing hash-keyed rows keep
their refcounts forever, `gc` gets no new candidates, and `sweep` has nothing to
find. On the hoodi node that is 263,760 rows and 129 MB sitting still.

That is deliberate for now rather than an oversight: those rows are the only
remaining recovery for any position written before the flag went on, so
reclaiming them would remove the net at exactly the moment it is still worth
having. They can go once a database has been imported clean and run from the
start with the write off -- at which point there are none to reclaim anyway, and
the right fix is that no new database ever grows them.
