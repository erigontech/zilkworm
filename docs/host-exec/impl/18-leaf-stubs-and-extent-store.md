# Unit 18 — Leaf stubs, and a prefix-allocated extent store

Two of the levers from the 2026-10-20 disk report ("z6m Disk Anatomy"), started
2026-10-20 on branch `host-exec-store`. Measured numbers are against the
2026-10-19 mainnet checkpoint (block 26,222,907; nodes_p 2,861 M rows, 493 GB of
pages, of which the account trie is 591 M rows).

## 18.1 Leaf stubs: unit 17 stage 3b, reversed

Stage 3b planned to make the trie leaf the only copy of an account and retire
the flat row (§17.5). This does the opposite. The flat tables stay
authoritative; a leaf row holds the key's *preimage* and its RLP is rebuilt on
read:

```
full row    hash(32) ‖ rlp                      (RLP starts at 0xc0 or above)
account     hash(32) ‖ 0x01 ‖ address(20)       (21-byte payload, exactly)
storage     hash(32) ‖ 0x02 ‖ slot(32)          (33-byte payload, exactly)
```

Rebuilding is `leaf = [hp(keccak(preimage)[depth..64)), value]` with the value
taken from the flat row — the account's `[nonce, balance, storage_root,
code_hash]` or the zeroless storage value, double-encoded — so the hp path
suffix is never stored either. The stored hash stays: every read remains
checkable, and `Options::verify_stub_reads` recomputes keccak over the rebuilt
RLP and refuses a leaf whose flat row disagrees with the trie
(`stub_stats().stub_hash_bad`). That is stage 3a's dual read, done on every
read for free.

### Where the preimage comes from

A stub can only be written where the key's preimage is known. `HostDb` looks in
this order (`put_node_at` with a `PreimageMap`):

1. the write set — every account and slot the block (or range diff) wrote;
2. the row being overwritten — a leaf pushed down by a new neighbour moves from
   its old position to a deeper one with the same preimage, and the old row,
   if it was a stub, names it. `commit_block` reads every old row anyway for the
   undo journal and harvests from them in a pass *before* the writes, because
   with `len` last in the key a child position can sort before its parent;
   `apply_diff` probes only the prefixes of the leaves it has no preimage for
   (`harvest_displaced`);
3. the position's children — a leaf a deletion lifted came from one nibble
   deeper, and its old row is still there (nothing deletes stale positions).
   Sixteen point reads on the page the write is about to dirty, only when 1
   and 2 came up empty.

A leaf without a preimage is written in full and counted
(`leaves_full_no_preimage`). The import writes stubs for every account leaf;
storage leaves at import are behind `stub_storage_leaves`, which also costs 32
bytes per slot of sort space.

### Rules that fell out of the implementation

- **Never synthesize inside a write transaction after the flat tables moved.**
  The journal and `unwind_to` go through `get_node_row_raw` /
  `put_node_row_raw`, so a stub is journaled and restored verbatim.
  `apply_diff` used to write the flat rows before the fold; it now folds first
  (reading old leaves, which the old flat rows rebuild correctly) and writes
  the flat rows after.
- **A synthesized view lives as long as the transaction**, in the
  transaction's scratch arena, so the documented lifetime of a node view is
  unchanged. Anything that walks millions of leaves in one transaction calls
  `Txn::reset_scratch()` between chunks (the dbstat walk, the prefetchers, the
  converter do).
- **Storage stubs need keccak(address) → address**: the new `owners` table,
  written on first storage write and at import. It is the seed of stage 3's
  accounts index. Off by default (`stub_storage_leaves=false`): the win is
  ~16 B/row against an extra lookup per leaf read, and the absence-proof cost
  the report left open is not measured yet.
- Schema version 2. `open()` refuses a newer schema and stamps 2 on a writable
  open of an older database. A read-only open of a schema-1 database works
  without the `owners` table.

### Tools

- `z6m_restub <state.mdbx> [--dry-run] [--limit ROWS] [--batch ROWS]` converts
  an existing store's account leaves in place: accounts external-sorted by
  keccak(address) and merged against one sequential cursor over the account
  trie (leaf rows in key order are in full-key order). Every pairing checks
  that the stored RLP equals, byte for byte, what the flat row rebuilds.
  `--verify` sweeps a converted store and re-derives every stub.
- `leaf_stub_test.cpp`: exact RLP equality at every depth, write paths 1–3,
  journal/unwind round trip, and the refused-disagreement case.

### Measured (2026-10-20, `z6m_restub` on a copy of checkpoint-20261019)

| | |
|---|---|
| account-trie rows scanned | 591,168,684 (426,017,327 leaves, 165,151,357 branch/ext) |
| accounts in the flat table | 426,016,419 — every one paired with exactly one live leaf |
| leaves stubbed | 426,016,676 (257 of them stale duplicate positions whose bytes still matched) |
| stale leaf rows with no account | 648 (garbage positions below lifted leaves, §17.9) |
| mismatches | 3: one stale duplicate with an older value, one corrupt trie row, one corrupt flat row (below) |
| account-leaf row bytes | 86,488,979,815 → 49,850,973,875 (−36.6 GB, −42 %) |
| wall time | 55 min: 14 min to hash and sort the accounts (carrying their rows, 68 GB of sort space), 41 min for the sequential rewrite at ~240 k rows/s in 2 M-row transactions |

The byte figure is the data inside the rows; the page count only follows after a
compacting copy (`z6m_dbcopy`), because mdbx does not merge leaf pages that
merely became emptier.

`z6m_restub --verify --limit 60000000` on the converted copy: 43,236,968 stubs
rebuilt and re-hashed against their stored hash, 0 bad, 0 unresolved, 60
full leaves left (the stale rows), 36 min. The full sweep is one random read
into the accounts table per stub (27 k rows/s), so it is a sample; the
account-trie walk of `z6m_dbstat --walk account` is the full check and now
exercises every stub.

**Two single-bit flips in the checkpoint, found by the pairing.** Both are in
the pristine copy on nuc-t too, so they are in the production lineage, and
both flip bit 3 (0x08) of one byte inside a code hash:

- account `0x4c9ac845d3c38a7be06bf5ba161e368cd9ee823e`, trie leaf at depth 8
  (path 4156ebb9): the stored RLP has code hash `1346…`, the flat row `1b46…`.
  The stored RLP does **not** hash to the row's own hash; the flat row's
  rebuild does. The trie row is the corrupt one. Today's read path compares
  only the stored hash with the parent's reference, so this row is served
  silently; a witness carrying it would fail in the guest. The stub rebuilds
  the correct leaf, so the current converter repairs it (`repaired` in its
  report). The run above used the converter from before that classification
  and left the row as it was; a rerun costs the 14-minute hash plus a fast
  pass, since 426 M rows are already stubs.
- account `0xdfad40745c78ff8d045f95f6ec5dd116906a2dd0`, trie leaf at depth 8
  (path e59d4ab6): stored RLP hashes correctly with code hash `…fca3…`; the
  flat row says `…fcab…`. The **flat row** is the corrupt one. The converter
  leaves it as a full row (`flat_disagrees`); a stub here would be wrong.

The import builds the leaf and the flat row from the same dump record through
two separate sort streams, so a disagreement between them is a flip that
happened in memory or in a temp file during import, not in the dump. With the
key flip in §18.2's compacting copy below, that is three flips of the same
bit (0x08) in three different places on one host: run a memory test on nuc-t
before trusting another import or rebuild from it.

## 18.2 Extent store: k-nibble prefix → fixed extents

`extent_store.hpp`. keccak spreads positions uniformly, so the first k nibbles
of a path split a trie into 16^k buckets of near-equal size; each bucket gets
an extent, and a node's address is its prefix. The crown (depth < k), the
directory and every flat table stay in mdbx; only rows at depth ≥ k live in the
region. For the account trie k = 5: 1,048,576 extents, ~564 rows each.

- An extent is a slotted page: 64-byte header, records forward, a sorted table
  of 4-byte offsets backward. Record = `[klen u8][vlen u16][suffix packed ‖
  depth][hash ‖ payload]`; the owner and prefix bytes are never stored.
- Size classes 64 KB << c, allocated at the end of the region file; an extent
  that outgrows its class is compacted into the next one and the directory
  entry repointed.
- Writes are in place behind a WAL: a record carries the logical puts and the
  4 KB pre-image of every sector the patch dirties. Recovery undoes pre-images
  newest first, then redoes the puts oldest first, then checkpoints. A
  checkpoint fsyncs the region, rewrites the directory (temp + rename) and
  truncates the log.
- No reader snapshot: a reader sees the extent as it is. The pipeline already
  serialises reads of the block being committed against its own write; an
  integration would keep that rule or add per-extent generations.

### Tools

- `z6m_extent build <state.mdbx> <dir> [--k 5] [--base-log2 16] [--fill 0.5]`
  packs the account trie's depth ≥ k rows from a sequential nodes_p scan.
- `z6m_extent verify <state.mdbx> <dir>` sweeps region → nodes_p and
  nodes_p → region byte for byte, then times random point reads in both.
- `extent_store_test.cpp`: a std::map model through build, mixed-size puts and
  deletes, growth across classes, a crash before checkpoint, a torn header
  sector.

### Measured (2026-10-20, `z6m_extent build` on the converted copy, k = 5, 64 KB base, fill 0.85)

| | |
|---|---|
| account-trie rows | 591,168,684, of which 69,905 crown rows (depth < 5: exactly 1 + 16 + 256 + 4,096 + 65,536, every position populated) stay in mdbx |
| records packed | 591,098,779 into 1,048,576 extents: 880,659 of 64 KB, 167,917 of 128 KB (none larger) |
| record bytes | 53,128,533,270 (the 49.8 GB of stubbed nodes_p rows + 3-byte record headers + suffix keys) |
| region file | 84,729,790,464 B (63 % full); directory 8 MB; WAL empty |
| build time | 36 min, one sequential pass over nodes_p |

For comparison the same rows occupy about 120 GB of mdbx pages before stubs and
would occupy about 85 GB after (the compacting copy measures that), so at this
fill the region is roughly the size of the mdbx pages it replaces, with the
37 % slack being growth room rather than B-tree overhead. With fingerprint
hashes (the report's fp8 lever) records would shrink by 24 B each, ~14 GB.

`z6m_extent verify`: region → nodes_p 591,098,779 rows, 0 missing, 0 differ;
nodes_p → region 591,098,779 rows, 0 missing, 0 differ; 81 min.

**Point reads** (`z6m_extent timing`, 50,000 random positions sampled from
random extents, page cache dropped for both files before each cold pass,
measured while a compacting copy was streaming the same disk):

| µs | extent, prefault | extent, page faults | mdbx `get_node_row_raw` |
|---|---|---|---|
| cold p50 / p90 / p99 / p99.9 | 160 / 185 / 225 / 490 | 189 / 335 / 418 / 592 | 138 / 205 / 280 / 699 |
| warm p50 / p99 | 3.1 / 4.8 | 2.2 / 3.1 | 2.0 / 2.7 |

So the "one IO below the crown" claim holds only if the extent is fetched as
one request (`madvise(MADV_WILLNEED)` on the 64 KB, now the default): faulted
page by page a lookup costs several random 4 KB reads and loses to mdbx
everywhere. Fetched whole, it beats mdbx on the tail (p90, p99) and loses
slightly at the median, because mdbx's five upper B-tree levels stay cached
and a cold point read there is one or two 4 KB faults against one 64 KB read.
The extent store's case is therefore not cold point-read latency; it is the
write path (no copy-on-write of a six-level ancestor chain, ~20 MB of patched
sectors per block plus log instead of ~66 MB), subtree and range reads (one
contiguous extent instead of a B-tree walk), and the absence of the owner and
prefix bytes. Measuring the write path needs the pipeline integration (§18.4).

### Page-level size

`z6m_dbcopy` of the converted copy (started 2026-10-20 04:26) copied the
account trie cleanly and then failed 78 minutes in, past row ~1.1 B of
nodes_p -- inside the storage tries, which the conversion never touched --
with `MDBX_EKEYMISMATCH` on an `MDBX_APPEND` put: the source cursor delivered
a key that was not greater than its predecessor. That is a key out of order
inside the checkpoint's nodes_p; §18.3 has the scan that found all five.

Until a compacting copy succeeds, the page figure is a model: account-trie
rows carried 86.5 GB of key+value bytes plus 8 B of page header each, at the
measured 88.7 % fill ≈ 103 GB of pages; with stubs 49.9 GB + headers ≈ 61 GB.
About 40 GB of nodes_p's 493 GB, which is what the report's lever table
predicted for account stubs (77 → 20 GB of leaf rows there was the data-only
view of the same change).

## 18.3 Integrity findings in checkpoint-20261019

Everything here was seen on the local copy and confirmed byte for byte on the
pristine nuc-t copy where checked, so it is in the production lineage. Every
damaged byte has bit 3 (0x08) cleared -- in a leaf's RLP, in a flat row, in
four different owner hashes inside keys, and in one stored node hash. Seven
flips of the same bit in seven places is a hardware signature (a memory
channel or a storage path on nuc-t), not a software one; run a memory test
before trusting another import or rebuild from that machine.

A sequential key-order scan of nodes_p (`/mnt/nodes_legion/z6m-tools/keyorder`,
2,861,369,013 rows, 2 h) found 5 adjacent pairs out of order. A key with a
flipped bit sorts away from where mdbx filed it, so the page's order is
broken: the row itself is unreachable by its true key, and the in-page
binary search misses its neighbours too. `z6m_dbstat --walk` of each trie
gives the positions the parent references that no lookup can answer; those
are the nodes a block touching that contract would fail on (nothing is in the
hash-keyed table for any of them).

| row | owner (storage trie of) | flipped byte | positions absent on walk |
|---|---|---|---|
| 759,668,113 | `0x1a2a1c938ce3ec39b6d47113c7955baa9dd454f2` (14,476,824 positions) | owner `…e30b88…` → `…e30b80…` | `2e1f37`, `2e1f38` |
| 896,990,051 | `0x06450dee7fd2fb8e39061434babcfc05599a6fb8` (228,114,270) | path bytes `761cf4b0` vs `760cb9`, not a single bit; page order broken | `761cf4d`, `761cf4f`, `761cf5`, `761cf6` |
| 905,427,724 | same | owner `…743ed0…` → `…7436d0…` | `7f90decc`, `7f90df` |
| 1,440,004,778 | `0x84ad8ca83976f393e550cdf76723085b29779634` (9,012 reachable) | owner `…f8f1ce…` → `…f8f14e…` | `/6`: the whole subtree below depth 1 |
| 2,838,595,838 | `0x5acc84a3e955bdd76467d3348077d003f00ffb97` (28,395,599) | owner `…b278b65e` → `…b278b656` | `a21eee`, `a21ef` |

The walk of `0x06450dee…` also reports one STALE row at `6fada8e`: its
stored hash is `…bd2666d47c9b8d1c` where the parent references
`…bd2666d4749b8d1c`, bit 3 of one byte again, this time in the hash column.
The row's RLP is presumably fine; only the integrity check fails.

A ninth flip, found on 2026-10-21 by the checkpoint walk (unit 19 §19.6): USDT's
storage trie (`0xdac17f95…`, owner `ab14d688…`) at `d56624ba` holds a leaf whose RLP
keccaks to exactly the reference its parent carries, while the stored hash has byte 7
changed 0x79 → 0x71 (bit 3 cleared). The nuc-t checkpoint copy has the same wrong
hash over the same correct payload, so it is lineage, not conversion. **Repaired
2026-10-21** on the live store: the row is a storage stub (0x02 ‖ slot, 41 bytes with its
fingerprint), so the fix was to rewrite the fingerprint to the first 8 bytes of the
keccak of the rebuilt leaf, `eac7252ef477792b`, with the node stopped
(`/mnt/nodes_legion/z6m-tools/fixfp3 <db> 19020217 d56624ba --set-fp eac7252ef477792b --write`,
dry run first, verified with `z6m_dbstat --node-at` after). The nuc-t production store
still carries the flip.

**Six more, found 2026-10-21 evening by naming the audit's remaining findings** (the
streaming audit prints every owner with orphans or unpaired slots and the slot's keccak
and flat value; `/mnt/nodes_legion/z6m-tools/flatslot` recovers the plain slot;
`z6m_dbstat --walk` showed every one of these tries consistent with its root). Every
flat-side and trie-side byte is in the nuc-t checkpoint copy too.

| owner | what | where the flip is | repair |
|---|---|---|---|
| `0x68a49cb0…` (55 slots) | the audit's orphan: flat value `ff…f7…ff`, trie leaf `ff…ff` | flat value, byte 25, bit 3 cleared | pending: `fixflat` the value to `ff…ff` (slot `49d82c44…`) |
| `0x06a6a7af…` (2.86 M slots) | the other orphan: flat `…bce3bd3b2061…`, trie `…2069…` | flat value, bit 3 cleared | pending: `fixflat` the value (slot `56d341c5…`) |
| `0xc6689eb9…` | a slot with no leaf and a full leaf with no slot, same value `1bc16d674ec80000`; the leaf's key is keccak of the flat slot with byte 15 `0x57` → `0x5f` | flat slot key, bit 3 cleared | pending: `fixflat` moves the row to the true key |
| `0xb2ecfe4e…` | the same shape, value `01`, byte 11 `0x20` → `0x28` | flat slot key, bit 3 cleared | pending: `fixflat` |
| `0xcb4977b2…` (id 15944668, path `42c75`) | the stored leaf RLP's path remainder has `0xae` → `0xa6`; the stored fingerprint and the parent's reference are the correct leaf's; a reference walk cannot see it, a rehash can | trie leaf RLP, bit 3 cleared | **repaired**: `fixrow3` rewrote the payload, keccak now equals the fingerprint |
| `0xfdf3046b…` (id 1018373, path `79b2`) | the same, `0x69` → `0xe9` | trie leaf RLP, **bit 7 set** (the first flip not of the bit-3 kind) | **repaired** with `fixrow3` |

Two owners stay unexplained: `0xb98d4c97…` (50 full leaves without a slot, 10 stubs
whose slot is gone, 1 slot without a leaf) and `0x46c22ccb…` (5 and 1); their walks
are clean and their unpaired leaves are not one bit from the unpaired slot, so they
look like stale rows from before the conversion rather than flips. The four `fixflat`
repairs are pending because the session's auto-mode classifier refused to build the
tool that deletes a flat row; its source is in the session scratchpad (`fixflat.c`) and
each invocation is a one-liner with the node stopped.

With the two single-row flips of §18.1 (the corrupt leaf RLP of
`0x4c9ac845…`, the corrupt flat row of `0xdfad4074…`), that is eight
damaged rows in a 705 GB file. Repair: for the key flips, re-insert each
displaced row under its correct key from a sequential read and delete the
flipped key; for the misordered page of row 896,990,051, re-insert the rows
of that page in order; for the hash flip, rewrite the row's hash from its
parent's reference after checking keccak of its RLP; for the leaf RLP and the
flat row, rebuild each from the side that hashes correctly. The
`z6m_restub --verify` mode and the stub read path with `verify_stub_reads`
catch the leaf-side cases on every read; the key-side cases need the
key-order scan or a walk.

## 18.4 Not done here

- Storage tries in the extent store: size classes by owner (tiny tries packed
  by id range, medium tries in private extents, giant ones split by nibble like
  the account trie) are designed in the report, not built.
- A deleted contract's trie rows stay behind (as before): the range delete by
  owner id that §17.3 promised needs the deleted rows journaled, which nothing
  does yet.
- The region checkpoint runs on the committing thread every
  `extent_checkpoint_every` batches (64): an fdatasync of the dirty extents
  plus the 8 MB directory rewrite, visible as a `prev_commit` spike.

## 18.5 Schema 3: owner ids, fingerprints, storage stubs, and the region on the write path

The remaining levers of the disk report (§5), built on 2026-10-20 after the
first day's measurements, as one format change produced by one rewrite.

### The format

```
nodes_p key     owner_id(6) ‖ packed_path ‖ len(1)        (was owner_keccak(32) ‖ …)
nodes_p value   fp(8) ‖ payload                           (was hash(32) ‖ payload)
owners          keccak(address)(32) → id(6) ‖ [address(20)]
owners_rev      id(6) → keccak(address)(32) ‖ [address(20)]
meta            schema_version = 3, next_owner_id, extent_k, extent_seq
```

- **Owner ids** (`node_key.hpp`). Id 0 is the account trie. An address gets its
  id on the first write that names its trie -- `put_node_at` through the
  pipeline, `put_owner`/`ensure_owner` with the address, the import, the
  converter -- and keeps it for good: a deleted and re-created contract reuses
  its id over an empty trie, so there is no retirement rule and unwind resolves
  an owner the same way forever. The in-memory `keccak → id` map is sharded
  (`HostDb::OwnerCache`, 64 shards, cleared per shard past 65,536 entries); ids
  a write transaction allocates stay in that transaction (`Txn::pending_owners_`)
  and reach the cache only when it commits, so an aborted transaction can
  never leave an id the table never got. `sort_node_puts` puts a block's node
  writes into stored-key order (id, then path) and allocates on the way;
  `harvest_displaced` binary-searches that order.
- **Fingerprints.** Every reader of the hash column compares it with the
  32-byte reference it followed (the parent's child hash, the header's state
  root) and none sources a hash from a row, so the row keeps 8 bytes
  (`node_hash_matches`). `get_node_at` hands back the fingerprint in a zero-
  tailed `bytes32`; the three places that need the full root hash
  (`verify_head_root`, dbstat's root line, the witness) hash the root node.
  The undo journal stores the row verbatim (`NodeUndo::raw`).
- **Storage stubs** go through the owner index for the address and the DUPSORT
  row for the value (`synthesize_`); `--stub-storage-leaves` on the node turns
  the write side on.
- **Schema gate.** The binary refuses a store below schema 3 that has a head
  (`schema_old`, with the converter command in the log): keys differ, so no
  in-place stamp can fix them. A fresh store is stamped 3.

### The region on the write path

`HostDb::Options::extent_dir` opens an `ExtentRegion` for the account trie
below depth `extent_k` (meta `extent_k`, 0 when the trie is whole). Reads of a
covered position (`get_node_row_raw`, hence `get_node_at`, the journal, the
children probe, unwind) go to the region; writes queue in the transaction
(`Txn::pending_extent_`, visible to the transaction's own reads) and
`Txn::commit` applies them as one batch under the region's log, tagged with
`extent_seq + 1`, which the same mdbx transaction writes into meta, before the
mdbx commit. A crash between the two leaves a tag the store never reached, and
the region's recovery (`Options::committed_tag` = meta `extent_seq`) undoes
that batch from its pre-images; a crash after leaves a tag the store did
reach, which recovery redoes. An mdbx commit that fails after the batch landed
takes the batch back (`undo_last`, which also restores the directory entry of
a prefix the batch moved to a larger class). Every 64 batches the region is
checkpointed; a clean close checkpoints it too, so a read-only open finds no
pending log.

Readers and the in-place writer share the extents through a seqlock per
extent: the writer makes the header's generation odd (a release store through
the mapping) before the first sector of a patch and even after the last, and
writes the header sector around the generation word; `get_copy` reads under
one even generation or tries again, copying the row into the transaction's
arena so a node view keeps its usual lifetime. Measured in
`extent_store_test`: 15 M reads of one row during 3,000 in-place patches, none
torn, none absent. The file is mapped once for 1 TB of address space and
grown into with ftruncate, so a reader never holds a pointer into a mapping
that moved. A stable but damaged extent header answers "absent" and counts a
read fault, never a spin; the caller's hash check turns that into the usual
stale-row fault.

### The rewrite

`z6m_dbcopy --to-schema 3 [--storage-stubs] [--extent-dir DIR --extent-k 5]
[--page-size N]` streams a schema-2 store into a fresh one: owners get ids in
the order they appear (keccak order, so every destination key is appended),
the account stream sorted by keccak (14 min) supplies each owner's address, the
owner's slots are read from the DUPSORT table, keccak'd and sorted (in memory
to 2 M slots, externally above), and every storage leaf is paired with its
slot and replaced by `0x02 ‖ slot` only if the leaf rebuilt from the slot
equals the stored RLP byte for byte; a stale shallow row that sorts before the
live leaf of the same key leaves the slot for it and is counted. Account-trie
rows at depth ≥ k go to the region's builder instead of nodes_p. undo,
witness, the dormant hash-keyed table and the old owner index are not copied,
so the converted store cannot unwind below its head. Keys the source holds out
of order (the bit flips of §18.3) are filed by value.

### Measured (2026-10-20, Legion NVMe, from checkpoint-20261019 at block 26,233,097)

Page counts are from `pagestat` (raw `mdbx_dbi_stat`, any schema); every copy
below is appended in key order, so its pages are full and the 88.7 % fill of
the live file is not in these numbers.

| store | file | nodes_p pages | region | trie total | whole |
|---|---|---|---|---|---|
| live file, schema 2 after `z6m_restub` (account stubs in place) | 706.7 GB | 493 GB (89 % fill) | -- | 493 GB | 653 GB of pages |
| stubs-only compacting copy (`z6m_dbcopy`, 2 h 20 min) | 580.1 GB | 430.9 GB | -- | 430.9 GB | 580.1 GB |
| schema 3: ids + fp8 + storage stubs + region k=5 (`--to-schema 3`, 3 h 7 min) | 349.1 GB | 207.9 GB (2,272,484,170 storage-trie + crown rows) | 69.8 GB file, 39.0 GB of records (591,639,841 rows) | 277.7 GB | 418.9 GB |
| the same at 16 KB pages (`z6m_dbcopy --page-size 16384`, 78 min, from the live schema-3 store) | 350.0 GB | 203.7 GB, B-tree depth 4 instead of 5 | same region | 273.5 GB | 419.8 GB |

16 KB pages are not a size lever: the trie loses 4.2 GB of per-page overhead
and the code table gains 2.8 GB of overflow-page rounding, and the file is
within 0.3 % of the 4 KB one. What they buy, one B-tree level fewer on every
descent, is a latency question for a separate node run.

Against the report's targets (§5): levers 1-3 were to take nodes_p from 493 to
260 GB; measured 277.7 GB with the region in, of which the region's 30.8 GB
of growth room is the difference. The whole store, flat tables included, is
419 GB where it was 653 GB of pages in a 705 GB file. The owner index costs
4.0 GB (28,458,299 owners, two tables).

Conversion counters: 28,458,299 owners (28,458,295 with an address; 4 tries
whose account no longer exists); 1,677,117,274 of 1,679,866,205 storage
leaves stubbed (99.84 %), 1 repaired; 2,748,625 stale leaf rows without a
slot left in full (the storage-trie counterpart of the 648 account rows);
188 stale duplicates; 118 leaves whose stored RLP hashes correctly while the
slot's rebuild does not, and 283,264 slots the merge found no leaf for --
both still to be audited per owner (the §18.3 damage accounts for some).
67 owners had more than 2 M slots and went through the external sort; the
storage-trie pass ran at 180-300 k rows/s, the account-trie pass into the
region at ~500 k rows/s. `z6m_dbcopy` refiled 31 keys of the checkpoint by
value in the first copy; 27 of those landed on keys that already existed.
Verified afterwards with `z6m_dbstat --node-at` on every refiled key and its
nearest ancestor: all 27 rows (the `760cb9…`/`760cba…` run in the trie of
`0x06450dee…`) carry the fingerprint their parent references, so the refile
replaced a stale duplicate with the live row, a repair. The other 4 refiled
keys are the flipped-owner rows of §18.3, which have no ancestor under their
false owner and are garbage.

Validation on the converted store: the root row's full keccak equals the
meta's state root; `z6m_dbstat --walk` of the 8,304,386-position trie of
`0x06012c8c…` found 0 stale and 0 absent positions, every leaf rebuilt from
its slot through the owner index; the 14,476,825-position trie of
`0x1a2a1c93…` and the 9,646-position trie of `0x84ad8ca8…` (both damaged in
§18.3) walk with 0 stale and exactly 1 absent each -- refiling restored their
page order, so the subtrees the flipped keys hid are reachable again, and the
one row whose key was flipped is still missing at its true position.

### The node on the converted store

`z6m_node --db s3/state.mdbx --extent-dir … --no-hash-nodes --stub-storage-leaves
--verify-stub-reads --catchup-el 192.168.1.203:8545`, 2026-10-20 evening:
1,700 blocks caught up from Erigon, then live from Lighthouse. Per block at
p50 over the first 107 live blocks (the 16 KB copy was streaming the same
disk; the schema-2 column is the morning's run on a quiet disk, 382 blocks):

| p50 per block | schema 2, stubs in place | schema 3 + region |
|---|---|---|
| wait on the previous block's commit | 214 ms | 103 ms |
| pipeline | 141 ms | 120 ms |
| execution | 38 ms | 43 ms |
| root fold | 11 ms | 15 ms |
| witness build | 6 ms | 8 ms |
| witness size | 7.98 MB | 7.91 MB |

Over the whole evening (856 live blocks, 26,234,798 to 26,235,653, the 16 KB
copy streaming the same disk for most of it): commit wait p50 108 ms, p90
181, p99 295; pipeline p50 122, p90 250, p99 1,223; witness build p50 6 ms,
p90 15; witness size p50 7.73 MB; 855 valid, 0 invalid, 3 shallow reorgs
taken through the journal and the region; fold reads 27.3 M by position,
0 stale. The pipeline p99 is most likely the region checkpoint every 64
batches on the commit thread (§18.4); it is not attributed yet. The region's
record counters are kept only by the process that built or patched it, so
dbstat on a reopened store prints 0 records for a region of 591 M rows; the
file size and extent count on that line are right.

The commit halved: the account trie's lower rows are patched in place in
the region (no copy-on-write ancestor chain) and every storage-trie key is 26
bytes shorter. Reading storage leaves through stubs costs the fold and the
witness builder a flat lookup per leaf, +4 and +2 ms. Witness size is
unchanged, as it must be: the witness carries the rebuilt RLP. The fold's
own counters over 19.7 M position reads: 0 stale, 0 hash fallbacks. The stub
counters (2.46 M stubs written, 3,281 leaves in full, 49,305 preimages found
by the children probe, 8.36 M stub reads) show 60,818 unresolved and 34
fingerprint mismatches by the end of the evening (0.52 % of stub reads, against
0.0008 % on the schema-2 run). None is on the validation path -- the fold's
own counter is 0 stale -- and the only candidate is a prefetch read of a
position a runtime-written stub left stale when its leaf moved (the converter
left every stale row it found in full, not as a stub). Attributed since: `HostDb::set_read_site` tags
every stub fault with its caller (prefetch, backend, walk, other) and the
node's `stubs:` line prints them; on the restarted node every fault is on the
prefetch side (`prefetch=48 backend=0` after the first blocks, and so on).

## 18.6 One round of "optimise it for mdbx" (2026-10-21, schema-3 store, live blocks)

The question after §18.5: with the format settled, how much is left in how
mdbx itself is driven. One variable per run, 120 live blocks each on the same
evening, same store (`s3`), Lighthouse driving, the witness self-check
replaying every block alongside (all roots matched, 0 failures across the
round). p50 / p90 / p99 in ms:

| run | commit wait | pipeline | exec | root | witness |
|---|---|---|---|---|---|
| baseline: 4 KB pages, SAFE_NOSYNC, LIFO off | 91 / 161 / 270 | 105 / 187 / 461 | 40 / 76 / 179 | 13 / 24 / 99 | 7 / 12 / 38 |
| `--mdbx-writemap` (MDBX_WRITEMAP) | 110 / 162 / 364 | 118 / 218 / 374 | 38 / 76 / 149 | 16 / 24 / 33 | 8 / 11 / 21 |
| `--mdbx-nordahead` (MDBX_NORDAHEAD) | 99 / 176 / 287 | 115 / 205 / 445 | 43 / 78 / 105 | 14 / 22 / 35 | 7 / 12 / 17 |

- **WRITEMAP loses** (+19 ms at p50 on the commit wait, +94 at p99). The
  commit is not spending its time copying dirty pages into malloc'd buffers;
  with the mapping writable the kernel's own writeback of the dirtied pages
  competes with the reads, and SAFE_NOSYNC no longer decides when that
  happens.
- **NORDAHEAD is a wash to slightly worse** (+8 ms at p50). The node's
  reads are random 4 KB pages, where readahead should only cost, but the
  sorted writes and the prefetch's path walks are sequential enough that the
  kernel's readahead was helping a little.
- The baseline's commit wait is now 91 ms (it was 103-108 while the 16 KB
  copy streamed the disk, and 214 on schema 2), so what the format change
  bought is intact and the env flags do not add to it.

**16 KB pages, measured for latency** (a consistent pair: the region copied
while the node was stopped at a checkpoint, the 16 KB copy pinned to the same
mdbx snapshot before the node restarted; then 125 live blocks on the pair
and a 120-block control back on the 4 KB store under the same background
load, the audit's idle-priority scan):

| run | commit wait | pipeline | exec | root | witness |
|---|---|---|---|---|---|
| 16 KB pages, region | 886 / 1,531 / 2,795 | 185 / 578 / 1,885 | 45 / 93 / 275 | 23 / 53 / 127 | 8 / 12 / 18 |
| 4 KB pages, region (control, same hour) | 165 / 403 / 610 | 117 / 256 / 428 | 38 / 76 / 167 | 18 / 52 / 94 | 8 / 12 / 15 |

Five times the commit wait: every copy-on-write page the put loop dirties is
four times larger (by the model: the ~2.7 k pages a block touches would be
~44 MB of writes instead of ~11), and the one B-tree level saved on the
descent does not show in the read figures at all. 16 KB pages are out. The
16 KB p90/p99 include a delivery burst (Lighthouse re-sent the payloads it
had held while the node was SYNCING; `arrival_lag` p90 was 64 s), so the
p50 is the figure to quote.

Flag sets differ across the rounds: the three mdbx-flag runs and the first
baseline ran without a cross-block node cache (`--node-cache-mb` defaults to
0); every run from the merge on (including the 16 KB pair and its control)
carried `--cache-persist` and `--node-cache-mb 2048`, and all of them
`--verify-stub-reads`. That difference turned out to be the whole story of
the merged binary's slower commit, below.

### The cross-block node cache on NVMe (2026-10-21, merged binary, quiet disk)

The merged binary's commit wait was 156-185 ms against the pre-merge 91,
with nothing else running. Five 120-block runs, same store, same morning,
Lighthouse driving, the self-check replaying alongside (0 failures). The
commit's own phase counters (host-exec iteration 9) split the wait; p50 in
ms, the cache columns from the block's counters:

| run | commit wait | put loop (`commit_block`) | mdbx commit (`commit_txn`) | cache apply | exec | cache hits / block | cache resident | faults in execute() |
|---|---|---|---|---|---|---|---|---|
| pre-merge baseline, no node cache | 91 | - | - | - | 40 | - | - | - |
| 2 GiB cache + persist, no verify | 156 | 100 | 45 | 5 | 34 | 27,394 | 1.70 GB, 3.7 M entries | 2,112 |
| 2 GiB cache + persist, verify | 185 | 137 | 45 | 5 | 33 | 26,283 | 1.81 GB, 4.0 M | 2,672 |
| no node cache, verify | 86 | 45 | 40 | 0 | 31 | 0 | - | 3,445 |
| 512 MiB cache, no persist, verify | 90 | 48 | 38 | 4 | 30 | 25,350 | 0.26 GB after 120 blocks | 2,154 |

The mdbx commit itself is 38-45 ms in every run, and so are the witness
persist (5-6 ms), the stub verification (the two fastest runs carry
`--verify-stub-reads`) and exec (30-34 ms: the cache's hits are reads the
prefetch had already made cheap, so a cache buys nothing on the execute
side here). What doubles and triples is the **put loop**, `db_.commit_block`,
which does no cache work at all, and it does so only with the 2 GiB
persist-loaded cache. The first explanation -- that the hits keep the
speculative pass from faulting in the pages the put loop then copy-on-writes
serially -- fit the two big-cache runs (hits up, faults in execute() down
from 3.4 k to 2.1-2.7 k) and is **refuted by the 512 MiB run**, which serves
the same 25 k hits a block, takes the same faults off the speculative pass
(2,154), and keeps the put loop at 48 ms. What the two slow runs have and the
fast one lacks is the cache's bulk: 1.7-1.8 GB resident and 3.7-4.0 M entries,
most of them loaded at start from the `--cache-persist` dump (3.6 M entries,
1.26 GB, 1.8 s to load) rather than earned by the blocks since. It is not
the drive: `majflt` is process-wide and the previous block's commit overlaps
this block's execute(), so a put loop faulting cold pages in would *raise*
the slow runs' fault counts, and they fell; `io_stall_commit` is 0 in every
run; and the put count is the same (1,080-1,200 stub rows written a block
in all four merged runs, from the `stubs:` line's deltas), so it is the
cost per put that doubled: CPU, allocator or lock work on the commit thread
with the big cache resident. Whether that is the cache's bulk or the
persisted set itself (entries whose rows the store has since rewritten)
needs a 2 GiB run without the persist dump, which takes ~800 blocks to fill
at 2 MB a block, with `perf top` on the commit thread; not in this round.

Verdict for this box: `--node-cache-mb 512` without `--cache-persist` is
free (90 ms, the baseline's figure, with the cache's full hit rate), and
`--node-cache-mb 2048 --cache-persist` -- the setting tuned on nuc-t's SATA
drive, where every avoided read was worth more -- costs 65-95 ms a block on
the commit. The speed loop's default should not follow this box's drive
either way; the two settings are per-machine.

Not in this round:
`MDBX_opt_merge_threshold_16dot16_percent`, `MDBX_opt_prefer_waf_insteadof_balance`,
`MDBX_opt_txn_dp_initial`, and the batched catch-up commit (§9 of the
schematics page), which is a pipeline change rather than an mdbx option.

### Merged with the speed loop (2026-10-21)

`host-exec-store` carries host-exec's iterations 6-9 (commit `1c555b50`):
the shared-node-cache persist, respec round 3, the warm-queue fixes, the
fork-choice boundary gate, the commit thread's phase counters. Two conflicts:
the cache keys its entries by owner keccak (`encode_mem_key`, a hash-map key
that needs no id lookup) while the store keys by owner id, so `cache_persist`
and the cache take `kMemKeyMax`; and at shutdown the cache dump runs before
the stub counters print. The persisted cache round-trips the schema-3 rows as
they are (the fingerprint is what a read returns, so it is what the cache
holds): 564,063 entries, 202 MB, dumped in 229 ms and loaded in 378 ms at
the next start. The loop's own finding in iteration 9 -- "the commit's cost
is the put loop", with the drain-narrowing experiments losing to the drive
three times -- is the cost the region takes off the commit (§18.5).

### The audit, and a flaw it found in the pairing (2026-10-21)

`z6m_audit` pairs every storage trie's leaves with the owner's flat slots on
the live schema-3 store (28,465,343 owners, 2.27 B rows, 2 h 14 min at idle
priority). Its first pass counted 2,674,595 leaves without a slot, 283,304
slots without a leaf, 303,577 stubs whose slot is gone and 292 disagreements
over 46,940 owners, and the owners at the top of the list -- USDT, USDC,
`0x06450dee…`, Wyvern, Permit2 -- said what the first two numbers were: the
pairing was a one-way merge in trie key order, and a stale shallow row (a
garbage position left above the live leaf of its key by a restructure) sorts
in *path* order before the deeper live leaves while its *full key* sorts
after them, so a merge pointer that advanced past it skipped those leaves'
slots and counted both sides as unpaired. The converter paired the same way,
which is why it left 2.75 M storage leaves in full. Both now look each leaf
up with a binary search over the owner's sorted slots (in memory, or the
mapped merged file for the 67 owners above 2 M slots) and count the slots no
leaf claimed at the end; the audit is being rerun with that, and a
re-conversion would stub what the merge missed.

The third number is real and new: **a slot zeroed by a block leaves its stub
row behind** (nothing deletes a vacated position, as before with full rows),
so the trie accumulates stubs that resolve to no slot -- 303,577 in the
~4,300 blocks since the conversion, about 70 per block -- and those are what
the prefetch's unresolved reads land on. Benign for validation (the live
trie no longer references them; the fold's counter is 0 stale), a few GB a
year of garbage, and the fix is the one §17.9 left open: have the fold
report the positions it vacates so commit_block deletes their rows.

The rerun with the lookup (28,466,480 owners, 2 h): leaves without a slot
1,966,437 (stale rows), stubs whose slot is gone 264,118, disagreements
7,744 (stale rows whose slot since changed, plus whatever damage there is;
the split into stale duplicates and orphans is in the tools now and owes a
rerun), and slots without a leaf **283,308 -- unchanged**, which made it the
real question. It is answered: walks of the three owners at the top of that
list (`0x7be8076f…` Wyvern, 21.3 M positions; `0x2a0c0dbe…`, 18.1 M;
`0x958c4118…`, 2.1 M) are clean -- 0 stale, 0 absent -- and in each the
references the walk found exceed the rows it checked by exactly the owner's
count of slots without a leaf (57,165; 24,524; 80). Those references are
leaves the branch holds *inline*: a deep position whose leaf RLP is under 32
bytes (a 28-byte hex-prefix path and a one-byte value, 31 bytes in all) is
embedded in the parent branch by the MPT rules and has no row of its own.
The audit pairs them now (`embedded` per owner). Nothing is missing; the
flat storage table has no duplicate datums and no zero-length values either
(`/mnt/nodes_legion/z6m-tools/dupcheck`).

**The final rerun** (embedded leaves paired, disagreements split; 28,468,964
owners, 2,273,699,573 rows, 2 h 4 min at idle priority beside the live
node, 2026-10-21):

| finding | count | what it is |
|---|---|---|
| leaves without a slot | 1,957,927 | stale full rows the pre-fix converter left (§18.5's one-way pairing); a re-conversion stubs them |
| slots without a leaf | 30 | was 283,308 before embedded leaves were paired; 24 located in the damaged tries of §18.3 (22 in `0x06450dee…`, 1 each in `0x1a2a1c93…` and `0x5acc84a3…`, the slot whose leaf sits under the flipped key; `0x84ad8ca8…` pairs clean because its displaced rows still exist as rows), 6 in owners below the top-40 list, unlocated |
| disagreements | 7,762 | 7,760 stale duplicates (a shallow stale row above the live leaf) and **2 orphans** |
| stubs whose slot is gone | 349,446 | the zeroed-slot residue, up from 264,118 in ~1,400 blocks (~60 a block) |

The two orphans are a flat value and a trie leaf that disagree with no
row (full, stub or embedded) matching the flat side; they and the 6
unlocated slots are in owners outside the top-40 list (the per-owner
lookups above ran `z6m_audit --from-id N --limit-owners 1`, ids from
`/mnt/nodes_legion/z6m-tools/ownerid`), so they are unidentified: either a stale row whose
live leaf the audit could not see, or two damaged bytes not in §18.3's
list. Naming them takes one line in `z6m_audit` (print each orphan as it is
found) and a 2 h rerun. Not done to the store itself: the
1.96 M stale leaves are still full rows (a re-conversion is ~3 h), the
vacated-stub residue keeps growing until the fold reports the positions it
empties, and the bit-flipped rows are documented, not repaired.
