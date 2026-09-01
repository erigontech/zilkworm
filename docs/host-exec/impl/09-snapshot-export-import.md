# 09 — `.z6s` snapshot: export, import, bulk trie build

`zilk_core/node/snapshot.{hpp,cpp}` · depends on 01, 02 · consumed by the CLI and by unit 02's
compaction

Three jobs sharing one format: cold-start a node from an Erigon dump, clone a running node, and
compact the node store by round-tripping it.

## 9.1 Format

```
+0    magic "Z6SN" | u32 version | u32 flags
+12   u64 chain_id | u64 block_number | u64 timestamp
+28   block_hash[32] | state_root[32]
+92   u32 n_sections | SectionEntry[n]        # {u32 kind, u64 off, u64 len, u64 count, u8 sha256[32]}
...   metadata blob (JSON, self-describing: producer, version, generated_at, source)
...   section bodies, each 8-byte aligned
```

Sections, each sorted so the importer never sorts what it reads:

| kind | sorted by | record |
|---|---|---|
| `ACCT` | `addr[20]` | `addr[20] ‖ AccountRow-encoded` |
| `STOR` | `addr[20] ‖ slot[32]` | `addr[20] ‖ slot[32] ‖ len:u8 ‖ value` |
| `CODE` | `code_hash[32]` | `code_hash[32] ‖ len:u32 ‖ bytecode` |
| `NODE` | `node_hash[32]` | `node_hash[32] ‖ len:u32 ‖ rlp` — optional |
| `HDRS` | `block_number` | `len:u32 ‖ header RLP` |

`NODE` is optional. Present: a clone that starts instantly. Absent: a much smaller file that
costs a trie rebuild on import (§9.3). Per-section SHA-256 in the entry table means a truncated
or corrupted file is caught before hours of import, not after.

The header carries `block_number`, `block_hash` and `state_root`, so a snapshot is
self-describing and **verifiable**: import recomputes the root and refuses to start on a
mismatch. The metadata blob mirrors what Erigon's `dump_state` writes to its `.meta.json` sidecar
(`cmd/integration/commands/dump_state.go:186-216`).

## 9.2 Export

```
export(db, out, include_nodes):
    r = db.begin_read()                      # MVCC snapshot: the node keeps following the chain
    write placeholder header
    ACCT: cursor over accounts, streaming     # already in key order
    STOR: cursor over storage (DUPSORT: outer addr, inner slot) — already ordered
    CODE: cursor over code
    HDRS: last 256 headers + the anchor
    if include_nodes:
        NODE: walk the LIVE trie from meta.state_root (§9.2.1), not a cursor over `nodes`
    backfill header with offsets, counts, section digests
```

### 9.2.1 The live-trie walk

Exporting `nodes` by cursor would copy the garbage too, and would defeat the compaction use.
Instead do an explicit DFS from the head state root:

```
walk(root):
    stack = [root]
    while stack:
        h = stack.pop()
        rlp = db.get_node(r, h)  else fail kBadSnapshot
        emit(h, rlp)                          # to a spill file, sorted later
        for child_ref in decode_refs(rlp):    # branch children + ext child, 32-byte refs only
            if is_hash_ref(child_ref): stack.push(child_ref)
        if node is an account leaf and its storage_root != kEmptyRoot:
            stack.push(storage_root)          # descend into the storage trie
```

Emitted hashes go to a spill file and are externally sorted before the `NODE` section is written,
because DFS order is not hash order. This is the same external sort as §9.3 step 4, so share the
implementation.

The walk is the **definition of live**, which is what makes export/reimport a correct GC (unit 02
§2.6). On mainnet it reads ~350 GB in essentially random order — hours. Acceptable for a monthly
operation; not acceptable per block, which is why the incremental sweeper exists.

## 9.3 Import

```
import(path, db):
 1  verify header magic/version/chain_id; verify each section's SHA-256
 2  ACCT -> accounts   via MDBX_APPEND      (sorted input, sequential writes)
 3  STOR -> storage    via MDBX_APPENDDUP
 4  CODE -> code       via MDBX_APPEND
 5  if NODE present:  NODE -> nodes via MDBX_APPEND, refcount initialised to 1
    else:             rebuild_trie()                                    # §9.4
 6  HDRS -> headers, canonical
 7  assert computed/imported state root == header.state_root  else kRootMismatch
 8  meta.head = block_number, head_hash, state_root, schema_version
```

`MDBX_APPEND` requires strictly ascending keys and skips the B-tree search, giving near-sequential
write throughput. It is why every section is sorted in the file. **Note the interaction with unit
02:** the `nodes` table is keyed by the *truncated* hash, so the `NODE` section (sorted by full
hash) is also sorted by its 8-byte prefix — `APPEND` is safe, with `APPENDDUP` for the rare
duplicate prefix.

Resumability: after each section, write `meta.import_progress = <kind>`. A restart skips
completed sections. Design §12 R4 — a 3-hour import that dies at hour 2 must not restart at zero.

## 9.4 `rebuild_trie` — the interesting half

Rebuilds every storage trie and the account trie from flat state, emitting hash-keyed nodes.
Uses `silkworm::trie::HashBuilder`, which already has the exact hook needed:
`rlp_collector` fires once per emitted node RLP ≥ 32 bytes (`trie/hash_builder.hpp:52-59`).

```
rebuild_trie():
 1  external-sort accounts -> (keccak(addr), addr)                    ~330 M records
 2  external-sort storage  -> (keccak(addr), keccak(slot), slot, value)  ~1.3 B records
 3  single streaming pass, both cursors in lockstep on keccak(addr):
        for each account A in hashed order:
            hb_s.reset(); hb_s.rlp_collector = spill_node
            for each slot of A in keccak(slot) order:
                hb_s.add_leaf(unpack_nibbles(keccak(slot)), rlp(value))
            storage_root = hb_s.root_hash()  (kEmptyRoot if no slots)
            write storage_root back into the accounts row
            hb_a.add_leaf(unpack_nibbles(keccak(addr)), account_rlp(A, storage_root))
        state_root = hb_a.root_hash()
 4  external-sort the spilled (hash, rlp) pairs by hash
 5  bulk-load into `nodes` with MDBX_APPEND, refcount = 1
 6  assert state_root == snapshot.state_root
```

Step 3 works in one pass because sorting storage by `keccak(addr)` first makes each account's
slots contiguous and adjacent to that account's own leaf — the same shape as Erigon's and
Silkworm's "regenerate intermediate hashes" stage.

**Step 4 is deleted by unit 17.** It existed because `HashBuilder` emits nodes bottom-up in
*key* order, which is random in *hash* order, and writing ~2.2 B rows in random order into a
B+tree is pathological write amplification. With a path-keyed store the key *is* the path, a node
and its children share a long prefix, and the writes are already clustered — so there is nothing
to sort. That was the single largest cost item in this unit and it is now gone; it was the
concrete price of the hash-keyed decision, paid here once at import, and unit 17 stopped charging
it.

Writes are `UPSERT`, not `APPEND`: emission is bottom-up, so a parent is written after its
children and the order is clustered but not strictly ascending. `APPEND` needs strictly ascending
keys, so it does not apply. Steps 1-3 still need their sorts — those are over *leaves*, to make
each account's slots contiguous with its own leaf, which is what allows the single streaming pass.

### The collector hook

`HashBuilder::rlp_collector` now receives the node's nibble path alongside its RLP. The path was
already in hand at every emission site and simply was not passed out: a node sits at the prefix of
the current key that precedes its own remaining path, i.e. `current.substr(0, from)` for leaves and
extensions and `current.substr(0, len)` for branches. `node_collector` was not usable for this —
it carries a path but hands back Erigon's compact `Node` (masks plus child hashes) rather than the
node RLP, the same reason `kv.CommitmentDomain` is unusable in §9.5.

That makes the whole build streaming and O(depth) in memory: `BulkTrieBuilder`
(`zilk_core/node/trie_builder.{hpp,cpp}`) sets the collector to write the row immediately, because
the position is known the moment the node is emitted.

### Verified against an independent engine

`BulkTrieBuilder` cannot be checked against `HashBuilder` — it *is* `HashBuilder`. The oracle is
`GridMPT`, which shares no code with it (unfold/fold over a grid, not GenStructStep) and which has
been validated block-by-block against mainnet, so it is far better evidence than a reference
implementation written for the occasion. On 4,000 leaves both engines agree on the root, every
leaf is then read back through the rows the builder wrote via `lookup_trie` — a third distinct
code path — and a key that was never inserted comes back `kAbsent` rather than merely not found.
A second test covers owner namespacing: the same key under two owners must not overwrite, which is
the property that lets one store hold every storage trie.

Both were mutation-checked: truncating the written path by one nibble fails the differential test,
so it is not a test that cannot fail.

### External sort

A plain k-way merge, no dependency: fill a memory buffer (`--sort-buffer`, default 4 GB), sort in
place, spill a run; merge runs with a heap. ~1.3 B storage records at ~90 B is ~120 GB, so two
passes at a 4 GB buffer. Spill to `--tmp-dir`, which must be checked for free space **before**
step 1 rather than failing at hour two.

Parallelism: keccak is the CPU cost (~3.8 B hashes across leaves and nodes). Steps 1 and 2 are
embarrassingly parallel — shard by hash prefix across cores. Step 3 is sequential by nature, but
storage tries for different accounts are independent, so it can be sharded by `keccak(addr)`
prefix into 16 workers each producing a disjoint slice of the account-trie leaves, merged in step
3's final `hb_a` pass.

### Measured, not estimated

A `--dry-run` of `dump_state_full` against the live node at block 25799471 (state root
`0xe7f7301f6d78f4848bfd89a3b6b1df302f606358eea9dec82c0f2c2ac5f8b5fa`) counted the whole of
mainnet in **9m18s**:

| | measured | design §7 assumed | |
|---|---|---|---|
| accounts | **412,159,798** | 330 M | **+25%** |
| storage slots | **1,636,726,425** | 1.3 B | **+26%** |
| addresses with code | **87,562,699** | — | |
| bytecode | **41.6 GB** pre-dedup | — | avg 475 B |

So §7's leaf counts were a quarter low, and everything derived from them is too. At ~1.36
nodes per account leaf and ~1.4 per slot that is **~2.85 B nodes**, or **~630 GB** at 220 B a
row — not the ~360 GB §7 carried. That correction belongs in §7 and is the sort of thing only
counting finds.

Three consequences worth acting on:

- **The read is not the bottleneck.** 9 minutes to scan every domain means the 3–5 hour budget
  below is entirely sort, keccak and bulk-load. Effort spent on the dump format's efficiency is
  wasted; effort on the sort is not.
- **Code must be deduplicated by hash on import.** 87.5 M addresses carry code, and the domain
  is address-keyed, so the dump repeats a shared implementation once per proxy. **Measured on the
  first real import: 41.6 GB of dump code becomes a 19.1 GB store — 2.2x.** Worth doing, but
  well short of the order-of-magnitude I had guessed at before measuring; mainnet's proxy
  duplication is real without being overwhelming. (The 19.1 GB is store size including page
  overhead, which is the operationally relevant number; distinct bytecode is somewhat less.)
- **Owner ids are worth more than §17.3 claimed.** At 1.64 B slots and ~2.3 B storage nodes,
  going from a 32-byte owner to a 6-byte id saves ~26 bytes a row — **~60 GB**, not the 47 GB
  estimated against the lower slot count.

Working set for one cold start: **219 GB** of dump (37.9 acct + 137.5 stor + 43.7 code) and
**208 GB** of sort temp (51 GB accounts, 157 GB storage). The storage sort carries only
`keccak(addr) ‖ keccak(slot) ‖ value`, since the flat load reads the dump directly and the
preimages never enter the sort.

Budget (design §7.2, revised): sorts ~1.5 h, keccak ~20–30 min on 16 cores, bulk loads ~40 min
over ~630 GB. **3–5 hours** for a mainnet cold start, I/O-dominated — but the load half of that
is now against a 75% larger store than assumed, so treat it as a floor until measured.

## 9.5 Producing the dump from Erigon

**Done.** Go 1.27.0 builds Erigon fine. The command lives at
`temp/erigon/dump_state_full.go`, built against tag **v3.5.5** in a worktree at
`/mnt/Nodes_Nuc/erigon-v355`, because the node runs `3.5.5-2e779ab0` and `cmd/integration` opens
the datadir directly — the source has to match the binary that wrote it. Note `dump_state.go`,
which §9.5 was written against, exists only on `main`; v3.5.5 has no such command, so this is a
new file rather than a variant of an existing one. `RangeLatest` does exist at the tag.

Two things needed care:

- `openDB(..., applyMigrations=true, ...)` re-opens the DB in **exclusive** mode whenever a
  migration is pending, which would fight the running node for its datadir. Passing `false` keeps
  it read-only. `dbCfg` already sets `Accede(true)` precisely so the tool can open a live datadir,
  and it does.
- `rawdb.ReadHeader` reads the mdbx tables only. Under `--prune.mode=minimal` older headers live
  in snapshot files, so `--block=<old>` fails with "no header"; `--latest` resolves from the DB and
  works. Historical dumps would need the snapshot-aware reader.

### Output format, and why it is not `.z6s`

Three fixed-width streams plus a JSON sidecar:

```
<out>.acct   addr[20] nonce[8 LE] balance[32 BE] code_hash[32]     (92 B)
<out>.stor   addr[20] slot[32] value[32 BE]                        (84 B)
<out>.code   addr[20] len[4 LE] bytecode                           (variable)
<out>.meta.json   chain, block, block_hash, state_root, counts
```

The producer deliberately does **not** write `.z6s`. Implementing a versioned container in Go as
well as C++ is how two implementations of one format drift, and the dump is a transfer artefact,
not an archive — `.z6s` stays for clone and compaction, where both ends are ours.

Code is keyed by address rather than by code hash because `kv.CodeDomain` is address-keyed. That
turns out to be better than a hash-keyed dump: the importer can check `keccak(code)` against the
account's `code_hash` and reject a corrupted dump, instead of trusting a hash the file supplied
about itself.

### What the ordering buys

Domain iteration is in plain-key order, which is exactly the flat tables' key order. So:

- `accounts` loads straight from `.acct` with `MDBX_APPEND`;
- `storage` loads straight from `.stor` with `MDBX_APPENDDUP`;
- only the **trie build** needs the keccak-ordered stream, and therefore only it needs the
  external sort.

That halves the temp space the original plan implied, because the sorted stream carries only
`(keccak(addr), keccak(slot), value)` — the address and slot preimages stay in the flat load and
never enter the sort.

### External sort

`zilk_core/node/external_sort.{hpp,cpp}`. Records are `key ‖ payload` with the key first, so
ordering is a memcmp of a prefix and no comparator has to be kept in sync with the record layout.
Fill a buffer, sort an index into it (records are ~100 B; sorting the records themselves would
move them O(n log n) times), spill a run, then k-way merge with a heap. When everything fits in
the buffer no file is created at all — the common case for a storage trie, where a spill file per
account would dominate the import.

Tested with a deliberately duplicate-heavy key distribution across many runs: unique keys would
hide a merge that drops or repeats records at a run boundary. Also asserts the in-memory path
leaves the temp directory empty.


Erigon's existing `dump_state` writes only `address, balance_wei, nonce, has_code` as TSV — not
enough. But the iteration pattern generalises directly, and all three state domains are
**plain-keyed**, so address and slot preimages come out for free:

```go
// cmd/integration/commands/dump_state_full.go  (new, ~1 day)
it, _ := tx.Debug().RangeLatest(kv.AccountsDomain, nil, nil, kv.Unlim)   // or RangeAsOf(txNum)
it, _ := tx.Debug().RangeLatest(kv.StorageDomain,  nil, nil, kv.Unlim)
it, _ := tx.Debug().RangeLatest(kv.CodeDomain,     nil, nil, kv.Unlim)
```

writing the `ACCT` / `STOR` / `CODE` sections directly. Reuse `dump_state.go`'s `--latest` vs
`--block` resolution, its readahead handling (`chainDb.Debug().EnableReadAhead()`), and its
`.meta.json` fields.

`kv.CommitmentDomain` is **not** usable: it holds Erigon's own nibble-prefix-keyed `BranchData`
(`execution/commitment/commitment.go:633`), not hash-keyed RLP MPT nodes. Hence §9.4. The
compensation is that the rebuild is verified against the header's state root, so we never trust
the dump.

## 9.6 Tests

- **unit** — header round-trip, section digest mismatch rejected, unknown version rejected.
- **unit** — external sort over synthetic data larger than the buffer, with duplicate keys.
- **integration** — export a small `HostDb`, import into an empty one, assert byte-equality of
  every table except `nodes` refcounts (which are rebuilt as 1).
- **integration, the important one** — take an EEST fixture pre-state, write it as `.z6s`
  *without* `NODE`, import it, and assert `rebuild_trie` produces the fixture's known state root.
  Then execute the fixture's block on top and assert the post root.
- **integration, GC** — run a churn workload until the store has measurable garbage, export with
  the live walk, reimport, assert the row count drops to the live count and the head root is
  unchanged. This is unit 02 §2.6's correctness.
- **manual, mainnet** — the real cold start. Instrument each phase; publish the timings back into
  design §7.2 so the estimate stops being an estimate.


## 9.7 The dump must be pinned, not "latest"

The first hoodi dump could not reproduce any state root, and the reason was not
an encoding bug. `z6m_dump_verify` compared 60 accounts against `eth_getProof`
and two disagreed -- the deposit contract and one other heavily-written contract
-- with balances slightly *ahead* of the claimed block and different storage
roots. Walking the deposit contract's balance across blocks placed the dumped
value at roughly block 3469200, not the 3465048 the dump claimed, and it never
equalled the value at the claimed block or the twenty after it.

`tx.Debug().RangeLatest` returns the current latest value for each key **as the
scan reaches it**. On a node that is advancing, the result is therefore torn
across however many blocks the scan spans, and no importer can reproduce a state
root from it. Erigon was still staged-syncing at roughly 60 blocks a minute when
that dump was taken.

The fix is to pin every domain scan to the resolved block's txNum with
`RangeAsOf`, at the tip as well as behind it. `TxNums.Max(blockNumber) + 1` is
"state as of the end of blockNumber", and does not require block N+1 to exist the
way `TxNums.Min(blockNumber+1)` does. It costs nothing at the tip.

The second hoodi dump *did* reproduce its root, but only because it was taken
against a node that had finished syncing and was quiet. That is luck, not a
property, and the whole point of the pin is not to depend on it.

**`z6m_dump_verify` is the check that found this**, and it is worth keeping for
that reason: it samples accounts that have storage, computes their storage roots
from the dump, and compares nonce, balance, code hash and storage root against
`eth_getProof` on a live node. Minutes, against an oracle that is not ours,
instead of hours of import followed by a single bit of information.


## 9.8 The exporter, and what it is for

§9.2 was specified at the start and then not built for a long time, while
everything called "the export path" was actually `dump_state_full` — the
Erigon-side program, in Go, reading Erigon's domains. z6m could consume a dump
and not produce one. `snapshot_export.{hpp,cpp}` and `z6m_export` close that.

It writes the same five files the importer reads, which is the point: a database
round-trips, and **export → import → compare state roots** is a far stronger test
of both halves than either had alone. An exporter that drops a field, reverses a
byte order or misses a table produces a second root that differs, and the check
needs no oracle beyond the two runs agreeing. That test is mutation-checked
against the exact balance byte-order bug that cost two mainnet imports.

Three things it does deliberately:

- **One read transaction for the whole export.** mdbx readers are MVCC
  snapshots, so consistency is free here — unlike the Erigon side, where
  `RangeLatest` had to be replaced with a pinned `RangeAsOf` to stop the dump
  tearing across an advancing node (§9.7).
- **No trie nodes**, matching the Erigon dump. The receiver rebuilds them and
  checks the result against `state_root`, which is what makes a dump verifiable
  rather than trusted. Exporting nodes would also mean exporting the garbage.
- **Code re-keyed by address.** This database keys code by `keccak(code)` and the
  format is address-keyed, so a shared implementation is written once per
  address again. That is the format's trade, not something this direction adds,
  and the import dedups it back down (2.2x on mainnet).

It refuses to write a dump missing bytecode an account commits to, rather than
producing one that fails hours later on import.

### Measured on hoodi

164 GB database, block 3,471,834:

| | |
|---|---|
| export time | **25m53s** |
| output | 32.8 GB |
| accounts | 44,584,163 |
| slots | 279,770,437 |
| codes | 6,018,649 (5.07 GB) |
| state_root | `0x2d7dca38…`, matching the database's own head |

Slower than Erigon's 4 minutes for comparable data, and the reason is worth
recording: the account and storage scans are sequential cursor walks, but every
contract's code is fetched by `keccak(code)`, which is a random read per account
with code — on a QLC SATA drive. Sorting the code lookups, or emitting code from
a cursor over the code table with a separate address→hash index, would remove it.

### The round trip, measured on real chain data

The 164 GB hoodi database at block 3,471,834, exported and re-imported:

| | |
|---|---|
| export | 25m53s, 32.8 GB |
| import | ~36 min, 163 GB |
| accounts / slots / codes | 44,584,163 / 279,770,437 / 6,018,649 — all identical |
| node rows | 442,060,022 |
| state root | `2d7dca38…` **identical to the source** |

What makes this worth more than the counts agreeing is that the root was
reproduced by a completely different route than the one that produced it. The
source database's root came from thousands of incremental GridMPT folds during
block execution; the round trip's came from cursor scans, a dump, an external
sort by keccak, and a HashBuilder bulk build. Two independent paths through the
same state, the same 32 bytes.

That validates the exporter, and it re-validates the importer against something
other than an Erigon dump.

### Why it matters beyond cold start

A companion mode — advance a database with `--catchup-el`, then use it as the
next import's source — needs exactly this, and could not be built without it. So
does a state diff between two blocks, and so does §9.2.1's original purpose:
compacting the store by round-tripping it, which is the only correct GC for the
hash-keyed table.
