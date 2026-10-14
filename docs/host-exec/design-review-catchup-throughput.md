# Design Review — Catch-up Throughput and the Trie Write Problem

**Date:** 2026-10-14 · **Target:** ~100 blocks/s during catch-up · **Measured:** 0.66 blocks/s

This review answers three questions the measurements forced: where the time
goes, why the database is 956 GB, and what has to change in the design to catch
up two orders of magnitude faster. Short version: catch-up must stop executing
blocks and stop writing the trie per block. Both are derivable from a trusted
EL's state diffs, and the trie only needs to be written once per *range*, not
once per block.

---

## 1. Where the time and bytes go

Measured on the live mainnet node catching up from Erigon (`--catchup-el`), NVMe,
`--keep-witness` on, hoodi stopped, 63 blocks over 96 s:

| | value | note |
|---|---|---|
| throughput | **0.66 blocks/s = 1,520 ms/block** | target 10 ms → 152× off |
| **bytes written** | **81.4 MB/block** | a mainnet block is ~100 KB |
| bytes read | 10.8 MB/block | |
| z6m CPU | **16.8 %** of one core | not compute-bound |
| NVMe util | 65 % | the writes are the wait |

So each block costs ~800× its own size in writes, and the process spends its
time waiting for those writes, not computing. Where they come from is visible
in the table sizes:

| table | rows | size | share |
|---|---|---|---|
| **`nodes_p`** (path-keyed trie) | **2.85 B** | **840 GB** | **88 %** |
| `storage` | 1.67 B | 94 GB | 10 % |
| `accounts` | 424 M | 20 GB | 2 % |
| `code` | 2.8 M | 19 GB | 2 % |
| `undo` (512 blocks) | | 1.5 GB | ~3 MB/block |

The trie is 88 % of the database and essentially all of the write cost. A block
touches ~14 k trie positions (`path=14154` on the first mainnet block). Each is a
random update into an 840 GB mdbx B-tree, and mdbx is copy-on-write: a modified
page rewrites its whole ancestor chain. At ~5 levels and 4 KB pages that is
~20 KB per position before page-sharing, and ~81 MB after it — ~20 k pages
rewritten per block.

The witness is no longer part of this (`--keep-witness` took the ~8 MB MFBD off
the commit path). The undo journal is ~3 MB/block. The flat-state rows a block
changes are well under 1 MB. **The trie is the problem, by two orders of
magnitude.**

## 2. Why it cannot be tuned to the target

Three things were tried this week and all are real but insufficient:

- Sorting the write set (99× → 40× amplification, §17.11): already in.
- Removing the hash-keyed table (9 → 3 MB/block on hoodi): already in.
- Moving to NVMe: **no gain** — the Crucial P3 is a DRAM-less QLC drive and ran
  the random-write workload *slower* than the SATA TLC 870 (0.43 vs 0.57
  blocks/s cold). "NVMe" is not "faster" for this pattern.

Per-block, the minimum work to keep the on-disk trie current is to write the
positions the block changed plus their COW ancestors. That floor is tens of MB
per mainnet block on any B-tree. 10 ms/block would need ~1 MB/block. **No
storage tuning closes a 150× gap; the per-block trie write has to go.**

There is a second, independent ceiling: execution. Re-running every block's
EVM is ~50–200 ms of CPU for a full mainnet block, which alone caps catch-up at
~5–20 blocks/s. Catch-up from a trusted EL does not need to re-execute to know
what changed.

## 3. The key observation: fold per range, not per block

The trie's write cost is proportional to the number of **unique positions**
updated, not blocks × positions-per-block. Hot accounts and slots are touched
in block after block; folding per block rewrites them every time, folding once
per range rewrites them once. The import already demonstrates the ceiling of
this: it builds all 2.85 B nodes in ~4 h — ~200 k nodes/s as one sorted bulk
write, with every page written once.

Over a long range the amortisation is super-linear. Rough arithmetic:

| catch-up range | per-block fold | one fold for the range |
|---|---|---|
| 3,600 blocks (today's gap) | 3,600 × 81 MB ≈ **290 GB**, ~1.5–2.5 h | ~5–10 M unique positions ≈ **tens of GB**, minutes |
| 216 k blocks (a month) | 17 TB, ~5 days | ≲100 M unique positions ≈ one bulk-rate fold, ~tens of minutes → **~100+ blocks/s amortised** |

This is exactly what `apply_diff` (impl 18) already does: apply a flat-state
diff for a range, then fold the trie incrementally *once* and verify the root.
It was built so a peer z6m could bootstrap from another's snapshot + diffs. The
same mechanism, pointed at Erigon's state history instead of another z6m's undo
journal, is the catch-up path.

## 4. The redesign

Separate the two regimes that the current pipeline conflates.

### 4.1 Catch-up: state-diff replay (no execution, no per-block trie)

```
Erigon (synced)                       z6m
   │ dump_state_diff --from N --to M    │
   │  (domain history: keys touched in  │
   │   [N,M], values at M)              │
   └──────── .dacct/.dstor/.dcode ─────▶│ apply_diff:
                                        │   1. apply flat state   (sorted batch, ~sub-MB/block)
                                        │   2. fold trie ONCE for the range (sorted, bulk-rate)
                                        │   3. verify root == header(M).state_root
                                        │   4. meta.head = M
```

- **No execution.** The EL already executed; we take its diff and *verify the
  result* through the root check at M. A wrong or torn diff fails the root and
  is rejected — the same verifiable-not-trusted property the snapshot import has.
- **No per-block trie writes.** One sorted fold per range.
- **No undo journal, no witnesses** during catch-up — reorgs inside a trusted
  historical range are not a thing, and witnesses are only needed at the tip.
- Range size is a tunable: larger ranges amortise better but hold more diff in
  memory and defer root verification further. Something like 1–10 k blocks per
  apply, repeated until within a small distance of the tip.

The only missing piece is the diff **source**. `dump_state_full` (already ported
to Erigon 3.7.1) reads the accounts/storage/code domains *as of* a block. A
sibling `dump_state_diff --from N --to M` walks the domains' history inverted
index for txnums in (N, M] to collect the touched keys, then reads each key's
value at M — emitting our existing diff format directly. Same scope of work as
`dump_state_full` was.

### 4.2 Tip-following: unchanged

Once within a few blocks of the tip, hand over to the existing pipeline:
execute each payload from the CL, fold per block, emit a witness, keep the undo
journal for reorgs. At 1 block / 12 s the per-block trie write is affordable
(81 MB in a 12 s budget). Everything built this week for that regime stays.

### 4.3 The "minimal state-only" database

The user's instinct is right and the numbers support it. The database is
already two-tiered in fact, just not in how it is written:

- **Flat state** — `accounts` + `storage` + `code` ≈ **131 GB**. Cheap to write,
  sequential-friendly, and *authoritative*: every root check in the system
  verifies the trie against it, never the other way round. This is the primary
  store.
- **Trie** — `nodes_p`, 840 GB. Entirely derived from flat state (the importer
  rebuilds it from nothing). Needed for two things only: the root (to verify a
  block) and the witness (nodes along accessed paths). Both need it *at the
  tip*; neither needs it written per block *during catch-up*.

So the trie is not something to shrink — 2.85 B nodes at ~295 B each is close
to the intrinsic size of a mainnet trie stored as RLP — it is something to
**write less often**. In this design it lags flat state during catch-up and is
brought current at each fold point. That is what "state-only" buys: the hot
path writes ~131 GB-class rows, and the 840 GB structure is maintained in bulk.

## 5. Expected outcome

| | now | redesign |
|---|---|---|
| catch-up, today's 3,600-block gap | ~2 h | ~10–15 min (diff + one fold) |
| catch-up, 216 k blocks | ~5 days | ~tens of min → **~100+ blocks/s amortised** |
| bytes written per catch-up block | 81 MB | ~sub-MB flat + amortised fold |
| execution during catch-up | every block | none (root-verified instead) |
| tip-following | unchanged | unchanged |

The 100 blocks/s figure is an *amortised* catch-up rate over long ranges, which
is the regime where it matters (resyncing after days of downtime, or from an
old snapshot). It is not a per-block tip rate, and it does not need to be.

## 6. Work

1. **`dump_state_diff`** in the Erigon 3.7.1 integration tool — the enabler.
   Walk domain history for (N, M], emit `.dacct/.dstor/.dcode/.dhdrs/.dmeta.json`.
   Verifiable by construction: `apply_diff` rejects it unless the root matches.
2. **Rewire `--catchup-el`** around it: while `tip - head > threshold`, fetch a
   range diff from Erigon and `apply_diff` it; below the threshold, switch to
   the CL-driven pipeline. Drop per-block execution, undo and witness from the
   catch-up loop.
3. **Range sizing + memory bound** for the diff and the fold's update set.
4. **Measure** on the current 3,600-block gap before and after.

Items 1–2 are the work; 3–4 are a day of tuning. This also retires the
hour-plus `--catchup-el` crawl that stalled z6m twice this week.

## 7. What this review corrects

- The disk move was premature. The bottleneck is *bytes per block*, not
  device speed, and a QLC NVMe is worse than a TLC SATA SSD for it. z6m is fine
  on the 870; the NVMe should hold Erigon.
- `--keep-witness` was correct and necessary — it took 8 MB/block off the path —
  but it addressed ~10 % of the per-block write; the remaining ~90 % is the trie
  and is structural, not tunable.

## 8. Measured (2026-10-14, after items 1–2)

Items 1–2 are in (`dump_state_diff`; `--catchup-erigon` on the node, commit
`2b5b9e9d`). Numbers are in the ops log; the short version:

| | before | after |
|---|---|---|
| 2,770-block gap, end to end | ~1.2 h (crawl, 0.66 blocks/s) | **25 min, 1.83 blocks/s** — on the pre-sorted-write apply |
| bytes written per block | 81 MB | 6.3 MB |
| trie positions written, 71-block range | 71 × ~14 k, per block | 185 k once, **1.0 s** sorted |
| what the apply waits on | COW page writes | **random reads**: fold ~150 µs/position, capture ~230 µs/row, single-threaded |

So §4's claim holds — the per-block trie write is gone from catch-up — but the
expected-outcome table in §5 was optimistic about what is left. The fold's
reads of the nodes along each touched path are now the cost, and they are
serial. Two more items before the amortised rate reaches the target:

5. **Parallel read prefetch** for the fold and the capture step. mdbx read
   transactions are concurrent, the touched key set is known before the fold
   starts, and the drive has queue depth to spare. Expected: fold from ~7 k to
   tens of k positions/s.
6. **Amortise the Erigon datadir open** (~60 s cold) — larger ranges, or keep
   the integration tool resident as a diff server instead of a per-range child.

Projection at the current code, 2,048-block range: ~9 min ≈ 4 blocks/s; with
item 5, an order of magnitude more; ~100 blocks/s amortised needs both 5 and 6
and ranges of several thousand blocks.

## 9. Measured again (2026-10-14, items 5–6 in)

Two 2,048-block ranges applied to the idle SATA copy of the database, root
verified both times. Phase times in seconds:

| phase | bench 1: one-shot prefetch | bench 2: windowed prefetch + 4 M dirty pages |
|---|---|---|
| dump (tool open / work) | 48 (25 / 23) | 97 (88 / 9) |
| flat-row warm + capture + flat writes | 55 + 5 + 21 | 13 + 5 + 5 |
| **fold** (2.69 M positions) | **261** | **~43** |
| **node write** (2.69 M positions, sorted) | **588** | **431** |
| commit | 3 | 42 |
| **apply total** | **939** | **545** |
| **end to end** | 987 s → **2.1 blocks/s** | 642 s → **3.2 blocks/s** |

What the numbers say:

- The windowed prefetch did what it was for: the fold went 6× faster and is
  no longer the cost.
- The dirty-page limit removed mdbx's synchronous spill (the commit grew from
  3 s to 42 s because the 10 GB of dirty pages now go out there, as one sorted
  write), but the **node write stayed at 431 s: it is read-bound too**.
  `put_node_at` reads the leaf page it dirties — one random read per position,
  serial — and the pages the fold's prefetch pulled in are evicted by the time
  the writer reaches them. The same windowed prefetch, over the sorted write
  set, is now in (commit `bc6ab5a6`); not yet measured on a full range because
  the SATA copy has caught up to within a few hundred blocks of the tip. A
  6× there, as on the fold, puts a 2,048-block range near ~170 s → ~12
  blocks/s on SATA.
- The tool's datadir open (25–90 s, variable) is amortised by `--serve`: the
  node now keeps the tool resident, so a range costs its 9–23 s of work.

### Where the floor is

With prefetching done, each unique trie position in a range still costs one
4 KB leaf page read and one 4 KB copy-on-write page written, plus ancestors.
At 2,048-block ranges that is ~1.3 k positions per block (14 k when folded per
block; 2.6 k at 71 blocks), so **~5 MB of page writes per block, 16× less than
before**, and it keeps falling with longer ranges. The rate is then the
drive's random 4 KB throughput with parallel reads and one sorted write
stream: SATA TLC ≈ 10–15 blocks/s; a DRAM-backed TLC NVMe (not the QLC P3)
should be several times that. **~100 blocks/s amortised needs ranges of
several thousand blocks and a drive doing ~100 k random 4 KB ops/s**; the
software side is now in place to use it.

Beyond that is a different trie store — one that does not pay a page per
position (append-only node log with an in-memory position index, or storing
only branch nodes and deriving leaves from flat state, which would also cut
the 840 GB table by roughly the 2.1 B leaf rows). That is a storage-engine
change, not a tuning, and is the next design decision if 100 blocks/s has to
come from this hardware.

### 9.1 Correction: the write phase was the hash-keyed table

The 431–588 s node writes above were not the path store at all. `z6m_diff
apply` opened the database with the default `write_hash_nodes=true`, so each
node also went into the hash-keyed `nodes` table the node itself no longer
writes or reads (`--no-hash-nodes`): one random read-modify-write of a
refcount per node, 5.6 M rows grown on the benchmark copy. The node's own
range mode never paid this.

Re-run with `--no-hash-nodes` (40-block range, 164 k positions):

| phase | s |
|---|---|
| dump (resident tool) | 6 |
| warm rows + capture + flat | 1.6 |
| fold (windowed prefetch) | 1.7 |
| **node write, 164 k sorted positions** | **0.5** |
| commit | 0.5 |
| **apply total** | **4.3** |

The path-store write is ~300 k positions/s sorted, i.e. not a cost. Projected
2,048-block range on the SATA copy with everything in: ~10–20 s dump + ~25 s
rows/capture/flat + ~43 s fold + ~10 s write + ~40 s commit ≈ **~2.5 min →
~14 blocks/s on SATA TLC**, against 0.66 blocks/s at the start of the day. The
remaining time is the fold's reads (parallel, drive-bound) and the commit's
10 GB of page writes (sequential, drive-bound); both scale with the drive.
The 100 blocks/s target is a hardware question from here: a DRAM-backed TLC
NVMe with ~100 k random 4 KB reads/s and ~1 GB/s sequential writes should
land in that range with ranges of a few thousand blocks. Measure on the next
long gap rather than extrapolate further.

## 10. The tip path (same day, later)

The same two moves applied to tip-following (commit `b6704b47`): prefetch the
touched trie paths in parallel between execution and the fold, and commit on
a background thread after VALID is answered. Standalone (Erigon off), 33
mainnet blocks at median 34 M gas: z6m's critical-path time **3.35 s → 0.62 s**
median (EVM 496 ms, prefetch 57 ms, fold 22 ms, witness 18 ms), block
timestamp → witness **5.5 s → 2.6 s** median, NVMe utilisation median 0.1 %.
The per-block trie write that this review set out to remove from catch-up is
now also off the tip path's latency; it still happens, in the background,
~100 ms per block. Numbers in the ops log.
