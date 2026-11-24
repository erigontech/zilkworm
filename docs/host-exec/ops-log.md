# Ops Log

Operational notes for the running z6m stack. Newest first.

## 2026-10-20 (early) — iteration 6 deployed; 1.63 TB dead data deleted; Erigon HTTP on the LAN

- ~02:03: **iteration 6 (warm-start) deployed**: `--cache-persist /home/somnath/z6m-state/cache-persist`
  (pid 3141429). Provenance: drafter workflow wedged 3 h → tree salvaged as a5c64b8d; reviewer-fixer
  ac2b385c (six soundness fixes); independent verifier deploy-ready. Field: dump 68,148 entries /
  26 MB in 56 ms at SIGTERM; load 68,148/68,148 in 37 ms on the matching head. Window (steady
  state) the best of the loop (all p50 109 / stalled 21.6 %) but ambient — see speed-loop.md row 49.
- 23:45-00:15: at the user's OK, deleted ~1.63 TB of dead data: state.damaged.mdbx (1,070 GB),
  snap/base-26179990.* (224 GB, superseded by z6m-base-26186939.*), hoodi pre-selfheal + stale
  copies (330 GB), stale NVMe witness logs (1.07 GB), old witnesses.dat. NVMe free 796 GB → 1.8 TB.
- 23:51-00:14: Erigon HTTP moved to the LAN at the user's request: --http.addr=0.0.0.0,
  --http.vhosts='*', full API set (eth,net,web3,debug,erigon,trace), authrpc stays localhost.
  Verified answering from 192.168.1.203:8545. 192.168.2.* reachability is router routing (one NIC
  on this host). Footgun en route: a # comment inside a backslash-newline continuation silently
  truncated the erigon command (11 args, no debug/trace) — caught via ss//proc cmdline, script
  fixed, process replaced; ~23 min Erigon downtime, node unaffected.
- PRE-EXISTING test failure surfaced by the iteration-6 review — ROOT-CAUSED 2026-10-20 (read-only
  investigation): engine_fork_review_test.cpp:643 "a sibling at every depth of the undo window",
  leaf async:=true depth:=8, fails 4/4 in isolation (deterministic, NOT ordering-dependent — the
  reviewer's full-suite pass was timing luck). Root cause: side_payload_nolock reads hash2num from
  a snapshot of the LAST COMMITTED state (engine_api.cpp:738-741) while the head block's async
  commit is in flight; that commit prunes hash2num(head-retention) (host_db.cpp:1146-1162), so a
  sibling whose parent sits EXACTLY at depth == retention flips ACCEPTED (pre-commit) <-> SYNCING
  (post-commit). Production risk: real but negligible at tip — hit only when a payload/fcU
  references exactly head-512 inside the head commit's window (prev_commit p50 76-420 ms, max
  ~43 s on QLC slow states); status flips only, no corruption (payload kept either way, fcU reorgs
  correctly in both phases — the failing leaf proves it). Fix DESIGN ready (not applied): a one-line
  gate in side_payload_nolock treating the boundary entry as absent when
  pn + retention == head.number (deterministic SYNCING, preserves the pinned design; a sync() join
  would stall the hot path and is rejected), plus a deterministic pin test injecting the boundary
  entry via put_hash2num; considered follow-up: prune at s.number - retention - 1 so the index
  window matches canonical_in_window and the boundary answers ACCEPTED deterministically. QUEUED
  until the iteration-7 drafter leaves the repo (both touch engine_api.cpp).

## 2026-10-19 (afternoon) — 10-iteration speed loop: iterations 3 and 4 deployed, checkpoint made

- 04:02: full checkpoint copied to SATA (`/mnt/Nodes_Nuc/z6m-state/checkpoint-20261019`,
  704 GB, CHECKPOINT-OK) during the 77-min stop. This is the fast-restart point for the loop.
- 07:48: node restarted after the checkpoint stop (see catchup-status for the MEV-blinding
  strand and the bridge recovery); iteration-1 config deployed. From here the loop runs
  flag-only deploys: stop node (`kill` + pidfile rm), relaunch with modified `EXTRA_FLAGS`,
  save the VALID mark to `ethnode/valid_markNN.txt`, and a window waiter runs
  `window3.py` over 320 blocks after an 8-block skip.
- 12:33: iteration-3 window done (`logs/iteration45-window.txt`), instrumentation verified.
- ~15:10: **iteration 3** deployed: `--warm-io-threads 8` (extra IO threads drain the warm
  queue during the speculative pass). 16:06: window (`logs/iteration46-window.txt`) shows a
  **regression — DROPPED** (speed-loop.md row 46): warm_tail p50 9.0 -> 14.3 ms, stalled
  48 % -> 68 %, all p50 210 -> 360. The warm path is drive-latency-bound, not thread-bound.
- ~16:25: **iteration 4** deployed via `ethnode/deploy-iter4.sh`: `--warm-width 24 -> 32`
  (warm-io-threads reverted to 0). Node green (pid 1884746), `warm_width:32` confirmed on
  the VALID line; window waiter `run-window-iter47.sh` (mark 60 = 32582) running into
  `logs/iteration47-window.txt`.
- Offline job: a scanner over the SATA checkpoint (nice 19, ionice idle, read-only) is
  measuring the distinct-node-content ratio of `nodes_p` — the number the key8-ref intern
  decision hinges on (research/node-storage-dedup-gc-and-keying.md).

## 2026-10-17/18 — 22 h stall after a fork; recovered through Erigon; fork handling fixed

- 2026-10-17 10:21: Lighthouse sent newPayload for a sibling of our head (a
  second block 26210446, same parent). z6m unwound its head and executed the
  sibling: a newPayload moved the canonical head. The chain continued on the
  first 26210446, so z6m sat on an orphan. The --catchup-cl thread could not
  find the fork point (its slot search failed over the empty slot the
  reorged-out sibling leaves), and the missing blocks were finalized and
  blinded on Lighthouse (HTTP 500: it needs the EL's payload bodies), so it
  polled silently. Lighthouse ran optimistic for ~18 h; nothing alerted.
- Recovery (2026-10-18 00:40-08:47): stop z6m; `z6m_import --unwind-to
  26210445` (the binary was from 2026-09-02 and predated chunked undo
  records: "unwind failed: error 4" until rebuilt -- rebuild the tools with
  the node); `CL=external ./run-erigon.sh` + `./run-lighthouse.sh` (Erigon 3
  days behind: ~3 h to validate the head at ~2.4 blocks/s on the slow
  drive); z6m `CATCHUP=el`: three 2,048-block ranges at 0.5-0.6 blocks/s
  (58-67 min each, Erigon holding 25 GB and the drive in a slow state), then
  the tail block by block; at the tip, restart with `CATCHUP=cl` and stop
  Erigon and Lighthouse-1 by their pid files. A second sibling arrived during
  the catch-up (26217086); the EL catch-up unwound back by itself.
- Fix `ce4d8143`: a side-chain newPayload is answered ACCEPTED and kept (no
  newPayload path unwinds); forkchoiceUpdated reorgs to kept blocks (and
  back); --catchup-cl walks the CL's chain back by parent root to the fork
  point and says, once a minute, why it cannot proceed (blinded blocks ->
  CATCHUP=el). Deployed 08:46.
- Still open: nothing alerts on a stuck node (Lighthouse optimistic for
  hours); the self-check log simply stops. Catch-up throughput under memory
  pressure is far from the 100 blocks/s goal.

## 2026-10-15 — speed loop and standalone txpool (in progress)

Directive: a 30-iteration loop on execution and witness time, and a
standalone txpool consistent with z6m. Tracked iteration by iteration in
`speed-loop.md`; design of the pool in `txpool.md`.

- z6m critical path (payload in → witness in memory): 252 → 121–135 ms median
  over iterations 1–7 (overlapped trie warming, 32 speculative workers, pool
  pre-execution between blocks, cached senders, thread pool).
- Txpool: Erigon standalone sentry (`run-sentry.sh`, DNS discovery + bootnodes
  as static peers, p2p 30304) → Go feeder `z6m-txfeed` (`run-txfeed.sh`) →
  z6m `TxPool` validated against z6m's state; ~1,000 txs/min accepted;
  41–46 % of block transactions are in the pool when the block arrives and
  36–44 % already pre-executed. getBlobs served from the pool. Pool persisted
  across restarts (`txpool.dat`).
- Incidents: a Lighthouse re-sent/fork payload unwound 32 blocks through the
  cache-reorg path (fixed: already-canonical payload → VALID; cl-catchup
  unwinds a fork-block head); the first ThreadPool crashed the node (batch
  lifetime race, and MDBX_BAD_RSLOT when the calling thread helped while
  holding a read transaction) — both fixed.
- Erigon was brought up once to close a gap and is stopped again.
- Iterations 13–15: arena-backed MPHF builder; pool expiry by age, periodic
  nonce re-check, 256-transaction newest-first pre-warm rounds (no longer
  interrupted by payloads); pool age persisted and eviction oldest-first
  (the pool had sat at its 50 k cap). A design note for optimistic parallel
  execution (`design-parallel-execution.md`) covers the remaining lever.
- Result after 12 measured iterations (see `speed-loop.md` for the table):
  payload in → witness in memory **252 → ~110 ms** median; fold 18 → 10
  (per-block node cache); prefetch 100 → 3; speculative pass 66 → 26; the
  undo record is chunked and the reclaim scan limit is 1 M pages
  (background commit ~0.2 s, file flat). Pool coverage ~50 % of block
  transactions, ~37 % pre-executed before the payload arrives.
- **Space leak found:** the rebuilt file grew 612 → 700 GB in 5.5 h. The
  node still opened it with the damaged-file workaround (`MDBX_LIFORECLAIM`
  + 8,192-page scan limit), which on a healthy file keeps the allocator
  from reusing freed pages. Defaults restored (FIFO, mdbx's own limit);
  `--mdbx-lifo` / `--mdbx-augment-limit` remain for a damaged file only.

## 2026-10-15 — database rebuilt and swapped; old file stalled on a root mismatch

- `z6m_dbcopy` from the clean SATA copy (head 26,186,967) finished at 03:25:
  4.96 B rows, 565 GB of data, 6.3 h (nodes_p 2.85 B rows at ~150 k rows/s,
  single-writer bound; storage 1.67 B rows in 45 min). The new file is
  **612 GB** against the old 1,070 GB; `z6m_dbstat` head/root/row counts
  match the source, `--walk-sample 4` is 0 stale / 0 absent, and the head's
  hash and root match Erigon's canonical block. Swapped at 03:50 (old file
  kept as `state.damaged.mdbx` until the new one has run a day), z6m
  restarted with `CATCHUP=el`: 7,153 blocks in four range cycles at
  4–5 blocks/s with a full `mdbx_chk` walk and a diagnostic apply loading
  the same drives, then per-block to tip.
- **Old file**: from 03:10 the node (per-block, Erigon source) failed block
  26,193,934 with `state root mismatch` on every retry, 153 times, after
  root checks had passed on every block before it. Either the old file's
  flat state had diverged on a key that block touched (a root check only
  covers touched keys), or execution of that block is wrong. The range
  replay on the new file crossed that block with its range root verified,
  so the state-diff path is fine; a diagnostic on the SATA copy (range to
  26,193,933, then execute 26,193,934 per block) decides it.
- A single 6,966-block range apply in that diagnostic was OOM-killed (7.9 M
  positions, 16 M warmed paths); 2,048 is the right range size on 62 GB.
- **Diagnostic result (04:40):** on the SATA copy brought to 26,193,933 by
  four root-verified range diffs, block 26,193,934 executes and passes its
  root check, and the seven blocks after it do too. So execution is right
  and the old file's flat state had diverged: the most likely mechanism is
  its damaged free list (a page list out of order) handing a page that was
  still in use to a later write. The rebuilt file is clean by construction.
- 04:45: node restarted standalone (`CATCHUP=cl BLOBS_EL=""`), Erigon and
  Lighthouse-1 stopped (`./stop.sh`); RAM in use 10 GB. Old file
  `state.damaged.mdbx` (1,070 GB) to be deleted after a day of clean running.
- Full cooperative `mdbx_chk -c -v` walk of the new live file running in the
  background (hours).

## 2026-10-14 (evening) — execution 10x: pre-execution warms the read set; mdbx GC damage found

Direction: "execution is too slow, we need 10x the speed" (496 ms median EVM phase).

### Where execution's time went

Per-block read counters on the newPayload line showed ~2,700 flat-state
lookups per block (accounts ~650, slots ~2,000, code ~350) at 50–90 µs each:
page-cache misses on the 131 GB flat state, **69 % of execution**. On top,
every account read also descended the trie (unit 17 stage 3a cross-check,
~7 random reads each) — now opt-in (`--verify-account-trie`), which alone
took execution from 496 to 252 ms.

### Speculative pre-execution (commit `961a25c4`)

Which keys a block reads is unknown until it runs, so it runs first:
`--prewarm-threads` (16) workers each take a read snapshot, their own
DirectState and EVM, and execute a share of the transactions against the
parent state (one sender's transactions on one worker, in order, so nonces
chain), discarding the results. The real serial execution then finds its
rows in memory, and the speculative read set's trie paths are prefetched
while it runs. Senders are recovered in parallel beforehand.

Offline harness (second z6m_node on the SATA copy, blocks from Erigon,
`--catchup-log-every 1`), 54 blocks, median 25 M gas:

| phase | median | p90 |
|---|---|---|
| sender recovery (parallel) | 4 ms | 5 |
| speculative pre-execution | 101 ms | 176 |
| **real execution** | **27 ms** (1.1 ms per M gas; DB wait 0–2 ms) | 53 |
| trie-path prefetch (remaining) | 116 ms | 259 |
| root fold | 16 ms | 29 |
| witness | 12 ms | 22 |
| critical path | **286 ms** | 539 |

Execution itself: 496 → 27 ms, ~18x. The critical path is now the two
parallel read phases (speculation and trie prefetch), both drive-bound and
lower on the live NVMe (live catch-up line: pre 59, exec 35, pf 65, root 21,
wit 16 ms).

### The stall: a damaged mdbx garbage-collection record

Two blocks (26,190,895, later 26,191,048) failed to commit with "db corrupt",
every retry alike, and the node sat there. With mdbx's own error log routed
to ours: `page_alloc_slowpath: unable alloc 873 pages … err -30796` — the
block's ~3.5 MB undo record needs ~900 contiguous pages; mdbx scanned the
free list (1.22 M pages of GC records) for a run and hit one GC record whose
page list is out of order (`mdbx_chk -c -d -vv`: `entry #145365: bad
sequence (253662543 < [698].253664566)`), which it reports as
MDBX_CORRUPTED. Small allocations never scan that deep, so everything else
kept working. txn#145365 is ~7,000 transactions back — around the first
2,770-block range apply with the pre-sorted-write binary and its 17 GB of
synchronous spills; libmdbx is v0.12.9 (2024-03).

Mitigation in (commit `6b29a6f2`): `--mdbx-augment-limit` (default 65,536
pages) sets `MDBX_opt_rp_augment_limit`, so a large value stops scanning
after 256 MB of free pages and goes to the end of the file instead of
reaching the damaged record. The record stays until the database is
compacted (`mdbx_copy -c`, ~1 TB, offline) or rebuilt from a snapshot.
`ethnode/bin/mdbx_chk` (built from the vendored sources) checks GC in ~1 s
with `-c -d -v`. Consider upgrading libmdbx.

### engine_getPayloadBodiesBy{Hash,Range}V1 (commit `ab7aef21`)

Lighthouse keeps only blinded blocks once an epoch is finalized and asks the
EL for bodies to rebuild payloads; without it a restart gap longer than the
unfinalized window (~13 min) needed Erigon. z6m now keeps block bodies for
the retention window (`bodies` table, by hash) and serves both methods.
Restart Lighthouse after deploying (it caches capabilities).

### The stall, second round: LIFO reclaim (commit `cb455a4e`)

The scan limit only delayed it: the damaged record sits early in the free
list and was reached after 51 k pages, and as older records are consumed it
would become the first one every commit reads. The node now opens the
database with `MDBX_LIFORECLAIM` (`--mdbx-fifo` restores FIFO) and an
8,192-page scan limit: the allocator scans newest-first and never reaches
the old record. Verified: the node committed through the failing blocks and
is back at tip under Lighthouse-3.

`mdbx_copy -c` fails on the same record (compaction walks GC too), so the
clean rebuild is `z6m_dbcopy --src --dst`: walks every named table through a
read transaction in key order and appends into a fresh environment (flags
from the source, commits every 1 GB, 16 key-range warmers a window ahead of
the writer). On the hoodi copy from SATA it runs at the drive's random-read
ceiling (~20 k IOPS, 77 MB/s); on the NVMe mainnet file expect the writer
(~100–150 k rows/s) to be the limit, i.e. several hours for ~5 B rows. Plan:
run it overnight against the live database (the read snapshot pins pages;
the node keeps running and the file grows by what it writes), then stop
z6m, swap the files, and close the gap with `CATCHUP=el`. The SATA copy
(`/mnt/Nodes_Nuc/z6m-state/state.mdbx`, 26,186,900) checks clean and is the
fallback.

### Rebuild in progress (started 20:39 local, 14 Oct)

`z6m_dbcopy` validated on hoodi: plain tables appended (`MDBX_APPEND`)
check clean; `MDBX_APPENDDUP` on the 281 M-row storage table produced a leaf
page with keys out of order (libmdbx 0.12.9), so dupsort tables now go
through checked upserts, which walk clean (0 problems) at ~90 % of the
append speed. The copy compacts: hoodi 166 → 97 GB.

Mainnet: first attempt read the live NVMe file and saturated the drive at
~11 k random reads/s (DRAM-less QLC), ~100 k rows/s on `nodes_p`, i.e. ~11 h,
while slowing the live node. Restarted at 21:30 reading the clean SATA copy
instead (`--src /mnt/Nodes_Nuc/z6m-state/state.mdbx`, head 26,186,900, GC
checks clean; SATA does ~20 k reads/s) into
`/home/somnath/z6m-state/state.clean.mdbx`; the gap to tip (~5,300 blocks)
is a few range-mode cycles afterwards. Log: session scratchpad
`dbcopy_mainnet.log`. Swap procedure when it reports `done`:

1. `mdbx_chk -c -d -v state.clean.mdbx` (GC) and `z6m_dbstat` head/root/row
   counts against the source; optionally a full `mdbx_chk -c -v` walk.
2. `pkill -x z6m_node`, wait for "stopped"; `mv state.mdbx state.damaged.mdbx`
   (keep until the new one has run a day), `mv state.clean.mdbx state.mdbx`,
   remove the `-lck` files.
3. Erigon + Lighthouse-1 are up: `NO_HASH_NODES=1 CHAIN=mainnet CATCHUP=el
   BLOBS_EL="" ./run-z6m-node.sh` closes the gap in range mode; restart
   `run-lighthouse-z6m-mainnet.sh`; at tip switch to `CATCHUP=cl` and
   `./stop.sh` Erigon.

### Live, CL-driven, pre-execution build (30 blocks, 26,191,200–229)

With the hoodi copy test running on the same machine:

| phase | median | max |
|---|---|---|
| sender recovery | 6 ms | 11 |
| speculative pre-execution | 63 ms | 659 |
| **EVM execution** | **51 ms** (1.5 ms per M gas; DB wait 13 %) | 208 |
| trie-path prefetch | 102 ms | 704 |
| root fold | 23 ms | 49 |
| witness (9.0 MB median) | 19 ms | 46 |
| **z6m critical path** | **314 ms** | 1,422 |
| block timestamp → witness | **2.20 s** (p90 3.81) | |

Execution 496 → 51 ms over the day. The trie-path prefetch is now the
largest phase; it waits for the speculative prefetcher and then pulls the
difference, and can start per worker as each finishes instead of after all
of them.

### Erigon

Started again for the harness and to close the stall's gap (`CL=external
./run-erigon.sh` + `./run-lighthouse.sh`; it needs its Lighthouse to sync,
and p2p peers took ~10 min to come back). Kept up until the database rebuild
and its catch-up are done, then off again.

## 2026-10-14 (later) — tip path off the disk: prefetch + async commit; Erigon off

Direction: the disk must not be used during witness generation; commits go
asynchronous; at tip z6m runs alone and Erigon is switched off.

### What changed (commit `b6704b47`)

- `BlockPipeline::execute` runs on a **read snapshot**; after execution, when
  the touched keys are known, `--prefetch-threads` (16) readers walk their
  account- and storage-trie paths into the page cache (`prefetch.hpp`, shared
  with `apply_diff`), then the serial fold runs from memory.
- After the root is verified and the write set and witness are built, VALID
  is answered and **the commit runs on a background thread**. The next block
  and every write-transaction user (unwind, cache reorg, apply_diff) call
  `BlockPipeline::sync()` first. A failed background commit surfaces there and
  the head is re-read from the DB; the CL re-sends. `--sync-commit` restores
  the old order.
- `run-z6m-node.sh` mainnet: `CATCHUP=cl` backfills from Lighthouse-3 (5053);
  `BLOBS_EL=""` disables the getBlobs passthrough. Lighthouse-3 restarted so
  it re-read the (now smaller) capability set.
- **Erigon mainnet and Lighthouse-1 stopped** (`./stop.sh`). RAM in use fell
  from 30 GB to 11 GB; ~50 GB is page cache for z6m. To catch up after a long
  outage: `CL=external ./run-erigon.sh`, `./run-lighthouse.sh`, then start z6m
  with `CATCHUP=el` (range mode) and `BLOBS_EL=127.0.0.1:8551`; switch back
  to `CATCHUP=cl BLOBS_EL=""` at tip and stop them again.

### Measured, standalone, 33 blocks (26,190,769–801, median 34.3 M gas, 9.9 MB MFBD)

| phase (per block) | median | max |
|---|---|---|
| EVM execution | **496 ms** | 1,233 |
| trie-path prefetch (16 threads, ~20 k positions) | 57 ms | 484 |
| root fold (from memory) | **22 ms** | 44 |
| witness assembly | 18 ms | 46 |
| previous block's commit (background) | 108 ms | 1,894 |
| **z6m total on the payload's critical path** | **616 ms** | 1,720 |
| payload arrival after block timestamp | 1,935 ms | |
| **block timestamp → witness** | **2.63 s** (p90 4.17) | 5.22 |

NVMe (`nvme0n1`) during the same 396 s: utilisation **median 0.1 %, mean
7 %**, 18 seconds above 50 % (the background commits' writeback and the
prefetch bursts), 2.9 MB/s read, 8.4 MB/s written. The disk is out of the
witness's critical path: the fold went from a disk walk to 22 ms, and z6m's
share of the latency from 3.35 s to 0.6 s. What remains is EVM execution
(~15 ms per M gas) and network arrival, which is now the larger term again.

Earlier today for comparison: z6m share median 3.35 s / 1.56 s, block → witness
5.48 s / 3.81 s (26-block and 3,000-block windows, Erigon running).

## 2026-10-14 — catch-up redesigned: range state-diff replay from Erigon

### Why

Mainnet catch-up via `--catchup-el` measured **0.66 blocks/s** (1,520 ms/block,
**81.4 MB written per block**, z6m at 17 % of one core, NVMe 65 % busy). The
database is 956 GB of which the path-keyed trie (`nodes_p`) is 840 GB / 88 %;
each block updated ~14 k trie positions as random copy-on-write B-tree writes.
Design review: `design-review-catchup-throughput.md`. The NVMe move did not
help — the Crucial P3 is DRAM-less QLC and ran this pattern *slower* than the
SATA 870 (0.43 vs 0.57 blocks/s cold); the bottleneck was bytes per block.

### What changed

- **`dump_state_diff`** added to the Erigon 3.7.1 integration tool
  (`docs/host-exec/erigon/dump_state_diff.go`): walks the accounts/storage/code
  domain history for txnums in (from, to], reads each touched key's value at
  `to`, and emits z6m's own diff format (`.dacct/.dstor/.dcode/.dhdrs/.dmeta.json`).
  Headers come through the block reader (the from-block's header lives in a
  snapshot file under `--prune.mode=minimal`, not the DB).
- **`--catchup-erigon <datadir>`** on z6m_node (with `--catchup-el`): when more
  than 2× `--catchup-threshold` (64) behind, run the dump for the next
  `--catchup-range` (2048) blocks as a child process and `apply_diff` it under
  the pipeline lock — flat state in one batch, **one sorted trie fold per range**,
  root verified at the range end. No execution, undo or witness for those
  blocks. The last `threshold` blocks are executed one by one, because a
  diff-applied block has no undo record and cannot be unwound. While a range
  applies, newPayload/forkchoiceUpdated answer SYNCING without blocking on the
  lock (Lighthouse would otherwise time the EL out).
- `apply_diff` writes nodes in key order (it did not before), indexes the
  applied tail in `hash2num`, logs phase timings; `DiffReport.nodes` added.
- `run-z6m-node.sh` `CATCHUP=el` passes the new flags (`CATCHUP_RANGE`,
  `CATCHUP_THRESHOLD` env to tune).

### Measured

Gap at the time: 26,183,766 → 26,186,536 (2,770 blocks, ~1.2 h by the old crawl).

| step | time | notes |
|---|---|---|
| `dump_state_diff` 2,770 blocks | **18 s** | 321,696 accts (+94 gone), 553,386 slots (+173,172 gone), 38,245 codes; 103 MB of files |
| `z6m_diff apply` (pre-rewire binary: unsorted node writes) | **1,499 s** | 26.8 GB read, 17.4 GB written, ~12.8 GB RSS peak; root matched Erigon's header |
| end to end | **2,770 blocks / 1,517 s = 1.83 blocks/s** | 2.8× the crawl; **6.3 MB written per block vs 81 MB** |

Rewired node, first live range (71 blocks, 26,186,536 → 26,186,607):

| phase | time |
|---|---|
| dump (child process) | 63.2 s — the tool's own work was 1 s; ~62 s opening the Erigon datadir with a cold page cache (the first run opened in ~3 s) |
| capture prior values (14,126 accts, 29,594 slots) | 10.1 s |
| flat writes | 0.4 s |
| **fold** (184,977 positions) | **27.6 s** |
| sorted node write (184,977 positions) | **1.0 s** |
| commit | 0.6 s |

Per-block tail (last 64–128 blocks) unchanged at ~1.5 s/block; Lighthouse-3
then takes over.

### What this says

- The **trie write is off the critical path**: 185 k positions landed in 1.0 s
  sorted, where per-block folding wrote 81 MB per block. 71 blocks needed
  2.6 k positions per block instead of 14 k — the amortisation is real and grows
  with the range.
- The limit is now **random reads**, not writes: the fold reads the nodes along
  each touched path at ~150 µs per position (one QLC NVMe random read each,
  single-threaded), and the capture step reads flat rows at ~230 µs each. Reads
  parallelise where copy-on-write writes did not — the next step is a parallel
  prefetch of the fold's read set (mdbx readers are concurrent; 16 cores, NVMe
  queue depth) and of the capture set, expected to lift the fold from ~7 k to
  tens of k positions/s.
- The dump's ~60 s datadir open must be amortised: larger ranges, or keep the
  tool resident (server mode) so a range costs its 1–15 s of real work.
- Projection at the current code for a 2,048-block range: ~1 min dump + ~2 min
  capture + ~6 min fold ≈ 9 min → **~4 blocks/s**; with the read prefetch, an
  order of magnitude more. "~100 blocks/s" is reachable only as an amortised
  rate over long ranges with both of those in — it is not there yet.
- Memory: the 2,770-block apply peaked at ~12.8 GB RSS; the default range of
  2,048 keeps that bounded. Tune with `CATCHUP_RANGE`.

### Second round (same day)

- `apply_diff` prefetch: one-shot warm → windowed (200 k paths ahead of the
  fold, in fold order) → fold 261 s → ~43 s on a 2,048-block range.
- mdbx dirty-page limit raised to 4 M pages for range applies (default
  65,536; past it every dirty page was spilled synchronously).
- The node write (2.69 M sorted positions) is read-bound the same way:
  588 s → 431 s; now prefetched a window ahead of the writer too. Not yet
  measured on a full range.
- `dump_state_diff --serve`: resident tool, datadir opened once (cold open
  measured 25–90 s). Node spawns it once per catch-up, pipes protocol.
- End to end on the SATA copy: 2,048 blocks in 987 s → 642 s (2.1 → 3.2
  blocks/s) between the two measured rounds; the write prefetch is expected
  to take the next big step. Numbers and the floor analysis in
  `design-review-catchup-throughput.md` §9.
- newPayload VALID log line now carries `arrival_lag_ms`, `exec_ms`, `gas`,
  `witness_bytes`.
- **Correction:** the slow node write in the benchmarks was `z6m_diff apply`
  writing the hash-keyed `nodes` table (default `write_hash_nodes=true`; the
  node runs `--no-hash-nodes`). With `--no-hash-nodes` the sorted path-store
  write is ~300 k positions/s. A 40-block range applied in 4.3 s end to end
  (plus 6 s dump from the resident tool). Projection for 2,048 blocks on
  SATA: ~2.5 min → ~14 blocks/s. See design review §9.1. The SATA copy
  (`/mnt/Nodes_Nuc/z6m-state/state.mdbx`, now at 26,186,900) carries a
  stray 2.4 GB `nodes` table from those runs; harmless, nothing reads it.

### Witness latency, mainnet (block timestamp → MFBD in memory)

18 consecutive blocks at tip (26,186,710–727), z6m alone on the machine with
Erigon and two Lighthouses, `--keep-witness` on:

| | s |
|---|---|
| min | 2.506 |
| median | **4.925** |
| mean | 4.734 |
| p90 | 6.217 |
| max | 6.451 |

Split, from the instrumented line over 26 clean consecutive blocks
(26,186,913–938, nothing else running, median gas 25.3 M, median MFBD 6.7 MB):

| | median | min | max |
|---|---|---|---|
| arrival (block timestamp → payload at z6m) | **1.80 s** | 1.44 | 3.68 |
| z6m execute + fold + commit + witness | **3.35 s** | 2.05 | 7.67 |
| total | **5.48 s** (p90 7.30) | | 9.42 |

Execution cost ~121 ms per M gas, dominated by the per-block trie
copy-on-write write that the catch-up redesign took off the *catch-up* path but
which is still on the tip path. Hoodi's 0.84 s median was propagation-bound;
mainnet is z6m-bound, and the per-block write is the lever (same
analysis as the catch-up one: a drive with fast random 4 KB I/O, or a trie
store that does not pay a page per position).

### Base snapshot

`mainnet-z6m-snapshot.sh` exported z6m's own verifiable base snapshot while
the node ran at tip: `/mnt/Nodes_Nuc/z6m-state/snap/z6m-base-26186939.*`
(acct 39.1 GB, stor 140.4 GB, code 44.8 GB, hdrs, meta.json; ~224 GB). A fresh
z6m imports it to reach 26,186,939 and then range-diffs forward. The export
took ~1.3 h with the live node sharing the NVMe (vs ~0.5 h idle); the old
`base-26179990.*` is still there and can go.

### State of the stack

z6m-mainnet restarted at 02:51 on the rewired binary (`NO_HASH_NODES=1
CHAIN=mainnet CATCHUP=el`), DB on NVMe (`/home/somnath/z6m-state/state.mdbx`),
driven by Lighthouse-3 (5053). Erigon 3.7.1 mainnet (Lighthouse-1, 5052) is the
diff source. All hoodi stopped.

## 2026-10-13 — z6m is a verified mainnet execution client; witness latency measured

### Milestone

z6m runs mainnet. State imported from the 3.7.1 Erigon dump and **root-verified**
(`b62edb6b...` at block 26,179,990; 424 M accounts, 1.67 B slots, 2.26 B
path-keyed node rows; ~4 h import). A dedicated mainnet Lighthouse (5053) drives
it, Erigon (8545/8551) is its catch-up + getBlobs source, and the CL reports
**optimistic=false, dist=0** -- it accepts z6m's head as verified. Running
`--no-hash-nodes`.

The §17.9 fix holds at mainnet scale: **0 stale, 0 by hash across 19 M position
reads** on real mainnet blocks (~14 k node reads/block). getBlobs passthrough
active (mainnet Erigon's txpool on :8551).

### Witness latency (block timestamp -> MFBD in DB)

| | hoodi | mainnet |
|---|---|---|
| median | **0.84 s** | **7.8 s** |
| mean | 1.26 s | 9.7 s |
| range | 0.5-2.7 s | 4.2-23.2 s |
| per-block compute | ~ms (empty blocks) | ~1.75 s (31 M gas + 8 MB MFBD) |

**The mainnet number is I/O-bound, not z6m-bound.** During the measurement: 16
cores at load ~6 (CPU not saturated), z6m itself at **14% CPU**, but the shared
**NVMe at 87% util**. Mainnet Erigon following tip (writing), z6m committing
8 MB witnesses to a 2.26 B-row store, and the whole coexisting hoodi stack all
contend for one disk. z6m's intrinsic compute is ~1.75 s (measured during
catch-up); the rest of the 7.8 s is the witness/trie commit queuing behind
Erigon's tip-writes.

So the lever for witness latency is **storage provisioning** -- dedicate fast
NVMe to z6m, separate it from the EL -- not CPU. Same conclusion the Aug
storage-class analysis reached. A clean intrinsic number needs reduced disk
contention (pause the hoodi stack, or put z6m's DB on its own device).

## 2026-10-12 (later) — getBlobs passthrough + mainnet sync started

### engine_getBlobs passthrough (fixes the CL error spam)

Lighthouse logged `GetBlobsNotSupported` for every blob block — 417k and
climbing — because z6m keeps no txpool and so advertised no getBlobs. Fixed by
forwarding `engine_getBlobsV1/V2` to Erigon's authrpc, which serves them from
its pool. New flag `--blobs-el <host:port>` (hoodi: `127.0.0.1:8561`, mainnet:
`:8551`), reusing `--jwt-secret`. Off → not advertised, CL uses p2p (prior
behaviour). Any upstream failure degrades to one null per hash, never an error.

**Gotcha that cost a restart:** Lighthouse caches EL capabilities per
connection. Restarting z6m alone did **not** make LH pick up the newly
advertised getBlobs — it kept erroring. Restarting **Lighthouse** forced a
fresh `exchangeCapabilities`, after which the errors stopped cold (0 new vs
+16/90 s). So: after changing z6m's advertised capabilities, restart the CL,
not just z6m.

Verified: z6m's forward matches Erigon's direct answer byte-for-byte; LH error
count flat since.

### Mainnet sync started (alongside hoodi)

Runs **alongside** the hoodi stack (separate ports; hoodi untouched). Datadir
`data/erigon` on NVMe, `--prune.mode=minimal`. This is the long pole (~a day
unattended) toward a mainnet z6m; the z6m state import follows once Erigon is
at tip.

**Caplin's checkpoint sync failed**, so mainnet is Lighthouse-driven, unlike
hoodi. `CL=internal` (Erigon's own Caplin) got `403` fetching the finalized
state from the public checkpointz endpoints and `could not start caplin`, which
cancelled the staged sync — the downloader finished its 14.4 GB header-chain
batch and then stalled with nothing driving it. curl-probing those endpoints is
a poor predictor (they each serve a different subset of paths). The working
setup:

```
CL=external ./run-erigon.sh                                   # --externalcl
EL_PORT=8551 CHECKPOINT_URL=https://mainnet-checkpoint-sync.attestant.io   ./run-lighthouse.sh                                         # drives erigon
```

Lighthouse checkpoint-synced cleanly (finalized state at slot ~15.42 M, 180+
peers) and drives Erigon to tip; the 14.4 GB already downloaded was reused. For
z6m later this means a *second* mainnet Lighthouse will drive z6m, with this
Erigon as z6m's `--catchup-el` + getBlobs source — same shape as hoodi but with
Lighthouse where hoodi uses Caplin. `run-erigon.sh` keeps the `CL=internal|
external` toggle; mainnet uses external until Caplin's checkpoint is sorted.

## 2026-10-12 — node upgrades + witness-latency measurement

### Client upgrades (hoodi)

| client | from | to | notes |
|---|---|---|---|
| Lighthouse | v8.2.2 | **v8.2.3** | patch; swap + restart, ~30 s z6m idle while the CL reconnected. Old binary kept at `bin/lighthouse.v8.2.2.bak`. |
| Erigon | v3.5.5 | **v3.7.1** | two minors; Caplin resumed on the existing datadir with **no blocking migration**. Old binary at `bin/erigon.v3.5.5.bak`; `integration` refreshed to match. z6m was undisturbed (Erigon is only its `--catchup-el` recovery source, not its hot path). |

Order was CL first (low risk, reversible), then EL. z6m stayed non-optimistic
under the CL across both; 3 reorgs arrived during the window and were absorbed
from cache. No config changes; both run via the existing `run-*.sh` scripts
(`CL=internal` keeps Erigon on its own Caplin).

Rollback: restore the `.bak` binary and restart. Erigon rollback is only safe
because 3.7.1 did not migrate the datadir this time — confirm the startup log
shows no migration before relying on it.

### Hoodi performance (at upgrade time)

Head 3,802,880, keeping pace with the chain, driven by Lighthouse, CL
non-optimistic (head accepted as verified). Cumulative since the last restart:

- payloads: **241,934 valid, 0 invalid**
- **913 shallow reorgs**, every one absorbed from the hash→height cache (no peer EL, no resync) — the feature added 2026-10-12 is carrying real reorg load
- 238 deep-gap catch-ups (SYNCING → `--catchup-el`), the cases beyond the cache
- trie reads: **212.7 M by position, 0 stale, 0 by hash** — running `--no-hash-nodes`, the path store is self-sufficient in production

### Witness latency — block timestamp → MFBD available

Measured live on hoodi, n=24. "Available" = the instant the witness lands in
the DB during `commit_block`, taken as the `newPayload VALID` log line; "block
time" = the header timestamp (slot time). Machine clock is NTP-synced.

| | seconds |
|---|---|
| min | 0.549 |
| median | **0.841** |
| mean | 1.257 |
| p90 | 2.241 |
| max | 2.677 |

This is **end-to-end and propagation-bound**, not compute-bound. z6m is the
execution client — there is no second EL in the hot path — and on hoodi's
near-empty blocks its own execute + assemble is single-digit milliseconds. The
number is dominated by the block gossiping across the beacon network and the CL
delivering `newPayload`; even the 0.549 s minimum is mostly that. The >2 s tail
(6 of 24) is slots where the payload arrived late, not z6m.

### Mainnet comparison (from the Aug witness-service soak, no live mainnet now)

Mainnet state was deleted earlier; these are from the earlier continuous soak
(`/mnt/Nodes_Nuc/z6m-service/`, 13,756 witnesses, through block ~25.82 M):

- MFBD size: median **8.06 MB**, max 24.7 MB (vs hoodi sub-MB). e.g. block
  25,817,945: 271 txns, 34.8 M gas → **9.73 MB** witness.
- The service never fell behind live (`syncing=0` over 6,002 blocks), so per-block
  generation stayed under the 12 s slot with margin.

So the path difference is in the **compute** term, which scales with block size:
negligible on hoodi, a few hundred ms to ~1-2 s on mainnet (execute ~31 M gas +
assemble ~8 MB). The propagation term is roughly chain-independent. Expect
mainnet end-to-end median somewhat above hoodi's 0.84 s — the compute becomes
visible rather than negligible — but still well under a slot. No per-block
*timing* was recorded in the soak, so an exact mainnet latency needs a live
mainnet stack (a ~day Erigon resync + multi-hour z6m import).

## 2026-10-20 (afternoon) — iteration 7 to production, the shadow control that was not, iteration 8

Two restarts, both through `ethnode/deploy-*.sh` (never a direct relaunch: the permission
classifier denies an env-prefixed node start, and the script is also what makes the stop a
SIGTERM -- the `--cache-persist` dump hangs off the clean-shutdown path, so `-9` silently
loses the warm start).

- **14:20 `deploy-iter7-ab.sh`** (pid 2371702): `--reuse-speculation shadow -> on`,
  `--respec-rounds 3`, and the fork-choice boundary gate (`b1bde38b`) bundled on the same
  restart. Gate went in only after `[window]` 2 cases / 1,854 assertions 3x3 deterministic,
  `[fork][review]` 22/22, `[reuse]` 10, `[engine]` 43, `[cachepersist]` 30.
- **15:58 `deploy-iter8.sh`** (pid 2541022, still running): `--node-cache-mb 512 -> 2048`,
  carrying `55f639ca`. Window: TOTAL median 109, clean 90, IO-stalled 25 % -- the loop's best.

**Restart cost, now measured rather than assumed.** A full-cache shutdown dump is
1,149,089 entries / 411 MB in **632 ms** (9,599 ms once, with the box busy -- it fsyncs,
`cache_persist.hpp:387`), and the boot load is **555-573 ms** for all of them. So iteration 6's
warm start costs about half a second of restart and buys the 537 MB cache that iteration 8 then
needed. Both deploys loaded every entry they dumped (`loaded N of N`).

**The mistake worth writing down.** The iteration-7 A/B used the shadow campaign as its control.
`--reuse-speculation shadow` is mode 1 = *validate, execute anyway* (`block_pipeline.hpp:557`):
captures compared, never applied. So the control measured reuse **off**, and the shadow printout
had even said so (`reuse: applied/ready 0%`). The comparison that was supposed to isolate 0.5 ms
of third-round gain instead isolated the whole speculation layer (TOTAL 210 -> 154, exec 39 -> 15
ms, stalled 45 % -> 34 %) -- a real result, found by an invalid experiment. Check what a mode
*does*, not what it is called, before letting one window be a control.

## 2026-10-20 (evening): iteration 9 deployed, and what an agent dying mid-write costs

- **23:35 `deploy-iter9.sh`** (pid 3704783): `--warm-barrier alternate --warm-barrier-width 8`
  (the experiment, A/B by block parity) plus `--coalesce-meter on` (log-only: the window gains
  `dirty_kb`/`retired_kb` and the `commit_*` phases). Binary `5878dc05`, on top of `867f8165`
  (the queue cap) and `36492fed` (the commit thread's own phases). Flags read back out of
  `/proc/<pid>/cmdline` rather than trusted from the script, and the first two blocks answered
  the experiment: even `warm_barrier 32` (uncapped), odd `warm_barrier 8` (the cap bound).
- **The full-cache restart probe iteration 6 owed** -- the one that had only ever been measured on
  a first, nearly-empty dump: **1,623,327 entries / 549.2 MB dumped in 771 ms, and all of them
  loaded in 864 ms** at the boot that followed. Cost of the warm start at steady state is about a
  second of restart, and it buys the 549 MB cache iteration 8 then measured the value of.
- **A workflow agent died mid-write.** The design/review/fix workflow lost its fixer to
  `API Error: Connection refused` with five files modified and nothing committed. The recovery is
  the lesson, not the crash: read the two reviewers' reports out of
  `.../subagents/workflows/<run>/journal.jsonl`, then read the *diff* and decide each finding
  again, because the dead agent left no account of what it had and had not applied. Row 49's rule
  (drafters commit at every milestone) applies to fixers too -- one `git commit` before the
  dangerous part would have turned a 40-minute recovery into a `git diff`.
- **Two defects the reviews did not catch, caught by running the binary.** `--help` still
  advertised the barrier as alternating on bit 5 after `kWarmBarrierBit` moved to the low mask,
  and the only way to find that is to read the text the next operator reads. And the first smoke
  test of the two new CLI guards was worthless: `z6m_node` without `--jwt-secret` prints the usage
  banner and exits **2** -- the same exit code as the refusal under test -- so it looked like the
  refusal had fired when nothing had been checked. When the exit code *is* the assertion, print the
  output too. Both guards then verified properly against a throwaway `--db`: refusal exits 2 with
  its message, the not-below-width warning fires at `==` and at `>`.
- **`z6m/z6m-node-mainnet.pid` is tracked in the repo** and a manual launch from the repo cwd
  overwrites it; it currently named two dead pids. It was restored, not committed. Deploys read
  `ethnode/z6m-node-mainnet.pid` -- never kill by the repo's copy.

## 2026-11-19 .. 24 — nuc-t: a bad RAM cell, a flipped bytecode, a new machine, the first fresh import

The producer (nuc-t, which publishes `erigontech/z6m-state`), from a stalled node to a published
checkpoint that a second machine imports. Day-by-day journal: `z6m-state-ci/STATUS.md` on the
workstation. Tools: `tools/integrity/`.

- **Recovery (11-19).** Failed exports had filled the disk on 11-10 and the node stalled. After
  ~2 TB was cleaned up, catch-up crawled at ~20 blocks/min: the root drive is a QLC Crucial P3
  without online discard. `fstrim` brought it to ~100/min. Two release-repo fixes went in:
  - the bridge diff is fetched *while* the export runs (z6m-state 67389f7): an 8 h export
    otherwise outlives the 1536-block retention;
  - an export only runs with the node at the chain head (57e8a12).
- **The fault (11-20/21).** The node data was being moved to the SATA 870 QVO. Checksum
  verification found 7 copies each with one bit wrong: bit 0x08, 1 -> 0, at byte 2813 of a page.
  The tests then narrowed it to host RAM:
  - O_DIRECT writes to the QVO: clean.
  - Writes through the page cache: flips on the QVO and the P3 alike.
  - Per-CPU copies: clean.
  - `memtest=4` and a 52 GiB pattern test: both passed.
  - A 50 GiB 0xFF trap: caught the cell at physical `0xa28d50afd`, re-flipping every ~2 s.
    `soft_offline_page` fenced it for that boot.

  The copies were repaired from the originals, block by block, with an rsync delta.
- **New machine (11-22).** `nuc-t` is now a Z890 / Core Ultra 9 285K / 188 GB desktop booting
  the old OS, cloned file by file onto a Samsung 990 PRO, with the node data at the same paths.
  - **RAM:** checked first (170 GiB pattern and trap tests, clean).
  - **Catch-up:** ~200 blocks/min, twice the NUC.
  - **Export:** 6 h 08 min (NUC: 8.7 h), now written to the spare P3 at `/mnt/Nodes_Nuc`.
  - **Caches:** raised to `--node-cache-mb 16384 --flat-cache-mb 8192 --shared-code-cache`. The
    serial pass went 15 -> 11 ms p50 and database reads per block 3,202 -> 3. But every 1-block
    reorg makes the unwind wipe both caches, so they never fill. Selective invalidation is the
    open lever.
  - **Time to witness at the head (300 blocks):** payload in -> `VALID` + witness 42 ms p50,
    75 ms p90, 225 ms max. From slot start 2.0 s p50, almost all of it propagation.
- **Release-age gate (11-22).** GitHub's `createdAt` for a release is its tag commit's date, so
  every release looked days old and each publish was followed by another export. The gate now
  reads `publishedAt` (z6m-state 8edb485).
- **First fresh import, on the laptop (11-23/24).** `state-26472353` downloaded at ~73 MB/s with
  6 parallel downloads (`fetch.sh` alone, one stream: ~12 MB/s), 123/123 sha256 OK. Then:
  - **`z6m_reconcile` refused it:** `import: bad snapshot` before `code done`. `z6scheck` found
    exactly one bad record among 3,024,504 bytecodes: code hash `0x19835dc8…`, byte 1609 `0x67`,
    which `flipcheck` showed must be `0x6f`. That is the RAM signature, in the store itself, so
    every published checkpoint carried it.
  - **The import on a repaired copy was OOM-killed** on the 60 GB laptop. The storage phase kept
    every slot preimage of the current owner in a `PreimageMap` until that owner ended: owner
    0x06450dee… has 172 M slots, ~31 GB. The account phase already erased each preimage once
    its leaf was written; the storage writer now does too.
- **Store repair (11-24).** `z6m_codefix scan` read all 3,031,190 bytecodes beside the running
  node: one mismatch, the known one. It was fixed in a 32 s node stop (backup kept), and a
  re-scan found 0. The node came back at its head, all `VALID`. Releases up to `state-26480567`
  still carry the flip; the next daily export is the first clean one.
