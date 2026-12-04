# Z6M — Design As Built

**Status:** current · **Date:** 2026-09-02 · **Flag:** `HOST_EXEC` (CMake `ZILK_HOST_EXEC`)

Supersedes [`design-host-exec-node.md`](design-host-exec-node.md) (2026-08-19) as the
description of the system; that document remains the record of the initial decisions, and
§9 below lists where reality overruled them. Unit-level detail stays in [`impl/`](impl/).

z6m is an execution client built on zilk_core. It runs under a consensus client over the
Engine API with no other execution client in the loop, keeps full state and trie in one
embedded database, emits an MFBD execution witness per block, and can hand its state to
another node as a verifiable snapshot plus verifiable diffs.

As of this writing it is live on hoodi: Lighthouse's execution client, at the tip,
non-optimistic, executing every payload from the path-keyed trie store alone —
`reads: … by position, 0 stale, 0 by hash` — with the hash-keyed node table not written
at all.

---

## 1. Topology

```
                 beacon p2p                        beacon p2p
                     │                                 │
              ┌──────▼──────┐                   ┌──────▼──────┐
              │ lighthouse  │                   │   erigon    │
              │   (hoodi)   │                   │  + Caplin   │
              └──────┬──────┘                   └──────┬──────┘
        Engine API   │ 8562 (JWT)                      │ keeps itself at the tip
              ┌──────▼──────────────────────┐          │
              │            z6m              │◄─────────┘
              │  ┌────────┐   ┌───────────┐ │  --catchup-el 8555 (eth JSON-RPC)
              │  │pipeline│──►│  HostDb   │ │
              │  └────────┘   │  (mdbx)   │ │
              │      │        └───────────┘ │
              │   witness per block         │
              └──────┬──────────────────────┘
                     │ 8572 (no auth, loopback)
              ┌──────▼──────┐
              │  diff API   │  z6m_stateDiffRange / Prepare / Chunk / Release
              └─────────────┘
```

Two rules of this topology were paid for, not chosen:

**The CL cannot backfill its own EL.** Lighthouse stores *blinded* beacon blocks and
reconstructs execution payloads by asking its execution client — so a z6m that has fallen
behind asks the CL for blocks the CL will only produce by asking z6m. That fails with
`PayloadBodiesByRangeNotSupported` at *any* gap: 189 blocks fails identically to 3,788.
Worse, the failure mode is a deadlock that does not look like one: z6m answers `SYNCING`
to a forkchoice, Lighthouse backs off and stops sending payloads, and both sides wait —
observed as 39 minutes of a live, listening process at 0% CPU. (impl 11 §11.8.)

**Therefore the peer EL must stay at the tip independently of the CL.** Erigon runs under
its own embedded consensus (Caplin), not under the Lighthouse that drives z6m. z6m's
`--catchup-el` then always has a source, whatever state the CL relationship is in.
`--catchup-cl` exists but only works when the CL's EL is someone else; it is not a
recovery mechanism for this topology.

## 2. Storage

One mdbx file. Two natures of data: flat state, which is what executes, and the trie,
which is what commits. Measured on hoodi at block 3,542,991 (44.6M accounts, 280.1M
slots):

| table | keyed by | rows | size |
|---|---|---|---|
| `accounts` | address | 44,605,219 | 2.0 GB |
| `storage` | address ‖ slot (DUPSORT) | 280,124,227 | 15.8 GB |
| `code` | code hash | 4,845,766 | 6.9 GB |
| `nodes_p` | **owner ‖ packed path ‖ len** | 442,573,160 | **131.0 GB** |
| `nodes` | node hash (refcounted) | 0 when clean | — |
| `headers`, `canonical`, `undo`, `witness`, `gc`, `meta` | | | ~0.5 GB |

The trie store is 83% of the database. That is the deal: positions are cheap to reason
about and expensive to store, because a subtree shared by two owners is one hash-keyed
row but one row *per position* under path keying.

### 2.1 The trie store's contract

A row's identity is its **position** — `owner(32) ‖ packed_path ‖ len(1)`, length last so
a subtree is a contiguous key range. Owner is zero for the account trie, keccak(address)
for a storage trie. Three invariants, each of which was violated once and now has a test:

1. **One row per position, last write wins.** The node sink dedups by position, never by
   hash. Hash dedup — right for a content-addressed store — dropped the second of two
   byte-identical nodes under different owners: the same contract deployed twice holding
   the same state lost every shared position. That was §17.9: 271 wrong positions in one
   storage trie against zero in 61.7M account-trie positions (account leaves are unique
   per address, so the account trie *cannot* express the bug).
2. **The trie may never trail its own meta.** `verify_head_root` checks that the node at
   the account trie's root position hashes to `meta.state_root`; `unwind_to` asserts it
   before returning and `z6m_node` refuses to start without it. The damage it catches —
   an unwind restoring flat state over undo records that predate node journaling —
   otherwise survives 284k stale reads before failing somewhere unrelated.
3. **Reorg history is the node undo journal, not immutability.** Path rows are updated in
   place, so each block's undo record carries what every overwritten position held.
   `unwind_to` replays it in reverse. Records without a node section refuse to unwind.

Every read under `HOST_EXEC` resolves by position (`fetch_child_` → `find_node_at`); the
hash-keyed table, when present, is only a fallback for reads the path store gets wrong.
Since §17.12 the node runs with `--no-hash-nodes`: such a read *fails*, loudly, naming
its position. Removing that write took the measured write volume from **9 MB to 3 MB per
block**. The old table was never a storage cost (851 MB, swept); it was a
read-modify-write per node per block.

### 2.2 Verification surface

- `z6m_dbstat` — meta vs root row; per-table pages (mdbx preallocates, so `du` lies);
  `--walk <owner>` descends a trie in one MVCC snapshot and checks every reference
  against the row at that position; `--undo <n>` shows whether a block can be unwound.
- The node prints, per 50 blocks and on every head advance:
  `reads: N by position, N stale, N by hash`. Zero in the last two columns is the
  operating condition; it is also the gate that cleared `--no-hash-nodes`, because
  sampling tries cannot find damage that lives in 4 of 44.6M of them.

## 3. Execution flow

`BlockPipeline` is a single writer; the Engine API and the catch-up thread share it under
one lock. A block: rebuild from the payload (hash re-checked against the CL's claim) →
execute via `DirectState` backed by the DB at the parent's MVCC snapshot → fold storage
tries then the account trie (GridMPT) → compare the computed root to the header →
`commit_block` writes flat state, positions (sorted; mdbx is copy-on-write, so scattered
writes pay for their ancestors), undo record, header, witness.

`newPayload` never moves the head. A payload whose parent is not the head is ACCEPTED (its
parent is a canonical block inside the undo window, or a kept block that connects to one),
SYNCING (unknown ancestry), or VALID without being touched (already canonical); every one but
the last is kept, decoded, in a bounded in-memory cache. `forkchoiceUpdated` is what moves the
head: for a head that is one of those kept blocks it unwinds to the fork point and executes the
kept blocks in order (INVALID, with the latest valid hash, and the original chain put back, if
one fails); for a head it does not hold it answers SYNCING and records the wanted head, which
the catch-up reconciles (`--catchup-el` binary-searches the fork point when the peer serves
canonical-at-height; `--catchup-cl` walks the CL's chain back by parent root). Until
2026-10-18 `newPayload` unwound to the parent and executed a sibling itself, and on
2026-10-17 that left the node on an orphan for 14 hours. (impl 11 §11.9.)

Every stall in the catch-up loops names itself, with its cause and the remedy, once a minute,
and the loop backs off (`cl-catchup: at N: …`). Three silent retry branches cost two
debugging sessions, and a fourth -- "the CL is not answering", which was Lighthouse refusing
(HTTP 500/404) blocks it had blinded -- sat unchanged for 14 hours; the counter that would have
shown §17.9 existed for weeks without being printed. Silence is treated as a defect.

## 4. Snapshots and diffs

The dump format is five flat files (`.acct .stor .code .hdrs .meta.json`), carrying **no
trie**: the importer rebuilds every trie from flat state and refuses unless the computed
root equals the claimed one. That makes a snapshot verifiable rather than trusted, and it
makes the round trip a *repair*: exporting a database through `z6m_export` and
re-importing rebuilds a clean trie from the flat state that was never wrong
(`hoodi-selfheal.sh`; 12m34s export + 35m57s import for hoodi's 296 GB of state).

Diffs make a snapshot reusable instead of stale (impl 18 / `state_diff.{hpp,cpp}`):

- **Export**: the undo journal says which keys a range touched; the database holds their
  current values. The pair is the net diff — nothing extra is recorded during execution.
- **Apply**: refuses unless the database sits exactly at the diff's base block and root;
  applies flat state; then **recomputes the root incrementally** — each storage trie from
  its own previous root — and refuses on mismatch. A diff carries state, not the
  commitment to it. Keys touched but identical at both endpoints are dropped: a contract
  created and destroyed inside the range has no leaf at either end, and feeding GridMPT a
  deletion for a leaf that is not there reshapes the trie around a phantom key.
- **Serve**: JSON-RPC on `--diff-port` — `Range` (reports where the journal actually
  starts, not the retention window), `Prepare` (materialises once, reports section
  sizes), `Chunk` (paged bytes), `Release`. A diff reaches back exactly `--retention`
  blocks; bridging further means a bigger retention on the server or chained diffs, each
  of which verifies the head and root it starts from.

512 hoodi blocks ≈ 3–4 MB of diff against a 33 GB base.

### 4.1 Witness files

`GET /witness/<n>` on the diff port answers from the witness store: a map lookup for a
block still in memory, then two copies of the MFBD into the reply. A witness is in the
store a few ms after VALID with `--witness-defer on`; before that the route answers 404.
Each diff-port worker serves one connection at a time. With 2 workers and the 30 s I/O
timeout as the only idle limit, a feeder posting every 200 ms held one worker and any
client that parked an idle keep-alive connection held the other, so a third request waited
up to 30 s. `--diff-workers <n>` (default 8) sets the pool, and `--diff-idle-ms <ms>`
(default 2000) closes an idle keep-alive connection after that long, or at once when
another connection is waiting for a worker. A feeder that posts more often than that keeps
its connection.

On disk without the flag below: with `--keep-witness <n>` (default 128) each landed
block's witness is appended to `witnesses/witnesses.{0,1}.log` after its commit, on the
commit thread, as a record in the store's own format (header, sequence number,
checksums); the two segments take turns and the full one is truncated. That log is for
the node's restart, not for readers: a block's bytes are not at a known offset and a
segment can be truncated under a reader.

`--witness-dump-dir <path>` writes each witness to disk as well, so readers need no HTTP:

- `<path>/<n>.mfbd`, written on the thread that assembled the witness (the commit thread
  with `--witness-defer on`, never the reply path; with `--sync-commit` the whole commit
  precedes the reply anyway) as a temp file in the same directory,
  then renamed over the live one. A reader sees the old file or the new one, never part of
  one. A reorg that re-executes a height replaces its file the same way. With
  `--witness-defer off` the file is written after the block's commit, on the commit thread;
  in a batched catch-up, on the batch's witness thread.
- `<path>/index.jsonl`, one line per write:
  `{"block":n,"hash":"0x..","bytes":..,"asm_us":..,"dump_us":..,"unix_ms":..}`. The last
  line for a block names the hash its file holds. A block whose commit fails has its file
  removed and a line with `"removed":true`.
- `--witness-dump-keep <n>` (default 1024) files stay; the lowest block numbers go first.
  The index is never trimmed.
- A write that fails logs `witness_dump_failed` once for that block and does not fail or
  delay it. The VALID line carries the write's time as `wit_dump_us`.

## 5. Numbers that matter

| | |
|---|---|
| write volume per block (hoodi) | 9 MB with hash-keyed write, **3 MB without** |
| reads by position since §17.12 | ~500k, 0 stale, 0 fallback |
| hoodi import (44.6M acct / 280M slots) | ~35 min, root-verified |
| hoodi self-export | 12m34s |
| mainnet import (earlier) | root `f3f31fdd…` verified, 2.79G node rows |
| trie store share of DB | 83% |

## 6. Where the initial design was overruled

| Initial decision (2026-08-19) | What happened |
|---|---|
| Hash-keyed node store, refcounted GC | Keys pile up unreferenced by the current root; replaced by the path-keyed store (unit 17). The hash table survived as a migration fallback, masked a real bug for weeks, and is now optional and off. |
| Reorg unwind "free" via immutable nodes | In-place path rows made unwind a journal replay instead; the journal is also what diffs are computed from, so it pays twice. |
| Mainnet from day one | Right for sizing the import; wrong as the running system. Mainnet was retired and hoodi is the live loop — same code, 20× faster iteration. |
| CL backfill for the tail after import | Does not work at any gap size when z6m is the CL's EL (§1). Erigon+Caplin is the standing answer. |
| GC as a core mechanism | With the hash table unwritten there is nothing to collect; rows already present are deliberately frozen as the last net for pre-flag positions. |

## 7. Open

- The witness soak (`z6m_witness_service`) is down; it followed the deleted mainnet
  Erigon and has not been re-pointed at hoodi.
- Blob sidecar serving (`engine_getBlobsV1…`) is unimplemented; Lighthouse logs a
  recoverable error per block.
- `engine_getPayloadBodiesBy{Hash,Range}V1` for blocks z6m *has* would let a synced z6m
  serve a backfilling CL — the direction of that pairing that does work.
- A database that has ever run with the hash-keyed write on carries frozen `nodes` rows;
  they die with the next clean import.
