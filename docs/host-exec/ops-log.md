# Ops Log

Operational notes for the running z6m stack. Newest first.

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
