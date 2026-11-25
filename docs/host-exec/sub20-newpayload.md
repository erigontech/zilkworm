# newPayload → VALID under 20 ms: where the time goes (2026-11-25)

Target: payload arrival → `VALID` reply (witness included) under **20 ms** mean
per mainnet block. Today it is 47 ms on nuc-t and 94 ms on the laptop. This
page records the measurements, an analysis of the critical path, the design
direction, and the loop that follows. It continues [speed-loop.md](speed-loop.md).

## Measurements

Means over the last 300 live `VALID` lines of each node (~31 M gas per block),
from the `ms`, `majflt`, `flat_cache` and pool fields of the newPayload log line.

| stage (ms) | nuc-t (285K, 24 cores) | laptop (16 threads, fresh import) |
|---|---|---|
| **payload in → VALID** (`exec_ms`) | **47** (p50 44) | **94** (p50 84) |
| speculative pass (`prewarm`) | 15.7 | 47.8 |
| serial pass (`exec`) | 11.8 | 19.7 |
| fold + root check (`root`) | 4.7 | 7.6 |
| witness | 4.3 | 6.6 |
| sender recovery | 4.0 | 3.4 |
| trie-path prefetch | 3.0 | 4.5 |
| parse / decode | 0.7 / 0.5 | 0.9 |
| previous block's commit (`prev_commit`) | 90.6 | 224 |

- The witness is built before the reply (`engine_api.cpp:1285-1291`), so `exec_ms`
  is the time to `VALID`. Building the witness is only 4–7 ms of it.
- `prev_commit` is off the critical path. The commit thread starts after the
  witness and is joined by the next block's `sync()` (`block_pipeline.cpp:1378` →
  `:1145`). `commit_wait` is 1 us mean.
- Block timestamp → payload arrival (`arrival_lag_ms`) is ~2.2 s on both nodes.

## The state is not warm, and the pool is empty

The log line's `cache_hits` / `cache_misses` (~11,000 / ~28) describe the fold's
**per-block** node cache, not the state. The rest of the line shows that the
state is cold:

- **~1,500–2,000 major page faults per block**, each a 4 KiB read from NVMe.
  `majflt.spec` is 1,475 mean (verified on nuc-t), almost all inside the
  speculative pass.
- The speculative pass's cost tracks those faults and not gas: prewarm ≈ 3.9 ms +
  7 us × faults (589 blocks, R² 0.6). In one gas band (25–36 M) it is
  11.0 / 14.0 / 21.2 ms at 1,132 / 1,538 / 2,236 faults, while exec stays flat.
  Mean concurrency is 15.3 of 24 cores, so the workers are waiting on reads, not
  short of CPU.
- **The cross-block caches are nearly empty:**
  - The flat cache holds ~150 MB of its 8,192 MB, and the node cache ~470 MB of
    16,384 MB.
  - Both are dropped whole on any unwind or diff apply (`engine_api.cpp:529-530`,
    `:545-546`): 3 clears in 535 blocks, one for a 1-block reorg at 26491897.
  - The flat cache does not survive a restart.
- **The txpool has been empty on nuc-t since about block 26277168 (~2026-10-29).**
  The last non-zero `txpool pending=` line is at that block; every status line
  since reads `pending=0 … prewarm rounds=0`, and `pool_hits` is 0 on every
  block. The Erigon sentry and z6m-txfeed are separate processes
  ([txpool.md](txpool.md)) that were not started again when the producer moved
  to the s3 store, and `start-s3-node.sh` does not start them. So the
  between-slots pre-execution (`pool_loop_`, `block_pipeline.cpp:966-1138`) has
  had nothing to do for four weeks. In the October loop it delivered 50 % of a
  block's transactions pre-executed ([speed-loop.md](speed-loop.md) row 31).
- **Pool rounds warm trie paths into the page cache only** (`warm_path` without
  cache arguments, `:1108-1110`), not into the node cache.

## Design direction

Work on the path from payload arrival to `VALID` should be what the block needs:
execute it against state already in RAM, check the root, build the witness.
Warming does not belong on that path.

Warming belongs in the idle time between slots: after the previous block is
`VALID` and before the next payload. The hard deadline is the next slot's start
(arrival lag is min 379 ms, p1 623 ms, so the slot start leaves margin). In that
window the node pre-executes the pending transactions and prefetches the state
and trie nodes they touch, only where those aren't already cached. A rare miss
on the payload path is read synchronously; there is no warm-up pass.

What that requires, from the analysis:

1. **A fed pool.** The txfeed must stream the top pending transactions in and
   the pool must drain stale and old ones (expiry, nonce sweeps, oldest-first
   eviction already exist). Without it the window is idle.
2. **Caches that survive:**
   - invalidate only what a reorg or diff changes, instead of wiping everything;
   - persist the flat cache across restarts;
   - have pool rounds fill the node cache, not just the page cache.
3. **A bounded window:**
   - a deadline at head timestamp + 12 s, checked per transaction and per
     account (`:1099`, `:1105`) and before each round;
   - a lower per-transaction gas cap for pool rounds;
   - the "payload arrived" flag set at `engine_api.cpp:1222` instead of
     `:1348`;
   - `TxPool::to_warm` must not hold `TxPool::mu_` while ranking the whole pool
     (`txpool.cpp:453-472`) after the deadline, because the payload path takes
     the same mutex in `stamp_block` (`txpool.cpp:350`).
4. **Some speculation stays.** About 47 % of a block's transactions are private
   order flow and are not in any public pool. Their parallel execution at arrival
   remains, but as execution with parallel reads, not as warming.
   `--prewarm-threads 0` is not an option: the speculative pass's captures are
   what make the serial pass 12 ms instead of a full serial run (well over
   100 ms with cold reads).

Even with warming at zero, the other stages sum to ~28 ms on nuc-t. So the CPU
stages need work as well.

## Ranked changes

Savings are estimates from the means above. None of these can produce a wrong
`VALID`: every path still ends in the root and receipt check, and reruns from
the database on failure (`block_pipeline.cpp:2241`, `:2513`).

| # | change | saves (nuc-t) | risk | effort |
|---|---|---|---|---|
| B1 | sender recovery and ECRECOVER with libsecp256k1 on host builds, on all cores (was evmone `evmmax`, ≤16 threads); best available libraries for the other primitives | ~3.5 ms | low; differential test against evmmax | **done**: `host-crypto` c7e9ba75, see below |
| B2 | prefetch walks only paths the speculative warmers did not publish, or the fold reads the shared node cache directly (3.0 of its 3.5 ms is a re-walk, `:2392-2422`) | ~2.5–3 ms | none | days |
| B3 | caches that survive (above) | ~5–8 ms off the speculative pass | medium: a stale row fails the root check and reruns | 1–2 weeks |
| B4 | bounded between-slots window and lock rework (above) | enables B3/B5 | low | days |
| B5 | pool-capture reuse: rounds keep captures built on the exact next-block header; a COINBASE or PREVRANDAO read voids a capture | speculative pass → ~4–6 ms | highest: witness completeness rests on the self-check | large |
| B6 | move the respec plan (1.1 ms, `:2081`) off the engine thread; hand rows over from captures (first-touch reads 2.0 ms) | ~3 ms | low | medium |
| B7 | `--witness-overlap` once its recorder race is fixed: on 24 cores `wit_chain` 3.7 ms exceeds `wit_nodes` 2.2 ms | ~1.8 ms | low after the fix | small–medium |

Projected: 47 → ~30 ms after B1, B2, B3, B7 and a fed pool; ~27 with B6; ~24
with B5. Reaching 20 also needs the serial pass overlapped with speculation.

## Crypto on host builds

libsecp256k1 v0.8.0 (FetchContent, pinned by SHA-256, recovery module only,
host builds only) now serves sender recovery and ECRECOVER through
`silkworm_recover_address` (c7e9ba75). Guest builds keep evmmax.
`ecdsa_test.cpp` runs both backends on the same inputs and requires identical
results:
- 2,000 valid signatures;
- 20,000 random inputs;
- r and s at and around 0, n/2, n, p and 2^256-1;
- points off the curve and recovered keys at infinity;
- recovery ids 0–3, 27 and 255;
- ECRECOVER output byte for byte, for input lengths 0–160.

One recovery on one laptop thread: **evmmax 167 us, libsecp256k1 24.6 us (6.8×)**.
For a 260-tx block that is ~43 ms of CPU down to ~6.4 ms.

Survey of the other primitives (single thread, laptop):

| primitive | today | verdict |
|---|---|---|
| BLS12-381 (0x0b–0x11), KZG point evaluation (0x0a) | blst v0.3.16 (ADX detected at build) | already the best |
| sha256 (0x02) | evmone, SHA-NI chosen at runtime | already the best |
| keccak256 | ethash C with a BMI2 path, 157 ns per 136-byte block | XKCP AVX2/512 ≤1.2× for one buffer; worth it only with multi-lane hashing in the trie |
| ripemd160, blake2f, bn254 add | portable / evmmax | negligible |
| modexp | evmmax Montgomery | GMP 2–3× on large inputs only |
| bn254 mul / pairing | evmmax: 69 us / 1.5 ms for 2 pairs | mcl or gnark-crypto 2–3×; ~1.5 ms per Groth16 verify on the serial path; the next crypto target |
| P256VERIFY (0x100) | evmmax, 156 us | OpenSSL ~3×; low usage |
| EIP-7702 authority recovery | evmmax inside the evmone submodule | route through `silkworm_recover_address` with a low-s check |

## Experiments (flags or operations only)

- **E1:** run the sentry and txfeed, then compare 300 blocks against the numbers
  above: `majflt.spec`, flat misses, prewarm, senders, `pool_hits`.
- **E2:** `--prefetch-threads 1` (prefetch 3.5 → ~0.5 ms expected; watch the fold).
- **E3:** `--prewarm-threads 24`/`32` against 64. 64 was tuned for the old
  QLC drive.
- **E4:** `--reuse-speculation shadow` for ~100 blocks, to measure the full
  serial execution cost that a design without speculation would pay.

## The loop (laptop first)

From 2026-11-25 the loop runs on the laptop (thinkpadp1g8, 16 threads, 60 GB,
store imported from `state-26472353`), not on the producer:

- Lighthouse on 5054, z6m_node on 8553/8573 (`/mnt/nodes_legion/z6m-fresh/start-node.sh`).
- The sentry (gRPC 9091, p2p 30304) and z6m-txfeed (`-cl :5054 -z6m :8573`), as
  user units `z6m-fresh-sentry` / `z6m-fresh-txfeed`; logs in
  `/mnt/nodes_legion/z6m-fresh/logs/`.

Each iteration is one change and one measurement window. The baseline is the
94 ms laptop row above, without a pool. nuc-t changes only once a change has
proven itself here.

| # | change | result | note |
|---|---|---|---|
| 0 | baseline, no pool (laptop) | 94 mean / 84 p50 (prewarm 47.8, exec 19.7, root 7.6, wit 6.6, senders 3.4, pf 4.5) | 300 blocks 26490599–26490898 |
