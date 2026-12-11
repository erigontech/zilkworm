# newPayload → VALID under 20 ms: where the time goes (2026-11-25)

Target: payload arrival → `VALID` reply (witness included) under **20 ms** mean
per mainnet block. Today it is 47 ms on the bench host and 94 ms on the laptop. This
page records the measurements, an analysis of the critical path, the design
direction, and the loop that follows. It continues [speed-loop.md](speed-loop.md).

## Measurements

Means over the last 300 live `VALID` lines of each node (~31 M gas per block),
from the `ms`, `majflt`, `flat_cache` and pool fields of the newPayload log line.

| stage (ms) | the bench host (285K, 24 cores) | laptop (16 threads, fresh import) |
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
  `majflt.spec` is 1,475 mean (verified on the bench host), almost all inside the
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
- **The txpool has been empty on the bench host since about block 26277168 (~2026-10-29).**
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

Even with warming at zero, the other stages sum to ~28 ms on the bench host. So the CPU
stages need work as well.

## Ranked changes

Savings are estimates from the means above. None of these can produce a wrong
`VALID`: every path still ends in the root and receipt check, and reruns from
the database on failure (`block_pipeline.cpp:2241`, `:2513`).

| # | change | saves (the bench host) | risk | effort |
|---|---|---|---|---|
| B1 | sender recovery and ECRECOVER with libsecp256k1 on host builds, on all cores (was evmone `evmmax`, ≤16 threads); best available libraries for the other primitives | ~3.5 ms | low; differential test against evmmax | **done**: host-exec 3ef66648, 01cd1c04; senders 2.2 → 0.7 ms on the laptop |
| B2 | prefetch walks only paths the speculative warmers did not publish, or the fold reads the shared node cache directly (3.0 of its 3.5 ms is a re-walk, `:2392-2422`) | ~2.5–3 ms | none | **built**: `--prefetch-skip-warmed` (e9041528), loop row 7 |
| B3 | caches that survive (above) | ~5–8 ms off the speculative pass | medium: a stale row fails the root check and reruns | 1–2 weeks |
| B4 | bounded between-slots window and lock rework (above) | enables B3/B5 | low | days |
| B5 | pool-capture reuse: rounds keep captures built on the exact next-block header; a COINBASE or PREVRANDAO read voids a capture | speculative pass → ~4–6 ms | highest: witness completeness rests on the self-check | large |
| B6 | move the respec plan (1.1 ms, `:2081`) off the engine thread; hand rows over from captures (first-touch reads 2.0 ms) | ~3 ms | low | medium |
| B7 | `--witness-overlap` once its recorder race is fixed: on 24 cores `wit_chain` 3.7 ms exceeds `wit_nodes` 2.2 ms | ~1.8 ms | low after the fix | small–medium |
| B8 | reply `VALID` after the root check and build the witness after the reply, like the commit (approved 2026-11-25: nothing needs the witness with the reply) | ~4–8 ms | low; a witness that fails to assemble leaves the block without one instead of re-running it | **built**: `--witness-defer` (85f33bc6), loop row 5 |
| B9 | serial re-execution of conflicting transactions (~17 per block, 7.7 ms on the laptop): re-run them during the speculative pass against their predecessors' writes, or schedule around them with the block access list | ~4–6 ms | medium | medium |

Projected: 47 → ~30 ms after B1, B2, B3, B7 and a fed pool; ~27 with B6; ~24
with B5. Reaching 20 also needs the serial pass overlapped with speculation.

## Crypto on host builds

libsecp256k1 v0.8.0 (submodule `third_party/secp256k1`, MIT; recovery module, G window 15,
x86_64 scalar asm; host builds only) serves sender recovery, ECRECOVER and EIP-7702 authority recovery
through `silkworm_recover_address` (3ef66648; evmone 0109d3d8 via 01cd1c04). `ZILK_SECP256K1_LIBSECP=OFF`
and guest builds use evmmax. z6m_node checks known answers at start and refuses to start on a miss.

| us/recovery, nuc-t P-core, 2048 distinct sigs | libsecp w12 | w15 | w18 | w15 no asm | evmmax |
|---|---|---|---|---|---|
| `crypto_bench --ecrecover` (2df3166d) | 23.5 | 22.9 | 22.6 | 23.1 | 118 |

`ecdsa_test.cpp` runs both backends on the same inputs and requires identical
results:
- 2,000 valid signatures;
- 20,000 random inputs;
- r and s at and around 0, n/2, n, p and 2^256-1;
- points off the curve and recovered keys at infinity;
- recovery ids 0–3, 27 and 255;
- ECRECOVER output byte for byte, for input lengths 0–160.
- `[secp256k1][fuzz]`: sender path (both backends + dispatch) and ECRECOVER (`ecrec_run` vs evmone's
  own parse + evmmax), 8 edge classes mixed; 1M each, 0 mismatches (`Z6M_SECP256K1_FUZZ_N=1000000`).

One recovery on one laptop thread: **evmmax 167 us, libsecp256k1 24.6 us (6.8×)**.
For a 260-tx block that is ~43 ms of CPU down to ~6.4 ms.

Survey of the other primitives (single thread, laptop):

| primitive | today | verdict |
|---|---|---|
| BLS12-381 (0x0b–0x11), KZG point evaluation (0x0a) | blst v0.3.16 (ADX detected at build) | already the best |
| sha256 (0x02) | evmone, SHA-NI chosen at runtime | already the best |
| keccak256 | ethash C with a BMI2 path, 157 ns per 136-byte block | XKCP AVX2/512 ≤1.2× for one buffer; worth it only with multi-lane hashing in the trie |
| ripemd160, bn254 add | portable / evmmax | negligible |
| blake2f (0x09) | **done**: AVX2/SSE4.1 kernels (`ZILK_BLAKE2F_FAST`) | 12 rounds, 285K P-core: 124 → 70 ns |
| modexp (0x05) | **done**: GMP above 32-byte moduli (`ZILK_MODEXP_GMP`) | 285K P-core: 1.2× at 96 B, 1.4× at 256 B, 1.6× at 512 B; equal at 32 B |
| bn254 mul / pairing | evmmax: 69 us / 1.5 ms for 2 pairs | mcl or gnark-crypto 2–3×; ~1.5 ms per Groth16 verify on the serial path; the next crypto target |
| P256VERIFY (0x100) | evmmax, 156 us | OpenSSL ~3×; low usage |
| EIP-7702 authority recovery | was evmmax inside the evmone submodule | **done**: `silkworm_recover_address` with the EIP-2 low-s check (zevmone 0109d3d8); 500-tuple differential test |

### MODEXP on GMP, BLAKE2F on SIMD (host builds, x86-64 Linux, default ON)

| | MODEXP `ZILK_MODEXP_GMP` | BLAKE2F `ZILK_BLAKE2F_FAST` |
|---|---|---|
| code | GMP 6.3.0 `mpz_powm` via evmone's `expmod_execute_gmp`; moduli ≤ 32 B stay on evmone | sneves/blake2-avx2 (AVX2), BLAKE2/BLAKE2 `sse/` (SSE4.1); any round count; cpuid picks AVX2 > SSE4.1 > evmone |
| license | **LGPL-3.0-or-later or GPL-2.0-or-later**; duties below | CC0-1.0 (BLAKE2 `sse/` also OpenSSL / Apache-2.0) |
| source | vendored `third_party/gmp/gmp-6.3.0.tar.xz` (+ `.sig`), sha256 `a3c2b802…8898`, sig key `343C2FF0…28C67298`; no network at build; host m4 required | vendored headers in `zilk_core/core/crypto/blake2f_simd/` |
| build | static, PIC, `--enable-fat`, patch `third_party/patches/gmp-6.3.0-fat-newer-x86.patch` (6.3.0 sent Arrow Lake / Zen 5 to generic code) | `target("avx2")` / `target("sse4.1")` functions |
| startup | known answers or `z6m_node` refuses to start | EIP-152 vectors 3/4/5/7 or refuse |
| tests | `[modexp]`, `[modexp-fuzz-long]` (1M vs evmone) | `[blake2f]`, `[blake2f-fuzz-long]` (1M + rounds 2^32−1) |

GMP license, for any binary that ships with `ZILK_MODEXP_GMP=ON` (owner sign-off required before it leaves the lab):
- LGPL-3 route (static link) — ship with the binary:
  - a notice that it uses GMP, under the LGPL-3;
  - the LGPL-3 and GPL-3 texts;
  - GMP's source: the tarball plus `third_party/patches/gmp-6.3.0-fat-newer-x86.patch` (dated 2026-12-11);
  - either the object files and link script needed to relink against a modified GMP, or the full zilkworm source with its build scripts.
- GPL route: the whole binary goes out under GPL-3. GPL-2-only is not an option, because Apache-2.0 code is linked in.
- `-DZILK_MODEXP_GMP=OFF` builds without GMP.

## Experiments (flags or operations only)

- **E1:** run the sentry and txfeed, then compare 300 blocks against the numbers
  above: `majflt.spec`, flat misses, prewarm, senders, `pool_hits`.
- **E2:** `--prefetch-threads 1` (prefetch 3.5 → ~0.5 ms expected; watch the fold).
- **E3:** `--prewarm-threads 24`/`32` against 64. 64 was tuned for the old
  QLC drive.
- **E4:** `--reuse-speculation shadow` for ~100 blocks, to measure the full
  serial execution cost that a design without speculation would pay.

## The loop (laptop first)

Handover to the bench host, the loop tools (`tools/loop/`), CL-side numbers comparable to ethPandaOps and benchmarkoor:
[benchmarking-handover.md](benchmarking-handover.md).

From 2026-11-25 the loop runs on the laptop (thinkpadp1g8, 16 threads, 60 GB,
store imported from `state-26472353`), not on the producer:

- Lighthouse on 5054, z6m_node on 8553/8573 (`<loop-dir>/start-node.sh`).
- The sentry (gRPC 9091, p2p 30304) and z6m-txfeed (`-cl :5054 -z6m :8573`), as
  user units `z6m-fresh-sentry` / `z6m-fresh-txfeed`; logs in
  `<loop-dir>/logs/`.

Each iteration is one change and one measurement window. The baseline is the
94 ms laptop row above, without a pool. the bench host changes only once a change has
proven itself here.

| # | change | result | note |
|---|---|---|---|
| 0 | baseline, no pool (laptop) | 94 mean / 84 p50 (prewarm 47.8, exec 19.7, root 7.6, wit 6.6, senders 3.4, pf 4.5) | 300 blocks 26490599–26490898 |
| 1 | sentry + txfeed running, pool fed (E1) | 66.5 mean / 61 p50 / 105 p90 (prewarm 21.8, exec 18.0, root 8.8, wit 7.2, senders 1.8, pf 4.1); majflt 1,693 (spec 1,233) | 300 blocks 26492480–26492779; 163 of 308 txs in the pool, 156 pre-executed |
| 2 | + libsecp256k1 (B1) | 56.1 mean / 51 p50 / 91 p90 (prewarm 15.6, exec 16.5, root 7.4, wit 7.5, senders 0.2, pf 4.0); majflt 1,372 (spec 935) | 300 blocks 26492837–26493136; senders 2,232 → 669 us. Most of the rest of the gain is fewer faults as the cache warmed, so not a clean A/B |
| 3 | `--prefetch-threads 1` (E2) | 65.1 mean / 54 p50 / 120 p90 (prefetch 2.4, **root 14.7**, fold faults 150 vs 20); rejected | 300 blocks 26493197–26493496, busier (393 txs). The prefetch is what loads the fold's trie paths: without it the root check reads them from disk. Keep 16 threads; cut the re-walk instead (B2) |
| 4 | `--shared-code-cache` off (new baseline; 16 prefetch threads) | 63.8 mean / 54 p50 / 115 p90 (prewarm 18.6, exec 19.4, root 9.0, wit 7.6, pf 3.9); majflt 1,689 (spec 1,252) | 300 blocks 26493554–26493853, 318 txs. Same binary and flags as row 2 but for a flag that does not change speed: the 7.7 ms gap is window-to-window variance (more txs, 23 % more faults) |
| 5 | + `--witness-defer on` (B8) | 53.6 mean / 42 p50 / 94 p90 (prewarm 20.8, exec 17.6, root 7.5, **wit 0.0**, pf 3.3); majflt 1,522 | 94 blocks 26493908–26494001 (stopped early: the witness stage is gone from the first block; built 4–22 ms after the reply on the commit thread, 0 failures) |
| 6–7 | + jemalloc; + `--prefetch-skip-warmed on` | not run: the laptop loop stopped 2026-11-25 18:35 UTC | to be measured on the bench host with a same-blocks replay A/B ([benchmarking-handover.md](benchmarking-handover.md)) |

### Micro-steps after iteration 2 (laptop, us counters, mean per block)

`loop/micro.py <log> <start1> <start2>` prints every `us.*` / `us.parts.*` counter for two windows.

| stage | ms | inside |
|---|---|---|
| parse + decode + note | 2.1 | parse 0.94, decode 0.62, note 0.50 |
| senders | 0.67 | libsecp256k1 |
| speculative pass | 16.1 | longest chain 15.8; 903 faults × ~19 us wall each ≈ the whole pass |
| serial pass | 17.3 | **re-execution of ~17 conflicting txs 7.7** (db reads 1.3); capture check/apply ~6 (slots 1.6, code 0.9, accounts 0.7, validate 0.5, apply 0.4, rebase 0.2); respec map 1.75 + check 0.98 |
| prefetch | 4.6 | warm 3.5, join 0.5 |
| root | 7.9 | |
| block access list | 1.8 | |
| witness | 8.4 | nodes 4.2, chain 4.6, tail 1.9 |

The interpreter is a small part of this: serial EVM work is the 7.7 ms of
re-execution, the speculative pass waits on reads. evmone's guest-side lead
over revm shows up here as perhaps 3–4 ms; the rest is data movement.

### Other clients (ethPandaOps Lab, reference Xatu nodes, 7 days to 2026-11-25)

[lab.ethpandaops.io/ethereum/execution/timings](https://lab.ethpandaops.io/ethereum/execution/timings?range=7days),
`engine_newPayload` as seen by the CL, ~100,000 observations per client:

| client | avg | p50 | p95 |
|---|---|---|---|
| nethermind | 18.8 | 15.7 | 44.7 |
| reth | 28.0 | 20.6 | 73.1 |
| ethrex | 42.1 | 35.5 | 89.5 |
| geth | 50.3 | 44.1 | 101.4 |
| erigon | 61.3 | 56.1 | 108.9 |
| besu | 62.3 | 55.2 | 126.3 |

Nethermind is fastest on 86.9 % of slots, reth on 11.3 %. Not like-for-like with
the laptop: other hardware (EIP-7870 reference nodes), timed at the CL, and none
of them builds a witness before replying (z6m without it: ~48 ms).

### Defects fixed on the way

- `--shared-code-cache` (speed-loop row 25) stored the analysis of whatever the database returned under the code
  hash, even empty bytes, and the re-run used the same cache. Fixed in zevmone a7263981 / host-exec a3f51226: only code
  that hashes to its code hash is stored; a byte budget (256 MiB) with least-recently-used eviction. The producer's
  `start-s3-node.sh` passes the flag; the laptop now runs without it (row 4).
