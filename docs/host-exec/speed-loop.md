# Speed loop — execution and witness time, and a standalone txpool

Started 2026-10-15. Goal: faster execution and witness generation at the tip
(the ~300 ms from payload arrival to witness in memory), and a standalone
transaction pool that stays consistent with the z6m node. Each iteration is
one change and one measurement; medians over ≥20 consecutive mainnet blocks
unless noted. Baseline at the start (rebuilt database, checker walk loading
the NVMe): prewarm 66 ms, exec 32, prefetch 100, root 18, witness 14,
**z6m total 252 ms**.

| # | change | result (median ms) | note |
|---|---|---|---|
| 0 | baseline | total 252 (prewarm 66, exec 32, pf 100, root 18, wit 14) | checker walk running |
| 1 | trie-path warming per speculative worker, overlapped with the real execution (`36a6b25e`) | total **170** (prewarm 53, exec 34, pf 40, root 16, wit 14) | 16 blocks, machine idle |
| 2 | 32 speculative workers instead of 16 (`--prewarm-threads 32`, IO-bound workers oversubscribe the cores) | total **135** (prewarm 43, exec 29, pf 16, root 16, wit 13) | 23 blocks |
| 3 | standalone txpool: Erigon sentry → z6m-txfeed → z6m TxPool (`040dab44`); getBlobs from the pool | pool fills at ~1,000 txs/min once the sentry has peers (DNS discovery + bootnodes as static peers needed) | 45 % of block txs were in the pool within 20 min |
| 4 | pre-execute pending pool txs between blocks (`652efd6c`) | 39 % of block txs arrive already pre-executed | first rounds slow (5 s for 500 txs) while the pool's state is cold, then sub-second |
| 5 | pool hits reuse the recovered sender and skip the per-block speculation (`9a5117fb`) | total **121** (prewarm 25, exec 25, pf 7, root 18, wit 14, senders 2, decode 1) | 15 blocks; window cut short by a Lighthouse re-sent payload that the cache-reorg path took for a fork (fixed in `5a5cbb3e`) |
| 6 | pool persisted across restarts (`d89b5d33`); 31-block window with the pool 12 min old | total 135 (prewarm 26, exec 35, pf 6, root 17, wit 14, decode 2, senders 2); coverage 46 % in pool, 44 % pre-executed | heavier blocks (26.4 M gas median); ~35 ms of the total is outside the timed phases, being instrumented next |
| 7 | persistent thread pool for senders, speculation and prefetch (`33498e72`, race and BAD_RSLOT fixed in `37a2f2d2`); pre-warm time-boxed to 7 s, 4 threads | total 168 (note 18, prewarm 30, exec 39, pf 8, root 16 = storage 8 + account 6, wit 13, decode 3, senders 0); unaccounted now 6 ms | 31 blocks at 28.7 M gas; the 18 ms "note" is the pool recovering non-hit senders serially — moved to the parallel pass next |
| 8 | pool stops recovering senders on the engine thread (`21d5d6bb`) | total **142** (note 0, prewarm 34, exec 31, pf 21, root 18, wit 15, decode 2, senders 2); unaccounted 6 | 31 blocks at 28.0 M gas; coverage 46 % / 33 % |
| 9 | witness takes the recorder's bytes by move (`049fb6aa`) | total **106** (prewarm 22, exec 32, pf 2, root 19, wit 16, decode 2); unaccounted 6 | 32 blocks at 27.4 M gas; coverage 48 % / 35 %; the move itself is within noise, the window was a calm one |
| 10 | 64 speculative + 32 prefetch threads (`EXTRA_FLAGS`) | total 111 (prewarm 22, exec 37, pf 2, root 21, wit 18); prefetch max 16 ms (was 388) | 31 blocks at 28.8 M gas; median unchanged, tail tighter; kept |
| — | witness assembler phase timing (`701d237e`) | witness 19 = node store 8 + rest (ancestors, bundle, envelope) 5 + code store 1 + pre-state blob 1 | 32 blocks at 33.4 M gas; node-store MPHF build is the target for iteration 11 |
| — | mdbx reclaim defaults restored (`8d5f6a3d`) | the rebuilt file had grown 612 → 700 GB in 5.5 h under the damaged-file workaround | re-measured: 699.83 GB before and after a 30-block window, flat |
| — | undo records in 32 KB chunks (`9c8612e8`); mdbx FIFO defaults | background commit 19–20 s per block → ~1.0–1.2 s; file flat at 699.83 GB | the 3.5 MB undo value needed ~900 contiguous pages; chunks need 8. Commit is off the critical path but a 20 s one blocked the next block |
| 11 | per-block NodeCache from the prefetch, served to the fold (`c3d5b42b`) | fold 21 → **11** (storage 5, account 3; 99.8 % hits, merge 3); total 143 (prewarm 34, exec 41, pf 6, wit 16, other 13) | 31 heavy blocks at 34.1 M gas; coverage 52 % / 40 %; background commit 1.1 s contends with the next block |
| 12 | `--mdbx-augment-limit 1048576` (FIFO; now the default) | background commit 1.1 s → **199 ms** (max 248); total **110** (prewarm 24, exec 37, pf 3, root 11, wit 14, other 13); file +0.13 GB over 30 blocks | 30 blocks at 29.4 M gas; coverage 49 % / 35 %; tightest tail so far (max 222 ms) |
| — | request parse, undo projection, body encoding timed (`bba90da5`) | parse 1 ms; write set, undo projection, body encoding 0 ms; the residual "other" (8–10 ms) is fourteen millisecond-truncated timers, not time | 32 blocks at 28.3 M gas; total 114 (prewarm 26, exec 32, pf 3, root 10, wit 15); coverage 52 % / 37 % |

## Where it stands after 12 measured iterations

Payload in → witness in memory, median over 30-block windows: **252 → 106–114 ms**
(typical 110; tail max ~220–430 ms in calm windows). Block timestamp →
witness: 2.1 s median, of which ~1.9 s is before the block reaches z6m.

| phase (median ms) | start of loop | now | what did it |
|---|---|---|---|
| parse + decode | — / 2 | 1 + 2 | measured only |
| sender recovery | 4 | 2 | pool stamps cached senders; thread pool |
| speculative pre-execution | 66 | 26 | overlapped with execution; 64 workers; pool pre-execution between blocks (37 % of block txs arrive pre-executed) |
| EVM execution | 32 | 32 | unchanged (CPU; DB wait 8 %) |
| trie-path prefetch | 100 | 3 | warmed per worker during execution |
| fold + root check | 18 | 10 | per-block node cache (99.8 % hits) |
| witness assembly | 14 | 15 | node-store MPHF 6 + rest 3; bytes moved not copied |
| background commit | 133 | 194 | undo chunked (was 19 s under FIFO), 1 M-page scan limit; off the critical path |

What is left is execution itself (~32 ms of CPU), the speculative pass for
the ~50 % of transactions the pool never sees (private order flow), the
witness's node-store build, and the fold. The next structural steps, not
taken in this loop: optimistic parallel execution that reuses the
speculative pass's results (exec is the largest term), parallel storage-trie
folds now that the fold reads from the node cache, and a faster node-store
builder. The DRAM-less QLC NVMe sets the floor of every read phase.
| 13 | arena-backed MPHF builder (`849cd05f`) | node store 9 ms, total 193 — but the pool had hit its 50 k cap: 11 % pre-executed, 50 pre-warm rounds of 2,048 stale txs interrupted 29 times, prefetch max 3.5 s | window invalidated by the backlog; iteration 14 fixes the pool |
| 14 | pool expiry (300 blocks) + full nonce re-check every 64 blocks (`dd1d2bd9`); pre-warm rounds of 256, newest-first (`d3e184c4`) | total **116** (prewarm 32, exec 34, pf 5, root 11, wit 14); pre-warm 201 rounds, 0 interrupted; 46 % in pool, 30 % pre-executed | expiry did not fire: reloaded entries got a fresh age, so the pool stayed at its cap — age now persisted and eviction prefers the oldest |
| 15 | pool age persisted, eviction oldest-first (`f3ed83a6`); one cold start | total **109** (prewarm 28, exec 34, pf 4, root 10, wit 13); pool 2,015 pending after 15 min (13,760 included, 0 interruptions); 47 % in pool, 29 % pre-executed | 32 blocks at 30.2 M gas; block ts → witness 1.95 s |
| 16 | speculative workers balanced by sender-chain length (`66dae4e7`) | two windows: 158 and 133 (prewarm 39 / 34, max 711–950) vs 109 on iteration 15 | **reverted**: no gain, likely worse; hash assignment restored |
| — | post-revert check | total 145 on heavy blocks (39.7 M gas median; exec 45, prewarm 29) | per-M-gas cost unchanged; window variance is mostly block weight |
| 17 | commit thread in the idle IO class (`ae186264`) | total **104** (p90 158, max 266; prefetch max 20 ms, was 1–2 s); prewarm 24, exec 33, pf 4, root 10, wit 13; 3.37 ms per M gas | 32 blocks at 32.6 M gas; the first window without IO-stall outliers |
| 18 | sharded node cache filled directly by the warming threads (`9703dcc4`) | total **100** (p90 136, max 220); prewarm 22, exec 32, pf 3, merge 0, root 11, wit 14; 3.56 ms per M gas | 31 blocks at 28.0 M gas; 48 % in pool, 29 % pre-executed |

## After 18 iterations

Payload in → witness in memory: **252 → 100 ms** median, p90 136, max 220
(iterations 17–18, two consecutive windows). The remaining terms are EVM
execution (32 ms), the speculative pass for transactions the pool never saw
(22 ms), the witness (14 ms, node-store MPHF 6), the fold (11 ms), and
decode/parse/senders (5 ms). The next lever was `design-parallel-execution.md`; it was built in the
second loop below (iterations 20-21, 26, 29) and the note now describes what was built.

## Architectural loop (iterations 19-33), started 2026-10-15 16:20

Second loop, at the user's request: architectural ideas, haiku subagents to test
them, one measured change at a time. Reference window just before it (iteration
18 build, 32 blocks at 28.1 M gas): total **110** (p90 166), prewarm 27, exec 35,
prewarm+exec 62, prefetch 4, root 12, witness 14, 3.89 ms per M gas.

| # | change | result (median ms) | note |
|---|---|---|---|
| 19 | serial execution released when 90 % of the speculated transactions have run or after 15 ms, instead of waiting for the slowest worker (`--exec-start-frac`, `--exec-start-cap-ms`); senders now always recovered before speculation (sender() caches without a lock); prewarm key count read after the join | total 125 (p90 177) at 33.5 M gas, 3.66 ms per M gas; prewarm 15 (capped), exec **47** (p90 78), prewarm+exec 61, prefetch 11 (p90 52) | released early in 31/31 blocks with a median 24 transactions left; the serial pass then does their cold reads itself and the workers' path warming finishes later. No gain: **off by default** (frac 1.0) |
| 20 | reuse of the speculative pass, **shadow** mode (`--reuse-speculation shadow`): each speculative transaction records every StateView question and answer, its diff and receipt; the serial pass re-asks them, executes anyway and compares (`086ffa0f`, evmone `63b9fd90`) | **0 mismatches** over ~25 blocks (~6,000 transactions, ~4,000 validated); valid share 50 % at first, **75-80 %** after two fixes: `has_storage` compared only where EIP-7610 reads it (nonce 0, no code; DirectState's answer depends on loaded slots), and the beneficiary's nonce rebased like its balance (a builder's own transaction bumped it: 186 conflicts in one Titan block) | remaining conflicts: WETH and Uniswap v4 PoolManager ETH balances, USDT/USDC slots (true dependencies), hot-wallet nonces |
| 21 | reuse **applied** (`--reuse-speculation on`), with a block-level fallback: any failed check after an applied capture re-runs the block without reuse before a verdict | total **107** (p90 143) at 30.4 M gas, 3.57 ms per M gas; exec **24** (was 35), prewarm 31 (was 27: pool-warmed transactions are now speculated too, for their captures), prefetch 8 (was 4), root 12, witness 15; 74 % of transactions applied, 0 fallbacks | the workers' trie-path warming now outlasts the shorter serial pass, so the fold waits for it: prewarm+exec+prefetch 63 vs 66 |
| 22 | witness staged in the store **at VALID** (was: after the background commit), served by `z6m_getWitness` and `GET /witness/<n>` on the diff port; payload JSON parsed once; MFBD loader fixed (ancestors decoded as default headers, so every replay failed with kUnknownParent) (`6da67954`) | witness **servable at VALID**: payload-to-servable-witness drops by the commit time (prev_commit median 76-87 ms); decode 2 → **0**; a background self-check now replays every served witness statelessly (`run-witness-selfcheck.sh`): 17/17 then all subsequent blocks reproduce z6m's root, ~0.1 s per block | window perturbed by my builds and the haiku agents' compiles at 16:55-16:57 (blocks 048-058: prewarm up to 627, prefetch up to 776); the 23 clean blocks run at ~3.4 ms per M gas, as iteration 21 |
| 23 | pipelined serial pass (`--pipeline-walk`): it starts at once and waits per transaction for its capture; pool threads at lower priority (`--pool-nice`) and, second try, the engine thread pinned to P-core 0 with the pool on CPUs 2-15 (`--engine-cpu`, `--pool-cpus`) | unpinned at nice 5: serial pass **114-128** ms of its own work (was 24): starved on a 16-thread hybrid CPU (4 P-cores with HT + 8 E-cores). Pinned at nice 10: total 140 (p90 639) with an IO cluster in blocks 124-131; clean blocks ~3.7 ms per M gas (iteration 21: 3.57); the serial pass waited a median 19 ms for captures | speculation, slower on 14 lower-priority CPUs, is the critical path either way; **off by default** |
| 24 | engine thread pinned to P-core 0 (`--engine-cpu 0`), reuse on, not pipelined | total **109** (p90 169) at 29.6 M gas, 3.52 ms per M gas; exec 26, root 12, witness 16: as unpinned | the scheduler already keeps the busy engine thread on a P-core; no gain, off by default |
| 25 | one code-analysis cache shared by every EVM across blocks and threads (`--shared-code-cache`; evmone `SharedCodeCache`, 64 shards; on a hit the code is still fetched, so the witness keeps its code reads) | total 114 (p90 196) at 30.2 M gas, 3.78 ms per M gas; prewarm 32, exec 26 | haiku benchmark: analysis ~1.1 us per KiB, ~5 ms per block if every code were analyzed on the serial pass; with reuse the serial pass re-executes only ~25 % of transactions, and the workers' analysis is parallel: no measurable gain, **off by default**. Pool pre-execution fell to 20 % this window. **Two defects, found by the review of 2026-10-16 and not fixed: it must not be enabled before they are.** (1) On a miss it stores the analysis of whatever `get_code` returned under the code hash it was given, even empty bytes (`DirectState::read_code` returns `{}` for code its database lost), and a hit never looks at the bytes again: one empty read leaves a contract that executes as an empty program, on every thread and in every block, until 256 newer codes in its shard push it out. The re-run fallback cannot clear it: the cache is process-wide and the re-run uses it too. Fix: do not `put` when the code is empty, check `keccak256(code) == code_hash` before storing, and clear the cache on the fallback and database-error paths. (2) It is bounded by entry count, not bytes: 64 shards x 256 = 16,384 analyses of up to 1.125 x the code size (24 KiB limit: ~0.45 GB; 64 KiB under the Amsterdam rules: ~1.2 GB), on top of `--node-cache-mb`; eviction is first-in-first-out, so a contract is dropped once 256 others have been inserted after it, however often it is hit; `per_shard == 0` is not rejected, and the first `put` then indexes an empty ring and divides by zero; the two hit counters are one cache line written by every thread. Fix: budget by bytes, and make the eviction recency-based. |
| 26 | reuse with **general deltas** (`--reuse-deltas`): evmone now reports every address whose balance the code observed (get_balance: BALANCE, SELFBALANCE, the value checks of CALL/CALLCODE and of a CREATE endowment; and SELFDESTRUCT); any other balance, and any nonce outside the sender, a creator or an EIP-7702 authority, is rebased as a delta, with emptiness and nonce-zero still compared | shadow: **0 mismatches**; applied **80 %** of transactions (was 75 %); exec 20 at 24.2 M gas | WETH and the v4 PoolManager still conflict when a withdrawal's value check observes their balance: a threshold record (balance >= v - local delta) would clear most of them |
| 27 | node-store MPHF builder rewritten for identical bytes (CSR buckets, arrival-order records, tabulated displacement, add_ref without copies) and built on a worker thread beside the code store and pre-state (haiku subagent; 2,000-case differential test, repo MPHF tests) | witness **9** ms (was 16-17): node store 3 (was 7); total **84** median (p90 134) at 24.2 M gas, 3.45 ms per M gas, 30 clean blocks | self-check: 42/42 served witnesses replay and match |
| 28 | witness persistence made incremental: each landed block's witness is appended to one of two rotating segment files (`witnesses.{0,1}.log`, `keep` records each) instead of rewriting the whole resident set (~1.1 GB at keep 128) every 128 blocks and at every shutdown; torn tails cut on load (`eb420319`) | no write burst at restart: the 8 blocks after it ran clean (92 median); segment grows ~9.5 MB per block; clean blocks **106** median at 31.6 M gas, **3.17 ms per M gas**; 6 of 32 blocks IO-stalled mid-window (not restart-related) | the 1.1 GB rewrite had followed every restart in this loop (and every ~25 min in production), and reads stalled for seconds behind it on the QLC drive |
| 29 | threshold records: the value checks of CALL/CALLCODE and of a CREATE endowment now record "balance >= v, as seen at the check" instead of an exact read (evmone, host builds only); the serial pass re-checks the threshold on today's balance plus the transaction's own changes | shadow: **0 mismatches** over 2,548 captures; balance conflicts in the top keys 690 → 45; apply: total **105** median (p90 134) at 29.8 M gas, **3.28 ms per M gas**, applied 81 %, 0 fallbacks | what remains is mostly true storage dependencies (USDC/USDT balance slots of shared pools); self-check: 334/334 replays match (one fetch refused during a restart) |
| 30 | pool pre-execution ordered as a builder would: by the effective tip (against the head's base fee) of each sender's first transaction, those accepted within 25 blocks first; senders that cannot pay the base fee skipped (was: newest accepted first) | total **101** median (p90 161) at 31.1 M gas, **3.04 ms per M gas**; 33 % of block transactions arrive pre-executed (was 29 %); applied 82 % | the pool sits at its 50 k cap: peers re-announce their whole mempool on every new connection, and acceptance order put that low-tip backlog first |
| 31 | pool pre-execution window held open until the payload (was 7 s after a commit; the next payload lands ~11.8 s after it), polled every 100 ms, a per-head budget of 1,024 entries, whole sender chains warmed (haiku analysis: ~69 in-pool transactions per block arrived in the 5 s nobody warmed) | **50 %** of block transactions arrive pre-executed (was 33 %; 53 % are in the pool); total **90** median (p90 144) at 26.9 M gas, 3.21 ms per M gas; exec 17, applied 84 % | prewarm unchanged (27): the speculative pass's critical path is the ~47 % of transactions that never reach the pool |
| 32 | early key prefetch (`--key-prefetch-threads 16`, haiku patch): from decode on, reader threads pull each block's certain keys (recipients and their code, coinbase, withdrawals, access lists, system contracts, then senders) into the page cache | 266-863 keys per block; prewarm 28 (was 27), clean total 95 median at 26.9 M gas, 3.14 ms per M gas; 5 of 32 blocks IO-stalled (1 in iteration 31) | the speculative workers reach the same keys within a read or two; the extra readers add queue depth on the QLC drive more than they save. **Off by default** |
| 33 | cross-block trie node cache (`--node-cache-mb 512`, haiku-drafted `SharedNodeCache`): warm_path reads it before mdbx; updated from each block's write set only after the commit lands, bound to the committed head, cleared on unwind and diff application; a fold that fails with the cache on clears it and re-runs the block from the database before any verdict | **85** median (p90 135, max 198) at 30.1 M gas, **2.94 ms per M gas**, **0 IO-stalled blocks** of 32; prewarm 23 (was 27-29); 89 % of node reads from the cache (208 k nodes, 99 MB after 40 blocks); 0 fallbacks | the hot top of the account trie and the busy contracts' storage tries are no longer re-read every block, which also takes queue depth off the QLC drive |

## After 33 iterations

Payload in → witness **servable** (over RPC, not just built), median over 32
consecutive mainnet blocks at 30.1 M gas: **85 ms** (p90 135, max 198),
2.94 ms per M gas. At the start of this loop the witness was built at
110 ms and became servable only after the background commit (~75-130 ms
later), with no RPC to serve it.

| phase (median ms, iteration 33) | |
|---|---|
| parse + decode + senders | 3 |
| speculative pass, 64 threads (captures every transaction) | 23 |
| serial pass: validate and apply captures (80 %), re-execute the rest | 24 |
| remaining trie paths | 3 |
| fold and state-root check | 13 |
| witness assembly (node-store MPHF 4) | 10 |
| background commit (off the path) | 101 |

Kept, with the flags the node now runs with
(`--prewarm-threads 64 --prefetch-threads 32 --reuse-speculation on
--reuse-deltas --node-cache-mb 512`): reuse of the speculative pass with
general deltas and threshold records (20-21, 26, 29), witness at VALID and
served (22), faster MPHF (27), incremental witness log (28), tip-ordered
pool warming held open to the payload (30-31), cross-block node cache
(33). Tried and left off: early release (19), pipelined walk and pinning
(23-24), shared code-analysis cache (25; it has two defects and must not be
enabled until they are fixed, see its row), early key prefetch (32).

Safety nets: a failed check after reuse or with the node cache re-runs the
block from scratch before a verdict (0 fallbacks so far); every served
witness is replayed statelessly in the background and its root compared
(`run-witness-selfcheck.sh`, all pass). The first does not cover witness
completeness: the root check validates the state transition, not that every
account, slot and code a replay reads was recorded, so a reused transaction
that leaves a read out passes it. Only the second sees that, after the witness
was served (`design-parallel-execution.md`, "What the root check does not
cover").

## Reuse: what counts as observed (as of fc679159)

The catalogue `ExecutionProcessor::capture_holds_general` (processor.cpp) refers to.
A transaction's capture is applied only if everything it recorded still holds; a field
is compared exactly only if something observed it, and is otherwise rebased as a delta.

| what the execution did | recorded as | the serial pass |
|---|---|---|
| asked for an account (exists? code hash, nonce, balance) | `TxCapture::accounts`, with the answer or its absence | existence and code hash always; `has_storage` only for a nonce-0 account without code (EIP-7610 collision) |
| read a storage slot | `slots` | the value, exactly |
| read an account's code | `codes` | read again on the real pass, so the witness keeps the bytecode |
| BALANCE, SELFBALANCE, SELFDESTRUCT (whose whole balance moves) | `balance_reads` | the balance, exactly |
| value check of CALL/CALLCODE with value, endowment check of CREATE/CREATE2 | `balance_thresholds` (balance seen, value required) | re-evaluated on today's balance plus the transaction's own changes so far |
| changed a balance without looking at it (a credit to a recipient, the fee to the beneficiary, a value transfer) | nothing | a delta: today's balance plus the change (`rebased_diff`); the sender's own balance is exact, the transaction checks it itself |
| the sender's nonce; an account whose nonce the diff shows changed (a CREATE bumps its creator's); every account a type-4 (EIP-7702) transaction touches | nothing | the nonce, exactly (for a type-4 transaction, every field) |
| any other nonce | nothing | only "is it zero" |
| emptiness (nonce 0, balance 0, no code): new-account gas, EXTCODEHASH, EIP-161 deletion | nothing | compared whenever a balance or nonce is a delta |

The list lives in two places, evmone's `Host` and `capture_holds_general`, and is kept by
hand; a read it misses is invisible to every check the node has (see
`design-parallel-execution.md`).

## Before this branch is pushed (state at fc679159)

- **The evmone gitlink points at commits that exist only on this machine.**
  `third_party/evmone` is pinned to `038a5f2d`, the tip of the submodule's local branch
  `z6m-reuse`: four commits (`63b9fd90`, `3da96173`, `923e1ec8`, `038a5f2d`) on top of
  `152ce4d0`, the public commit the base (`8e0d9ef2`) pinned. No remote has them
  (`git -C third_party/evmone branch -r --contains 038a5f2d` prints nothing), and no
  remote has the z6m commits above them either. Push `host-exec` first and `git submodule
  update --init` fails in every fresh clone (CI, the prover team, a reviewer) with
  `not our ref 038a5f2d`. The order: (1) push `z6m-reuse` to `erigontech/zevmone`, the
  submodule's `origin`; (2) check that
  `git -C third_party/evmone branch -r --contains $(git rev-parse HEAD:third_party/evmone)`
  now prints a branch; (3) push `host-exec`. `.gitmodules` tracks `hyper1`, not
  `z6m-reuse`, so a later `git submodule update --remote` would not select these
  commits: merge `z6m-reuse` into `hyper1`, or change the tracked branch, on purpose.
  CI does initialise submodules on a fresh checkout (`init-submodules` in
  `unit-tests.yml`), but only for pushes and pull requests to `main`/`master`: nothing
  exercises it for this branch, so the first failure would come when it is proposed.
  Nothing has been pushed.
- **The guest build.** `guest-build.md` has the check (`check-guest-build.sh`, which
  compiles and links the non-HOST_EXEC configuration without the RISC-V toolchain),
  what it found at fc679159 (the guest configuration did not compile or link), and the
  answer to whether the guest program and its verification key change (they do: nine of
  the 80 translation units differ from the merge base, among them the rewritten MPHF
  builder and the MFBD loader). Run it before pushing.
- **What no test covers.** `zilkworm.tests` now has `shared_node_cache_test.cpp` (the
  cross-block node cache against a model database and a real `HostDb`). Still without a
  test: reuse validation and application (`capture_holds*`, `rebased_diff`,
  `compare_results`, the apply branch of `execute_block`), the fallback paths (exercised
  by hand with `--reuse-fallback-every`), evmone's balance observations, the MFBD loader's
  ancestor decoding, and the MPHF builder's byte-identity with its predecessor (the
  2,000-case differential that justified iteration 27 lives only in a scratch directory).


## Review of iterations 19-33 and the fixes (2026-10-16)

The user asked for a review of the loop's changes before continuing. Six Sonnet
reviewers (reuse soundness, pipeline concurrency, witness path, node cache,
txpool/engine, guest fences) each finding checked by two Sonnet skeptics, then a
completeness critic: 125 agents, **59 findings, 54 confirmed, 2 plausible, 3
refuted** (3 critical, 7 high, 14 medium, 30 low). Seven Sonnet drafters fixed
them in file-owned groups, each patch reviewed by another Sonnet agent; the two
patches the reviewers rejected were fixed (by the reviewer, or here) before landing.

| commit | what it fixes |
|---|---|
| `729155c1` (+ evmone `a5ceda0a`) | **critical**: a CREATE in a frame that later reverts left no trace in the diff, so a capture could be applied with a stale derived address and an incomplete witness (the creator's nonce is now an observation); **critical**: evmone's per-VM analysis cache skipped the code fetch on a hit, so a reused transaction's witness could miss bytecode; quadratic validation made linear; the guest fence that hid `available_gas()`/`apply_state_diff()`; shadow mode compares read sets too |
| `43869479` | reuse soundness test: directed cases and pinned random blocks compare diff, receipts and the witness read set; fails 21 assertions on the pre-fix code, 10/10 mutants killed |
| `b5d0c2c8` | witness store reorg-safe (unwinds erase, tombstones survive restarts), records with magic+CRC, length checks, an index, write errors; the MFBD loader accepts both ancestor encodings (the previous fix had broken legacy bundles) |
| `a9c4424d` | pool admission overflow-safe and capped at the head's gas limit; sidecars verified and bounded; a use-after-free; heavy work off the pool lock; **getBlobsV2 serves the 128 cell proofs per blob or a single null** (Lighthouse logged ~10,000 'Error fetching or processing blobs from EL' a day; 0 since) |
| `e1a1a585` | **critical**: speculation ran unvalidated transactions with attacker-chosen gas limits (one crafted payload could hang the node): the header is validated first (a crafted excessBlobGas made the blob price series run for minutes), transactions must pass the stateless checks, worker buckets are capped at the block gas limit; plus lifetimes, races, CPU-pin inheritance, the node cache freed off the engine thread |
| `30aa5aff` | `payload_to_block` overload trap; checked CLI flags; the pool keeps a block's transactions until it is VALID (`stamp_block` before, `forget_included` after) |
| `27e211eb` | node-cache tests; `check-guest-build.sh` compiles and links everything the zkVM guest compiles, without HOST_EXEC — it found the guest build **broken since the first loop** (`f0c72f14`: fold timers set fields that only exist with HOST_EXEC), fixed; docs |

Reuse harness campaigns (the reviewer's block fuzz): 79 witness-gap blocks in
600 k before the fixes, 0 after; on mainnet, shadow mode after the fixes: 0
mismatches including read sets; every served witness still replays and matches.

## The tail (2026-10-16)

A 1,200-block window without restarts or builds (the 32-block windows above hid
this): p50 104 ms, **p90 483, p99 2,910, max 10,397**; 20 % of blocks stalled
(prefetch > 100 or prewarm > 150 ms); clean blocks 93 ms. A Sonnet agent sampled
the drive, writeback and per-process IO for 25 minutes (`iostall/`): the stalls
coincide with **drive-internal slow states** of the DRAM-less QLC NVMe, ~63 s
every ~7.2 min, with reads ~10x slower (2.7-3.5 ms vs 0.3 ms) whatever the host
writes (22 of 28 stalled blocks; 83 % of the blocks arriving inside such a state
stalled, 8 % outside). Not kernel writeback, not Lighthouse. A stalled block is a
normal cold-read count (600-5,000 reads) times the slow latency, so the levers
are fewer cold reads per block (caches) and fewer device writes (fewer fold/GC
episodes, if volume triggers them: ~3.3 GB was written between episodes); the
real fix is a drive with DRAM or TLC. The witness self-check's 10 MB per block
moved to tmpfs.

## Continuing the loop (2026-10-16): tail first, Sonnet subagents drafting

From here every window is long (200 blocks, ~40 minutes, 8 skipped after a
restart) and summarized with p50/p90/p99 and the stall share
(`window4.py`), plus microsecond phases and major faults per phase
(`window5.py`, from the new log fields). Subagents build in tmpfs during a
window, or not at all.

| # | change | result (200 blocks) | note |
|---|---|---|---|
| 34 | the review fixes (`729155c1`..`27e211eb`); witness log written back and dropped from the page cache per record, and moved to the SATA drive (`--witness-dir`, `d8bec3c3`) | measured together with 35 | first post-fix window (163 ms p50) was taken while five drafters compiled and linked against the node's drive and page cache; discarded |
| 35 | instrumentation: microsecond phases and major faults per phase on every VALID line (`9095c17a`); witness assembled in one buffer (`707ab532`, byte-identical); ancestors kept across blocks with their hashes, workers take block hashes (`fdd67d82`) | p50 **91** (clean **78**), p90 471, p99 4,997 at 26.6 M gas, 3.26 ms per M gas; 22 % stalled. witness **5.8** (was 9), serial pass 17.6, fold 13.1, speculation 27.7, prefetch 14.8 (join on the workers' path warming 11.1); **teardown 3.8 ms on the VALID path**; untimed 0.07 ms (the old "other ~9 ms" was millisecond truncation). Cold reads (major faults) p50 1,296: speculation 935, serial 171, prefetch 78 (p90 2,544) | self-check 210/210; no fallbacks |
| 36 | `--parallel-folds 8` (storage tries folded on 8 pool threads, `9cf5bf68`) + `--flat-cache-mb 256` (cross-block flat-state cache, `08331d35`) + `--node-cache-mb 2048` (was 512) | p50 109 (clean **78**), p90 546, p99 4,667 at 27.5 M gas, 3.41 ms per M gas; 27.5 % stalled (the drive's period, see below). Fold **11.0** (was 13.1): parallel folds -2 ms. Flat cache: the serial pass's database time 4.4 -> 1.8 ms but the pass itself only 17.6 -> 16.9; speculation's cold reads unchanged (996 vs 935). Node cache: never grew past ~430 MB, so 2 GB changed nothing | the stalls are first touches of state no recent block read: no cache serves them. Kept: parallel folds. Left off: flat cache (small gain, more state to keep coherent); node cache back to 512 MB |
| 37 | write-coalescing meter (`72dfd343`, `--coalesce-meter on`, off by default): per landed block, the trie-node, account and slot rows the previous 8/32 blocks also wrote, an age histogram, and mdbx's dirty bytes | 377 blocks with a full 32-block history: a block writes 7,078 trie positions, 730 accounts, 840 slots and dirties **58 MB** (2.1 pages per position). Committing every K blocks would leave 0.90 / 0.81 / **0.70** / 0.61 / 0.52 of the node rows at K = 2 / 4 / 8 / 16 / 32 (aligned batches; 40 % of positions were not written in the previous 32 blocks). The rows that recur are the top of the trie, which sits in a few hot pages, so the page saving is smaller than the row saving | not pursued: a K-block commit needs an uncommitted overlay for every reader, for a ~20-30 % cut in writes. The database: trie positions 457 GB of 603 (2.86 billion rows, leaves included), storage 97, accounts 21, code 18; undo ~1.5 MB a block; the 4 GB `witness` table holds orphans from before the witness store, nothing writes it. `z6m_dbstat` opened read-write despite its usage (`9f9ab98d`) |
| 38 | per-block teardown handed to a reaper thread after VALID (`0c736258`): the heavy locals live in one heap object in their old order; at most 2 blocks wait, a third frees inline; the reaper runs at the engine's priority (at nice 19 it can be preempted holding a glibc arena lock the engine thread needs) | us.teardown **3.8 ms -> 4 us**; the reaper's own 4-6 ms run after the answer (`us.reap`), `reap_inline` 0 | kept |
| 39 | serial-pass meter (`20ecc1de`, on by default, ~0.03 ms a block): the pass cut into laps with the backend reads of each | 309 blocks (263 txs, 217 reused, 45 failed captures at the median): us.exec p50 24.9 ms, of which **re-executing the failed captures 16.2 ms (64 %, 343 us each, only 21 us of it database reads)**, the read-set checks 5.2 (3.3 of it first touches), validate 0.6, rebase/receipt/apply/drop 0.4, outside the loop 2.0 | the serial pass's lever is the number of conflicts (hot USDT/USDC/WETH slots, the Uniswap v4 pool manager, the fee recipient), not its bookkeeping |

Window after iterations 37-39 (300 blocks, 17:10-18:10, one reviewer compiling): p50 **90 ms**, p90 383, p99 1,232, max 2,052 at 30.2 M gas (2.84 ms per M gas); 14.3 % stalled; clean p50 81. Phases p50: speculation 26.8, serial pass 25.2, prefetch 6.0 (join 0 at p50, 176 at p90), root 12.0, witness 6.1, teardown 0.

## Drive queue-depth probe (2026-10-16)

The user authorized a fio probe of the NVMe under the live node: random 4 KiB O_DIRECT reads of the state file
(`--readonly --invalidate=0`; fio's default `invalidate=1` fadvises the whole 700 GB file out of the page cache
before every job and must never be used here), 0.5 s bursts at QD 1/4/16/64 every other slot, 5 s into the slot,
15:48-16:18 (75 cycles). Three Sonnet analysts and a skeptic tied it to the node's own faults.

| drive state (cycles) | IOPS at QD 1 / 4 / 16 / 64 | mean latency QD 1 / 16 / 64 |
|---|---|---|
| normal (55) | 5,267 / 19,383 / 53,379 / 73,447 | 0.18 / 0.30 / 0.87 ms |
| slow (7, 3 episodes) | 303 / 1,244 / 4,699 / 6,923 | 3.3 / 3.4 / 9.2 ms; x22.8, knee ~QD 23 (older device counters: x19.9) |
| degraded (9) | 4,126 / 16,321 / 13,258 / 14,075 | 0.23 / 1.2 / 4.5 ms; best at QD 4 |

- The slow state is not a throughput wall: per-read latency stays ~3.3 ms up to QD 16, so the same reads
  issued 16-32 at a time finish ~15x faster than one at a time. QD 64 adds only 47 % IOPS for 2.7x latency,
  and two of the three slow onsets began inside the probe's QD-64 bursts: aim for 16-32, not more.
- The node's tail is one read at a time. In slow-state blocks the trie-path warming that `pf_join` waits for
  runs at **~400 faults/s, QD ~1.3** (on the device: exactly one read outstanding after the first 300 ms of
  long tails), and it is 62-66 % of a slow block's pipeline: one speculative worker walks its private list
  while the other ~60 pool threads idle. Speculation runs at QD ~12 (3.5k faults/s, half the slow ceiling),
  most of it in the first 100 ms. One major fault is one 4 KiB read (no readahead).
- Over 91 slow blocks in 21 episodes (5.5 h of log): pipeline p50 0.93 s, p90 5.0 s, max 12.9 s. Modelled with
  the same faults issued 24 at a time: tail x8, slow-block pipeline -58 %, blocks over 4 s 13 -> 1; all blocks
  p90 529 -> 278 ms (half the saving: 397). Model, not measurement: F3 (shared warming queue, width 24) is the
  change that tests it, with old and new alternating by block parity.

## Continuing (2026-10-16/17): the warming tail, sender chains, round-two speculation

| # | change | result | note |
|---|---|---|---|
| 40 | shared trie-path warming (`88c3e78a`, Sonnet drafter + reviewer): each speculative worker publishes the paths of every transaction as soon as it has run it, de-duplicated, and every worker that is done drains the one queue, **at most 24 at a time** (`--warm-width`; the reviewer's cap, from the probe); `--warm-shared alternate` shares on odd blocks only | live A/B, 1,442 blocks in one run (19:52-00:42, odd vs even block numbers; same gas 29.3 M, same cold reads ~1,360, same serial pass 29 ms and speculation 35 ms at p50): per-worker p50 121 / p90 808 / p99 5,317 / mean 394 ms, **shared p50 106 / p90 352 / p99 2,016 / mean 203**; blocks waiting > 100 ms on the warming 150 -> 18. Blocks arriving in a drive slow state (diskstats read latency >= 1.5 ms in the 3 s before; 66 vs 59): p50 695 -> **375**, p90 5,217 -> 2,111, mean 1,878 -> 867, the join p50 343 -> 1.9 ms. Normal drive (648 vs 656): p50 114 -> 103, p90 597 -> **287**, p99 1,446 -> **529** | kept, on for every block; self-check 1,448/1,448 |
| 41 | speculation claims whole sender chains, heaviest first, through an atomic cursor (`d0d66141`, `--spec-schedule`, default `alternate` on bit 1 of the block number); the per-worker gas cap is enforced at the claim | live A/B, 893 blocks (01:03-04:03; bit 1 of the block number): speculation **-10 %** matched by gas (none at 15-35 M gas, -27 to -32 % on small and 35-50 M blocks), payload -4 %; slow-drive blocks: speculation p90 954 -> 775 ms, mean payload 596 -> 402 ms | kept, `--spec-schedule chains` |
| 42 | round-two re-speculation (`0ecf8fe6`, `--respec`, off by default): a version map from the round-one captures predicts which captures will go stale, 8 threads re-run those against it, the serial pass tries that capture first; the soundness reviewer found and fixed a way for the overlay to make a contract look codeless with a capture that still held | shadow on mainnet, 100 blocks: **0 mismatches** (state, receipts, read sets), self-check 101/101. Then a live A/B, 893 blocks (bit 2): re-execution in the serial pass p50 9.6 -> **4.5 ms**, serial pass 17.0 -> **13.7 ms** (**-17 %** matched by gas, in four of five gas bins), payload -5 % (p50 70.6 -> 67.1, p90 276 -> 235); the map 0.75 ms p50 (1.1 p90), the serial pass waits for a second capture 2.0 ms at p90; 19 second captures applied, 4 failed per block at the median; not started on 10 of 447 blocks | kept, `--respec on`; the bench's 0.87-1.17x did not hold on mainnet, where conflicts are chains of transfers to hot slots that round two resolves |

## Continuing (2026-10-19): pinning F7, the bridge, and the next loop

The F7 A/B (bits 3/4, `alternate`) completed inside the 22 h restart window: 4 cells over ~5,766 blocks,
gas-balanced (27.7-28.1 M at p50). Parallel account fold on: root p50 9.6 -> 6.4 ms, payload p50 87.9/83.6 ->
77.0/80.7, p90 368/324 -> 292/318. Witness overlap saves only ~0.5 ms of assembly (4.4 -> 3.9) and hurts when
the fold is also on (both draw from the same 8-thread helper pool); its recorder race (found by the F9 review,
latent, overlap off in production) stays unfixed.

| # | change | result | note |
|---|---|---|---|
| 43 | F7 A/B verdict from the completed 4-cell window (no new code) | best cell (fold on, overlap off): p50 76 / p90 292 / p99 1,240 vs the running mixture 81 / 320 / 1,590; fold mode-3 safety net fired 0 times in 5,766 blocks | kept: `--parallel-account-fold on`, `--witness-overlap off`; overlap re-opens only behind a race fix |
| 44 | pinned baseline + F9 (`b718d7cd`: assembler verifies every code entry's identity before staging, mismatch -> rerun without reuse; witness_code_fallback on the VALID line). Deployed 07:48 after a 77-min checkpoint stop; the node fell ~420 blocks behind and CATCHUP=cl could not close it (Lighthouse serves full payloads only for non-MEV blocks — head-100 500s with BlockHashMissingFromExecutionLayer; per-block, not a window). Recovery: local HTTP bridge (ethnode/rpc-bridge.py) -> a local Erigon's debug_getRawBlock; the last ~100 blocks from the side-chain cache via forkchoice. Fresh 704 GB checkpoint on SATA (checkpoint-20261019) | baseline (take 2, pool refilled, Erigon stopped; window 1 rejected, see above): 320 blocks, all p50 218 / p90 4,431 / max 36,293; clean 98 / 201; IO-stalled 160/320 (50%); prev_commit p50 251 / p90 1,815 / max 43,204 ms; reuse 96%, fallbacks 0; pool 46% in pool / 38% pre-executed (pending 33k, 6x historical); arrival lag p50 1,980 ms. The diskstats sampler (restarted) shows mean WRITE latency ~810 ms on the state NVMe — the drive is write-saturated ( mdbx commit write path + days of accumulated write amplification; the file grew 612 -> 704+ GB), which is the prev_commit story. The clean half (p50 98) matches history; the tail is the drive. The loop's windows compare against THIS baseline. Erigon stopped (returns only if a restart strands) | the pinned baseline for before/after; Erigon restarts only on demand |

### Iteration backlog (ranked 2026-10-19, 6 scouts + ranker)

2 instrumentation swap (SharedNodeCache evictions, wit_us split, slow-block classifier, pool-warm skip counters — gates 5/7/8); 3 `--warm-io-threads 8` (drain during the spec pass; warm_tail p90 47 ms); 4 `--warm-width 24 -> 32` (the cap saturates at p50/p90/p99; probe knee QD~23); 5 `--node-cache-mb 2048` retest (shared_bytes p90 = the 512 MiB budget — iteration 36's reason is stale); 6 warm-start across restarts (persist the node cache behind its head-tag invariant; per-restart tainted blocks 8-12 -> ~2-4); 7 respec round 3 (re-run round-2 failures against the twice-updated overlay; ser_reexec 39 % of exec at p50); 8 join-less fold (prewarm_launcher_.join() serializes the drain before the fold; slow-block p50 -40 to -60 ms) — the structural bet; 9 witness finish path (MphfBuilder finalize/emit split + node stage beside the envelope; wit_assemble 4.2 -> ~2 ms); 10 consolidation window. Rejected: making overlap default-on (measured net harm with the fold on), publishing paths at read time (dominated by 8), pool-capture reuse (strongest cut idea, deferred to its own campaign).
  Window 1 (contaminated, rejected as baseline): 314 blocks, all p50 253 / p90 2,289 / max 18,312; clean 104/188;
  IO-stalled 170/314 (54%); prev_commit p50 418 ms — Erigon's sync was writing the same NVMe, and the txpool was
  refilling from empty after the restarts (pending 131 vs ~5,000 steady, pool 35% vs 41-46%, pre-executed 30% vs 53%).
  Erigon stopped; the real baseline window starts once the pool refills (pending >= 3,000), then 320 blocks.
