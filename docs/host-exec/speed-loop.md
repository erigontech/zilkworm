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
