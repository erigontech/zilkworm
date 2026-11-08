# Finding what a failed state root got wrong

Used on mainnet block 26,309,079 (fixed in 97dbbbf5). For a block N that fails its root:

1. `debug_traceBlockByNumber` (prestateTracer, diffMode) into `prestate-diff.json`, `eth_getBlockByNumber` into `block.json`, then `fetch_truth.py <dir> <N>` for archive proofs at N-1 and N. Worked on 2026-11-08: eth.drpc.org for traces, eth-mainnet.public.blastapi.io and rpc.mevblocker.io for `eth_getProof`.
2. `z6m_rootdiag <dir>/proofs-<N-1>.jsonl --db <state.mdbx> --extent-dir <dir>` compares the store with the proofs, read-only and safe beside a running node. Nothing reported means the stored pre-state on the block's paths is right.
3. The node writes `<db dir>/root-mismatch/root-mismatch-<N>-<hash>.jsonl` on a final mismatch. `compare_dump.py <dump> <dir>/proofs-<N>.jsonl` names the accounts and slots that differ.
4. `compare_nodes.py <dir> <address> <dump> <N>` compares that account's fold with the post-block proofs and shows the deepest node that differs.
