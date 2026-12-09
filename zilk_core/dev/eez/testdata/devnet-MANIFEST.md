# Devnet windows (kurtosis zilk-eez-dev, pin 4c20a5bb)

Same format as `captured-devnet-window-84`: `block-N.rlp.hex` (debug_getRawBlock), `witness-N.json` (debug_executionWitness), `blocks.json`, `chain-config.json` (from the L2 genesis), `postbatch.hex` (L1 postAndVerifyBatch calldata, selector 0xe4a480e4), `oracle.json`. Each window ends in an empty Sync block. rollup_id 1, chain id 6290, attester 0x70997970C51812dc3A010C7d01b50e0d17dc79C8, vkey 0x000000000000000000000000 + attester, proof system 0xe7f1725e7734ce288f8367e1bb143e90bb3f0512, registry (postBatch target) 0x5fbdb2315678afecb367f032d93f642f64180aa3, rollup manager 0xcf7ed3acca5a467e9e704c703e8d87f634fb0fc9.

| Window | L2 blocks | Ordinary txs | Last block txs | L1 tx (block) | publicInputsHash |
|---|---|---|---|---|---|
| window-211-216 | 211..216 | transfer (block 211), contract deploy | 0 (block 216) | 0x7f240591cd54b9076c43ebe14107af09a967bd8d177e5d617078bf1fa72366a2 (39) | 0x99ab5c82dd445290f2d91fe5fed3694cc74a1f9d91e0c85406d658b30ae1df8c |
| window-217-222 | 217..222 | 2 contract calls (blocks 217, 218) | 0 (block 222) | 0x498309d92371246e5c26ba36d8efcf89d204e5978d1edb0bb4db3a025a383d88 (40) | 0x50e6664c1df05678ac6affcb359c270c23168b4211eb94e1bb6a83a720b3192c |

Checks done: window pre and post block hashes occur in the postBatch calldata; L1 receipt status 1; digest read from the signer log (not committed), not recomputed. Not captured: the signer signature (not logged; it is inside the calldata). The deploy tx is in window 211-216, `oracle.json` lists all tx hashes. Regenerate with `devnet/capture_window.py`.

## Captured blob batches (kurtosis zilk-ez3-dev, 12 s slots, blob profile)

`capture-*` hold every L1 `postAndVerifyBatch` of a live or timeless blob batch: blocks, witnesses, `postbatch.hex`, the physical blob as `blob-0.bin`, and a reduced `oracle.json`. `public_inputs_hash` is what the reference signer signed (raw vkey `bytes32(uint160(attester))`); `guest_p_derived_vkey` is the guest's `P` under the guest-derived vkey, equal to the service digest of `postbatch.hex` (`derived_vkey`, `--l2-block-time 2`, registry `0x5fbd..3aa3`, L1 chain 7331).

| Dir | Window | Kind | 0x45 groups | L1 tx (block) |
|---|---|---|---|---|
| capture-timeless-blob-205-210 | 205..210 | timeless blob | none | 0xb323215a..5504 (36) |
| capture-live-both-211-216 | 211..216 | live blob | 2 inbound deliveries, 1 outbound load+user | 0x326d182b..cd0b (37) |
| capture-live-out-217-222 | 217..222 | live blob | 1 outbound load+user | 0xc3d5dc87..c114 (38) |
