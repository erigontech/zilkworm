# Rollup design records

| Record | What it pins |
|---|---|
| `public_inputs.md` | The 64-slot public values v1: slot map, byte order at every boundary, schema magic, fold rule, mock proof encoding, test vectors |
| `aggregator.md` | n leaves, n-1 folds and one wrap per submission; binary order-sensitive folds; tree shape; the recurser VK rule; leaf allow-list; scheduler parameters |
| `wrapper.md` | Pinned ZisK version (one row); pilfflonk on BN254 instead of Groth16; the one public signal; pinned fetched verifier; hash family switch; gas numbers; licences; replaceability; demo-grade status and open items |
| `settlement.md` | What `GnosisRangeVerifier` accepts and what it does not prove; poster model; initial anchor; attack table; mock guard; ABI |
| `gnosis_differences.md` | Every place Gnosis (Chiado) executes a block differently from Ethereum, with upstream source, implementation and test for each |
| `keyed_hash.md` | The `Z6M_KEYED_HASH` option: universal keyed hash for the ZisK guest's address and bytes32 containers, its bound, seed, order audit, cost and reversal |
| `driver.md` | The `z6m_rollup` slice driver: pipeline stages and artifacts, witness sources, leaf-executor contract, fold tree, store, events, restart safety, exit codes, measured numbers |
| `live_proving.md` | The M6 runbook for a GPU box: ZisK install (still written for 1.3.2-alpha and PLONK; the 1.4.0-alpha changes are pending), leaf VK, leaf proof, recurser folds, PLONK wrap, calldata conversion, real verifier swap, gates, rollback, and every unverified step |
| `live_loop.md` | The live loop `rollup/live/z6m_live.py`: per-block tip proving on one store, depth-delayed range settlement on a local anvil, node-only reorg checks, settlement halt, config flags, events and status files |

Code: `rollup/circuits/` (fold circuit), `rollup/backend/` (C++ backend), `rollup/driver/` and `rollup/leaf/` (slice driver, quick start in `rollup/README.md`), `contracts/` (settlement contracts), `rollup/vectors/` (shared vectors).
