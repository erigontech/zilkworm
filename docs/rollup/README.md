# Rollup design records

| Record | What it pins |
|---|---|
| `public_inputs.md` | The 64-slot public values v1: slot map, byte order at every boundary, schema magic, fold rule, mock proof encoding, test vectors |
| `aggregator.md` | n leaves, n-1 folds and one wrap per submission; binary order-sensitive folds; tree shape; the recurser VK rule; leaf allow-list; scheduler parameters |
| `wrapper.md` | PLONK on BN254 instead of Groth16; the one public signal; pinned fetched verifier; gas numbers; licences; replaceability; demo-grade label |
| `settlement.md` | What `GnosisRangeVerifier` accepts and what it does not prove; poster model; initial anchor; attack table; mock guard; ABI |
| `gnosis_differences.md` | Every place Gnosis (Chiado) executes a block differently from Ethereum, with upstream source, implementation and test for each |
| `keyed_hash.md` | The `Z6M_KEYED_HASH` option: universal keyed hash for the ZisK guest's address and bytes32 containers, its bound, seed, order audit, cost and reversal |
| `driver.md` | The `z6m_rollup` slice driver: pipeline stages and artifacts, witness sources, leaf-executor contract, fold tree, store, events, restart safety, exit codes, measured numbers |

Code: `rollup/circuits/` (fold circuit), `rollup/backend/` (C++ backend), `rollup/driver/` and `rollup/leaf/` (slice driver, quick start in `rollup/README.md`), `contracts/` (settlement contracts), `rollup/vectors/` (shared vectors).
