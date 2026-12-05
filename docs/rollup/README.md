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
| `live_proving.md` | The numbered runbook for the LAN GPU box (snapshot, build, install check, keys, server, tunnel, range job, live loop on anvil, stop), then the reference checklist for a fresh GPU box: ZisK install, keys, preflight, block proof, fold and pilfflonk wrap, the real verifier on anvil, GPU-only checks and every estimate |
| `proving_api.md` | The API reference of `z6m_prove_server`: transport, every endpoint, job ids and states, stage timers, error codes, the GPU pool and resident lifecycle, range jobs (open, PUT blocks, long-poll, result, reorg and resume), the trust model, the tunnel and the driver's remote mode (`--prover-url`) |
| `live_loop.md` | The live loop `rollup/live/z6m_live.py`: per-block tip proving on one store, depth-delayed range settlement on a local anvil or Sepolia, node-only reorg checks, settlement halt, config flags, events and status files |
| `../eez/README.md` | EEZ proof system pages: what Zilkworm provides to EEZ, the design record, PRD differences, how to run (the guest reference is `eez_guest.md` here) |
| `settlement_deployments.md` | The Sepolia runbook (pre-checks, deploy, submit, terminal, anvil rehearsal, guards), then the deployment records appended by `rollup/scripts/deploy_settlement.sh` with explorer links |

Code: `rollup/circuits/` (fold circuit), `rollup/backend/` (C++ backend), `rollup/driver/` and `rollup/leaf/` (slice driver, quick start in `rollup/README.md`), `contracts/` (settlement contracts), `rollup/vectors/` (shared vectors).
