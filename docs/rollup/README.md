# Rollup design records

Start with [STATUS.md](STATUS.md): what is live, what is not, measured results, and the gap list.

| Record | What it pins |
|---|---|
| `STATUS.md` | Start page: live state, keys, versions and sources, measured results, known failures, document list, change checklist |
| `adoption.md` | Who it is for, hardware, access, licences, cost, headroom, gaps to production |
| `security_sheet.md` | Per proof system: field, hash, soundness, setup, upstream state, patches, licences; derive the keys |
| `public_inputs.md` | The 64-slot public values v1: slot map, byte order at every boundary, schema magic, fold rule, mock proof encoding, test vectors |
| `aggregator.md` | p block proofs, p-1 folds and one wrap per submission; binary order-sensitive folds; tree shape; the recurser VK rule; program allow-list; scheduler parameters |
| `wrapper.md` | Pinned ZisK version (one row); pilfflonk on BN254 instead of Groth16; the one public signal; pinned fetched verifier; hash family switch; verify gas; licences; replaceability; status |
| `two_of_two.md` | The 2 of 2 range proof: ZisK and Airbender legs over one statement, emulator equivalence, `GnosisRangeVerifierMulti`, the Airbender adapter and vendored wrap verifier, gas, sizes, upstream status |
| `settlement.md` | What the live `GnosisRangeVerifierMulti` accepts and what it does not prove; poster model; initial anchor; attack table; mock guard; ABI; the single-leg contract as history |
| `gnosis_differences.md` | Every place Gnosis (Chiado) executes a block differently from Ethereum, with upstream source, implementation and test for each |
| `keyed_hash.md` | The `Z6M_KEYED_HASH` option: universal keyed hash for the ZisK guest's address and bytes32 containers, its bound, seed, order audit, cost and reversal |
| `driver.md` | The `z6m_rollup` slice driver: pipeline stages and artifacts, witness sources (node, dump directory, sample directory), executor contract, fold tree, store, events, restart safety, exit codes |
| `live_proving.md` | The numbered runbook for a GPU machine: tree, build, ZisK install check, keys, prove server, tunnel, one range job, the live loop on a local anvil with the real verifier, stop |
| `proving_api.md` | The API reference of `z6m_prove_server`: transport, every endpoint, program jobs, job ids and states, stage timers, error codes, the GPU pool and resident lifecycle, range jobs (open, PUT blocks, long-poll, result, reorg and resume), the trust model, the tunnel and the driver's remote mode (`--prover-url`) |
| `live_loop.md` | The live loop `rollup/live/z6m_live.py`: per-block tip proving on one store, depth-delayed range settlement on a local anvil or Sepolia, node-only reorg checks, settlement halt, config flags, events and status files |
| `events.md` | The event, status and deployment fields the tracker reads, and nothing else |
| `../eez/latency_budget.md` | EEZ latency budget: stages today, what a 12 s slot allows, options |
| `../eez/README.md` | EEZ proof system pages: what Zilkworm provides to EEZ, the design record, PRD differences, how to run (the guest reference is `eez_guest.md` here) |
| `settlement_deployments.md` | The Sepolia runbook (pre-checks, deploy, submit, terminal, anvil rehearsal, guards), then the deployment records appended by `rollup/scripts/deploy_settlement.sh` with explorer links |
| `eez_guest.md` | The EEZ statement of the rollup guest program: input, public values, vkey, producers |
| `eez_two_of_two.md` | EEZ batches verified 2 of 2: ZisK and Airbender proof systems over one statement, the 2 of 2 producer, devnet times, gas, calldata and rejected cases |
| `telemetry.md` | The dashboard and tracker pages that show proving, settlement and EEZ samples |
| `run.md` | Start, stop, status, deploy and rollback of the 2 of 2 proving loop with `rollup/ops/`; host start order; boot unit proposal |
| `z6m-container.md` | The container image that runs the node, provers and live loop |

Code: `rollup/circuits/` (fold circuit), `rollup/backend/` (C++ backend), `rollup/driver/` and `rollup/guest/` (driver, quick start in `rollup/README.md`), `contracts/` (settlement contracts), `rollup/vectors/` (shared vectors).
