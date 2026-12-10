# EEZ proof system

Demo status: Gnosis Chain is the EEZ rollup ("Gnosis Chain as an EEZ rollup (GIP-153)", `gnosis.md`): its range proofs are accepted 2 of 2 by the EEZ registry on Sepolia, with execution proved and data and consensus still Gnosis's own. The earlier stand-in rollup (rollup 1, an empty chain sequenced by the EEZ composer) was retired on 2026-12-10 and is kept below as history.

Zilkworm as a validity-proof system for EEZ rollups (Rollup0 profile). EEZ calls `IProofSystem.verify(proof, publicInputsHash)` on each proof system a rollup selects; Zilkworm supplies the program that re-executes the rollup's blocks and the contract that checks that program's proof.

## What Zilkworm provides

| Item | Provided |
|---|---|
| Execution rules | Rollup0 L2 rules in the Zilkworm EVM: native type 0x45 transactions, fee collector, no beacon-root, withdrawal or request hooks, Amsterdam rejected |
| Statement | One `publicInputsHash` for a window of blocks, computed in the guest: timeless ordinary-only windows ending in an empty block, and the live and blob profiles (0x45 effects, live custom data, blob packing and KZG), all built and proved on the devnet |
| Proof | A ZisK proof of that guest, wrapped to pilfflonk on BN254, and an Airbender proof of the same guest program; a rollup can require both (2 of 2, `docs/rollup/eez_two_of_two.md`) |
| Service | A gRPC `prove.v1.Prover/ProveStream` server that the EEZ Composer can call |
| Contract | `ZilkwormProofSystem`, an `IProofSystem` over a ZisK program verifier |

## Components

| Component | Where | Doc |
|---|---|---|
| Rules | `zilk_core/core/protocol/eez*.cpp`, `zilk_core/core/chain/config.*` (`Z6M_EEZ`) | `design.md`, `prd_differences.md` |
| Guest program | the rollup guest program (`prover/guest_zisk`, `Z6M_ROLLUP=ON`), EEZ statement for an `EEZ1` input; `zilk_core/dev/eez/` | `docs/rollup/eez_guest.md`, `design.md` |
| Witness path | `eez_input` host tool: `debug_executionWitness` to MFBD to `EEZ1` envelope | `design.md` |
| ProveStream server | `rollup/eez_prover/` | `rollup/eez_prover/README.md` |
| ZilkwormProofSystem | `contracts/src/ZilkwormProofSystem.sol`, integration test `contracts/it/` | `design.md` |
| Public input vectors | `zilk_core/core/eez/testdata/`, `rollup/vectors/gen_eez_public_inputs_v1.py` | `docs/rollup/eez_guest.md` |
| Devnet | Kurtosis enclave of eez-rollup0 at pin `4c20a5bb` with the composer patches, scripts and runbook in `rollup/eez_prover/devnet/`; shadow runner `tools/scripts/eez_b1_shadow.py` | `running.md`, `rollup/eez_prover/devnet/RUNBOOK.md` |
| Dashboard page | `/eez` on the node dashboard: what EEZ is, proof systems, one line per batch; records kept by the tracker from the server's `--events-file`, the devnet L1 and history files built by `gnoproofs/eez_history.py` from a run's kept records | `tools/dashboard/README.md`, `gnoproofs/README.md` |

## Status table

Real proofs on the local devnet (guest program `e7b2144b`, Airbender `ea808cc9`). Mock verifier: not used in these runs.

| Shape | Accepted 2 of 2 | Verifiers | L1 slot |
|---|---:|---|---|
| Timeless blob | 38 | Real ZisK and Airbender | 2026-12-09: 48 s (run 1, 6 batches), 60 s (run 3, 21), 120 s (run 4, 3); 2026-12-10: 120 s (8) |
| Live outbound | 6 | Real | 60 s (2026-12-09 run 3, 5), 120 s (2026-12-10, 1) |
| Live inbound | 10 | Real | 120 s, 4 s L2 blocks (2026-12-10) |
| Live mixed | 11 | Real | 120 s, 4 s L2 blocks (2026-12-10) |
| Timeless blob on Sepolia (history, rollup 1) | 2026-12-10, first batch block 12309462, retired 18:01 UTC | Real ZisK and Airbender | 12 s; one batch per 300 s (`sepolia.md`) |
| Gnosis range on Sepolia | Running since 2026-12-10 (first range block 12310565), one batch per range | Real ZisK and Airbender | `gnosis.md` |

## Phase status

| Phase | Scope | State |
|---|---|---|
| Shadow | Re-execute settled devnet batches, compare with the signer's digest | Done: 123 batches, 122 match, 1 out of scope (180 blocks, over the 64-block cap), 0 mismatches |
| On-chain | `ZilkwormProofSystem` in a devnet rollup's proof system set, ordinary-only calldata batches | Done on the local devnet. Mock ZisK verifier: 41 batches settled with signer and Zilkworm proofs at threshold 2. Real ZisK proofs: 10 batches settled on the devnet with 48 s L1 slots (`running.md`) |
| Blob settlement | Blob contents bound to versioned hashes in the guest, service Finalize with blobs | Done on the local devnet: 38 timeless blob batches accepted 2 of 2 with real proofs |
| Live cross-chain | Batches with cross-chain calls | Done on the local devnet: 6 outbound, 10 inbound and 11 mixed batches accepted 2 of 2 (inbound and mixed with 120 s L1 slots and 4 s L2 blocks). Not possible in a 12 s slot (`latency_budget.md`) |
| Sepolia (history) | Rollup 1: timeless blob batches, multi-slot proof window, 2 of 2 over the Sepolia verifier adapters | Retired 2026-12-10 18:01 UTC after batches from block 12309462 (`sepolia.md`) |
| Gnosis Chain as the rollup | Gnosis range proofs forwarded to the registry, 2 of 2 | Running since 2026-12-10, Sepolia block 12310565 (`gnosis.md`, record in `docs/rollup/settlement_deployments.md`) |

## Links

| Topic | Page |
|---|---|
| Design record (first, timeless-only version; history) | `design.md` |
| Latency budget against a 12 s slot | `latency_budget.md` |
| Where the PRD and the pinned code differ | `prd_differences.md` |
| Build and run | `running.md` |
| Gnosis Chain as an EEZ rollup (GIP-153) | `gnosis.md` |
| Timeless blob batches on Sepolia (history) | `sepolia.md` |
| Guest reference (statement, input, vectors) | `docs/rollup/eez_guest.md` |
| Server reference | `rollup/eez_prover/README.md` |
| Wrapper (pilfflonk) | `docs/rollup/wrapper.md` |
