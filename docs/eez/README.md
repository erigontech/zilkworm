# EEZ proof system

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
| Dashboard page | `/eez` on the node dashboard: what EEZ is, proof systems, one line per batch; records kept by the tracker from the server's `--events-file` and the devnet L1 | `tools/dashboard/README.md`, `gnoproofs/README.md` |

## Status table

Real proofs on the local devnet (guest program `e7b2144b`, Airbender `ea808cc9`). Mock verifier: not used in these runs.

| Shape | Accepted 2 of 2 | Verifiers | L1 slot |
|---|---:|---|---|
| Timeless blob | 30 | Real ZisK and Airbender | 48 s (run 1, 6 batches), 60 s (run 3, 21), 120 s (run 4, 3) |
| Live outbound | 5 | Real | 60 s |
| Live inbound | 0 | Real, not reached | n/a |
| Live mixed | 0 | Real, not reached | n/a |
| EEZ on Sepolia | Not started | n/a | 12 s (no key, no funds, owner hold) |

## Phase status

| Phase | Scope | State |
|---|---|---|
| Shadow | Re-execute settled devnet batches, compare with the signer's digest | Done: 123 batches, 122 match, 1 out of scope (180 blocks, over the 64-block cap), 0 mismatches |
| On-chain | `ZilkwormProofSystem` in a devnet rollup's proof system set, ordinary-only calldata batches | Done on the local devnet. Mock ZisK verifier: 41 batches settled with signer and Zilkworm proofs at threshold 2. Real ZisK proofs: 10 batches settled on the devnet with 48 s L1 slots (`running.md`) |
| Blob settlement | Blob contents bound to versioned hashes in the guest, service Finalize with blobs | Done on the local devnet: 30 blob batches accepted 2 of 2 with real proofs |
| Live cross-chain | Batches with cross-chain calls | Outbound: 5 batches accepted 2 of 2 on the local devnet with 60 s L1 slots. Inbound and mixed: not reached. Not possible in a 12 s slot (`latency_budget.md`) |

## Links

| Topic | Page |
|---|---|
| Design record (first, timeless-only version; history) | `design.md` |
| Latency budget against a 12 s slot | `latency_budget.md` |
| Where the PRD and the pinned code differ | `prd_differences.md` |
| Build and run | `running.md` |
| Guest reference (statement, input, vectors) | `docs/rollup/eez_guest.md` |
| Server reference | `rollup/eez_prover/README.md` |
| Wrapper (pilfflonk) | `docs/rollup/wrapper.md` |
