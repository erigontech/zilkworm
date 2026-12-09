# EEZ proof system

Zilkworm as a validity-proof system for EEZ rollups (Rollup0 profile). EEZ calls `IProofSystem.verify(proof, publicInputsHash)` on each proof system a rollup selects; Zilkworm supplies the program that re-executes the rollup's blocks and the contract that checks that program's proof.

## What Zilkworm provides

| Item | Provided |
|---|---|
| Execution rules | Rollup0 L2 rules in the Zilkworm EVM: native type 0x45 transactions, fee collector, no beacon-root, withdrawal or request hooks, Amsterdam rejected |
| Statement | One `publicInputsHash` for a window of ordinary-only blocks ending in an empty block, computed in the guest |
| Proof | A ZisK proof of that guest, wrapped to pilfflonk on BN254 |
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
| Devnet | Kurtosis enclave of eez-rollup0 at pin `4c20a5bb`, shadow runner `tools/scripts/eez_b1_shadow.py` | `running.md` |
| Dashboard page | `/eez` on the node dashboard: what EEZ is, proof systems, one line per batch; records kept by the tracker from the server's `--events-file` and the devnet L1 | `tools/dashboard/README.md`, `gnoproofs/README.md` |

## Phase status

| Phase | Scope | State |
|---|---|---|
| Shadow | Re-execute settled devnet batches, compare with the signer's digest | Done: 123 batches, 122 match, 1 out of scope (180 blocks, over the 64-block cap), 0 mismatches |
| On-chain | `ZilkwormProofSystem` in a devnet rollup's proof system set, ordinary-only calldata batches | Done on the local devnet. Mock ZisK verifier: 41 batches settled with signer and Zilkworm proofs at threshold 2. Real ZisK proofs: 10 batches settled on the devnet with 48 s L1 slots (`running.md`) |
| Blob settlement | Blob contents bound to versioned hashes in the guest, service Finalize with blobs | Built; live path pending |
| Live cross-chain | Batches with cross-chain calls | Not started; needs proof latency below one L1 slot |

## Links

| Topic | Page |
|---|---|
| Design record | `design.md` |
| Where the PRD and the pinned code differ | `prd_differences.md` |
| Build and run | `running.md` |
| Guest reference (statement, input, vectors) | `docs/rollup/eez_guest.md` |
| Server reference | `rollup/eez_prover/README.md` |
| Wrapper (pilfflonk) | `docs/rollup/wrapper.md` |
