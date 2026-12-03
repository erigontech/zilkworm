# The wrapper is PLONK on BN254 and replaceable

How a VadcopFinal or Recurser proof becomes an L1-verifiable proof. Public values: `docs/rollup/public_inputs.md`. Upstream citations use `path@v1.3.2-alpha:lines`.

## The wrap is PLONK on BN254, not Groth16

| Item | Decision |
|---|---|
| Wrapper | ZisK native PLONK over BN254 (`cargo-zisk wrap --plonk`) |
| PRD text | FR-WRAP-1 says Groth16 |
| Reason | ZisK 1.3.x has no Groth16 wrap |
| Status | PRD correction. A custom Groth16 wrap is a later line |

The PLONK proof is 24 field words (`uint256[24]`) with one public signal.

## The one public signal binds keys and publics

| Item | Value |
|---|---|
| Signal | `sha256(programVK (32 bytes) || publicValues512 || rootC (32 bytes)) mod r_BN254` |
| `publicValues512` | 512 bytes, each of the 64 slots as u64 little-endian (`docs/rollup/public_inputs.md`, boundary 6) |
| `programVK`, `rootC` | 4 Goldilocks limbs, each u64 big-endian, as a plain `bytes32` |

| Proof | `programVK` | `rootC` |
|---|---|---|
| Leaf wrap | Leaf program VK | `rootCVadcopFinal` (real constant, `0x6b2490fb...09b265`) |
| Aggregate wrap | Recurser VK | Recurser VK |

The contract picks the pair from the `isAggregate` argument. A proof under one pair fails under the other, since the digest changes.

## The PLONK key comes from a universal SRS

| Item | Fact |
|---|---|
| PLONK key | Obtained with `ziskup setup_snark`; `wrap` takes it with `-w/--proving-key-plonk` |
| Key hash | The wrap needs a Poseidon-family key; `setup-snark` refuses a Blake3 key |
| Circuit domain | 2^24 (`PlonkVerifier.sol` `n = 16777216`, `nPublic = 1`) |
| Disk | About 71 GB of ZisK keys on the GPU box |
| Proof size | 768 bytes (24 words). Groth16 would be 256 bytes (8 words) |
| Verify gas | About 268k execution (measured below) |
| Trusted setup source | `setup-snark` builds the PLONK key from `powersOfTau28_hez_final_24.ptau`, a universal SRS (`book/getting_started/installation.md@v1.3.2-alpha:248-256`, `tools/test-env/setup_build.sh@v1.3.2-alpha:372`). Provenance of the keys shipped by `ziskup setup_snark` is unconfirmed; resolve before any public claim |
| Setup kind | Universal SRS, so no per-circuit ceremony. A Groth16 wrap would need a per-circuit ceremony |
| Recurser VK | Produced by `cargo-zisk setup --aggregation`; becomes a contract constant |

## The verifier is fetched and pinned

| Item | Detail |
|---|---|
| Files | `ZiskVerifier.sol`, `IZiskVerifier.sol`, `PlonkVerifier.sol` from `0xPolygonHermez/zisk` commit `1e22630bb7e143c30705a1603ed87cfd3da8c6ec` (tag `v1.3.2-alpha`) |
| Pins | SHA-256 per file in `contracts/deps.lock`, fetched into git-ignored `contracts/lib/` by `contracts/script/fetch_deps.sh` |
| Adapter | `contracts/src/ZiskVerifierAdapter.sol` implements `IZkProgramVerifier` and forwards to `verifySnarkProof` through our own interface declaration |
| Proof system id | `zisk-plonk-v1.3.2-alpha` |
| Evidence | `contracts/test/UpstreamPlonkProof.t.sol` verifies the upstream sample proof directly and through the adapter, plus negative cases |

## One real verify costs about 268k gas of execution

| Measurement | Gas | Reproduce |
|---|---|---|
| Real `verifySnarkProof` transaction on anvil, upstream proof | 305,151 gasUsed (`cast estimate` 310,904) | Deploy the fetched `ZiskVerifier.sol`, `cast send verifySnarkProof` with the upstream `plonk_proof.bin` contents |
| Intrinsic part of that transaction | 37,428 = 21,000 base + 16,428 calldata (1,476 bytes: 599 zero, 877 non-zero) | Computed from the calldata |
| Verify execution, measured | 267,723 = 305,151 - 37,428 | Same transaction |
| Forge gas report, `verifySnarkProof` | median 269,098, max 270,762 | `forge test -vv --gas-report` in `contracts/`; min 8,904 is a reverting negative test, so the median covers reverting calls |
| Forge gas report, adapter `verify` | max 275,044 | Same; adapter adds about 4.3k (275,044 - 270,762) |
| `gasleft()` window in `test_upstreamDirect` and `test_upstreamViaAdapter` | 371,562 and 373,349 | Same test run. These read about 100k above the transaction measurement; the window is a test-harness artefact and is not used |
| `submitRange`, mock path, anvil transaction | 68,853 in one sample; about 68.8k (varies with calldata bytes) | `contracts/script/anvil_demo.sh`; the broadcast receipts show `gasUsed=0x10cf5` |
| `submitRange`, mock path, forge test | 76,578 | `test_gasLeafSubmit` |

Estimate, not a measurement: real `submitRange` = mock-path transaction + real verify execution + adapter overhead = about 68.8k (one sample, 68,853) + 267,723 + 4,282, about 341k gas. The mock transaction already holds the 21,000 base, the calldata and the mock's own verify work, so the sum is a slight upper bound. The first real figure comes from a real wrapped proof on the GPU box.

## Licences constrain how the verifier ships

| Files | Licence | Handling |
|---|---|---|
| `ZiskVerifier.sol`, `IZiskVerifier.sol` | AGPL-3.0 | Fetched at build time, never vendored |
| `PlonkVerifier.sol` | GPL-3.0 (snarkJS output) | Same |
| Rest of ZisK | MIT OR Apache-2.0 | |
| Our code | Apache-2.0 | `src/` does not import the ZisK files; only the test deploys them |

A deployed contract that includes AGPL and GPL code carries those terms. Get a legal reading before publishing the deployment or its source. `zisk-contracts/` has no LICENSE file; the SPDX headers rule.

## Only the proof argument type ties the contract to PLONK (FR-WRAP-2)

| Layer | Knows about the proof system |
|---|---|
| Contract `GnosisRangeVerifier` | Only `IZkProgramVerifier.verify` and `proofSystem` |
| Proof store and calldata JSON | An opaque proof blob and a `wrapperId` string (`rollup/backend/README.md`) |
| C++ backend | `ProofBackend` interface with `wrap` and `verify` |

| Replacement | Changes | Stays fixed |
|---|---|---|
| Groth16 wrap | A Groth16 proof is 8 words (A 2, B 4, C 2). A new `IZkProgramVerifier` adapter reads words 0..7 of the existing `uint256[24]` blob and requires words 8..23 to be zero. Also a new C++ wrapper id and calldata encoder, and a redeployment with the new adapter address | `submitRange` signature, public values v1, digest rule, fold circuit, settlement checks |
| Post-quantum STARK wrap | A proof larger than 24 words needs a new entry point (for example with a `bytes` proof) and a redeployment. The C++ `SubmitCalldata.proof` (fixed 24 words in `rollup/backend/proof_backend.hpp`) changes too. Calldata and gas rise, and the 64 KiB frame cap of the EEZ transport (PRD) applies | Public values v1, digest rule, fold circuit, anchor and ordering checks |

The proof argument type is the one place the interface leaks: `submitRange` takes `uint256[24]` today, which fits any proof of 24 words or fewer.

## The slice is demo-grade until the 1.4.0 migration

| Item | Status |
|---|---|
| ZisK version | 1.3.2-alpha. It fixes GHSA-3j5v-j2rm-9c5f, which affects 1.3.1-alpha |
| Limit | 1.4.0-alpha fixes further constraint bugs but rewrites the precompile ABI and drops bundled PLONK keys |
| Plan | A 1.4.0 migration is a follow-up line before any public claim |
