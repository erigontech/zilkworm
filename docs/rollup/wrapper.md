# The wrapper is pilfflonk on BN254 and replaceable

How a VadcopFinal or Recurser proof becomes an L1-verifiable proof. Public values: `docs/rollup/public_inputs.md`. Upstream citations use `path@v1.4.0-alpha:lines` (tag `v1.4.0-alpha`, commit `64a1f1664184e76053686745d50c6b9aaa51b034`); a citation marked `@v1.3.2-alpha (unchecked at 1.4)` has not been re-read at the new tag.

## The pinned ZisK version is one row

| Item | Value |
|---|---|
| ZisK version | `v1.4.0-alpha`, commit `64a1f1664184e76053686745d50c6b9aaa51b034` |
| Where it is pinned | `@zisk_ref` in `contracts/deps.lock`; `ZISK_VERSION` in `contracts/src/ZiskVerifierAdapter.sol` (holds `v1.4.0`: the `-alpha` suffix is dropped, see Proof system id); `ZISK_VERSION` in `rollup/vectors/gen_public_values_v1.py` |
| Hash family | `blake3` (default; poseidon1 is the measured alternative, see the switch below) |

## The wrap is pilfflonk on BN254, not PLONK or Groth16

| Item | Decision |
|---|---|
| Wrapper | ZisK pilfflonk over BN254 (`cargo-zisk wrap --pilfflonk`). It is the default final SNARK of the release keys and the only one a blake3 key supports (`cli/src/proof.rs@v1.4.0-alpha:15-27`) |
| PLONK | Not used. 1.4 ships no PLONK key (`zisk-provingkey-plonk-1.4.0-alpha.tar.gz` is HTTP 404) and no PLONK Solidity verifier |
| PRD text | FR-WRAP-1 says Groth16 |
| Reason | ZisK has no Groth16 wrap |
| Status | PRD correction. A custom Groth16 wrap is a later line |
| `wrap` flags | Exactly one of `--plonk`, `--pilfflonk`, `--minimal`; none is a usage error (`cli/src/proof.rs@v1.4.0-alpha:74-83`) |

The pilfflonk proof is `abi.encode(bytes32[211])` (6,752 bytes) for blake3 and `abi.encode(bytes32[69])` (2,208 bytes) for poseidon1, with one public signal.

## The one public signal binds keys and publics

| Item | Value |
|---|---|
| Signal | `sha256(programVK (32 bytes) \|\| publicValues512 \|\| rootC (32 bytes)) mod r_BN254` (`zisk-contracts/blake3/ZiskVerifier.sol@v1.4.0-alpha:31-43`), unchanged from 1.3.2 |
| `publicValues512` | 512 bytes, each of the 64 slots as u64 little-endian (`docs/rollup/public_inputs.md`, boundary 6) |
| `programVK`, `rootC` | 4 Goldilocks limbs, each u64 big-endian, as a plain `bytes32` |

| Proof | `programVK` | `rootC` |
|---|---|---|
| Leaf wrap | Leaf program VK | `rootCVadcopFinal` (blake3 release constant `0xedf3a1f8...63cb2d`, `zisk-contracts/blake3/ZiskVerifier.sol@v1.4.0-alpha:22-29`) |
| Aggregate wrap | Recurser VK | Recurser VK |

The contract picks the pair from the `isAggregate` argument. A proof under one pair fails under the other, since the digest changes.

## The pilfflonk key ships with the release

| Item | Fact |
|---|---|
| SNARK key | `ziskup setup_snark` installs the pilfflonk key of the installed key's hash mode into `$ZISK_HOME/provingKeySnark` (`book/getting_started/installation.md@v1.4.0-alpha:95-98`); `wrap` takes it with `-w/--proving-key-snark` (alias `--proving-key-plonk`) |
| Key sizes, compressed | blake3: proving key 6,539,109,839 B, pilfflonk key 4,671,900,811 B. poseidon1: 4,887,543,560 B and 2,089,215,482 B |
| Const trees | Only CPU proving needs them, about 28 GB (about 83 GB with aggregation; estimate from the starkinfo files, not measured). On GPU `check-setup` writes no `.consttree` for the STARK stages; the BN128 stages of the SNARK key still read a tree file |
| Circuit domain | 2^20 (`zisk-contracts/blake3/PilfflonkVerifier.sol@v1.4.0-alpha:13`, `n = 1048576`), one public input |
| Proof size | 6,752 bytes (211 words, blake3) or 2,208 bytes (69 words, poseidon1). Groth16 would be 256 bytes (8 words) |
| Verify gas | About 304k execution, blake3 (measured below) |
| Trusted setup source | `setup-snark` builds the key from `powersOfTau28_hez_final_24.ptau`, a universal SRS (`book/getting_started/installation.md@v1.4.0-alpha:242-260`; `tools/release-artifacts/regen.sh@v1.4.0-alpha:123` uses `FINAL_SNARK=pilfflonk`). Provenance of the release key is unconfirmed; resolve before any public claim |
| Trusted vkey | The host verifier trusts only the pilfflonk vkey digests compiled into `zisk-verifier` (`verifier/src/keys.rs@v1.4.0-alpha:23,32,41`); the Solidity verifier embeds its vkey (`PilfflonkVerifier.sol@v1.4.0-alpha:5`, digest `0xe9eb2c78...0aedd3a`) |
| Setup kind | Universal SRS, so no per-circuit ceremony. A Groth16 wrap would need a per-circuit ceremony |
| Recurser VK | Produced by `cargo-zisk setup --aggregation`; becomes a contract constant |

## The verifier is fetched and pinned

| Item | Detail |
|---|---|
| Files | `zisk-contracts/{blake3,poseidon1}/{ZiskVerifier,IZiskVerifier,PilfflonkVerifier}.sol` and `zisk-contracts/test/blake3_pilfflonk.bin` at the pinned version |
| Pins | SHA-256 per file in `contracts/deps.lock`, fetched into git-ignored `contracts/lib/` by `contracts/script/fetch_deps.sh`; the commit is the `@zisk_ref` line, written once |
| Adapter | `contracts/src/ZiskVerifierAdapter.sol` implements `IZkProgramVerifier`, rejects a proof whose length is not `32 * proofWords()` (`BadProofLength`), and forwards to `verifySnarkProof` through our own interface declaration |
| Proof system id | `zisk-pilfflonk-blake3-v1.4.0`, built from `FAMILY` and `ZISK_VERSION` (bytes32 cannot hold the `-alpha` suffix for either family) |
| Evidence | `contracts/test/UpstreamPilfflonkProof.t.sol` parses `blake3_pilfflonk.bin` (`ZISKPLNK` + bincode `Proof`) in Solidity, verifies it directly and through the adapter, plus negative cases |

## The hash family is one switch, checked by a test

| Place | blake3 (now) | poseidon1 |
|---|---|---|
| `contracts/foundry.toml` remapping `zisk/` | `lib/zisk-contracts/blake3/` | `lib/zisk-contracts/poseidon1/` |
| `ZiskVerifierAdapter.FAMILY` | `Family.Blake3` | `Family.Poseidon1` |
| Derived proof words | 211 | 69 |
| Derived `proofSystem()` | `zisk-pilfflonk-blake3-v1.4.0` | `zisk-pilfflonk-poseidon1-v1.4.0` |
| Leaf `rootC` | `0xedf3a1f8...63cb2d` | `0xe9414e13...5a6e66` (limbs `16807801129105003610, 1480129380269065486, 6842518844123700219, 2605612804213468774`) |
| Example data | `gen_public_values_v1.py` (default `--family blake3`) | `gen_public_values_v1.py --family poseidon1`, then commit the regenerated vectors |
| Consistency check | `test_familyMatchesRemapping` fails when the remapping and `FAMILY` disagree | same |
| Fixture tests | Run on `blake3_pilfflonk.bin`; a missing blake3 fixture fails them | 67 tests pass, the 8 fixture cases skip (upstream ships no poseidon1 pilfflonk fixture) |
| Not covered by the switch | The calldata export, proof inspector and deploy script in `rollup/backend/` and `contracts/script/` still target PLONK and 24 words | same |

## One real verify costs about 304k gas of execution

| Measurement | Gas | Reproduce |
|---|---|---|
| Real `verifySnarkProof` transaction on anvil, upstream blake3 proof | 436,570 gasUsed (`cast estimate` 442,429) | Deploy the fetched `blake3/ZiskVerifier.sol`, `cast send verifySnarkProof` with the `export-solidity-calldata` output of `blake3_pilfflonk.bin` |
| Intrinsic part of that transaction | 132,356 = 21,000 base + 111,356 calldata (7,460 bytes: 667 zero, 6,793 non-zero) | Computed from the calldata |
| Verify execution, measured | 304,214 = 436,570 - 132,356 | Same transaction |
| Forge gas report, `verifySnarkProof` | max 306,714 (the valid call) | `forge test --gas-report` in `contracts/` |
| Forge gas report, adapter `verify` | max 309,914 | Same; the adapter adds about 3.2k |
| `ZiskVerifier` deploy | 5,116,069 gas, 23,446 bytes of code (EIP-170 limit 24,576) | Same |
| `submitRange`, mock path, forge test | 74,822 | `test_gasLeafSubmit` |

Estimate, not a measurement: a real `submitRange` costs the verify execution (304k) plus the adapter (3.2k), the settlement logic and the intrinsic cost of about 7.3 KB of calldata (about 115k), so roughly 0.45M to 0.5M gas. The first real figure comes from a real wrapped proof on the GPU box. Poseidon1 calldata is 4,544 bytes smaller; its verify gas is not measured (no fixture).

## Licences constrain how the verifier ships

| Files | Licence | Handling |
|---|---|---|
| `ZiskVerifier.sol`, `IZiskVerifier.sol` | AGPL-3.0 | Fetched at build time, never vendored |
| `PilfflonkVerifier.sol` | MIT OR Apache-2.0 | Same |
| Rest of ZisK | MIT OR Apache-2.0 | |
| Our code | Apache-2.0 | `src/` does not import the ZisK files; only the test deploys them |

A deployed contract that includes AGPL code carries those terms. Get a legal reading before publishing the deployment or its source. `zisk-contracts/` has no LICENSE file; the SPDX headers rule.

## The proof argument is opaque bytes (FR-WRAP-2)

| Layer | Knows about the proof system |
|---|---|
| Contract `GnosisRangeVerifier` | Only `IZkProgramVerifier.verify` and `proofSystem`; `submitRange(bytes publicValues, bytes proof, bool isAggregate)` forwards `proof` unchanged |
| Proof store and calldata JSON | An opaque proof blob and a `wrapperId` string (`rollup/backend/README.md`) |
| C++ backend | `ProofBackend` interface with `wrap` and `verify` |

| Replacement | Changes | Stays fixed |
|---|---|---|
| Hash family (blake3 or poseidon1) | The two switch places above; backend calldata export | `submitRange` signature, public values v1, digest rule |
| Groth16 wrap | A new `IZkProgramVerifier` adapter that decodes 8 words (A 2, B 4, C 2), a C++ wrapper id and calldata encoder, and a redeployment with the new adapter address | `submitRange` signature, public values v1, digest rule, fold circuit, settlement checks |
| Post-quantum STARK wrap | A new adapter; calldata and gas rise, and the 64 KiB frame cap of the EEZ transport (PRD) applies | `submitRange` signature, public values v1, digest rule, fold circuit, anchor and ordering checks |

Since `proof` is `bytes`, only the adapter knows a proof length.

## ZisK 1.4.0-alpha fixes further constraint bugs and is still alpha

| Item | Status |
|---|---|
| ZisK version | 1.4.0-alpha. 1.3.2-alpha fixed GHSA-3j5v-j2rm-9c5f (affects 1.3.1-alpha); 1.4.0-alpha fixes further constraint bugs. The release notes say more bugs may still be found |
| Slice status | Demo-grade until a real proof is verified on the GPU box and the open items below are closed |
| Breaking changes taken | Precompile ABI, memory map, proof file format, pilfflonk final SNARK, all setups and VKs regenerated |
| Open | Release key provenance; first real proof on the GPU box |
