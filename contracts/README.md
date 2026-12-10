# contracts

Foundry project for the Gnosis zkRollup settlement contracts.

## Run

```
# forge 1.10.1 must be on PATH (versions in the tool table of rollup/README.md)
cd contracts
./script/fetch_deps.sh     # downloads deps.lock entries into lib/, checks SHA-256
forge build
forge test -vv --gas-report
```

`fetch_deps.sh` is idempotent, repairs a file whose hash differs, and exits non-zero if a download does not match its pin. `DEPS_LOCK=<file>` overrides the lock file.

## Layout

| Path | Content |
|---|---|
| `src/IZkProgramVerifier.sol` | Our verifier interface (`verify`, `proofSystem`) |
| `src/ZiskVerifierAdapter.sol` | Forwards to a deployed ZisK pilfflonk verifier through our own one-function interface; rejects a proof whose length is not that of its hash family |
| `test/UpstreamPilfflonkProof.t.sol` | Parses the upstream pilfflonk fixture of the selected family (`ZISKPLNK` + bincode) in Solidity, verifies it directly and via the adapter, plus negative cases; checks that the remapping and `FAMILY` agree. Skips the fixture cases when upstream ships no fixture for the family (poseidon1) |
| `deps.lock` | Pinned URL, SHA-256, licence per fetched file; `@zisk_ref` holds the ZisK commit once |
| `src/GnosisRangeVerifierMulti.sol` | Range settlement over a list of proof-system legs and a threshold (2 of 2 for ZisK plus Airbender): `docs/rollup/two_of_two.md` |
| `src/AirbenderVerifierAdapter.sol`, `src/AirbenderNullRegistry.sol` | Airbender leg: binds `auxInput` to `programVK` and `publicInput` to `keccak256` of the public values |
| `airbender/` | Vendored Airbender L1 wrap verifier (PR #609 split), its `setup.json`, upstream's test proof, and `AirbenderWrap.t.sol`; built by `FOUNDRY_PROFILE=airbender` |
| `lib/` | Fetched, git-ignored |

## Pins

| Item | Pin |
|---|---|
| ZisK verifier files | `@zisk_ref` in `deps.lock`: `0xPolygonHermez/zisk` commit `64a1f1664184e76053686745d50c6b9aaa51b034` (tag `v1.4.0-alpha`); `zisk-contracts/{blake3,poseidon1}/` and `test/blake3_pilfflonk.bin` |
| forge-std | commit `f3dae6e6ee381f25eb6a246f7da9b85c91a68219` (tag `v1.17.0`) |
| solc | 0.8.20, optimizer on, 200 runs, `viaIR` off, as the upstream `zisk-contracts/hardhat.config.js` |
| EVM version | `shanghai` (default for 0.8.20; Gnosis supports it) |
| Airbender wrap verifier | `matter-labs/zksync-airbender` PR #609, merged as `1132405b5db980a30dca0bbbeb79d3c365b1d835` (head `7c1e2691e05d7ee6ee71d221a9b9f4494c7e56af`, same tree), `verifier_evm/generated_contracts/pessimistic_conjecture/merged/`, vendored unchanged; solc 0.8.38, `via_ir`, 1 run, `osaka` (`FOUNDRY_PROFILE=airbender`) |

## Tool versions

| Tool | Version | Install |
|---|---|---|
| foundryup | 2.0.0 | `HOME=$T/home FOUNDRY_DIR=$T/foundry sh foundryup-install.sh -y` (installer from https://foundry.paradigm.xyz) |
| forge, cast, anvil | 1.10.1 (7c15a1dd0c) | `HOME=$T/home FOUNDRY_DIR=$T/foundry $T/foundry/bin/foundryup --install stable` |

`T` is the tools directory; the installed `bin/` goes on `PATH`. The circom and snarkjs versions are in the tool table of `rollup/README.md`.

## Licences

| Files | Licence | Handling |
|---|---|---|
| Our `src/`, `test/` | Apache-2.0 (repo LICENSE) | In tree |
| ZisK `ZiskVerifier.sol`, `IZiskVerifier.sol` | AGPL-3.0 | Fetched into `lib/`, never vendored or imported by `src/` |
| ZisK `PilfflonkVerifier.sol` | MIT OR Apache-2.0 | Same |
| forge-std | MIT OR Apache-2.0 | Fetched |
| Airbender `GkrWhirVerifier.sol`, `setup.json`, test proof | Repository MIT OR Apache-2.0; the generated `.sol` carries `SPDX-License-Identifier: UNLICENSED` | Vendored unchanged in `airbender/` |

The adapter declares its own interface for the external ABI. Only the test imports the ZisK contracts, and only to deploy them.

## The hash family is one switch, checked by a test

ZisK 1.4 ships one pilfflonk verifier per hash family. The family is chosen by one remapping pair per foundry profile: the default profile is blake3, `FOUNDRY_PROFILE=poseidon1` builds poseidon1 into `out-poseidon1/` and `cache-poseidon1/`. `deploy_settlement.sh --hash-family poseidon1` sets the profile itself. `forge test` under the poseidon1 profile is meaningful for `UpstreamPilfflonkProof` and `GnosisRangeVerifier`; the other suites carry blake3 fixtures. The family is chosen in places that a test ties together, plus the vectors generator for the example data.

| Place | Value now | For poseidon1 |
|---|---|---|
| `foundry.toml` remappings `zisk/` and `family/` (one pair per profile) | `lib/zisk-contracts/blake3/`, `family/blake3/` | `lib/zisk-contracts/poseidon1/`, `family/poseidon1/` |
| `ZiskVerifierAdapter.FAMILY` | `FAMILY_INDEX` from `family/blake3/FamilyIndex.sol` (0) | `family/poseidon1/FamilyIndex.sol` (1) |
| `rollup/vectors/gen_public_values_v1.py --family` (example `rootC` and mock digests in the vectors) | `blake3` (default) | `poseidon1`, then regenerate the vectors |
| Derived: proof words, `proofSystem()` | 211 (6,752 B), `zisk-pilfflonk-blake3-v1.4.0` | 69 (2,208 B), `zisk-pilfflonk-poseidon1-v1.4.0` |

`deps.lock` pins both families, so a switch needs no new download. `test_familyMatchesRemapping` fails when the remapping and `FAMILY` disagree. The vectors' example `rootC` is test data: the tests still pass if it stays blake3, so flip it too to keep the label true. The fixture cases skip only for poseidon1 (no upstream fixture); a missing blake3 fixture fails them. The ZisK version is `ZISK_VERSION` in the adapter and `@zisk_ref` in `deps.lock`.

## The blake3 verifier costs about 307k gas per proof

Measured with solc 0.8.20, optimizer 200 runs.

| Item | Gas | Source |
|---|---|---|
| `verifySnarkProof`, valid fixture | 306,714 | `forge test --gas-report`, max row |
| `adapter.verify`, valid fixture | 309,914 | same |
| `ZiskVerifier` deploy | 5,116,069 gas, 23,446 B (EIP-170 limit 24,576 B) | same |
| Call from a test contract, proof in memory | 332,611 direct, 333,803 via adapter | `test_upstreamDirect`, `test_upstreamViaAdapter` |

## Settlement contract (C3b)

| Path | Content |
|---|---|
| `src/PublicValuesV1.sol` | Decodes the 256-byte stream (length, schema, padding checks) and builds the 512-byte verifier form |
| `src/GnosisRangeVerifier.sol` | `submitRange(bytes publicValues, bytes proof, bool isAggregate)`: poster-only, checks chain id, anchor link and ordering, calls the verifier, advances the terminal |
| `src/MockZiskVerifier.sol` | Mock for anvil only; constructor reverts unless chain id is 31337 |
| `test/GnosisRangeVerifier.t.sol` | Vector, state-machine, fuzz and real-verifier wiring tests; each suite runs for Chiado (`public_values_v1.json`, chain 10200) and Gnosis (`public_values_v1_gnosis.json`, chain 100); `CrossChainTest` checks that a deployment rejects the other chain's stream |
| `script/DeployAndSubmit.s.sol` | `CHAIN_ID` (default 10200) sets the deployment chain; `VECTOR_FILE` picks the vector file; `run()` deploys; `submitJson()` and `submitVectorBlockProof()` submit |
| `script/anvil_demo.sh` | `ROLLUP_CHAIN=chiado\|gnosis`; starts anvil, deploys, submits L1 and L2, shows a replay revert; logs under `LOGS` (default `out/anvil_demo/`, git-ignored); calldata file in git-ignored `calldata/` |

## Scope of the claim

The contract proves execution from a stored anchor, not consensus. It does not check that blocks are canonical or finalized on Gnosis (PRD 7.4). The initial anchor is a trust assumption; the poster is trusted for liveness and chain choice, not for validity.

## Mock proof

| Word | Content |
|---|---|
| 0 | `bytes32("GNL3-MOCK-PROOF-V1")` |
| 1 | `sha256(programVK, publicValues512, rootC) mod r` |
| 2..23 | Zero |

`MockZiskVerifier` accepts any statement whose digest the caller computed, as exactly 24 words (768 bytes). The wiring test shows the real verifier rejects such a proof.
