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
| `src/ZiskVerifierAdapter.sol` | Forwards to a deployed ZisK verifier through our own one-function interface |
| `test/UpstreamPlonkProof.t.sol` | Parses upstream `plonk_proof.bin` (bincode) in Solidity, verifies it directly and via the adapter, plus negative cases |
| `deps.lock` | Pinned URL, SHA-256, licence per fetched file |
| `lib/` | Fetched, git-ignored |

## Pins

| Item | Pin |
|---|---|
| ZisK verifier files | `0xPolygonHermez/zisk` commit `1e22630bb7e143c30705a1603ed87cfd3da8c6ec` (tag `v1.3.2-alpha`) |
| forge-std | commit `f3dae6e6ee381f25eb6a246f7da9b85c91a68219` (tag `v1.17.0`) |
| solc | 0.8.20, optimizer on, 200 runs, `viaIR` off, as the upstream `zisk-contracts/hardhat.config.js` |
| EVM version | `shanghai` (default for 0.8.20; Gnosis supports it) |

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
| ZisK `PlonkVerifier.sol` | GPL-3.0 | Same |
| forge-std | MIT OR Apache-2.0 | Fetched |

The adapter declares its own interface for the external ABI. Only the test imports the ZisK contracts, and only to deploy them.

## Settlement contract (C3b)

| Path | Content |
|---|---|
| `src/PublicValuesV1.sol` | Decodes the 256-byte stream (length, schema, padding checks) and builds the 512-byte verifier form |
| `src/GnosisRangeVerifier.sol` | `submitRange(publicValues, proof, isAggregate)`: poster-only, checks chain id, anchor link and ordering, calls the verifier, advances the terminal |
| `src/MockZiskVerifier.sol` | Mock for anvil only; constructor reverts unless chain id is 31337 |
| `test/GnosisRangeVerifier.t.sol` | Vector, state-machine, fuzz and real-verifier wiring tests; each suite runs for Chiado (`public_values_v1.json`, chain 10200) and Gnosis (`public_values_v1_gnosis.json`, chain 100); `CrossChainTest` checks that a deployment rejects the other chain's stream |
| `script/DeployAndSubmit.s.sol` | `CHAIN_ID` (default 10200) sets the deployment chain; `VECTOR_FILE` picks the vector file; `run()` deploys; `submitJson()` and `submitVectorLeaf()` submit |
| `script/anvil_demo.sh` | `ROLLUP_CHAIN=chiado\|gnosis`; starts anvil, deploys, submits L1 and L2, shows a replay revert; logs under `LOGS` (default `out/anvil_demo/`, git-ignored); calldata file in git-ignored `calldata/` |

## Scope of the claim

The contract proves execution from a stored anchor, not consensus. It does not check that blocks are canonical or finalized on Gnosis (PRD 7.4). The initial anchor is a trust assumption; the poster is trusted for liveness and chain choice, not for validity.

## Mock proof

| Word | Content |
|---|---|
| 0 | `bytes32("GNL3-MOCK-PROOF-V1")` |
| 1 | `sha256(programVK, publicValues512, rootC) mod r` |
| 2..23 | Zero |

`MockZiskVerifier` accepts any statement whose digest the caller computed. The wiring test shows the real verifier rejects such a proof.
