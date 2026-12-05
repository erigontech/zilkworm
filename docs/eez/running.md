# Running the EEZ pieces

Paths are relative to the repository root. Heavy builds are not run by CI for this page; each row names the target.

## Toolchain

| Item | Version |
|---|---|
| Guest compiler | xPack `riscv-none-elf-gcc` 15.2.0-1.1 (`ZISK_GCC_BIN`, see `docs/zisk-docs.md`) |
| ZisK | Pin in `docs/rollup/wrapper.md` (`ziskemu` on `PATH` or `ZISKEMU=`) |
| Host | CMake, Ninja, conan; gcc 11 profile for `rollup/eez_prover` |
| Contracts | forge 1.10.1 (`contracts/README.md`), solc 0.8.20; the integration test needs solc 0.8.34 |
| Rust | cargo, only for the conformance replayer |

## Build

| Item | Command | Output |
|---|---|---|
| Guest ELF | `make z6m_guest_zisk_eez` | `prover/guest_zisk/build-eez/z6m_guest.elf` |
| Native runner and `eez_input` | `make zisk-eez-ref` | `build-zisk-ref-eez/zilk_core/dev/cli/{state_transition,eez_input}` |
| Golden tool, statement test | `cmake -DCMAKE_BUILD_TYPE=Release -B build -G Ninja -S . && cmake --build build --target eez_golden eez_statement_test` (Z6M_EEZ is ON natively) | `build/zilk_core/dev/cli/` |
| ProveStream server | `conan install rollup/eez_prover ...` then cmake, as in `rollup/eez_prover/README.md` | `eez_prover`, `eez_prover_tests` |

The Gnosis rollup guest (`make z6m_guest_zisk_rollup`) is unaffected; its ELF hash must not change.

## Golden fixtures

| Step | Command |
|---|---|
| Configure with the fixtures | `cmake -DEEZ_GOLDEN_DIR=<provers>/testing/evm-golden -B build ...` |
| Run | `ctest --test-dir build -R eez_golden` or `build/zilk_core/dev/cli/eez_golden <dir>` |
| Expected | 9 of 9 scenarios pass; skipped (code 77) without the directory |

## Guest checker

| Step | Command |
|---|---|
| Statement unit test | `ctest --test-dir build -R eez_statement_test` |
| Vectors, native and emulator | `python3 tools/scripts/eez_guest_check.py --native <state_transition> --eez-input <eez_input> --fixture zilk_core/dev/eez/testdata/window84 --oracle rollup/vectors/gen_eez_public_inputs_v1.py --out-dir <dir> --elf <z6m_guest.elf> --devnet-fixtures zilk_core/dev/eez/testdata [--provers-fixtures <dir>]` |
| Expected | 43 of 43 checks (positives equal the oracle, negatives commit nothing) |

## Server and conformance replay

| Step | Command |
|---|---|
| Unit tests | `$BUILD/b/eez_prover_tests` (window tests read `EEZ_TEST_EEZ_INPUT`, `EEZ_TEST_ZISKEMU`, `EEZ_TEST_ELF`) |
| Run the real backend | `eez_prover --backend real --eez-input ... --elf ... --chain-config ... --l1-chain-id N --registry 0x..`; flags in `rollup/eez_prover/README.md` |
| Conformance replay | `rollup/eez_prover/tools/run_conformance.sh` with `SERVER`, `REPLAYER_DIR`, `VECTORS`, `ORACLE`, `WORK` set as in the README; expected 21 of 21 against the fake backend |

## Forge tests

| Suite | Command | Expected |
|---|---|---|
| Unit | `cd contracts && ./script/fetch_deps.sh && forge test` | all pass, including `ZilkwormProofSystem.t.sol` (9 tests) |
| EEZ integration | `EEZ_CP=<core-protocol checkout at f1535a3d> OZ_DIR=<openzeppelin v5.6.1> IT_DIR=<scratch> contracts/it/run.sh` | `postAndVerifyBatch` passes; the real-proof case is skipped |
| Anvil demo | `contracts/script/anvil_zilkworm_ps.sh` | `verify()` via cast on a local anvil with the mock verifier |

## Devnet

| Step | Where |
|---|---|
| Local changes to the pinned worktree | RUNBOOK "Local changes to the pinned worktree" |
| Build and start (Kurtosis enclave `zilk-eez-dev`) | RUNBOOK "Build and start" |
| Endpoints | RUNBOOK "Endpoints" |
| Verify settlement | RUNBOOK "Verify settlement" |
| Send transactions and capture a window | RUNBOOK "Send ordinary L2 transactions and capture" |
| Stop only this enclave | RUNBOOK "Stop (only our enclave) and restart" |

RUNBOOK is `devnet/RUNBOOK.md` in the EEZ work directory (not in this repository).

## B1 shadow

| Step | Command |
|---|---|
| Run | `python3 tools/scripts/eez_b1_shadow.py --l1-rpc URL --l2-rpc URL --deployments <devnet/deployments> --eez-input BIN --native BIN --elf ELF --oracle rollup/vectors/gen_eez_public_inputs_v1.py --work DIR --out b1_shadow.jsonl` |
| Output | One JSONL row per settled batch: `window`, `blocks`, `txs`, `status` (`match` or `out_of_scope`), `emu_steps`, `emu_ms`, native, emulator and calldata-derived digests |
| Show | The tracker page `/eez` (`gnoproofs/README.md`) reads the file |
| Result | first run 123 batches, 122 match; through 2026-12-06 312 batches, 311 match, 1 out of scope (180 blocks), 0 mismatches |

## B2 attach

Full steps are in the RUNBOOK B2 section (`temp/runtime/gnosis/EEZ/devnet/RUNBOOK.md`).

| Step | Pointer |
|---|---|
| Composer patch (`EEZ_PROVERS ...=snark`, `EEZ_PROVER_EXCHANGE_TIMEOUT_MS`) | RUNBOOK "Attach an extra prover", image `eez-node:zilk` |
| Deploy `ZilkwormProofSystem` over the mock verifier | `ALLOW_MOCK=1` with `contracts/script/DeployZilkwormProofSystem.s.sol` |
| Register the vkey (`eez_input --print-vkey`), threshold 2 | RUNBOOK B2; raise to 2 after the first catch-up window (over 64 blocks) settles |
| Server | `eez_prover --backend real --proof-producer mock`, bound to the enclave bridge gateway |
| Result (first run) | 43 batches settled, 41 with signer and Zilkworm proofs (7 with transactions), Finalize median 1.2 s; a tampered proof makes the batch revert `InvalidProof` and the composer re-proves the window |
