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
| Guest ELF (the rollup guest program) | `make z6m_guest_zisk_rollup` | `prover/guest_zisk/build-rollup/z6m_guest.elf` |
| Native runner and `eez_input` | `make zisk-rollup-ref` | `build-zisk-ref-rollup/zilk_core/dev/cli/{state_transition,eez_input}` |
| Golden tool, statement test | `cmake -DCMAKE_BUILD_TYPE=Release -B build -G Ninja -S . && cmake --build build --target eez_golden eez_statement_test` (Z6M_EEZ is ON natively) | `build/zilk_core/dev/cli/` |
| ProveStream server | `conan install rollup/eez_prover ...` then cmake, as in `rollup/eez_prover/README.md` | `eez_prover_server`, `eez_prover_tests` |

One ELF proves Gnosis ranges and EEZ batches; a Gnosis range input gives the same public values as before the merge.

## Golden fixtures

| Step | Command |
|---|---|
| Configure with the fixtures | `cmake -DEEZ_GOLDEN_DIR=<provers>/testing/evm-golden -B build ...` |
| Run | `ctest --test-dir build -R eez_golden` or `build/zilk_core/dev/cli/eez_golden <dir>` |
| Expected | 9 of 9 scenarios passed on 2026-12-07, before the 2026-12-09 Finalize change; not re-run since and not in CI. Skipped (code 77) without the directory |

## Guest checker

| Step | Command |
|---|---|
| Statement unit test | `ctest --test-dir build -R eez_statement_test` |
| Vectors, native and emulator | `python3 tools/scripts/eez_guest_check.py --native <state_transition> --eez-input <eez_input> --fixture zilk_core/dev/eez/testdata/window84 --oracle rollup/vectors/gen_eez_public_inputs_v1.py --out-dir <dir> --elf <z6m_guest.elf> --devnet-fixtures zilk_core/dev/eez/testdata [--provers-fixtures <dir>]` |
| Expected | 43 of 43 checks (positives equal the oracle, negatives give all-zero public values) |

## Server and conformance replay

| Step | Command |
|---|---|
| Unit tests | `$BUILD/b/eez_prover_tests` (window tests read `EEZ_TEST_EEZ_INPUT`, `EEZ_TEST_ZISKEMU`, `EEZ_TEST_ELF`) |
| Run the real backend | `eez_prover_server --backend real --eez-input ... --elf ... --chain-config ... --l1-chain-id N --registry 0x..`; flags in `rollup/eez_prover/README.md` |
| Conformance replay | `rollup/eez_prover/tools/run_conformance.sh` with `SERVER`, `REPLAYER_DIR`, `VECTORS`, `ORACLE`, `WORK` set as in the README; 21 of 21 against the fake backend on 2026-12-07, before the 2026-12-09 Finalize change; not re-run since and not in CI |

## Forge tests

| Suite | Command | Expected |
|---|---|---|
| Unit | `cd contracts && ./script/fetch_deps.sh && forge test` | all pass, including `ZilkwormProofSystem.t.sol` (9 tests) |
| EEZ integration | `EEZ_CP=<core-protocol checkout at f1535a3d> OZ_DIR=<openzeppelin v5.6.1> IT_DIR=<scratch> contracts/it/run.sh` | 31 of 31 cases pass, including the real ZisK proof of window 211-216 and the blob and live batches |
| Anvil demo | `contracts/script/anvil_zilkworm_ps.sh` | `verify()` via cast on a local anvil with the mock verifier |

## Sepolia

Timeless blob batches on Sepolia: `sepolia.md` (processes, limits, steps, rehearsal on a local devnet).

## Devnet

The devnet tooling is in `rollup/eez_prover/devnet/`: the composer patches (base eez-rollup0 `4c20a5bb`), the `main.star` and ethereum-package patches, the in-order bundle forwarder, the args template, the run scripts and `RUNBOOK.md`. Machine paths, hosts and keys come from one env file (`env.example`).

| Step | Where |
|---|---|
| Prerequisites, patched checkouts, images | `devnet/RUNBOOK.md` "Prerequisites" and "Bring-up" steps 1 to 3 |
| Build and start (Kurtosis enclave) | `devnet/RUNBOOK.md` "Bring-up" steps 4 to 9 |
| Register the proof systems | `devnet/register.sh`, `devnet/RUNBOOK.md` "Register" |
| Traffic and pacing against the Gnosis loop | `devnet/traffic.py`, `devnet/pace.sh`, `devnet/run_slots.sh` |
| Report and negatives | `devnet/report.py`, `devnet/negative.py` |
| Teardown (only this enclave) | `devnet/RUNBOOK.md` "Teardown" |
| A recorded batch of guest program `e7b2144b` with both proofs | `devnet/fixtures/` |

The 30 blob and 5 live outbound batches are the runs in `docs/rollup/eez_two_of_two.md`; `devnet/RUNBOOK.md` names the script behind each. What cannot be reproduced from the repository is listed at the end of the RUNBOOK.

## Shadow run

| Step | Command |
|---|---|
| Run | `python3 tools/scripts/eez_b1_shadow.py --l1-rpc URL --l2-rpc URL --deployments <devnet/deployments> --eez-input BIN --native BIN --elf ELF --oracle rollup/vectors/gen_eez_public_inputs_v1.py --work DIR --out shadow.jsonl` |
| Output | One JSONL row per settled batch: `window`, `blocks`, `txs`, `status` (`match` or `out_of_scope`), `emu_steps`, `emu_ms`, native, emulator and calldata-derived digests |
| Show | The dashboard's `/eez` page counts the file under "Earlier phases" (`tools/dashboard/README.md`) |
| Result | Through 2026-12-06: 312 batches, 311 match, 1 out of scope (180 blocks), 0 mismatches |

## Attach as an extra prover

`rollup/eez_prover/devnet/RUNBOOK.md` holds the full steps.

| Step | Pointer |
|---|---|
| Composer patch (`EEZ_PROVERS ...=snark`, `EEZ_PROVER_EXCHANGE_TIMEOUT_MS`) | `devnet/patches/0001`, `0002`, image `eez-node:zilk` |
| Deploy `ZilkwormProofSystem` over the mock verifier | `ALLOW_MOCK=1` with `contracts/script/DeployZilkwormProofSystem.s.sol` |
| Register the vkey (`eez_input --print-vkey`), threshold 2 | `devnet/register.sh`; raise to 2 after the first catch-up window (over 64 blocks) settles |
| Server | `eez_prover_server --backend real --proof-producer mock`, bound to the enclave bridge gateway |
| Result | 43 batches settled, 41 with signer and Zilkworm proofs (7 with transactions), Finalize median 1.2 s; a tampered proof makes the batch revert `InvalidProof` and the composer re-proves the window |

## Real proofs run through the resident prover

Real proofs settle on the devnet: 10 consecutive batches settled on the devnet L1 with a real ZisK proof beside the ECDSA signer's (threshold 2). A tampered real proof reverted on L1 with `InvalidProof` and the window was re-proved and settled.

| Item | Value |
|---|---|
| Prove server | `z6m_prove_server` on the GPU machine with the rollup guest program as `--guest-elf` and a resident prover (`docs/rollup/live_proving.md`, steps 8 and 9 give the server and the tunnel); its `POST /v1/program` proves, wraps and exports one `EEZ1` input |
| Producer | `eez_prover_server --proof-producer zisk-resident --prover-url http://127.0.0.1:PORT --elf <rollup guest ELF> --program-vk 0x..` |
| Flow | emulator run, calldata check, post `input.zin` to the server, long-poll the job, public values checked against the EEZ frame of the emulator hash, proof returned |
| L1 contracts | `DeployZilkwormProofSystem.s.sol` with `REAL_ZISK=1`: `ZiskVerifier`, adapter, `ZilkwormProofSystem(programVK, rootC 0xedf3a1f8..cb2d)` with the rollup guest program VK (`0xb97e71d1..ce66` for ELF `e7b2144b..bb19`, the same VK `GnosisRangeVerifier` pins); vkey from `eez_input --print-vkey`; threshold 2 |
| Gas | about 550,000 per `postAndVerifyBatch` with the real proof and the signer |
| Latency per Finalize | 16.0 s p50, 30.7 s max (`docs/rollup/eez_guest.md`) |

### Timing change

| Item | Setting | Reason |
|---|---|---|
| L1 slot | `seconds_per_slot` and `slot_duration_ms` 48 s (ethereum-package args, no package change) | composer requires `proof_time + slack < L1 slot` and `proof_time <= (K-1) * L2 block time`; the proof takes up to about 31 s |
| Composer | `l1_block_time_ms` 48000, `proof_time_ms` 44000, slack 500, K = 24; `EEZ_PROVER_EXCHANGE_TIMEOUT_MS` 70000; `EEZ_MAX_BLOCKS_PER_BATCH` 48 | the composer's proof attempt is bounded by `proof_time`, not by the exchange deadline; chunks stay under the 64-block guest cap |
| Builder | `eez.builder_rpc_url` points at `el-1-reth-lighthouse:8545` (plain execution RPC) | the composer then posts the batch through the mempool (`bundle.mempool_fallback`) |

The composer validation was not touched. Why the builder is bypassed: the pinned `ethpandaops/reth-rbuilder` assumes 12 s slots (it reconnects its payload stream after 24 s without a payload and never submitted a block to the relay at 48 s slots, so bundles were dropped with `target block passed without inclusion`). A 12 s slot with the real proof fails earlier: `Composer proof attempt exceeded its 5 s budget`. The mempool path needs no relay registration either, so settlement starts at the first sync slot instead of after the first epoch.

### Steps

The devnet scripts are in `rollup/eez_prover/devnet/`. In order:

1. Start a fresh enclave with 48 s slots (about 5 minutes).
2. Start `eez_prover_server` on the bridge gateway of the enclave with the `zisk-resident` producer above.
3. Register the real verifier and the proof system, threshold 2.
4. Send a few ordinary L2 transactions and watch the L1 batches settle.
5. Replay a tampered real proof as `eth_call`: it must revert `InvalidProof`.

The bridge gateway of the next enclave is the previous one plus one; the address is part of `EEZ_PROVERS`. The GPU card must be free. Register and the first batches race: a batch attested at threshold 1 and posted after `setThreshold(2)` is included without a state transition and is re-proved.
