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
| ProveStream server | `conan install rollup/eez_prover ...` then cmake, as in `rollup/eez_prover/README.md` | `eez_prover`, `eez_prover_tests` |

One ELF proves Gnosis ranges and EEZ batches; a Gnosis range input gives the same public values as before the merge.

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
| EEZ integration | `EEZ_CP=<core-protocol checkout at f1535a3d> OZ_DIR=<openzeppelin v5.6.1> IT_DIR=<scratch> contracts/it/run.sh` | 10 of 10 cases pass, including the real ZisK proof of window 211-216 |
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

Full steps are in the RUNBOOK B2 section; the runbook is not in this repository.

| Step | Pointer |
|---|---|
| Composer patch (`EEZ_PROVERS ...=snark`, `EEZ_PROVER_EXCHANGE_TIMEOUT_MS`) | RUNBOOK "Attach an extra prover", image `eez-node:zilk` |
| Deploy `ZilkwormProofSystem` over the mock verifier | `ALLOW_MOCK=1` with `contracts/script/DeployZilkwormProofSystem.s.sol` |
| Register the vkey (`eez_input --print-vkey`), threshold 2 | RUNBOOK B2; raise to 2 after the first catch-up window (over 64 blocks) settles |
| Server | `eez_prover --backend real --proof-producer mock`, bound to the enclave bridge gateway |
| Result (first run) | 43 batches settled, 41 with signer and Zilkworm proofs (7 with transactions), Finalize median 1.2 s; a tampered proof makes the batch revert `InvalidProof` and the composer re-proves the window |

## Real proofs on the devnet

Result: 10 consecutive batches settled on the devnet L1 with a real ZisK proof beside the ECDSA signer's (threshold 2). A tampered real proof reverted on L1 with `InvalidProof` and the window was re-proved and settled.

| Item | Value |
|---|---|
| Producer | `eez_prover --proof-producer zisk-gpu --zisk-prove-cmd rollup/eez_prover/tools/zisk_prove_remote.sh` |
| Flow | emulator run, calldata check, prove command, public values checked against the EEZ frame of the emulator hash, proof returned |
| Prove command | copies `input.zin` to the GPU box, runs `tools/box_prove.sh` under the card lock (prove, wrap, export), copies back `export.json`; writes `OUT.proof.hex`, `OUT.pv.hex`, `OUT.times` |
| Connection details | `EEZ_BOX_ENV` names an untracked env file defining `SSHB`, `SCPB`, `BOX_TARGET`, `BOX_DIR`, optional `BOX_LOCK_CMD` (card lock wrapper, empty means none) and `BOX_GPU_ORDER`; the box has `box_prove.sh` and `box_env.sh` (ZisK environment, `PKS`, `ELF`) |
| L1 contracts | `DeployZilkwormProofSystem.s.sol` with `REAL_ZISK=1`: `ZiskVerifier`, adapter, `ZilkwormProofSystem(programVK, rootC 0xedf3a1f8..cb2d)` with the rollup guest program VK (`0x61ea941f..3e88` for ELF `ebe6c54c..f562`, the same VK `GnosisRangeVerifier` pins); vkey from `eez_input --print-vkey`; threshold 2 |
| Gas | about 550,000 per `postAndVerifyBatch` with the real proof and the signer |
| Latency per Finalize | emulator 1.2 to 1.4 s, prove 17.4 to 18.5 s, wrap 13.6 to 14.8 s, export 0.04 s, transfer 0.4 s, total 33.4 to 35.1 s |

### Timing change

| Item | Setting | Reason |
|---|---|---|
| L1 slot | `seconds_per_slot` and `slot_duration_ms` 48 s (ethereum-package args, no package change) | composer requires `proof_time + slack < L1 slot` and `proof_time <= (K-1) * L2 block time`; the proof needs about 35 s |
| Composer | `l1_block_time_ms` 48000, `proof_time_ms` 44000, slack 500, K = 24; `EEZ_PROVER_EXCHANGE_TIMEOUT_MS` 70000; `EEZ_MAX_BLOCKS_PER_BATCH` 48 | the composer's proof attempt is bounded by `proof_time`, not by the exchange deadline; chunks stay under the 64-block guest cap |
| Builder | `eez.builder_rpc_url` points at `el-1-reth-lighthouse:8545` (plain execution RPC) | the composer then posts the batch through the mempool (`bundle.mempool_fallback`) |

The composer validation was not touched. Why the builder is bypassed: the pinned `ethpandaops/reth-rbuilder` assumes 12 s slots (it reconnects its payload stream after 24 s without a payload and never submitted a block to the relay at 48 s slots, so bundles were dropped with `target block passed without inclusion`). A 12 s slot with the real proof fails earlier: `Composer proof attempt exceeded its 5 s budget`. The mempool path needs no relay registration either, so settlement starts at the first sync slot instead of after the first epoch.

### Steps

```
cd EEZ/devnet/r1     # work directory, not in this repository
./run_r1_start.sh                         # fresh enclave, 48 s slots (about 5 min)
GW=<kt-zilk-eez-dev gateway> ./start_server.sh &   # eez_prover on the bridge gateway, zisk-gpu producer
./register.sh                             # real verifier + proof system, threshold 2
python3 watch.py <L1 rpc> ../../logs/r1_l1_raw.jsonl &
../send_txs.sh <L2 rpc>                   # a few ordinary transactions
python3 negative.py <L1 rpc>              # tampered real proof, replayed as eth_call
python3 report.py <L2 rpc>                # logs/r1_onchain.jsonl
```

The bridge gateway of the next enclave is the previous one plus one; the address is part of `EEZ_PROVERS` in `args-r1.yaml`. The GPU card must be free (`BOX_GPU_ORDER` names the card). Register and the first batches race: a batch attested at threshold 1 and posted after `setThreshold(2)` is included without a state transition and is re-proved.
