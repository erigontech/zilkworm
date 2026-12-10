# The Gnosis rollup: driver, prove server, live loop, circuits

The rollup proves ranges of Gnosis blocks: a witness per block, a block proof for each run of blocks (1 to 64), a fold tree into one range proof, a pilfflonk wrap, and a settlement call on a contract that checks the wrap with the real verifier. Design records: `docs/rollup/` (index in `docs/rollup/README.md`).

## The chain is a parameter

One ZisK rollup guest program, one fold circuit and one contract serve both chains; the chain is chosen at run time. The product runs on Gnosis mainnet; Chiado was the first slice.

| Item | Chiado | Gnosis |
|---|---|---|
| Name (`--chain`, `ROLLUP_CHAIN`, network in the input) | `chiado` | `gnosis` |
| Chain id | 10200 | 100 |
| Guest program | `make z6m_guest_zisk_rollup`, `prover/guest_zisk/build-rollup` (one ELF, chain from its input) | the same ELF |
| Block-proof command | `rollup/guest/z6m_zisk_guest.sh --chain-id 10200` | `rollup/guest/z6m_zisk_guest.sh --chain-id 100` |
| Vectors | `rollup/vectors/public_values_v1.json` | `rollup/vectors/public_values_v1_gnosis.json` |
| Default `z6m_node` | `127.0.0.1:18572` | `127.0.0.1:28572` |
| Make targets | `zisk-corpus-chiado`; the others with `ROLLUP_CHAIN=chiado`, `CHIADO_SAMPLES` | `zisk-corpus-gnosis`, `zisk-emu-check-rollup` (`ROLLUP_CHAIN` defaults to `gnosis`), `GNOSIS_SAMPLES`, `GNOSIS_SAMPLE_BLOCK` |

The same ELF also proves an `EEZ1` batch (`docs/rollup/eez_guest.md`).

## The directory map lists every part

| Path | Content |
|---|---|
| `rollup/driver/` | `z6m_rollup` CLI, witness sources (node, dump directory, sample directory), driver loop, tests |
| `rollup/guest/` | Executor contract, external-command executor, `z6m_fake_guest`, `z6m_zisk_guest.sh` (ziskemu on the guest program) |
| `rollup/backend/` | Proof backend interface, mock and ZisK backends, proof store, public-values codec |
| `rollup/prover_service/` | `z6m_prove_server`, the proving API and GPU pool |
| `rollup/live/` | `z6m_live.py`, the live loop and its settlement helpers |
| `rollup/eez_prover/` | The EEZ prover (`docs/eez/`) |
| `rollup/circuits/` | Fold circuit (Circom), recurser config and the fold witness generator test |
| `rollup/vectors/` | Shared public-values vectors and their generators |
| `rollup/scripts/` | GPU machine install and preflight, key and verifier deployment, tunnel, readback |
| `contracts/` | Settlement contracts, deploy scripts, Foundry tests |
| `docs/rollup/` | Design records |

## The tools must be on PATH

| Tool | Version | Used by |
|---|---|---|
| forge, cast, anvil | 1.10.1 | `contracts/` (install steps in `contracts/README.md`), live loop settlement |
| circom | 2.2.3 | Fold witness generator (`rollup/circuits/README.md`) |
| ziskemu, cargo-zisk | ZisK `v1.4.0-alpha`, the pinned version in `docs/rollup/wrapper.md` | Guest program runs (`rollup/guest/z6m_zisk_guest.sh`), proving. A failed run (trap or non-zero exit) makes ziskemu exit 1 and write no output |
| snarkjs | 0.7.6 | Circuit tests |
| jq, curl, sha256sum, python3 | any recent | Scripts, `run_vectors.sh` |
| CMake, Ninja, a C++23 compiler | as the main build | Driver, backend, prove server |
| Node.js, libgmp (with headers) | any recent | Fold witness generator: `run_vectors.sh` cross-checks the wasm witness with `node`, the C++ generator links `-lgmp` |
| Git submodules | `third_party/evmone` checked out | Driver (MFBD conversion, SHA-256, keccak) |

Check out the submodule with `git submodule update --init third_party/evmone` and fetch the pinned contract dependencies once with `contracts/script/fetch_deps.sh`.

## The build names its targets

Commands run from the repository root. `<samples-dir>` is a directory of `<n>/{block,raw_block,witness_raw,witness}.json` witness samples.

```
cmake -S . -B build_rollup -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DZILK_ROLLUP_BACKEND=ON \
  -DZILK_ROLLUP_WITNESS_GENERATOR=$PWD/rollup/circuits/build/fold_test_main_cpp/fold_test_main \
  -DZILK_ROLLUP_SAMPLES_DIR=<samples-dir>
cmake --build build_rollup -j12 --target rollup_driver.tests rollup_guest.tests rollup_backend.tests \
  rollup_prove_server.tests z6m_rollup z6m_fake_guest z6m_prove_server
```

Name the targets: a full build also compiles unrelated targets. The first configure downloads Catch2.

The circuit cross-check needs the fold witness generator, built by `rollup/circuits/test/run_vectors.sh` (`JOBS` sets the make job count). It compiles the fold circuit with circom, builds `rollup/circuits/build/fold_test_main_cpp/fold_test_main` and runs the shared vectors.

## The four C++ suites need a samples directory

```
build_rollup/rollup/backend/rollup_backend.tests
build_rollup/rollup/guest/rollup_guest.tests
build_rollup/rollup/driver/rollup_driver.tests
build_rollup/rollup/prover_service/rollup_prove_server.tests
```

## The mock driver runs offline on samples

```
build_rollup/rollup/driver/z6m_rollup --chain gnosis --from <first> --to <last> --backend mock \
  --store <store-dir> --witness-dir <samples-dir> \
  --guest-cmd build_rollup/rollup/guest/z6m_fake_guest --allow-fake-guest --test-keys \
  --witness-generator rollup/circuits/build/fold_test_main_cpp/fold_test_main
```

Every block from `<first>` to `<last>` must be in `<samples-dir>`. The output is `<store-dir>/<chain-id>/ranges/<first>-<last>/{calldata,anchor,tree}.json` and the event log `<store-dir>/events.jsonl`. A rerun skips finished jobs. The mock backend and the fake executor prove nothing; they exist for tests and development without a GPU. Real proving is `docs/rollup/live_proving.md`.

## Sepolia live mode deploys a Multi per anchor

| Item | Value |
|---|---|
| Loop flags | `--mode test --legs zisk,airbender --settle-chain sepolia --poster-key-file <path>`, plus what two legs need: `--backend zisk --prover-url <server> --range-job --witness-source dump`, `--airbender-program-vk`, `--airbender-elf-sha256`; the live setup adds `--range-align 10 --airbender-batch-blocks 5` with the joined key |
| Reused contracts | `reuse2of2` of the `sepolia` entry in `rollup/live/settlement_chains.json` |
| Deployed per anchor | `GnosisRangeVerifierMulti` only, on start, on each jump and after a skipped range |
| Limits | Live config: gas price cap 0.05 gwei (code default 5), 0.05 ETH per tx, no tx below 2 ETH |
| By hand | `deploy_settlement.sh --airbender-program <auxInput>` with `--zisk-verifier`, `--adapter`, `--airbender-setup`, `--airbender-registry`, `--airbender-wrap-verifier`, `--airbender-adapter` deploys the Multi alone |
| Details | `docs/rollup/live_loop.md`, section on Sepolia |

Design records and the GPU machine runbook: `docs/rollup/README.md`.
