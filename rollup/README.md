# The Gnosis rollup slice: driver, backend, circuits

The slice runs a range of blocks of one chain (Chiado or Gnosis, see the chain table) through witness, leaf, fold tree, wrap and calldata, then submits it to a local anvil chain. The leaf is a test-only fake and the proofs are mock proofs, so the slice proves nothing yet. Design record: `docs/rollup/driver.md`.

## The chain is a parameter

One leaf guest, one fold circuit and one contract serve both chains; the chain is chosen at run time. The driver requires `--chain`; the e2e script defaults to Chiado. The table lists what each chain selects.

| Item | Chiado | Gnosis |
|---|---|---|
| Name (`--chain`, `ROLLUP_CHAIN`, network in the input) | `chiado` | `gnosis` |
| Chain id | 10200 | 100 |
| Rollup leaf guest | `make z6m_guest_zisk_rollup`, `prover/guest_zisk/build-rollup` (one ELF, chain from its input) | the same ELF |
| Leaf command | `rollup/leaf/z6m_zisk_leaf.sh --chain-id 10200` | `rollup/leaf/z6m_zisk_leaf.sh --chain-id 100` |
| Vectors | `rollup/vectors/public_values_v1.json` | `rollup/vectors/public_values_v1_gnosis.json` |
| Fold circuit | `rollup/circuits/aggregate_publics.circom` (equal chain ids required, passed through) | the same circuit |
| Recurser config, leaf program | `aggregations/gnosis.toml`, `z6m_gnosis_leaf` | the same |
| Default Erigon RPC, z6m_node | `127.0.0.1:18545`, `127.0.0.1:18572` | `127.0.0.1:28545`, `127.0.0.1:28572` |
| Driver, e2e script | `--chain chiado` (default) | `--chain gnosis` |
| Make targets | `zisk-corpus-chiado`, `zisk-emu-check-rollup`, `rollup-leaf-test`, `rollup-negatives-test` | `zisk-corpus-gnosis`; the others with `ROLLUP_CHAIN=gnosis`, `GNOSIS_SAMPLES`, `GNOSIS_SAMPLE_BLOCK` |

Settlement stays on a local anvil chain (31337); the mock verifier is refused on any other chain id.

## The directory map lists every part

| Path | Content |
|---|---|
| `rollup/driver/` | `z6m_rollup` CLI, witness sources (RPC, file), driver loop, tests |
| `rollup/leaf/` | Leaf-executor contract, external-command executor, `z6m_fake_leaf`, `z6m_zisk_leaf.sh` (ziskemu on the rollup guest) |
| `rollup/backend/` | Proof backend interface, mock backend, proof store, public-values codec, `z6m_rollup_backend` CLI |
| `rollup/circuits/` | Fold circuit (Circom) and its test generator |
| `rollup/vectors/` | Shared public-values vectors and their generator |
| `rollup/scripts/` | `e2e_anvil.sh`, the end-to-end script |
| `contracts/` | Settlement contracts, deploy scripts, Foundry tests |
| `docs/rollup/` | Design records |

## The quick start builds and runs the slice

Commands run from the repository root. `<samples-dir>` is a directory of `<n>/{block,raw_block,witness_raw,witness}.json` Chiado witness samples. `<rpc-url>` is an Erigon JSON-RPC endpoint with witnesses for the blocks used.

### The tools must be on PATH

| Tool | Version | Used by |
|---|---|---|
| forge, cast, anvil | 1.10.1 | `e2e_anvil.sh`, `contracts/` (install steps in `contracts/README.md`) |
| circom | 2.2.3 | Fold witness generator (`rollup/circuits/README.md`) |
| ziskemu, cargo-zisk | ZisK `v1.4.0-alpha`, the pinned version in `docs/rollup/wrapper.md` | Real leaf (`rollup/leaf/z6m_zisk_leaf.sh`), proving. A failed run (trap or non-zero exit) makes ziskemu exit 1 and write no output |
| snarkjs | 0.7.6 | Circuit tests |
| jq, curl, sha256sum, python3 | any recent | `e2e_anvil.sh`, `run_vectors.sh` |
| CMake, Ninja, a C++23 compiler | as the main build | Driver and backend |
| Node.js, libgmp (with headers) | any recent | Fold witness generator: `run_vectors.sh` cross-checks the wasm witness with `node`, the C++ generator links `-lgmp` |
| Git submodules | `third_party/evmone` checked out | Driver (MFBD conversion, SHA-256, keccak) |

Put the tools on `PATH` first. Check out the submodules with `git submodule update --init third_party/evmone`. Fetch the pinned contract dependencies once:

```
contracts/script/fetch_deps.sh
```

### The build names its targets

```
cmake -S . -B build_rollup -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON -DZILK_ROLLUP_BACKEND=ON \
  -DZILK_ROLLUP_WITNESS_GENERATOR=$PWD/rollup/circuits/build/fold_test_main_cpp/fold_test_main \
  -DZILK_ROLLUP_SAMPLES_DIR=<samples-dir>
cmake --build build_rollup -j12 --target rollup_driver.tests rollup_leaf.tests rollup_backend.tests \
  z6m_rollup z6m_fake_leaf z6m_rollup_backend
```

Name the targets: a full build also compiles unrelated targets. `ZILK_ROLLUP_SAMPLES_DIR` is only for the tests and serves both `rollup_driver.tests` and `rollup_leaf.tests`. The first configure downloads Catch2 (needs network access).

### The fold witness generator comes from the vectors script

```
rollup/circuits/test/run_vectors.sh
```

`JOBS` sets the make job count (default the smaller of `nproc` and 12). It compiles the fold circuit with circom, builds `rollup/circuits/build/fold_test_main_cpp/fold_test_main` and runs the shared vectors. The driver uses the generator to cross-check every fold against the circuit.

### The tests need a samples directory

```
build_rollup/rollup/backend/rollup_backend.tests
build_rollup/rollup/leaf/rollup_leaf.tests
build_rollup/rollup/driver/rollup_driver.tests
```

`rollup_driver.tests` has an `[rpc]` case that uses `ZILK_ROLLUP_RPC_URL` (default `http://127.0.0.1:18545`).

### The driver runs offline on samples

```
build_rollup/rollup/driver/z6m_rollup --chain chiado --from <first> --to <last> --backend mock \
  --store <store-dir> --witness-dir <samples-dir> \
  --leaf-cmd build_rollup/rollup/leaf/z6m_fake_leaf --allow-fake-leaf --test-keys \
  --witness-generator rollup/circuits/build/fold_test_main_cpp/fold_test_main
```

Every block from `<first>` to `<last>` must be in `<samples-dir>`. Block `<first>-1` is not needed: the fake leaf and the driver read the parent header from block `<first>`'s own witness JSON. A source without witness JSON (MFBD only) gets the parent header from `header(<first>-1)`; the file source reads `<first>-1/block.json` for that and fails closed when it is missing. The output is `<store-dir>/<chain-id>/ranges/<first>-<last>/{calldata,anchor,tree}.json` and the event log `<store-dir>/events.jsonl`. A rerun skips finished jobs. The file source cannot detect reorgs.

### The driver runs live against an RPC node

Replace `--witness-dir <samples-dir>` with `--node <node-url>` (the default source: witnesses from `z6m_node`'s `z6m_getWitness`, default `http://127.0.0.1:18572`, no Erigon call) or with `--witness-source rpc --rpc <rpc-url>` (Erigon). A node miss is a clear error, never a fallback to RPC. The rest of this paragraph is about `--rpc`. At most 4 requests are in flight (`--rpc-concurrency 1..4`, default 4). Before reusing cached witnesses the driver fetches, serially, the canonical header of the top block of each run of cached blocks (and of `<first>-1` when a run reaches it), and drops the cached blocks that do not chain to them; if the node cannot answer, the run fails and nothing is deleted.

### The end-to-end script deploys to anvil

```
BUILD=build_rollup rollup/scripts/e2e_anvil.sh                          # live, witnesses from z6m_node (NODE=http://127.0.0.1:18572)
BUILD=build_rollup WITNESS_SOURCE=rpc rollup/scripts/e2e_anvil.sh        # live, witnesses from Erigon (RPC=http://127.0.0.1:18545)
BUILD=build_rollup WITNESS_DIR=<samples-dir> rollup/scripts/e2e_anvil.sh   # offline
```

| Item | Detail |
|---|---|
| Variables | `WITNESS_SOURCE` (`node` default, `rpc`), `NODE` (default `http://127.0.0.1:18572`, Gnosis 28572), `RPC` (default `http://127.0.0.1:18545`, Gnosis 28545; the block-info oracle in every mode), `ROLLUP_CHAIN` or `--chain` (`chiado` default, `gnosis`), `WITNESS_DIR` (offline), `LEAF` (`real` default, `fake`), `ROLLUP_ELF`, `ZISKEMU`, `BACKEND` (only `mock`), `FROM MID TO`, `R1_LEN`, `R2_LEN`, `SCAN`, `TOP_LAG`, `OUT`, `STORE`, `LOGS`, `ANVIL_PORT`; full list in the script header |
| Range | Live: the `SCAN` blocks ending at `LATEST-TOP_LAG` (node source: 150 and 30, so the range sits inside the node's witness window; RPC source: 1500 and 100), the densest window of `R1_LEN + R2_LEN + 4` = 11 blocks. Offline: the last `SCAN` sample numbers; the samples must hold 11 contiguous blocks, including `FROM-1` (the checks compare `anchor.json` with block `FROM-1`) |
| Anvil port | First free port from 18700; set `ANVIL_PORT` to choose one. Anvil is killed on exit |
| Steps | Two driver runs, deploy `GnosisRangeVerifier` with the mock verifier, two `submitRange` calls, replay, wrong-anchor, tampered-publics, missing-block, non-adjacent-fold and restart cases, a single-block range submitted with `isAggregate=false`, then the mock-verifier chain guard on a second anvil (anvil on the chain id of `--chain`). `R1_LEN+R2_LEN` and `FROM..TO` must cover at least 3 blocks (exit 2 otherwise) |
| Result | A table and `E2E PASS` or `E2E FAIL`, under `$OUT/logs-<run id>/summary.txt`. Exit 0 pass, 1 failure, 2 missing tool, missing executable or a `BACKEND` other than `mock` |
| First run | `forge` downloads the Solidity compiler on first use (needs network access) |

### The e2e default is the real leaf (M5 part 2)

`e2e_anvil.sh` runs `rollup/leaf/z6m_zisk_leaf.sh` on the rollup ELF under ziskemu. The fake leaf runs only when asked.

| Item | Detail |
|---|---|
| Inputs | `ROLLUP_ELF` (default `prover/guest_zisk/build-rollup/z6m_guest.elf`, from `make z6m_guest_zisk_rollup`), `ZISKEMU` (default `ziskemu` on `PATH`, must be the pinned ZisK version: a 1.4 ELF does not run on 1.3.2), optional `ROLLUP_ELF_SHA256` pin |
| Missing input | Exit 2 with a message; there is no fallback to the fake leaf |
| Record | The ELF sha256 is printed, written to `$LOGS/leaf.txt` and shown in the `leaf` row of the table |
| Fake leaf | `LEAF=fake` or `--allow-fake-leaf` (with `LEAF_FLAGS` defaulting to `--allow-fake-leaf`) |
| Custom leaf | `LEAF_CMD=<executable>` replaces the command; it must follow the leaf contract in `docs/rollup/driver.md` |
| Chain guard | A second anvil on the chain id of `--chain` (10200 or 100) must refuse the mock verifier, both through the constructor (`NotLocalChain`, selector `0x36afe550`) and through `DeployAndSubmit.s.sol` |

The script runs only with the mock backend and the mock verifier, which checks only the digest, so the proofs mean nothing there; the leaf's 256-byte stream is the real one. Part 2 must also add a `zisk` backend that proves (today it constructs and fails at the first leaf, exit 1) and make the driver set `LeafInput.input` and `LeafInput.elf`; the leaf contract itself already fits.
