# Rollup proof backend

C++ host library, CLI and tests for the Gnosis rollup proof pipeline: public-values codec, the backend interface, a mock backend, the ZisK backend over the ZisK CLI, and a fake ZisK toolchain for tests. Design record: `docs/rollup/public_inputs.md`.

## Build

| Item | Detail |
|---|---|
| Option | `-DZILK_ROLLUP_BACKEND=ON` (default OFF, host only, `FATAL_ERROR` when cross-compiling) |
| Targets | `zilk_rollup_backend` (static lib), `z6m_rollup_backend` (CLI), `rollup_backend.tests` and `z6m_fake_zisk` (need `-DBUILD_TESTING=ON`) |
| Fake executor | `-DZILK_FAKE_ZISK_ZISKEMU=<ziskemu>` sets the default executor of `z6m_fake_zisk prove`; env `ZISKEMU` or `Z6M_FAKE_ZISK_EXEC` override it |
| Witness generator | `-DZILK_ROLLUP_WITNESS_GENERATOR=<path>` or env `ROLLUP_WITNESS_GENERATOR`: the circom C++ generator built by `rollup/circuits/test/run_vectors.sh` (`rollup/circuits/build/fold_test_main_cpp/fold_test_main`). `[circom]` tests fail without it |
| Example | `cmake -S . -B build_rollup -G Ninja -DBUILD_TESTING=ON -DZILK_ROLLUP_BACKEND=ON -DZILK_ROLLUP_WITNESS_GENERATOR=$PWD/rollup/circuits/build/fold_test_main_cpp/fold_test_main && cmake --build build_rollup --target rollup_backend.tests z6m_rollup_backend` |
| Run tests | `build_rollup/rollup/backend/rollup_backend.tests` |

## Library

| Header | Content |
|---|---|
| `public_values.hpp` | `RangePublics`, encode and decode of the 256-byte stream, 64 u32 slots, 512-byte verifier form, `fold`, `snark_digest`, mock proof words |
| `proof_backend.hpp` | `ProofBackend` interface, `ProofArtifact`, `make_backend`, `export_calldata` and its JSON |
| `proof_store.hpp` | `<root>/<chain_id>/<backend>/{leaf,fold,wrap,calldata}/<anchor>-<terminal>.{json,bin}`, atomic writes |
| `mock_backend.hpp` | Mock backend; folds with the C++ rule and the real circom witness generator, and fails on any disagreement |
| `zisk_backend.hpp` | ZisK backend: runs `cargo-zisk`, `cargo-zisk-dev` and `z6m_prover_zisk inspect`, checks every result |
| `subprocess.hpp` | One external command: argv, log file, timeout, process group killed on timeout |

## Calldata JSON

| Field | Content |
|---|---|
| `backend`, `wrapperId` | Strings; `wrapperId` `mock` (24 proof words) or `pilfflonk` (211 words blake3, 69 poseidon1). `plonk` is ZisK 1.3.2 and refused |
| `publicValues` | 0x-hex of the 256-byte stream |
| `proof` | 0x-hex words: 24 mock, 211 or 69 pilfflonk |
| `proofBytes` | The same words as one 0x-hex string (the contract takes `bytes`) |
| `isAggregate` | bool |

## CLI

`z6m_rollup_backend <prove-leaf|fold|wrap|verify|calldata> --store DIR [--backend mock|zisk] [--keys-json FILE | --leaf-vk H --root-c H --recurser-vk H | --test-keys] [--witness-generator PATH] [--generator-timeout SECONDS]`. Ranges are `ANCHOR-TERMINAL`. `--test-keys` uses the fake keys of the vector file and is refused for zisk. Key flags override `--keys-json`.

| ZisK flag | Meaning |
|---|---|
| `--zisk-cli PATH` | `cargo-zisk` |
| `--zisk-dev-cli PATH` | `cargo-zisk-dev` |
| `--zisk-host PATH` | `z6m_prover_zisk` (`inspect`) |
| `--leaf-elf PATH` | leaf ELF; refused when its sha256 differs from `keys.json` `leafElfSha256` |
| `--aggregation-toml PATH` | `rollup/circuits/aggregations/gnosis.toml` |
| `--proving-key DIR` | passed as `-k` |
| `--proving-key-snark DIR` | pilfflonk key dir, passed as `-w` to `wrap`; default `$ZISK_HOME/provingKeySnark` (else `~/.zisk/provingKeySnark`) |
| `--gpu` | adds `-g` |
| `--zisk-version V` | expected ZisK version; default `keys.json` `zisk`, else the compiled default `1.4.0-alpha`; matched as one exact token of the `--version` line; 1.3.x refused |
| `--zisk-resident PATH`, `--zisk-resident-idle-s N` | resident prover `PATH resident ...` (`z6m_prover_zisk`), started at the first job, stdin closed after N idle seconds (default 30) |
| `--zisk-timeout-s N` | per command, default 3600 |
| `prove-leaf --input FILE` | framed guest input `[u64 LE length][MFBD][zero pad to 8]` |

## ZisK operations

| Operation | Commands (`cargo-zisk` v1.4.0-alpha, measured on the GPU box) | Checks |
|---|---|---|
| Leaf | `cargo-zisk prove -e ELF -i INPUT -o WORK/leaf-<n>.proof.bin -y [-k PK] [-g]`; no `--plonk`, `--pilfflonk` or `-c` gives VadcopFinal (`embedded/prove.rs:77-96`, SnarkArgs) | `inspect`: kind `vadcop_final`, leaf VK, rootC, publics = emulator stream |
| Fold | `inspect` of both inputs, then `cargo-zisk aggregate -a TOML --proof-a A --proof-b B -o OUT [-k PK] [-g]`, then verify | inputs match their artifacts; `inspect`: kind `recurser`, programVk = rootC = recurser VK, publics = C++ `fold` |
| Wrap | `cargo-zisk wrap -p P --pilfflonk -w PKS -o OUT.snark [-k PK] [-g]` (1.4 `wrap` without a kind flag errors), then `cargo-zisk-dev export-solidity-calldata -p OUT.snark -o OUT.export.json`, then verify | export keys and publics = input; blob = the 6,752-byte `proofBytes` (`bytes32[211]`; `publicValues` still 512 B) |
| Verify leaf | `cargo-zisk verify -p P --setup-vk ROOTC.json` (leaf rootC), then `inspect` | kind, keys, publics |
| Verify fold | `cargo-zisk verify -p P --setup-vk RECURSER.json` (recurser verkey; the leaf rootC fails), then `inspect` | kind, keys, publics |
| Verify wrapped | `cargo-zisk verify -p OUT.snark --pilfflonk-vk PKS/final/provingKey/final/pilfflonk/pilfflonk.vkey.json [--setup-vk RECURSER.json]` (`verify.rs:15-34`; needs node 18 or newer and `PILFFLONK_JS`), then a fresh export | words = blob |

At construction the backend requires the three tools to be executable, both CLIs to report the expected version (`--zisk-version`, else `keys.json` `zisk`, else `1.4.0-alpha`) as an exact `--version` token, `--zisk-host` and `--zisk-resident` to answer `--version` (`tool` is `fake`, `real` false, if any of the four lines says `fake`), the TOML to be a file, the key paths to be directories, and `<PKS>/final/provingKey/final/pilfflonk/pilfflonk.vkey.json` (with the default PKS when `--proving-key-snark` is unset) whose sha256 equals `keys.json` `pilfflonkVk` when given. `keys.json` with `hash` other than `blake3` for a blake3 build, or `snark` `plonk`, is refused as ZisK 1.3.2. A stop request (driver SIGINT, SIGTERM, SIGHUP) kills the running command's process group. `WORK` is `<work-dir>/zisk`; each command logs to `WORK/<op>-<range>.log`. The store keeps the SNARK proof and the export JSON beside the wrap blob (`<range>.snark`, `<range>.export.json`, manifest field `files`). Manifests carry `prover`, `tool`, `real`, `proofBytes` and `proveMs`.

## Fake ZisK toolchain

`z6m_fake_zisk` answers as `cargo-zisk` (`setup`, `prove`, `aggregate`, `wrap`, `verify`), `cargo-zisk-dev export-solidity-calldata` and `z6m_prover_zisk inspect`, so tests point all three roles at it. It proves nothing.

| Item | Fake |
|---|---|
| Proof file | text: `Z6M-FAKE-ZISK-PROOF-V1`, `kind=`, `programVk=`, `rootC=`, `publics=`, `seal=` (sha256 of the lines above) |
| Keys | program VK = sha256(ELF), rootC = sha256("z6m-fake-rootc"), recurser VK = sha256("z6m-fake-recurser") |
| Prove | runs `Z6M_FAKE_ZISK_EXEC` (whitespace split, placeholders `{elf}`, `{input}`, `{out}`, `{dir}`), default `$ZISKEMU -e {elf} -i {input} -o {out} -m`; first 256 bytes of `{out}` are the publics |
| Wrap, verify | `wrap` refuses `--plonk` and needs `--pilfflonk`; `verify` of a wrapped proof needs `--pilfflonk-vk FILE` (the file must exist) |
| Export | `proofBytes` = 211 words (6,752 B) whose first 24 are the mock proof words; `MockZiskVerifier` accepts those 24 (`e2e_anvil.sh` settles them) |
| Setup | `setup -e ELF` prints `Hash ID: <hex>` and writes `$ZISK_HOME/cache/<hex>_fake_4194304_blake3_2_2.verkey.bin`; `setup --aggregation` prints `Recurser ID: <id>` and writes the recurser verkey at the real path |
| `Z6M_FAKE_ZISK_SLEEP_MS` | added to `prove`, `aggregate` and `wrap` |
| `--version` | `cargo-zisk 1.4.0-alpha (z6m fake)`; the backend records `tool` = `fake`, `real` = false |

Offline executor with the fake leaf: `Z6M_FAKE_ZISK_EXEC="z6m_fake_leaf --fake-leaf-i-understand-this-proves-nothing --mfbd {input} --witness-json {dir}/witness.json --out {out} --chain-id 10200"`.
