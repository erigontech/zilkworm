# Rollup proof backend

C++ host library, CLI and tests for the Gnosis rollup proof pipeline: public-values codec, the backend interface, a mock backend and a ZisK stub. Design record: `docs/rollup/public_inputs.md`.

## Build

| Item | Detail |
|---|---|
| Option | `-DZILK_ROLLUP_BACKEND=ON` (default OFF, host only, `FATAL_ERROR` when cross-compiling) |
| Targets | `zilk_rollup_backend` (static lib), `z6m_rollup_backend` (CLI), `rollup_backend.tests` (Catch2, needs `-DBUILD_TESTING=ON`) |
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
| `zisk_backend.hpp` | Stub, every operation fails with `zisk backend not available on this machine` |

## Calldata JSON

| Field | Content |
|---|---|
| `backend`, `wrapperId` | Strings |
| `publicValues` | 0x-hex of the 256-byte stream |
| `proof` | 24 0x-hex words |
| `isAggregate` | bool |

## CLI

`z6m_rollup_backend <prove-leaf|fold|wrap|verify|calldata> --store DIR [--backend mock] [--test-keys | --leaf-vk H --root-c H --recurser-vk H] [--witness-generator PATH] [--generator-timeout SECONDS]`. Ranges are `ANCHOR-TERMINAL`. `--test-keys` uses the fake keys of the vector file.

## ZisK operations

| Operation | Command (`cargo-zisk` v1.3.2-alpha) |
|---|---|
| Leaf | `cargo-zisk prove -e <elf> -i <input> -o <leaf.proof> [-g]`; no `--minimal` (cannot be aggregated), no `--plonk`; `-g/--gpu` unless the build is cpu-only |
| Setup | `cargo-zisk setup --aggregation <name>.toml` |
| Fold | `cargo-zisk aggregate --aggregation <name>.toml --proof-a <a> --proof-b <b> -o <ab> [-g]` |
| Wrap | `cargo-zisk wrap -p <proof> --plonk -o <plonk.proof> [-g]` |
| Calldata | `cargo-zisk-dev export-solidity-calldata -p <plonk.proof> -o <calldata.json>`; its 512-byte `publicValues` converts to the 256-byte stream by dropping the zero high halves (`publics_from_solidity_form`) |
| Verify | `cargo-zisk verify -p <proof>`; optional `-k/--plonk-vk` and `--setup-vk` pin trusted keys. On-chain PLONK verification is `ZiskVerifier` |
