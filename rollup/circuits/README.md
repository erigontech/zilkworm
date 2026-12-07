# Gnosis fold circuit

`aggregate_publics.circom` is the `AggregatePublics` body for the ZisK Recurser. It folds two 64-slot public-value blobs (layout: `docs/rollup/public_inputs.md`) into one. The Recurser inlines the file verbatim into its generated `recurser_aggregator.circom`, so the file has no `include`, `pragma`, `main` or `ZISK_PUBLICS` definition.

## What the circuit enforces

Core template `GnosisFoldPublics()`; `AggregatePublics(nPublicsAgg)` asserts `nPublicsAgg == 64` and instantiates it. The chain id is not a parameter: one circuit serves Chiado (10200) and Gnosis (100) and any other id a block proof carries. The guest program accepts only its two chains and the guest program allow-list keeps other programs out; the contract pins one chain per deployment.

| Rule | Applies to | Constraint |
|---|---|---|
| Schema | `a`, `b` | slot 0 `=== 0x474E5631` |
| Chain | `a` to `b` | `a[1] === b[1]` and `a[2] === b[2]`; the output takes slots 1..2 from `a` |
| Padding | `a`, `b` | slots 39..63 `=== 0` |
| Range | `a`, `b` | slots 0..38 each decomposed to 32 bits (the Recurser does not range-check user slots) |
| Order | `a`, `b` | `anchorNumber < terminalNumber` as u64: `hi_a < hi_t OR (hi_a == hi_t AND lo_a < lo_t)` |
| Link | `a` to `b` | `a[21..22] === b[3..4]`, `a[23..30] === b[5..12]`, `a[31..38] === b[13..20]` |
| Output | 64 slots | 0..20 from `a`; 21..38 from `b`; 39..63 `<== 0` |

Comparison cost: each 32-bit `<` uses one 33-bit decomposition of `a + 2^32 - b` (never wider than 33 bits, so no aliasing mod p).

## Constraint count

Circom 2.2.3, `--O2`, goldilocks.

| Part | Non-linear constraints |
|---|---|
| Range checks, 39 slots x 32 bits x 2 inputs | 2496 |
| Order check, 69 per input x 2 | 138 |
| Total | 2634 (plus 26 linear) |

## Design decisions

| Question | Answer |
|---|---|
| Why no `normalize-publics` | Block proof and fold publics share one layout, so block proofs need no rewriting. Omitting the key keeps the config minimal |
| Allow-list | `programs` bakes the program VKs into the circuit as constants. They are part of `recurser_id`, so the recurser VK commits to the list. Folds are exempt from the list. The final verifier pins `programVK = rootC = recurser VK` |
| `terminalNumber > anchorNumber` at fold level | Enforced per input. It costs 138 of the 2634 constraints (5%) and means a fold of valid inputs can never describe an empty or reversed range, even if a guest program were wrong |
| Template cannot see flags or VKs | Inputs are the 64 user slots only, so block proof and fold inputs are checked identically |
| Naming | Every helper is prefixed `Gnosis`. Checked against `circuits.gl/{bitify,iszero,mux1}.circom` and `recurser/circom_helpers/publics_helpers.circom` at `v1.3.2-alpha` and again at `v1.4.0-alpha` (all four files unchanged): no clash |
| Dependencies | None: bit decomposition is the local `GnosisNum2Bits(n)`, used with n at most 33 |

## Recurser config

`aggregations/gnosis.toml` (kebab-case keys, `deny_unknown_fields`):

| Key | Value |
|---|---|
| `programs` | `["z6m_rollup_guest"]`, the bin target of `rollup/circuits/Cargo.toml` (stub `guest_stub/main.rs`). The rollup ELF is placed under that name by `stage_guest_elf.sh <ELF>`; stage again after any cargo build in this directory |
| `aggregate-publics` | `../aggregate_publics.circom`, relative to the TOML |
| `n-publics-agg` | 64 |
| `free-inputs` | 0 |

Upstream requires the TOML at `<guest workspace>/aggregations/<name>.toml`, and the file stem (`gnosis`) is the aggregation name. The guest workspace is `rollup/circuits/` itself, so no copy step is needed.

## Config check (mandatory before setup)

`rollup/circuits/aggregations/check_config.sh [toml [circuit]]` passes on the committed TOML. It resolves `aggregate-publics` relative to the TOML's directory and compares the file byte for byte with the repo circuit (or the optional second argument). It also checks that the `programs` entry is a bin target of `../Cargo.toml`; with no arguments that manifest is required. `stage_guest_elf.sh` runs it. ZisK 1.4 refuses an empty or absent `programs` list unless `any-program = true` opts into block proofs of any program (`ziskbuild/src/aggregation.rs@v1.4.0-alpha:10-18,197-207`); the script rejects `any-program` (not an allowed key) and fails unless:

| Check | Rule |
|---|---|
| `programs` | Exactly one entry, not the placeholder, a bin target |
| `n-publics-agg` | 64 |
| `free-inputs` | 0 |
| `normalize-publics` | Absent |
| `aggregate-publics` | Resolves to a file identical to `rollup/circuits/aggregate_publics.circom` |
| Keys and types | Only `programs`, `aggregate-publics`, `normalize-publics`, `free-inputs`, `n-publics-agg`; `programs` is a list of strings; integers are not booleans |

The check covers the name only, not the VK. The VK of the allow-listed program must equal the contract's `programVK`. The script is not part of `run_vectors.sh`.

## GPU box setup

The full runbook is `docs/rollup/live_proving.md`. Commands for the pinned ZisK version, `v1.4.0-alpha` (`$CARGO_ZISK` = `cargo-zisk`; guest ELF `$ELF`):

```
$CARGO_ZISK setup -e "$ELF"
rollup/circuits/stage_guest_elf.sh "$ELF"
$CARGO_ZISK setup --aggregation rollup/circuits/aggregations/gnosis.toml
$CARGO_ZISK prove -g -e "$ELF" -i file://a.bin -o a.proof
$CARGO_ZISK prove -g -e "$ELF" -i file://b.bin -o b.proof
$CARGO_ZISK aggregate -g --aggregation rollup/circuits/aggregations/gnosis.toml \
  --proof-a a.proof --proof-b b.proof --output ab.proof
$CARGO_ZISK wrap -g --proof ab.proof --pilfflonk -o ab.snark.proof
cargo-zisk-dev export-solidity-calldata -p ab.snark.proof -o ab.calldata.json
```

Notes: the block proof must be set up (`setup -e`) before the recurser setup, since the resolver reads the cached VK. `-g/--gpu` is a flag of `prove`, `aggregate` and `wrap` (`cli/src/commands/user/embedded/{prove,aggregate,wrap}.rs@v1.4.0-alpha`; `prove.rs:89-96`); `prove` and `wrap` accept it only in non-`cpu-only` builds. `setup --aggregation` needs the vadcop_final proving key (the default ZisK proving key, or `-k <path>`). `wrap` needs the pilfflonk SNARK key (`ziskup setup_snark`, `-w/--proving-key-snark`); PLONK is not used (1.4 ships no PLONK key). The release keys are blake3 by default; with `ziskup --poseidon1` every key, VK and the verifier contract change family. `setup --aggregation` writes artifacts to `$ZISK_HOME/recurser/provingKey/recurser/<recurser-id>/`; the recurser VK is `recurser_aggregator.verkey.{json,bin}` there and becomes the contract constant. Changing the TOML, the circuit or the allow-list changes the VK.

## Local tests

The test mains need no upstream files. Tools: circom 2.2.3 and snarkjs 0.7.6 on `PATH` (versions in the tool table of `rollup/README.md`), a C++ compiler with libgmp, Node.js, Python 3 stdlib. Circuit flags follow the Recurser (`--O2 --r1cs --prime goldilocks --c`); the tests add `--wasm --inspect`.

```
rollup/circuits/test/run_vectors.sh
```

| Item | Detail |
|---|---|
| Inputs | `rollup/vectors/public_values_v1.json` and `public_values_v1_gnosis.json`, read at run time: every `folds` vector must produce `expected.slots`; every `fold_rejects` vector with layer `circuit` must fail witness generation |
| Generators | C++ and wasm, required to produce byte-identical witnesses |
| R1CS check | `run_vectors.py` evaluates every R1CS constraint on the witness. `snarkjs wtns check` cannot be used: `Curve not supported: 18446744069414584321` |
| Chains | One circuit, both vector files (`public_values_v1.json`, `public_values_v1_gnosis.json`) run through the vectors, range sweep and tamper test. Two mixed-chain pairs (one input per chain, links intact) must fail with a genuine assert. A consistent pair of the other chain folds (the expected chain is the C++ and contract rule) |
| Range sweep | Generated in `run_vectors.py`: for each slot 0..38 on each side of two base folds (the first and the limb-crossing one), set the slot to `2^32` and to `p-1`, mirror linked slots, require a genuine assert |
| Reject check | A reject passes only if both generators fail with a genuine assert (`Failed assert` in C++, `Assert Failed` in wasm); any other failure exits 2 |
| Tamper test | A third build at `--O0` makes every wire explicit. For each of the 64 output wires of three accept vectors, the wire and every wire tied to it by pure copy constraints (union-find over R1CS rows with A = B = 0) is set to a wrong value (padding to 1); the R1CS check must fail |
| Inspect warnings | `run_vectors.sh` builds with `--inspect`. `P1004` (no pragma, by design) is allowed; any other warning, such as `T3002` (`<--` without a constraint) or `CA01` (unconstrained signal), fails the build. `ALLOW_INSPECT_WARNINGS=1` disables this; it exists solely for mutation experiments and the gate never sets it |
| Build output | `rollup/circuits/build/` (git-ignored) |
