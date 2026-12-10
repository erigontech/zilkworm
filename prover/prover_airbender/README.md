# z6m Airbender Prover

GPU-accelerated ZK prover for Ethereum blocks on the [zksync-airbender](https://github.com/matter-labs/zksync-airbender) RISC-V zkVM, "v3" stack (`prover_pipeline`, GKR/WHIR circuits, 100-bit security).

Compiles a C++ EVM implementation (zilk_core/evmone) to RISC-V, runs it on Airbender's simulator, and proves its execution on GPU down to one final unified recursion proof, which it writes in the format Ethproofs and its verifier take.

## Architecture

```
Ethereum block (MFBD flat witness bundle)
        |
        v
  z6m guest binary (rv32im, no signed mul/div)   <-- C++ EVM compiled to RISC-V
        |
        v
  base layer      unrolled circuits, full-unsigned machine (the guest itself)
        |
        v
  unrolled recursion layers   fsv_unrolled_* verifier programs, while the next verifier
        |                     would still cost >= 52M cycles (RECURSION_UNIFIED_SWITCH_CYCLES)
        v
  bridge          the unrolled verifier proved in unified mode
        |
        v
  final           fsv_unified_recursion_layer, repeated until 1 unified + 1 delegation proof
        |
        v
  proof.bin       gzip(EPROOF01 v2): the final verifier's input word stream (~1 MB)
```

### Key components

- **Guest binary** (`guest_airbender/build/z6m_guest.{bin,text}`): the EVM execution engine compiled to RISC-V. Takes an MFBD flat witness bundle (or an EEST JSON test) as input, validates the blocks, and commits the hash of the last block it validated as its 32-byte public output (registers a0..a7). Uses CSR-delegated acceleration for keccak, blake2s and bigint operations.

- **Machine**: the base layer proves the guest on Airbender's *full-unsigned* machine: RV32IM without `mulh`, `mulhsu`, `div` and `rem`. The guest's build checks that it contains none of them (`guest_airbender/cmake/check_unsigned_muldiv.cmake`), and `execute` decodes the guest as the prover does, so a binary that executes one fails there too.

- **Simulator** (`execute`): Airbender's RISC-V interpreter, with the UART output of the guest.

- **Prover** (`prover_pipeline::ProgramProver`): precomputes the setups of the guest and of the recursion verifier programs once, then proves any number of blocks. It runs on a thread of its own with a 1 GiB stack; a panic while proving fails the block and the prover is rebuilt.

- **Recursion verifier programs** (`pessimistic_conjecture/fsv_*.elf`): loaded at run time from `FSV_DIR` (default: `tools/gkr_verifier/full_statement_verifiers` of the zksync-airbender checkout the prover was built from). The prover runs in the pessimistic-conjecture soundness mode, the mode of the generated L1 verifier. They and the guest determine the verification key. `prover/docker/fsv.sha256` records their hashes.

### Proof and verification key

- `proof.bin`: gzip of the bincode-2 `EncodedProof { magic: "EPROOF01", version: 2, security: 100, proof_words }`, where `proof_words` is `build_unified_stream` of the final recursion proof. These are the bytes posted to Ethproofs (base64).
- `vk.bin`: bincode-2 `EncodedVerificationKey { magic: "EVKEY001", version: 2, security: 100, app_bin_keccak, app_text_keccak, expected_chain_hashes }`. A proof verifies against it if the final unified verifier accepts its word stream and its output[8..16], the recursion chain over the layers' setups and exit PCs, is one of the three `expected_chain_hashes` (zero, one, or two and more unrolled recursion layers).
- The proof's output[0..8] is the guest's public output: `verify` also requires it to be the hash of the block the proof must cover.

Both formats are matter-labs/ethereum-prover's (`proof_format.rs`, `verification_key_format.rs`), so its JS/WASM verifier accepts our proofs with our key.

### Run-time environment

| Variable | Value | Why |
|---|---|---|
| `FSV_DIR` | directory with the six `fsv_*` files | the recursion verifier programs; required when the build's cargo checkout is not on the machine (e.g. in the image) |
| `RECURSION_UNROLLED_BLAKE`, `RECURSION_BRIDGE_BLAKE`, `RECURSION_FINAL_BLAKE` (legacy `RECURSION_UNIFIED_BLAKE`) | unset or `blake2_with_compression` | they select the recursion verifier programs and so the verification key; the prover refuses anything else |
| `RUST_MIN_STACK` | `1073741824` in the image | the prover thread has a 1 GiB stack of its own; this covers threads the pipeline spawns |

## Prerequisites

- NVIDIA GPU with >= 32 GB VRAM, CUDA 13.1+ toolkit and driver (all visible GPUs prove one block together)
- About 24 GB of pinned host memory per GPU (the GPU prover's host buffers), and `ulimit -l unlimited` or a sufficient memlock limit
- Rust nightly-2026-08-09 (`rust-toolchain.toml`; rustup installs it)
- riscv-none-elf-gcc 15.2.0 (for guest compilation)

## Building

```bash
# From this directory (prover/prover_airbender/)
# GPU is the default feature; CUDAARCHS selects the GPU architectures (e.g. "89;90;120"),
# its default "native" needs a GPU at build time
CUDAARCHS="80;89;90;120" ./cargo_44g.sh

# Without GPU (execute, vk, verify)
./cargo_44g.sh --no-default-features
```

`cargo_44g.sh` is the only supported build: a plain `cargo build` produces a binary that refuses to prove (it lacks the six patches below, and the guest programs fail to replay without them). `patches/SERIES.md` lists them in apply order with base, source and the recipe for a new pin.

`patches/airbender_aggregation.patch` is upstream PR #586 (multi-batch aggregation over final unified proofs, closed unmerged on 2026-12-09) rebased onto the pin with its two aggregation ELFs rebuilt. `patches/airbender_frame_join.patch` is our Gnosis frame join on top of it: it makes the aggregation program check contiguity, chain id and schema of the two batch frames and output the keccak of the range frame, so it is part of the proven statement. `rebuild_aggregation_elf.sh` rebuilds both ELFs and compares them byte for byte.

### Patches and the 44 GiB memory preset

Airbender sizes its GPU arena from offline presets and picks the largest that fits the free memory; 1132405b ships 21 and 30 GiB only. `patches/airbender_preset_44g.patch` adds a 44 GiB preset (every circuit keeps its GKR layers and witness cosets resident), generated with Airbender's `gpu_memory_sweep` on an RTX PRO 5000 (48.9 GB). Cards with less free memory fall back to 30 GiB; the verification key is unchanged.

```bash
CUDAARCHS=120 ./cargo_44g.sh     # same cargo args as above; fetches matter-labs/zksync-airbender at the pinned rev
```

`cargo_44g.sh` also applies `patches/airbender_worker_stack.patch`: 1132405b gives its x86_64 simulator thread a fixed 8 MiB stack, which overflows on our guest programs (`RUST_MIN_STACK` does not reach it); the patch raises it to 256 MiB. `patches/airbender_no_word_fusion.patch` turns off the JIT's fusion of runs of word loads and stores: the guest programs jump into such runs (evmone's keccak.c, memset), and 1132405b has no `RISCV_MERGE_WINDOW` switch, so an unpatched build fails in the replayer ("expected zero timestamp for non-determinism record"). The 44 GiB patch is regenerated for 1132405b with the policies measured at the previous pin (bd0d5153); the table below is from that pin.

| RTX PRO 5000, 215 Gnosis blocks, resident prover | 30 GiB | 44 GiB |
|---|---|---|
| prove median / p90 / max (s) | 3.85 / 3.98 / 5.07 | 3.81 / 3.91 / 4.99 |
| per block, paired (two runs, both orders) | | -1.1 to -1.3 % median, faster in 206 and 211 of 215 |
| VRAM | 31.2 GB | 45.5 GB |

`patches/airbender_shared_programs.patch` lets one `ProgramProver` hold several guest programs (`with_programs`, `prove_program_words`) and takes the recursion unrolled depth per proof; `prove-shared-dir` uses it. `build.rs` turns that code on when `Z6M_AIRBENDER_PATCHED` is set, which `cargo_44g.sh` does. `Z6M_CARGO_CMD=test ./cargo_44g.sh` runs the tests against the patched pipeline.

The guest binary must be built separately:
```bash
cd ../guest_airbender && make z6m_guest
```

This produces `build/z6m_guest.bin` (ROM image) and `build/z6m_guest.text` (instruction section). Both are required: the prover takes a path without extension (`--guest-bin`, default `prover/guest_airbender/build/z6m_guest` from the project root) and expects both files.

## Commands

### `execute` — run a block without proving

Executes the guest on the simulator and reports gas used, cycle count and execution time. No GPU required. The run must end at the guest's exit point and its public output must equal the hash of the input's last valid block header; otherwise the command fails. A run over 1,073,741,822 cycles (the prover's limit) still succeeds, with a warning that it cannot be proved.

```bash
z6m_prover_airbender execute --file-name path/to/flatWitnessBundle12345.mfbd
z6m_prover_airbender execute --is-test --file-name path/to/eest_fixture.json
```

`--flamegraph out.svg` writes a flamegraph (slower). `--cycles` sets the simulator's limit (default 5,000,000,000).

### `vk` — write the verification key

Computes the guest's verification key from the guest and the recursion verifier programs in `FSV_DIR` (on the CPU; it recomputes their setups) and writes it.

```bash
z6m_prover_airbender vk --output vk.bin
```

Publish it with the proofs: it is what a verifier checks them against. It changes with the guest binary and the recursion verifier programs, not with the block.

### `prove` — prove a single block

Runs the block on the simulator first (it must succeed within the prover's cycle limit), then proves it to the final unified recursion layer, checks that the proof's public output is the block's hash, and writes `proof.bin`.

```bash
z6m_prover_airbender prove \
  --file-name path/to/flatWitnessBundle12345.mfbd \
  --output-dir ./proofs            # writes ./proofs/proof.bin
```

`--backend cpu` proves on the CPU (`--backend gpu` is the default): very slow, and it needs about 96 GB of RAM. The prover is built per invocation (setup precomputation, tens of seconds); the service and `bench` build it once.

### `verify` — verify a proof

Verifies `proof.bin` against `vk.bin` (CPU only, no guest needed), then checks the proof's public output against the block it must cover: the input file (`--file-name`) or the block hash (`--block-hash`). A proof binds its block only through that output, so one of the two is required.

```bash
z6m_prover_airbender verify \
  --proof ./proofs/proof.bin \
  --vk vk.bin \
  --file-name path/to/flatWitnessBundle12345.mfbd
```

### `bench` — prove one block repeatedly

Builds the prover once, then proves the block `--iterations` times (default 5) and prints the time of each and their min/median/max.

```bash
z6m_prover_airbender bench --file-name path/to/flatWitnessBundle12345.mfbd --iterations 5
```

### `execute-range` and `prove-range`: range proofs for L1

The rollup guest program (`make z6m_guest_airbender_rollup` from the project root, output `guest_airbender/build-rollup/z6m_guest`) proves a multi-block MFBD range or an EEZ1 batch and commits `keccak256` of the 256-byte public values (`docs/rollup/public_inputs.md`).

```bash
z6m_prover_airbender --guest-bin <rollup guest> execute-range --file-name range.mfbd
z6m_prover_airbender --guest-bin <rollup guest> prove-range --file-name range.mfbd --target l1 --output-dir range
cd ../airbender_l1_calldata && cargo run --release -- ../prover_airbender/range/range.l1.json.zlib range
```

| Option | Meaning |
|---|---|
| `--target` | Last stage: `base`, `recursion-unrolled`, `recursion-unified`, `compression`, `l1` (default) |
| `--resume` | Continue an artifact of an earlier stage |
| `--max-blocks` | Most blocks in the range (default 10) |
| `--backend` | `gpu` (default) or `cpu` |
| `--worker-threads` | Prover worker threads |

`prove-range` writes `range.<target>.json.zlib`, `public_values.bin` and `statement.json` (public values, keccak, the wrap's `publicInput` and `auxInput`). `airbender_l1_calldata` turns an `l1` artifact into the wrap verifier's calldata; it is its own crate because the encoder's crate turns on `deterministic_pow`, which must stay off in the prover. Set `RUST_MIN_STACK=1073741824` as the image does. The 2 of 2 settlement: `docs/rollup/two_of_two.md`.

The wrap's `auxInput` is the Airbender leg's program key, and it depends on how many unrolled recursion layers sit above the base proof. Left to itself the pipeline picks 0 layers for a small base proof and 1 or more for a large one (about 440M cycles and up for the rollup guest program), so ranges of different sizes would wrap to different keys. The range commands therefore set `RECURSION_UNROLLED_LAYERS=0` when it is unset, and every range proof carries the one key the contracts pin.

### `prove-range-dir`: the resident range prover

```bash
z6m_prover_airbender --guest-bin <rollup guest> prove-range-dir --in-dir in --out-dir out \
  --max-blocks 20 --calldata-bin <airbender_l1_calldata>
```

| Item | Behaviour |
|---|---|
| Setup | Built once at start (about 20 s); a `ready` event with `setupMs` goes to `out/events.jsonl` |
| Input | Each `<job>.range` (MFBD envelope or EEZ1 batch) renamed into `--in-dir`, oldest first |
| Proof | Simulator run and GPU proof overlap; artifact, `statement.json` and `calldata.hex` go to `out/<job>/` |
| Event | One JSON line per job in `out/events.jsonl` and `out/<job>/result.json`: public values, `auxInput`, stage timings |
| Stop | SIGTERM finishes the current job first |

The proving service runs it as the Airbender range job kind (`docs/rollup/proving_api.md`).

### `prove-shared-dir`: one resident for range and block proofs

```bash
z6m_prover_airbender --guest-bin <block guest> prove-shared-dir --range-guest <rollup guest> \
  --in-dir in --out-dir out --vk <block vk> --max-blocks 20 --calldata-bin <airbender_l1_calldata>
```

| Item | Behaviour |
|---|---|
| Setup | Both guest programs in one prover: one GPU arena and host trace pool, recursion programs shared; `ready` event lists `programs` |
| Input | `<job>.range` as in `prove-range-dir`, `flatWitnessBundle<N>.mfbd` as in `prove-dir`; oldest first, one at a time |
| Range proof | `ProofTarget::L1`, `RECURSION_UNROLLED_LAYERS` (default 0), same output as `prove-range-dir` |
| Block proof | `RecursionUnified`, automatic unrolled depth (`--block-unrolled-layers` overrides), verified against `--vk`, same output as `prove-dir` |
| Build | Needs `./cargo_44g.sh`; other builds exit with an error |

The proving service runs it with `--airbender-shared` and decides the order (`docs/rollup/proving_api.md`).

### `--service` — continuous proving service

Builds the GPU prover **once** at startup and reuses it for every block (it is rebuilt only after a panic). Fetches blocks and execution witnesses over RPC, converts them to MFBD bundles, and executes and/or proves them.

```bash
z6m_prover_airbender --service --gpu \
  --rpc-url http://<execution-client>:8545 \
  --prove-every 100 \
  --data-dir ./temp \
  --output-dir ./proofs
```

- `--prove-every N`: prove blocks whose number is a multiple of N (needs `--gpu`)
- `--execute-every N`: execute (without proof) the other blocks that are multiples of N
- `--start-block`/`--end-block`: the range (default: from the chain's tip, onwards)
- `--ws-url`: a WebSocket endpoint for newHeads (otherwise the service polls)
- Proofs are written to `<output-dir>/<block>/proof.bin`; one line per block goes to `<data-dir>/provingLogs.log`

Every proved block is first run on the simulator (the preflight, with the prover's machine and cycle limit). A proof is written and posted only if that run ended at the guest's exit point and both the run and the proof commit the block's hash. The preflight runs before proving, so a block that fails it (one the guest rejects, or one over the cycle limit) is skipped without being proved: proving such a block would abort the service, as the prover's recursion layer panics on it in code that cannot unwind. `Z6M_CONCURRENT_PREFLIGHT=1` runs the preflight alongside proving instead, saving its time (about 0.5 s a block) at the cost of that abort on a block that fails it.

`--replay-threads N` (or `Z6M_REPLAY_THREADS`) sets the CPU threads that replay the guest's execution into circuit traces while proving; Airbender's GPU default is 8. On a 24-core desktop host with two 5090s on PCIe 5.0 x8 links, 16 threads made no difference. Committing the base layer's memory (about 1.5 s of a 5.3 s proof of 200M cycles) is bound there by serial work: the pipeline's setup (~0.25 s), its one-thread simulator (~300 MHz), and the transfer of the last trace chunks to the GPUs. With one GPU instead of two the phase took only 18% longer, while the base layer's proofs took twice as long.

#### Ethproofs

```bash
z6m_prover_airbender --service --gpu --rpc-url ... \
  --ethproofs-endpoint https://staging--ethproofs.netlify.app/api/v0 \
  --ethproofs-token YOUR_TOKEN \
  --ethproofs-cluster-id 42
```

The service posts `queued` when it picks a block, before fetching its witness, `proving` when proving starts, and `proved` with `{block_number, cluster_id, proving_time, proving_cycles, proof}`: `proving_time` in ms is the prover's time on the block, from handing it the input to the proof (the pipeline's simulation and trace generation feeding the GPUs, and the GPUs' proving through the recursion layers), not fetching the block and its witness, converting it, or the preflight; `proving_cycles` is the guest's cycle count; `proof` is `proof.bin` in standard base64.

### `prove-dir`: resident prover over a spool directory

Builds the prover once, then preflights, proves and verifies every `flatWitnessBundle<N>.mfbd` renamed into `--in-dir` (write it under another name first, e.g. `.<name>.part`), deleting each input when done. SIGTERM or SIGINT ends it after the current block's event.

```bash
z6m_prover_airbender prove-dir --in-dir inbox --out-dir out --vk vk.bin \
  [--newest-first [--max-backlog 400]] [--keep-proofs 300] [--exit-when-empty]
```

| Output | Content |
|---|---|
| `<out-dir>/<N>/proof.bin` | the proof (as `prove` writes it) |
| `<out-dir>/<N>/result.json`, `<out-dir>/events.jsonl` | one JSON line per block: `prover` (`zilkworm-airbender`), `event` (`proof`, `failed`, `skipped`), `block`, `hash`, `gasUsed`, `cycles`, `proofs`, `timings` (`queueMs`, `preflightMs`, `proveMs`, `totalMs`, `verifyMs`), `proofBytes`, `gpu` (`CUDA_VISIBLE_DEVICES`), `verified`, `real`, `startedAt`, `ts`, `error` |

`--newest-first` takes the highest waiting block, so the tip's lag stays low while older blocks (a gap a feeder backfills, or a backlog after a restart) are proved when the prover has slack; beyond `--max-backlog` waiting older blocks the oldest are dropped with a `skipped` event. `--exit-when-empty` makes it a batch or one-block run. Verification runs on a second thread against `--vk`, and also checks the committed block hash.

### `--test-service` — batch execution from disk

Executes blocks from local files without proving.

```bash
z6m_prover_airbender --test-service --start-block 24808100 --end-block 24808500 --data-dir ./temp
```

## Docker

See [docs/airbender-docker-service.md](../../docs/airbender-docker-service.md): the image `ghcr.io/erigontech/zilkworm-airbender:<commit>` runs the service from environment variables, computes the verification key into its data directory, and carries the recursion verifier programs at `/opt/z6m/fsv`.

## File structure

```
prover/prover_airbender/
  src/
    main.rs          : CLI: execute, vk, prove, verify, bench, execute-range, prove-range, prove-dir, service
    range.rs         : range proofs of the rollup guest program to the L1 wrap
    guest.rs         — the guest on Airbender's simulator (full-unsigned decoding)
    prove.rs         — ProgramProver on its own thread, rebuilt after a panic
    proof_format.rs  — proof.bin: gzip(EPROOF01 v2)
    vk.rs            — vk.bin (EVKEY001 v2) and proof verification
    public_output.rs — the block hash an input's proof must commit
    service.rs       — continuous proving service with a persistent prover
  Cargo.toml         : zksync-airbender v3 (matter-labs/zksync-airbender at 1132405b, the squash merge of PR #609) from git
  rust-toolchain.toml — nightly-2026-08-09
```
