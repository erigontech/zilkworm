<!--
Copyright 2026 The Zilkworm Authors
SPDX-License-Identifier: Apache-2.0
-->

# ZisK Backend: Status and Guide

Zilkworm runs on [ZisK](https://github.com/0xPolygonHermez/zisk) at the pinned version (the
"ZisK pin" row in §1) as a second zkVM next to SP1 Hypercube. The guest, the accelerators, the host
prover and CI are in place. Execution reproduces the native results; proving and the pilfflonk wrap
work on 1.4.0-alpha and are the base of the Gnosis rollup (`docs/rollup/`).

This guide covers building the guest and the host, checking that execution reproduces the reference
results, and proving. The GPU machine runbook is `docs/rollup/live_proving.md`.

## 1. Status

| | |
|---|---|
| evmone | `erigontech/zvm1` `port1` plus the ZisK evmone commits (submodule `third_party/evmone`) |
| ZisK pin | The pinned-version row in `docs/rollup/wrapper.md`. It governs the guest linker script, `ziskemu`, `zisk-sdk` crates, proving key and verifier contracts (`contracts/deps.lock`). Hash family blake3 (release default) |
| Guest compiler | xPack `riscv-none-elf-gcc` 15.2.0-1.1, the only version to have installed (§3.2) |

### Done

- **Guest** (`prover/guest_zisk`): freestanding C++ guest (own `_start`, newlib, vendored ZisK
  linker script). It commits the same 112-byte public values as the SP1 guest to ZisK output slots
  0-27 (see [architecture.md](architecture.md)). The `Z6M_ROLLUP` build is the rollup guest program:
  it commits the 256-byte v1 stream (`docs/rollup/public_inputs.md`) and proves an `MFBD` Gnosis
  range or an `EEZ1` batch (`docs/rollup/eez_guest.md`).
- **Host** (`prover/prover_zisk`): `z6m_prover_zisk` on `zisk-sdk` at the pinned version. It has the same CLI
  and log formats as `z6m_prover` (`setup`, `fetch`, `execute`, `prove`, `verify`, `--test-service`,
  `--service`), plus `--executor emulator|assembly|ziskemu`, `--elf`, `--proving-key` and `--remote`.
  Proof types are `compressed` (default, VadcopFinal), `minimal` and `pilfflonk`.
- **Tooling and CI**: Make targets, `tools/scripts/zisk_execute.py`, `--prover` in `eest_runner.py` and `sp1_benchmark.py`, the CI image and two execute-only workflows (§6).
- **Accelerators**: raw CSR precompiles. Every free-input (fcall) hint is verified in the guest
  (`prover/guest_zisk/src/include/zisk_precompiles.hpp`). A bad inverse, sqrt or division hint halts
  with error, so no proof exists (`verify_inv256`, `verify_inv384`, `verify_secp256k1_fp_sqrt`,
  `verify_udivrem`); a bad GLV hint (`verify_secp256k1_glv` returns false) silently falls back to
  the hint-free software split.
- **Inputs and sentinels**: the ZisK guest accepts MFBD, EJSN and (rollup build) `EEZ1` inputs; anything else yields the FAIL sentinel. A FAIL (`gas_used` = 2^64-1) or SKIP (2^64-2) run still halts successfully, so a verifier must reject publics with `gas_used` >= 2^64-2.

| Area | ZisK precompiles |
|---|---|
| keccak-f | `0x800` |
| sha256 | `0x805` |
| ADDMOD / MULMOD, modexp with operands <= 32 B | `arith256_mod` `0x802` |
| ecrecover (secp256k1) | `0x802`, `0x803`/`0x804`, fcall 3 (sqrt), fcall 2 (inverse), fcall 4 (GLV split) |
| bn254 ecadd / ecmul / ecpairing | `0x802`, `0x806`/`0x807`, `0x808`-`0x80A` |
| BLS12-381 (EIP-2537) and KZG point evaluation (patched blst) | `0x80B`, `0x80E`-`0x810`, fcall 10 (inverse) |
| blake2f | `0x819` |
| p256verify | `0x802`, `0x817`/`0x818`, fcall 5 (inverse) |
| memcpy / memmove / memset / memcmp | DMA `0x813` / `0x814` / `0x816` |
| EVM opcode arithmetic (ADD/MUL/EXP/DIV/SDIV/MOD/SMOD) | ADD `0x811`; MUL + EXP `0x801`; MOD `0x802`; DIV/SDIV/SMOD fcall 19 + `verify_udivrem` |

Still in software: ripemd160 (no ZisK precompile), identity, modexp with operands > 32 B, and blst's
256-bit Fr arithmetic and curve formulas.

### Known results

The 200-block mainnet corpus and the EEST fixtures (`eest_stable`) produce public values equal to native
`state_transition` on `ziskemu`, the host's SDK emulator and `--executor ziskemu`. Remaining failures: the
Amsterdam `tx_invalid_first_in_block` fixture (a BAL-hash mismatch that also fails on SP1) and two platform
OOMs, `static_call1_mb1024_calldepth` under `for_cancun` and `for_prague`, which need about 575 MB natively
against ZisK's fixed 512 MiB; the guest halts with error, so nothing wrong is ever proven. Never prove them.

## 2. Layout

| Path | What it is |
|---|---|
| `prover/guest_zisk/` | Guest: CMake build, toolchain file `cmake/riscv64im-zisk.cmake`, vendored `zisk.ld`, `src/` runtime and DMA stubs (`src/dma/*.s`) |
| `prover/guest_zisk/src/include/zisk_precompiles.hpp` | Shim header: CSR precompile and fcall wrappers with hint verification, included by evmone |
| `prover/prover_zisk/` | Host `z6m_prover_zisk`: a standalone crate with its own `Cargo.lock` and `target/` |
| `tools/scripts/zisk_execute.py` | Runs ziskemu or the host over a file, corpus or EEST tree and compares with native |
| `.github/docker/zisk-ci.Dockerfile`, `.github/workflows/ci-image.yml` | CI image `ghcr.io/erigontech/zilkworm-ci-zisk` (job `build-and-push-zisk`) |
| `rollup/scripts/install_zisk_gpu.sh`, `rollup/scripts/gpu_preflight.sh` | GPU machine install and read-only readiness check (§3.3) |

Make targets: `z6m_guest_zisk`, `zisk-emu-check`, `z6m_prover_zisk`, `zisk-eest`, `zisk-benchmark`, and for the rollup guest program `z6m_guest_zisk_rollup`, `zisk-emu-check-rollup`, `zisk-corpus-chiado`, `zisk-corpus-gnosis`.

## 3. Setup

Every command runs from the repository root unless it says otherwise. The reference environment is
Ubuntu 25.10, the same as the CI image (`.github/docker/ci.Dockerfile`). ZisK itself requires Ubuntu
22.04 or newer. The native build needs CMake >= 3.28 and a C++23 compiler at `/usr/bin/g++`
(validated with GCC 15.2). Older compilers are unverified.

### 3.1 Clone

Clone `erigontech/zilkworm` and run `git submodule update --init --recursive`. The evmone pin lives on
`erigontech/zvm1`; if the update fails with `not our ref`, a local `submodule.evmone.url` override points
somewhere else (fetch `port1` from zvm1 into `third_party/evmone` and update again).

### 3.2 Packages and toolchains

```sh
# Repo build deps (cf. ci.Dockerfile) plus the full ZisK list from its install guide
sudo apt-get install -y build-essential cmake ninja-build git git-lfs python3 curl nodejs npm \
  pkg-config libssl-dev protobuf-compiler libprotobuf-dev time \
  xz-utils jq qemu-system libomp-dev libgmp-dev nlohmann-json3-dev uuid-dev libgrpc++-dev \
  libsecp256k1-dev libsodium-dev libpqxx-dev nasm libopenmpi-dev openmpi-bin openmpi-common \
  libclang-dev clang gcc-riscv64-unknown-elf

# Rust; prover/ and prover/prover_zisk/ pin 1.93.1 in rust-toolchain.toml
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y

# Guest cross-compiler: xPack riscv-none-elf-gcc 15.2.0-1.1 (the CI image has the same one)
sudo npm install --global xpm@latest
xpm install @xpack-dev-tools/riscv-none-elf-gcc@15.2.0-1.1 --global --verbose
ls ~/.local/xPacks/@xpack-dev-tools/riscv-none-elf-gcc/   # 15.2.0-1.1 and nothing else
```

The Makefile prepends the **first** directory under `~/.local/xPacks/@xpack-dev-tools/riscv-none-elf-gcc/`
to `PATH`, so an older version installed next to 15.2 silently becomes the compiler. Keep only
15.2.x installed (`xpm uninstall @xpack-dev-tools/riscv-none-elf-gcc@<old> --global`), and after
any toolchain change delete `prover/guest_zisk/build` and `prover/guest_hypercube/build`: CMake
caches the compiler path on the first configure. A different compiler gives a different ELF hash and
different step counts; the public values must still match native.

The host build needs `libgmp-dev nlohmann-json3-dev nasm libsodium-dev libomp-dev libopenmpi-dev clang
libclang-dev` (as in `.github/docker/zisk-ci.Dockerfile`) and links `libiomp5.so`, `libcrypto.so` and
`libmpi.so` (`/usr/lib/x86_64-linux-gnu/openmpi/lib`).

Set `TMPDIR` to a directory on disk: `/tmp` is often tmpfs, and ziskup and the SDK write temporary files there.

### 3.3 GPU machine

`rollup/scripts/install_zisk_gpu.sh` (root, re-runnable; `--help` lists steps and variables) installs ZisK
from source at the pinned tag, the proving and pilfflonk keys and the toolchain on a fresh Ubuntu 24.04
CUDA machine; `rollup/scripts/gpu_preflight.sh` checks the result read-only. Both are used by
`docs/rollup/live_proving.md`. What they require:

| Item | Requirement |
|---|---|
| NVIDIA driver, CUDA Toolkit | 525.60.13 or newer; 12.9 or newer at `/usr/local/cuda` |
| Disk | 100 GB for a GPU-only machine (no CPU `.consttree`), 200 GB otherwise (the preflight states the thresholds) |
| RAM | About 32 GB free per worker for the ASM emulator (64 GB physical or more); 32 GB or more for the Rust emulator |
| Locked memory | `ulimit -l` `unlimited` for the `assembly` executor only (`DefaultLimitMEMLOCK=infinity` in `/etc/systemd/system.conf`, `memlock unlimited` in `/etc/security/limits.conf`) |

To install by hand instead, run ziskup of the pinned tag with `--version 1.4.0-alpha --gpu --provingkey`
(always pass `--version`: the latest release has a key and binaries that no longer match the `zisk-sdk`
version the host links), then `ziskup setup_snark` for the pilfflonk key (verifying needs node >= 18 and
`PILFFLONK_JS`). Clear `~/.zisk/cache` after any upgrade, because every setup, program VK and recurser VK
changes between releases. ziskup's own `check-setup -a` skips the recursive setups, so run
`cargo-zisk-dev check-setup --proving-key ~/.zisk/provingKey --gpu` once the key is in place. On Ubuntu 25.10
the prebuilt binaries need `libpsm2-2 libfabric1 libucx0`. Check the result:

```sh
cargo-zisk --version                            # 1.4.0-alpha [gpu] (...)
ziskemu --version                               # ziskemu 1.4.0-alpha (64a1f16 <build timestamp>)
ls ~/.zisk/provingKey/pilout.globalInfo.json    # the file z6m_prover_zisk checks for
```

To get only the emulator, build `ziskemu` from a checkout of the pinned tag
(`MKDIR_P="mkdir -p" cargo build --release --locked -p ziskemu`) and point the make targets at it with
`ZISKEMU=` (default: `ziskemu` on `PATH`).

### 3.4 Host prover with GPU support

`make z6m_prover_zisk` builds the default **CPU-only** host (crate feature `cpu-only`). For GPU, build
the guest first, then the host with the `gpu` feature (add `resident` for the resident prover the prove
server uses):

```sh
make z6m_guest_zisk
export CUDA_ARCHS=$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader | head -1 | tr -d .)
(cd prover/prover_zisk && cargo build --release --no-default-features --features gpu)
```

`CUDA_ARCHS` must name the card (89 = Ada, 90 = Hopper, 120 = RTX 50xx). Both builds write the same
`prover/prover_zisk/target/release/z6m_prover_zisk`, so `make z6m_prover_zisk` replaces a GPU binary with
the CPU one. `CPU-only support (CUDA not detected)` in the `proofman-starks-lib-c-*` build output means
cargo did not find `nvcc`.

## 4. Build and Execute Sanity

Reproduce the reference results before proving.

```sh
# Inputs: the 200-block corpus (raw RLP -> MFBD) and the EEST fixtures
curl -L -o temp/200_benchmark_blocks.tar.gz \
  https://github.com/erigontech/zilkworm-testdata/releases/download/benchmark-200-spread/200_benchmark_blocks.tar.gz
tar xzf temp/200_benchmark_blocks.tar.gz -C temp && rm temp/200_benchmark_blocks.tar.gz
make sp1-benchmark-corpus   # -> temp/200_benchmark_blocks_mfbd_v2/<N>/flatWitnessBundle<N>.mfbd
make eest-mfbd-build        # -> test-fixtures-cache/mfbd-<hash>/blockchain_tests

# Guest and native reference. Both default USE_HASH_KEY=ON; `make z6m_guest_zisk ZISK_USE_HASH_KEY=OFF` opts out.
make z6m_guest_zisk
cmake -DCMAKE_BUILD_TYPE=Release -B build -G Ninja -S . -DUSE_HASH_KEY=ON && cmake --build build --target state_transition
```

Three blocks under `ziskemu` (smallest, first, heaviest):

```sh
python3 tools/scripts/zisk_execute.py --elf prover/guest_zisk/build/z6m_guest.elf \
  --dir temp/200_benchmark_blocks_mfbd_v2 --filter '^(24545295|24491136|24521911)/' \
  --native build/zilk_core/dev/cli/state_transition --ziskemu ziskemu -j 3 --log-dir <log-dir>
```

Expect `Total: 3, Passed: 3, ... Mismatch: 0, Error: 0`. Full runs: `make zisk-emu-check` (200 blocks, `ziskemu` from `PATH`, corpus from `BENCH_CORPUS_DIR`) and the
same `zisk_execute.py` command with `--eest-dir test-fixtures-cache/mfbd-<hash>/blockchain_tests -j "$(nproc)"`
(the two `static_call1_mb1024_calldepth` OOMs report Error and the script exits 1).

Host prover (CPU or GPU build, execute needs no key):

```sh
P=prover/prover_zisk/target/release/z6m_prover_zisk
$P --executor ziskemu execute --file-name temp/200_benchmark_blocks_mfbd_v2/24545295/flatWitnessBundle24545295.mfbd
# "Executed block 0 (gas_used=..., cycles=..., ...)" and a "Public Values: 0x..." line
make zisk-eest ZISK_EXECUTOR=ziskemu      # EEST via eest_runner.py; skips fixtures > 20 MB like the SP1 runner
make zisk-benchmark ZISK_EXECUTOR=ziskemu # 200 blocks via sp1_benchmark.py
```

The rollup guest program is built with `make z6m_guest_zisk_rollup` (`prover/guest_zisk/build-rollup`);
`make zisk-emu-check-rollup` runs `zisk_execute.py --v1` on it (`ROLLUP_CHAIN=chiado|gnosis`, with
`GNOSIS_SAMPLES` and `GNOSIS_SAMPLE_BLOCK` for Gnosis). `zisk-corpus-chiado` and `zisk-corpus-gnosis` write
rollup corpora from sample directories.

## 5. Proving

`prove` runs setup itself, verifies the new proof before saving it, and appends a line to
`<data-dir>/provingLogs.log` (default `temp/provingLogs.log`). `verify` needs the program VK from
the setup cache (`~/.zisk/cache`), so run `setup` once per ELF. Each `prove` process loads the
proving key again, so prove a corpus with the offline loop below rather than one process per block.

```sh
export TMPDIR=<directory on disk> RUST_LOG=info
P=prover/prover_zisk/target/release/z6m_prover_zisk
mkdir -p temp/proofs
$P setup                                             # ROM setup + program VK

F=test-fixtures-cache/mfbd-<hash>/blockchain_tests/for_osaka/ported_static/stExample/add11/add11.mfbd
$P prove --file-name $F --proof-path temp/proofs/add11.bin
$P verify --proof-path temp/proofs/add11.bin
```

The offline loop proves every bundle under `<data-dir>/blocks/<N>/` in one process
(`$P --test-service --data-dir <data-dir> --start-block A --end-block B --prove-every 1`; proofs in
`<data-dir>/<N>/proof<N>.bin`). Blocks missing from the range are skipped.
A failed proof is logged (`FAILED to prove block N`) and the loop goes on. An input much heavier than the
corpus may need `max_streams` or `minimal_memory` (`zisk_sdk::EmbeddedOpts`), which the host does not
expose. `--executor assembly` (global flag, before the subcommand; needs 64 GB RAM or more) and `--remote URL`
(a ZisK coordinator) are untested. Rollup proving through the prove server is
`docs/rollup/live_proving.md`.

**Failure modes:**

| Symptom | Cause and fix |
|---|---|
| `ZisK proving key not found at .../provingKey` | The host checks for `pilout.globalInfo.json` before it loads the SDK. Install the key (§3.3) or pass `--proving-key DIR`. `execute` and `--test-service` need no key. |
| Failures locking or mapping memory, mostly with `assembly` | `ulimit -l` is not unlimited (§3.3). |
| `program VK unavailable (...); run z6m_prover_zisk setup` | `verify` ran before `setup` for this ELF. |
| `EmulationNoCompleted` / `did not finish within N steps` | The default step cap is 2^36-1. For `zisk_execute.py`, raise the cap with `--max-steps N`, which is passed as `ziskemu -n`. |
| Panic or `FAILED` on a guest abort (OOM, bad hint, `fatal()`) | On execute, zisk-sdk's count phase panics and poisons its client. The host catches the panic, reports `FAILED`/`execution failed`, rebuilds the client and continues. `--executor ziskemu` reports `guest aborted` instead. The prove path does not catch this (unverified), so never prove the 2 OOM fixtures. |

## 6. CI

The CI image `ghcr.io/erigontech/zilkworm-ci-zisk` (job `build-and-push-zisk` of `ci-image.yml`, run with
`gh workflow run ci-image.yml --repo erigontech/zilkworm --ref <branch>`) is the base image plus the ZisK apt
deps, Rust 1.93.1 and `cargo install --git ... --tag <pinned version> ziskemu` (the tag in
`.github/docker/zisk-ci.Dockerfile`); rebuild it whenever the pin moves. The two workflows trigger on push
and pull requests to `master`, `main` and `release/*` (path-filtered) and on `workflow_dispatch`.

| Workflow | What it does |
|---|---|
| `zisk-eest.yml` | `make z6m_prover_zisk`; prepares **`eest_stable`** MFBD fixtures (same corpus as `hypercube-eest.yml`); runs `eest_runner.py --prover ... --max-parallel $(nproc) --ram-per-instance 4 --shard-timeout 5400 --fail-threshold 5` with `Z6M_ZISK_EXECUTOR=ziskemu`. |
| `zisk-benchmark.yml` | `make z6m_prover_zisk`; downloads the raw 200 blocks from `zilkworm-testdata`, regenerates the corpus, and runs `sp1_benchmark.py --prover ... --ram-per-instance 4` on the `ziskemu` executor. It fails on any FAILED or SKIPPED block or a short count. |

Both workflows are **execute-only**: no proving key, no GPU, no proofs. The CI image has GCC 15.2.0-1.1, so CI's ZisK ELF matches a local one built from the same tree.

## 7. Known Issues and Gotchas

- **`ebreak`.** 1.4 traps on `ebreak`, `unimp` and read-only CSR writes. `zisk_postlink.py` rewrites every
  `ebreak` in the linked ELF to `0xFFFFFFFF` (ZisK's halt-with-error word), checks ISA, layout and memory-map
  symbols, and on a violation renames the ELF to `*.rejected` and fails the build.
- **Re-patching blst.** ExternalProject does not track `patch_blst_zisk.sh`. After editing it, run
  `rm -rf prover/guest_zisk/build/deps/src/blst*` (`blst`, `blst-stamp`, `blst-build`), because
  otherwise a stale unpatched blst builds silently. Check that
  `grep -c ZISK prover/guest_zisk/build/deps/src/blst/src/vect.h` is non-zero. The same stamp ignores
  changed `CMAKE_C_FLAGS`.
- **ziskemu quirks.** It has no `-u` flag (only the ASM emulator has one). A halt-with-error (trap) or a non-zero
  guest exit makes it **exit non-zero** and write no `-o` file; `zisk_execute.py` classifies these runs as ERROR.
- **512 MiB RAM.** 1.4 reserves 192 KiB for its library RAM (`_heap_top` `0xBFFC_0000`); input is up to 2 GB at `0x1000_0000` and the ROM sits at `0x9000_0000` (`core/src/mem.rs@v1.4.0-alpha:116-122,205`). The 2 OOM fixtures are the only inputs above the limit.
- **4 MiB fixed stack.** An overflow writes below `0xA0000000`; ziskemu panics (rc 101).
- **libffi-sys when building ZisK crates from source.** On hosts whose `mkdir`/`cp` are uutils
  (Ubuntu 25.10), libffi's configure fails with `../install-sh: Permission denied`. Set
  `MKDIR_P="mkdir -p"`. `prover/prover_zisk/.cargo/config.toml` and the CI Dockerfile already do.
- **`-march`.** Keep `-march=rv64im_zicsr_zba_zbb_zbs_zbkb`: with xPack GCC, `rv64ima*` selects a
  libgcc multilib without M.
- **Memory map drift.** On a ZisK bump, re-vendor `zisk.ld` and `src/dma/*.s`. A stale memory map
  produces an all-zero output silently, which `zisk_execute.py` reports as ERROR.
- **`hashtable_policy.cpp` replaces libstdc++'s rehash decision.** The soft-float `double` computation in
  `_Prime_rehash_policy::_M_need_rehash` costs about 950 instructions per container growth on rv64im; the
  file's integer formulas reproduce libstdc++'s bucket counts and rehash points exactly for the default
  `max_load_factor` 1.0. The link wraps the symbol (`-Wl,--wrap` in `prover/guest_zisk`'s CMakeLists.txt);
  any other load factor goes to the real function.

## 8. Open Items

Expose `max_streams` / `minimal_memory` on the host; try `--executor assembly`, `mpirun` and `--remote`; handle the 2 OOM fixtures (exclusion list, or evmone memory retention).

## 9. Validation Policy

Every commit runs the legs below, including docs-only and ZisK-only commits, sequentially (legs 1 and 2 both
reconfigure `build/`). Rebuild the guest and prover first so leg 3 never measures a stale guest.

```sh
make z6m_prover                                         # SP1 guest + host, fresh
sha256sum prover/guest_hypercube/build/z6m_guest.elf    # leg 0: unchanged by ZisK-only commits
make eest-blockchain-tests                              # leg 1: all EEST fixtures and unit tests pass
tools/scripts/release_state_root_check.sh --dir temp/200_benchmark_blocks_mfbd_v2 -l <log-dir>
                                                        # leg 2: 200/200, 0 state-root mismatches
python3 tools/scripts/sp1_benchmark.py --dir temp/200_benchmark_blocks_mfbd_v2
                                                        # leg 3: 200 records, 0 failed blocks
```

- **Leg 0** needs xPack GCC 15.2.0-1.1 and nothing older installed (§3.2). ZisK code sits behind
  `ZISK` gates, so the SP1 ELF must not change.
- **Commits that touch the ZisK guest, shims or evmone ZisK code** must also pass `make zisk-emu-check`
  (200/200) and the full EEST `zisk_execute.py` run from §4. Report the raw step totals.
