# Live proving runbook for the M6 GPU box

How to replace every mock in the Gnosis rollup slice with real ZisK proofs and the real verifier. The steps have never run: no GPU box, no `cargo-zisk` and no proving key were available while this was written. Every command is checked against the ZisK 1.3.2-alpha source (`path@v1.3.2-alpha:lines`, commit `1e22630bb7e143c30705a1603ed87cfd3da8c6ec`) or against a file of this tree. A step that could not be checked carries `(unverified, Un)`, and section "Unverified items" lists each one. Related records: `docs/rollup/public_inputs.md`, `aggregator.md`, `wrapper.md`, `settlement.md`, `driver.md`, `keyed_hash.md`, `docs/zisk-docs.md`.

## M6 proves an echo guest first, then a real Chiado range

| Item | State today | State after M6 |
|---|---|---|
| Leaf program | Rollup ELF under `ziskemu` only (`rollup/leaf/z6m_zisk_leaf.sh`, e2e default since M5 part 2). Never proven | Proven with VadcopFinal on the GPU |
| Folds | C++ rule and circom witness generator in the mock backend | `cargo-zisk aggregate` on the Recurser |
| Wrap | Mock proof words (`GNL3-MOCK-PROOF-V1` plus the digest) | PLONK on BN254 (`cargo-zisk wrap --plonk`) |
| Verifier | `MockZiskVerifier`, anvil (chain 31337) only | Upstream `ZiskVerifier` behind `ZiskVerifierAdapter` |
| Keys | `--test-keys` (fake leaf VK and recurser VK, real rootC) | Real leaf VK, real recurser VK, `getRootCVadcopFinal()` |
| Driver backend | `--backend mock`. `--backend zisk` is a stub that fails at the first leaf | Manual sequence below until the backend lands |
| Allow-list | `z6m_gnosis_leaf` named in the TOML, VK never derived | VK derived, baked into the recurser, equal to `leafProgramVK` |

| Stage | Guest | Purpose |
|---|---|---|
| 0, echo | Upstream `examples/recurser/l2/guest`: reads stdin and commits it verbatim (`examples/recurser/l2/guest/src/main.rs@v1.3.2-alpha`). Input is one 256-byte v1 stream | Proves Recurser, PLONK wrap, calldata conversion and contracts without the rollup ELF |
| 1, real | Rollup ELF (`make z6m_guest_zisk_rollup`) on real Chiado blocks | The M6 exit gate |

| Label | Meaning |
|---|---|
| ZisK version | 1.3.2-alpha. It fixes GHSA-3j5v-j2rm-9c5f, which affects 1.3.1-alpha |
| Demo-grade | The slice stays demo-grade until the 1.4.0 migration. 1.4.0-alpha fixes further constraint bugs but rewrites the precompile ABI and drops bundled PLONK keys (`docs/rollup/wrapper.md`) |
| Scope of the claim | The contract proves execution, not consensus (`docs/rollup/settlement.md`) |

## Shell variables used by every command

Run once per shell. `REPO` is a checkout of this repository at the commit being proven, with submodules.

```
export REPO=/path/to/zilkworm
export ZISK_HOME=$HOME/.zisk
export OUT=$REPO/temp/runtime/m6
mkdir -p $OUT/tmp && export TMPDIR=$OUT/tmp
export ELF=$REPO/prover/guest_zisk/build-rollup/z6m_guest.elf
export ZISKEMU=$ZISK_HOME/bin/ziskemu
export P=$REPO/prover/prover_zisk/target/release/z6m_prover_zisk
export PATH=$ZISK_HOME/bin:$PATH
```

| Variable | Why |
|---|---|
| `TMPDIR` on disk | `/tmp` is often tmpfs, and ziskup and the SDK write large temporary files there (`docs/zisk-docs.md` section 3.5). `temp/` is git-ignored |
| `ZISK_HOME` | Default `~/.zisk`. ZisK resolves `provingKey`, `provingKeySnark`, `cache` and `recurser` below it, and `ZISK_CACHE_DIR` overrides `cache` (`common/src/paths.rs@v1.3.2-alpha:41-65`) |

## The reference machine has one 32 GB GPU and about 100 GB of disk

| Item | Requirement | Source |
|---|---|---|
| OS | Linux x86_64, Ubuntu 22.04 or newer | `book/getting_started/installation.md@v1.3.2-alpha:7,24` |
| NVIDIA driver | 525.60.13 or newer | `installation.md@v1.3.2-alpha:17` |
| CUDA Toolkit | 12.9 or newer, needed to build the `zisk-sdk` GPU host. `nvcc` at `/usr/local/cuda/bin/nvcc` or on `PATH` | `installation.md@v1.3.2-alpha:18`, `docs/zisk-docs.md` section 3.3 |
| GPU, reference | One RTX 5090 (32,607 MiB), driver 595.71.05, CUDA 13.2. Peak VRAM 31.6 GB of 32.6 GB on mainnet blocks of up to 218 M steps (ZisK 1.3.1-alpha) | `docs/zisk-docs.md` section 5.1 |
| GPU, minimum | Not stated upstream. The 31.6 GB VRAM peak was measured on mainnet blocks; Chiado blocks are 0.4 to 2.2 M steps (`M3/STATUS.md`) | none |
| CPU | Reference: Ryzen 9 7945HX, 32 threads. Minimum not stated upstream | `docs/zisk-docs.md` section 5.1 |
| RAM | About 25 GB per prover process (ZisK docs, as quoted in `docs/zisk-docs.md` section 3.5). Observed peak RSS 32.2 GB on 1.3.1-alpha. The Rust emulator needs 32 GB or more; the ASM emulator 64 GB or more. Recurser and wrap memory: not stated upstream | `docs/zisk-docs.md` sections 3.5, 5.1 |
| Locked memory | `ulimit -l` unlimited, only for the `assembly` executor | `docs/zisk-docs.md` section 3.4 |
| Proving key download | 5.1 GB (`zisk-provingkey-1.3.2-alpha.tar.gz`) | `docs/zisk-docs.md` section 3.5 |
| Proving key on disk | 15 GB extracted, 21 GB after constant-tree generation. Measured on 1.3.1-alpha; 1.3.2-alpha not measured | `docs/zisk-docs.md` section 3.6 |
| PLONK key | 21.9 GB download, about 50 GB on disk (ZisK docs, as quoted) | `docs/zisk-docs.md` section 3.5 |
| Planning figure for all keys | About 71 GB | `docs/rollup/wrapper.md` |
| Recurser artifacts, ROM cache | Not stated upstream. Record `du -sh $ZISK_HOME/recurser $ZISK_HOME/cache` after setup | none |
| Leaf proof size | 415,300 bytes (VadcopFinal, mainnet block, 1.3.1-alpha). Recurser proof size not stated | `docs/zisk-docs.md` section 5.1 |

The ZisK 1.3.2-alpha setup version is `1.3.2-alpha` (`setup/Cargo.toml@v1.3.2-alpha`, `setup/src/lib.rs@v1.3.2-alpha:6-31`). A key of another setup version is refused.

## The install pins ZisK, the key and the PLONK key at 1.3.2-alpha

Commands follow `docs/zisk-docs.md` sections 3.2 to 3.7. Those were run on 1.3.1-alpha; the `--version 1.3.2-alpha` flag itself is checked in `ziskup/ziskup@v1.3.2-alpha:71-74` (unverified on a real install, U1).

| Step | Command |
|---|---|
| Distro libraries | `sudo apt-get install -y xz-utils jq curl build-essential qemu-system libomp-dev libgmp-dev nlohmann-json3-dev protobuf-compiler uuid-dev libgrpc++-dev libsecp256k1-dev libsodium-dev libpqxx-dev nasm libopenmpi-dev openmpi-bin openmpi-common libclang-dev clang gcc-riscv64-unknown-elf libpsm2-2 libfabric1 libucx0` (list from `installation.md@v1.3.2-alpha:29-32` plus the three libraries `docs/zisk-docs.md` section 3.6 needed on Ubuntu 25.10) |
| Pinned installer | `mkdir -p ~/.zisk/bin && curl -L https://raw.githubusercontent.com/0xPolygonHermez/zisk/v1.3.2-alpha/ziskup/ziskup -o ~/.zisk/bin/ziskup && chmod +x ~/.zisk/bin/ziskup` |
| Binaries and key | `cd $OUT && ~/.zisk/bin/ziskup --version 1.3.2-alpha --gpu --provingkey` (the key tarball downloads into the current directory) |
| Constant trees and aggregation setups | `cargo-zisk-dev check-setup --proving-key $ZISK_HOME/provingKey --gpu`. Run it without `-a`: in this release `-a` means `--no-aggregation` (`cli/src/commands/dev/check_setup.rs@v1.3.2-alpha:25-27`), and ziskup passes `-a` (`docs/zisk-docs.md` section 3.6) |
| PLONK key | `ziskup setup_snark` (downloads `zisk-provingkey-plonk-1.3.2-alpha.tar.gz`, md5-checked, extracts to `$ZISK_HOME/provingKeySnark`; `ziskup/ziskup@v1.3.2-alpha:948-972,1109-1159`) |
| PLONK key check | `cargo-zisk-dev check-setup --proving-key $ZISK_HOME/provingKey --proving-key-plonk $ZISK_HOME/provingKeySnark --plonk --gpu` (flags: `check_setup.rs@v1.3.2-alpha:19-31`) |
| Recurser helper trees | See the recurser setup section: the Recurser setup needs a `pil2-proofman` tree and `circom` |

| Verify | Command | Expected |
|---|---|---|
| Binary version | `cargo-zisk --version` | `1.3.2-alpha [gpu]` (`installation.md@v1.3.2-alpha:81-84`) |
| Emulator version | `ziskemu --version` | `ziskemu 1.3.2-alpha (1e22630 ...)` (`docs/zisk-docs.md` section 3.6) |
| Bundle | `cat $ZISK_HOME/.zisk-bundle` | `version=1.3.2-alpha`, `variant=gpu` |
| Key setup version | `jq -r .setupVersion $ZISK_HOME/provingKey/pilout.globalInfo.json` | `1.3.2-alpha` (`setup/src/lib.rs@v1.3.2-alpha:16-31`) |
| Key integrity | `ziskup` runs `md5sum -c` on the tarball and its `.md5`. No SHA-256 or signed key hash is published upstream. Record `sha256sum` of each tarball and of `pilout.globalInfo.json` in the run log | `ziskup/ziskup@v1.3.2-alpha:948-956` |
| Host sees the key | `ls $ZISK_HOME/provingKey/pilout.globalInfo.json` | The file `z6m_prover_zisk` checks (`prover/prover_zisk/src/service.rs:245-265`) |

Notes on the PLONK key: it is built from a universal SRS (`powersOfTau28_hez_final_24.ptau`), but the provenance of the keys that `ziskup setup_snark` ships is unconfirmed (`docs/rollup/wrapper.md`). Resolve it before any public claim.

### Tool equivalents of `tools/env.sh`

The machine that built this slice keeps circom, snarkjs and Foundry under one tools directory `T` (`tools/VERSIONS.md` there). The GPU box needs the same versions.

| Tool | Version | Install | Needed for |
|---|---|---|---|
| circom | 2.2.3 | `git clone --depth 1 --branch v2.2.3 https://github.com/iden3/circom $T/src/circom && cargo install --locked --path $T/src/circom/circom --root $T/circom` | Recurser setup (ZisK shells out to `circom`), `run_vectors.sh` |
| snarkjs | 0.7.6 | `npm install --prefix $T/snarkjs snarkjs@0.7.6` | `run_vectors.sh` only |
| foundryup | 2.0.0 | `HOME=$T/home FOUNDRY_DIR=$T/foundry sh foundryup-install.sh -y` (installer from https://foundry.paradigm.xyz) | Contracts |
| forge, cast, anvil | 1.10.1 (7c15a1dd0c) | `HOME=$T/home FOUNDRY_DIR=$T/foundry $T/foundry/bin/foundryup --install v1.10.1` | Contracts, anvil |

Put them on `PATH`: `export PATH=$T/circom/bin:$T/snarkjs/node_modules/.bin:$T/foundry/bin:$PATH`.

## The leaf is the rollup ELF with a pinned hash

Pins: the rollup guest build needs xPack `riscv-none-elf-gcc` 15.2.0-1.1 as the only installed version (`docs/zisk-docs.md` section 3.2), and the evmone submodule checked out at the gitlink.

| Step | Command |
|---|---|
| Submodules | `git -C $REPO submodule update --init third_party/evmone` |
| evmone equals the gitlink | `test "$(git -C $REPO/third_party/evmone rev-parse HEAD)" = "$(git -C $REPO ls-tree HEAD third_party/evmone \| awk '{print $3}')" && echo ok` |
| Build the ELF | `cd $REPO && make z6m_guest_zisk_rollup ZISK_GCC_BIN=$HOME/.local/xPacks/@xpack-dev-tools/riscv-none-elf-gcc/15.2.0-1.1/.content/bin` |
| Hash | `sha256sum $ELF` |
| Reproducibility | `rm -rf "${REPO:?}/prover/guest_zisk/build-rollup" && make -C $REPO z6m_guest_zisk_rollup ZISK_GCC_BIN=<same>` then `sha256sum $ELF` again. Both hashes must match |

| Fact | Detail |
|---|---|
| Target | `z6m_guest_zisk_rollup` runs `make z6m_guest_zisk ZISK_BUILD_DIR=prover/guest_zisk/build-rollup Z6M_ROLLUP=ON` (`Makefile:187-188`); no `Z6M_CHAIN`, one ELF serves Chiado and Gnosis |
| Pinned options | `USE_HASH_KEY` and `Z6M_KEYED_HASH` are ON in rollup builds (`Makefile:142` `ZISK_USE_HASH_KEY ?= ON`, `cmake/z6m_rollup.cmake:24` `set(Z6M_KEYED_HASH ON ...)`, `docs/rollup/keyed_hash.md`) |
| Expected sha256 | `2f20d4a807a0a99ff203d61f05cd283e84a1dd82a9221377ddc7f82f155a0a5b` with evmone `80f227e02` (`docs/rollup/aggregator.md`). It holds on the build machine; a different checkout, evmone or compiler gives another ELF (unverified on the GPU box, U14) |
| On a mismatch | The ELF is another program with another VK. Stop. Find the cause (compiler version, submodule, commit) before deriving any key. A deliberate change is allowed, but the new hash and the commit go into the run log, and every key below is derived from that ELF |
| Default ELF | `prover/guest_zisk/build/z6m_guest.elf` is the non-rollup guest. The leaf script and the settlement path refuse its output |

### The host embeds the default ELF, so always pass `--elf`

| Fact | Detail |
|---|---|
| Build, CPU | `make z6m_prover_zisk` builds `z6m_guest_zisk` first, then `cargo build --release` in `prover/prover_zisk` with the `cpu-only` default feature (`Makefile:223-224`) |
| Build, GPU | `(cd $REPO/prover/prover_zisk && CUDA_ARCHS=120 cargo build --release --no-default-features --features gpu)` after `make z6m_guest_zisk ZISK_GCC_BIN=<same as the leaf build>` (`build.rs` embeds the default `prover/guest_zisk/build/z6m_guest.elf`, not the rollup one); `CUDA_ARCHS` optional (89 Ada, 90 Hopper, 120 RTX 50xx). Running `make z6m_prover_zisk` afterwards replaces the GPU binary with the CPU one (`docs/zisk-docs.md` section 3.7) |
| Embedded ELF | `build.rs` embeds `prover/guest_zisk/build/z6m_guest.elf`, the default non-rollup ELF (`prover/prover_zisk/build.rs`) |
| Rollup use | Pass `--elf $ELF --rollup-v1 --rollup-chain-id <10200 or 100>` before the subcommand (or `Z6M_ZISK_V1=1` and `Z6M_ZISK_V1_CHAIN_ID`; the chain id is required in v1 mode). Without `--elf` the host runs the embedded default ELF, and without `--rollup-v1` it parses the 112-byte layout (`prover/prover_zisk/src/main.rs:130-137`) |

## The leaf VK is the Merkle root of the ELF's ROM trace

| Step | Command |
|---|---|
| Setup and VK, our host | `$P --rollup-v1 --elf $ELF setup` prints `Setup complete; program VK: [l0, l1, l2, l3]` (4 decimal u64 limbs; `prover/prover_zisk/src/main.rs:329-336`) |
| Setup, stock CLI | `cargo-zisk setup -e $ELF` caches ROM and verkey, prints "Program name" and "Hash ID" (blake3 of the ELF), not the VK (`cli/src/commands/user/embedded/setup.rs@v1.3.2-alpha:87-128`) |
| Cache file | `$ZISK_HOME/cache/<hash id>_<pilout hash>_<rows>_<hash tag>_<blowup>_<arity>.verkey.bin`, 32 bytes, four little-endian u64 (`rom-setup/src/rom_merkle.rs@v1.3.2-alpha:101-108`, `utils.rs:35-51`). `$ZISK_CACHE_DIR` overrides the directory |
| Needs no GPU | `setup` has no `-g` flag; the step reads only the small metadata files of the proving key (analysis in `M3/logs/B0_facts.md` section 1, whether the native library touches `.const` files is not verified) |

Print the VK as the contract's `bytes32` (4 u64 big-endian, limb 0 first; `docs/rollup/public_inputs.md` row 8):

```
# from the decimal limbs printed by setup
python3 -I -c 'import sys; print("0x" + "".join("%016x" % int(x) for x in sys.argv[1:5]))' l0 l1 l2 l3
# from the cache file
python3 -I -c 'import struct, sys; print("0x" + "".join("%016x" % x for x in struct.unpack("<4Q", open(sys.argv[1], "rb").read(32))))' $ZISK_HOME/cache/<hash id>_..._.verkey.bin
```

Both forms were checked against the known `rootCVadcopFinal` limbs `7720455071669353216, 17350242473202279177, 12167441154672932695, 6676005994927600229`, which print as `0x6b2490fba336fb00f0c8719a961de309a8db6f43a9bfb7575ca5f014d609b265`. Record the result as `LEAF_VK`:

```
export LEAF_VK=0x...        # 66 characters
```

Cross-check later with the `programVK` field of `export-solidity-calldata` on any PLONK proof of the leaf.

## One leaf proves in VadcopFinal and matches the native stream

Inputs are the per-block `block.mfbd` files the driver writes (`<store>/10200/jobs/block/<n>/block.mfbd`, `docs/rollup/driver.md`), or an MFBD corpus from `make zisk-corpus-chiado CHIADO_SAMPLES=<dir> CHIADO_FROM=<a> CHIADO_TO=<b> CHIADO_CORPUS_DIR=<out>` (`Makefile:188-190`, `tools/scripts/chiado_corpus.sh`, output `<out>/<n>/flatWitnessBundle<n>.mfbd`). Cached Chiado witnesses are listed in `docs/rollup/driver.md`.

| Step | Command |
|---|---|
| Pick a block | `export MFBD=<path>/block.mfbd` (or `flatWitnessBundle<n>.mfbd`), `export N=<block number>` |
| Framed input | `$P --rollup-v1 --elf $ELF --executor ziskemu execute --file-name $MFBD --save-input $OUT/leaf.in` (writes `[u64 len][raw][pad8]`, the input of `ziskemu -i` and `cargo-zisk prove -i`; `docs/zisk-docs.md` section 5, `prover/prover_zisk/src/service.rs:663`) |
| Native reference | `$REPO/build-zisk-ref-rollup/zilk_core/dev/cli/state_transition $MFBD`, after `make zisk-rollup-ref` (prints `Public Values: 0x<512 hex>`; `tools/scripts/zisk_execute.py:65`) |
| Emulator stream | `$REPO/rollup/leaf/z6m_zisk_leaf.sh --elf $ELF --mfbd $MFBD --witness-json /dev/null --out $OUT/leaf.stream --chain-id <10200 or 100>` with `ZISKEMU` set (the chain id the stream must carry) |
| Prove, host | `RUST_LOG=info $P --rollup-v1 --elf $ELF prove --file-name $MFBD --proof-path $OUT/leaf.proof` (default `--proof-type compressed` is VadcopFinal, `service.rs:268-271`; never run on the rollup ELF, U15) |
| Prove, stock CLI | `cargo-zisk prove -g -e $ELF -i file://$OUT/leaf.in -o $OUT/leaf.cli.proof -y` (no `--minimal`, no `--plonk`: neither flag means VadcopFinal; `embedded/prove.rs@v1.3.2-alpha:18-97`, `proof.rs:15-24`). `-g` exists only in GPU builds |
| Verify | `$P --rollup-v1 --elf $ELF verify --proof-path $OUT/leaf.proof` (needs the setup step above) or `cargo-zisk verify -p $OUT/leaf.cli.proof` (`verify.rs@v1.3.2-alpha:12-26`) |

Checks, all required before the proof goes into a fold:

| Check | How | Pass |
|---|---|---|
| Publics equal the emulator stream | The host prints `public values v1: chain_id=... anchor=<n-1>:0x... terminal=<n>:0x...`. Print the same fields of `$OUT/leaf.stream` with the script below | Fields identical |
| Emulator stream equals native | Compare `xxd -p -c 256 $OUT/leaf.stream` with the 512 hex characters after `Public Values: 0x` in the native line | Equal. The 200-block gate for this is `make zisk-emu-check-rollup` |
| Outcome is `Passed` | The host line `Proved block ... (Passed)` | `Passed`. `Failed` is an all-zero stream. With C5b (`91d749c1b`) `prove_block` stops with an error before saving unless the outcome is `Passed`, so a failed run leaves no proof file. The stock `cargo-zisk prove` has no such check: verify its publics by hand (all-zero or wrong schema or chain id means failed) |
| Steps equal `ziskemu` | `cycles=` in the host line against `ziskemu -m` output | Equal (held on all 200 mainnet blocks on 1.3.1-alpha, `docs/zisk-docs.md` section 5.1) |

```
python3 -I - $OUT/leaf.stream <<'PY'
import sys
s = open(sys.argv[1], "rb").read()
assert len(s) == 256
u64 = lambda o: int.from_bytes(s[o:o + 8], "little")
print(f"chain_id={u64(4)} anchor={u64(12)}:0x{s[20:52].hex()} anchor_root=0x{s[52:84].hex()} "
      f"terminal={u64(84)}:0x{s[92:124].hex()} terminal_root=0x{s[124:156].hex()}")
PY
```

| Expected cost | Value |
|---|---|
| Chiado leaf steps | 104,185,610 over blocks 24294600..24294799, maximum 1.37 M per block (`M3/STATUS.md` C1, C4) |
| Chiado leaf proving time | Not measured. The smallest mainnet block (4.48 M steps) took 8.8 s of proving on one RTX 5090 on 1.3.1-alpha, with about 20 s of key load per process (`docs/zisk-docs.md` section 5.1). Expect the same order per Chiado block (unverified, U9) |

To prove many blocks in one process, use `--test-service --prove-every 1` on a `blocks/<n>/` directory (`docs/zisk-docs.md` section 5.1); add `--rollup-v1 --elf $ELF` (this flag combination is unverified, U10).

## The fold needs the recurser built for exactly one leaf ELF

### The recurser setup resolves the leaf by bin target name

| Fact | Detail |
|---|---|
| Config | `rollup/circuits/aggregations/gnosis.toml`: `programs = ["z6m_gnosis_leaf"]`, `n-publics-agg = 64`, `free-inputs = 0` |
| Resolution | The TOML's grandparent directory is the guest workspace (`rollup/circuits/`). The name is a bin target there; the ELF is read from `<cargo target dir>/elf/riscv64ima-zisk-zkvm-elf/release/<name>` (release profile only: the CLI maps the name for release and falls back to debug only if `cargo metadata` fails, so staging into debug has no effect; `recurser_common.rs@v1.3.2-alpha:29-46`, `ziskbuild/src/build.rs:220-277`) and its VK is derived from the cache (`cli/src/commands/user/recurser_common.rs@v1.3.2-alpha:17-66`, `ziskbuild/src/aggregation.rs@v1.3.2-alpha:159-230`) |
| Staging | `rollup/circuits/stage_leaf_elf.sh <ELF>` copies our ELF to that path and runs `check_config.sh` |
| Every command re-resolves | `setup --aggregation` and every `aggregate` call re-read the staged ELF through `resolve_recurser` (`embedded/aggregate.rs@v1.3.2-alpha:76`). The staged ELF must therefore be the one whose proofs you fold, for the whole stage |
| Staging trap | Stage after any `cargo build` or `cargo-zisk build` in `rollup/circuits/`: the stub bin writes to the same `release/z6m_gnosis_leaf` path and silently replaces the staged ELF. Re-run `stage_leaf_elf.sh` and compare the printed sha256 before every `setup --aggregation` and every `aggregate` batch |

| Allow-list rule | Detail |
|---|---|
| Exactly one entry | The leaf VK must equal the contract's `leafProgramVK`. `check_config.sh` enforces one non-placeholder entry that is a bin target. It checks the name only |
| Empty or absent list | The Recurser accepts leaves from any program (`ziskbuild/src/aggregation.rs@v1.3.2-alpha:11-15`). Never run setup with an empty list |
| Folds are exempt | Only leaves are checked. The contract's `(recurserVK, recurserVK)` pin covers folds (`docs/rollup/aggregator.md`) |

### The recurser setup needs the proving key, circom and a pil2-proofman tree

| Need | Detail |
|---|---|
| Vadcop final key files | `<provingKey>/<name>/vadcop_final/vadcop_final.{verkey.json,starkinfo.json,verifierinfo.json}` and `pilout.globalInfo.json`. Missing files stop setup with "Run `setup-final` first" (`recurser/src/setup/command.rs@v1.3.2-alpha:36-54`). Whether the shipped key carries them is not verified (U2). The text "Run `cargo-zisk setup --recursive`" in the same code path names a flag that does not exist in the 1.3.2-alpha `setup` command (`embedded/setup.rs@v1.3.2-alpha:14-59`) |
| `circom` | A `circom` on `PATH`, or `<CIRCOM_HELPERS_DIR>/circom` (`pil2-stark-setup-1.3.2-alpha/src/commands/recursive_setup.rs:679-694`). pil2-proofman vendors circom 2.2.3 (inferred from `strings`, `L3/research/recurser_facts.md` section 3.2) |
| Source trees | Six paths resolved from env vars or the proofman checkout: `CIRCUITS_GL_PATH`, `RECURSER_CIRCUITS_COMPRESSED_FINAL_PATH`, `CIRCOM_HELPERS_DIR`, `GOLDILOCKS_SRC_DIR`, `STD_PIL_PATH`, `RECURSER_PIL_PATH` (`recurser/src/setup/command.rs@v1.3.2-alpha:75-89`). The prebuilt binary bakes the build machine's paths, so they may not exist on the GPU box (unverified, U3) |

If a path is missing, clone pil2-proofman at the tag and point the variables at it:

```
git clone --depth 1 --branch v1.3.2-alpha https://github.com/0xPolygonHermez/pil2-proofman $OUT/pil2-proofman
export PF=$OUT/pil2-proofman
export CIRCUITS_GL_PATH=$PF/setup/stark-recurser/stark2circom/circom_verifier/circuits.gl
export RECURSER_CIRCUITS_COMPRESSED_FINAL_PATH=$PF/setup/stark-recurser/stark2circom/circom_verifier/helper_circuits
export CIRCOM_HELPERS_DIR=$PF/setup/circom
export GOLDILOCKS_SRC_DIR=$PF/pil2-stark/src/goldilocks/src
export STD_PIL_PATH=$PF/pil2-components/lib/std/pil
export RECURSER_PIL_PATH=$PF/setup/stark-recurser/plonk2pil/pil
```

The tag exists at commit `eda04742b64abe0e5322a8231f0155438ffb62fe` (`L3/research/recurser_facts.md`). The default targets are the in-tree relative paths of the same names (`command.rs:75-89`).

### Stage 0 builds the echo guest and folds three streams

| Step | Command |
|---|---|
| Echo ELF | Check out ZisK at `v1.3.2-alpha` (`git clone --depth 1 --branch v1.3.2-alpha https://github.com/0xPolygonHermez/zisk $OUT/zisk-src`), then `cd $OUT/zisk-src/examples/recurser/l2/guest && cargo-zisk build --release`. The guest has a path dependency on the checkout's `ziskos`, so it builds only inside it (`guest/Cargo.toml@v1.3.2-alpha`). `cargo-zisk build` flags: `cli/src/commands/user/build.rs@v1.3.2-alpha:7-41`. The ELF lands at `guest/target/elf/riscv64ima-zisk-zkvm-elf/release/recurser_l2_guest` (`examples/recurser/l2/README.md@v1.3.2-alpha`). Unverified: not built here (U12) |
| Echo inputs | The three vector leaves L1, L2, L3 are valid, contiguous streams (`rollup/vectors/public_values_v1.json`). The script below writes `$OUT/echo/L{1,2,3}.in` |
| Stage under the leaf name | `export ECHO_ELF=$OUT/zisk-src/examples/recurser/l2/guest/target/elf/riscv64ima-zisk-zkvm-elf/release/recurser_l2_guest && $REPO/rollup/circuits/stage_leaf_elf.sh $ECHO_ELF` |
| Echo leaf VK | `cargo-zisk setup -e $ECHO_ELF`, then `$P --elf $ECHO_ELF setup` and the VK printing above. `export ECHO_VK=0x...` |
| Recurser | `cargo-zisk setup --aggregation $REPO/rollup/circuits/aggregations/gnosis.toml` (`embedded/setup.rs@v1.3.2-alpha:23-31,63-85`) |
| Prove three leaves | `for i in 1 2 3; do cargo-zisk prove -g -e $ECHO_ELF -i file://$OUT/echo/L$i.in -o $OUT/echo/L$i.proof; done` |
| Fold | `cargo-zisk aggregate -g -a $REPO/rollup/circuits/aggregations/gnosis.toml --proof-a $OUT/echo/L1.proof --proof-b $OUT/echo/L2.proof -o $OUT/echo/L12.proof`, then the same with `--proof-a $OUT/echo/L12.proof --proof-b $OUT/echo/L3.proof -o $OUT/echo/L123.proof` (`embedded/aggregate.rs@v1.3.2-alpha:15-62`; a fold of folds is the upstream pattern, `examples/recurser/l2/README.md@v1.3.2-alpha`). Omit `--root-c-recurser-agg` and `--free-inputs-*`: the recurser reads its own verkey and `n_free = 0` |
| Verify the fold | `cargo-zisk verify -p $OUT/echo/L123.proof --setup-vk <recurser verkey.json>`. The pin makes the allow-list reach every leaf of the tree (`examples/recurser/l2/README.md@v1.3.2-alpha`, note on the allow-list) |

```
python3 -I - $REPO/rollup/vectors/public_values_v1.json $OUT/echo <<'PY'
import json, struct, sys
j = json.load(open(sys.argv[1]))
for i, name in enumerate(("L1", "L2", "L3")):
    leaf = j["leaves"][i]
    assert leaf["name"] == name
    s = bytes.fromhex(leaf["stream_hex"].removeprefix("0x"))
    assert len(s) == 256
    open(f"{sys.argv[2]}/{name}.in", "wb").write(struct.pack("<Q", len(s)) + s)
PY
```

The inputs script was run on the shared vectors: each file is 264 bytes (`[u64 256][256-byte stream]`), the format `ZiskStdin::from_file` reads raw (`common/src/io/stdin/zisk_stdin.rs@v1.3.2-alpha:41-56,76-95`). The echo guest commits those 256 bytes into the 64 slots, so the publics equal the vector stream.

### Stage 1 repeats the fold with the real leaf

| Step | Command |
|---|---|
| Stage the rollup ELF | `$REPO/rollup/circuits/stage_leaf_elf.sh $ELF` (prints the staged path and sha256; the hash must equal the one from the leaf build) |
| Config check | `$REPO/rollup/circuits/aggregations/check_config.sh` (prints `config OK`) |
| Recurser | `cargo-zisk setup --aggregation $REPO/rollup/circuits/aggregations/gnosis.toml`. The leaf must be set up first (`cargo-zisk setup -e $ELF`), because the resolver reads the cached VK. The new `recurser_id` differs from the echo one, since the program VK is part of the id (`recurser/src/manifest.rs@v1.3.2-alpha:33-80`) |
| Prove leaves | One `cargo-zisk prove -g -e $ELF -i file://<n>.in -o <n>.proof` per block |
| Fold tree | `cargo-zisk aggregate -g -a <toml> --proof-a <a> --proof-b <b> -o <ab>`. Use the balanced tree of the driver (`docs/rollup/driver.md`): pairs `(0,1)`, `(2,3)`, odd node carried up. Any tree gives the same publics (`docs/rollup/aggregator.md`) |

Where the recurser artifacts and VK live:

| Item | Where |
|---|---|
| Directory | Layout `<output_dir>/provingKey/recurser/<recurser_id>/` with `output_dir = $ZISK_HOME/recurser` in the SDK (`recurser/src/artifacts.rs@v1.3.2-alpha:1-50`, `sdk/src/recurser.rs@v1.3.2-alpha:236-240`), so expect `$ZISK_HOME/recurser/provingKey/recurser/<id>/`. `rollup/circuits/README.md` says `~/.zisk/recurser/<id>`. Use `find $ZISK_HOME/recurser -name recurser.manifest.json` (unverified, U4) |
| Recurser VK | `recurser_aggregator.verkey.bin` (four little-endian u64) and `recurser_aggregator.verkey.json` in that directory (`artifacts.rs@v1.3.2-alpha:11-16`). Print it with the `verkey.bin` command above. `export RECURSER_VK=0x...` The `.json` element format is assumed to match `vadcop_final.verkey.json`, a 4-element array (U6) |
| Manifest | `recurser.manifest.json`: `inputs.program_vks` (the baked leaf VKs) and `inputs.zisk_vk` (the baked VadcopFinal root) (`manifest.rs@v1.3.2-alpha:33-47`). Element format not verified (U5) |

Settlement checks 8 and 9 (`docs/rollup/settlement.md`) become mechanical with the manifest:

```
D=$(dirname $(ls -t $(find $ZISK_HOME/recurser -name recurser.manifest.json) | head -1))   # newest setup; or match the Recurser ID that setup -v logs
python3 -I - $D/recurser.manifest.json $LEAF_VK 0x6b2490fba336fb00f0c8719a961de309a8db6f43a9bfb7575ca5f014d609b265 <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))["inputs"]
def b32(limbs):
    f = lambda x: int(x, 0) if isinstance(x, str) else int(x)
    return "0x" + "".join("%016x" % f(x) for x in limbs)
assert len(m["program_vks"]) == 1, m["program_vks"]
print("baked leaf VK :", b32(m["program_vks"][0]), "equals LEAF_VK:", b32(m["program_vks"][0]) == sys.argv[2].lower())
print("baked rootC   :", b32(m["zisk_vk"]), "equals LEAF_ROOTC:", b32(m["zisk_vk"]) == sys.argv[3].lower())
PY
```

If the manifest holds decimal strings the script reads them; if it holds hex strings, `int(x, 0)` does too (unverified on a real manifest, U5).

## The wrap and calldata steps produce our submission format

| Step | Command |
|---|---|
| PLONK wrap, leaf | `cargo-zisk wrap -g -p $OUT/leaf.proof --plonk -o $OUT/leaf.plonk` (`embedded/wrap.rs@v1.3.2-alpha:15-48`; `--plonk` or `--minimal` is mandatory, `proof.rs:29-36`; `-w` selects a non-default PLONK key) |
| PLONK wrap, fold | `cargo-zisk wrap -g -p $OUT/echo/L123.proof --plonk -o $OUT/echo/L123.plonk`. The upstream host wraps a folded proof through the SDK (`ZISK_L2_PLONK=1`, `examples/recurser/l2/README.md@v1.3.2-alpha`); the CLI path is unverified (U7) |
| Export | `cargo-zisk-dev export-solidity-calldata -p $OUT/echo/L123.plonk -o $OUT/echo/L123.json` writes `programVK`, `rootCVadcopFinal`, `publicValues`, `proofBytes` (`cli/src/commands/dev/export_solidity_calldata.rs@v1.3.2-alpha:14-113`). Fixture-only: both keys come from the proof itself, so production pins them as contract constants |
| Convert | The script below turns the export into our `calldata.json` |
| Key check | For a leaf, `programVK == LEAF_VK` and `rootCVadcopFinal == LEAF_ROOTC`. For a fold, both must equal `RECURSER_VK` (`docs/rollup/wrapper.md`; the equality in the export is unverified, U7) |

| Field | Upstream form | Our form | Rule |
|---|---|---|---|
| `publicValues` | 512 bytes, each of 64 slots as u64 little-endian | 256-byte v1 stream | Keep bytes `8k..8k+4` of each slot, require the other four bytes zero (`zisk_backend.cpp: publics_from_solidity_form`) |
| `proofBytes` | `abi.encode(uint256[24])`, 768 bytes | `proof`: 24 `0x` words | Split into 32-byte words (`ZiskVerifier.sol@v1.3.2-alpha:46-62`) |
| Mode | not in the export | `isAggregate` | `true` for a fold, `false` for a leaf |

```
cat > $OUT/zisk_calldata_to_ours.py <<'PY'
import json, sys
src, dst, agg = sys.argv[1], sys.argv[2], sys.argv[3] == "aggregate"
j = json.load(open(src))
pv = bytes.fromhex(j["publicValues"][2:])
assert len(pv) == 512, len(pv)
stream = b""
for k in range(64):
    assert pv[8 * k + 4: 8 * k + 8] == b"\0\0\0\0", f"slot {k} high half"
    stream += pv[8 * k: 8 * k + 4]
pb = bytes.fromhex(j["proofBytes"][2:])
assert len(pb) == 768, len(pb)
words = ["0x" + pb[32 * i: 32 * i + 32].hex() for i in range(24)]
json.dump({"publicValues": "0x" + stream.hex(), "proof": words, "isAggregate": agg,
           "programVK": j["programVK"], "rootCVadcopFinal": j["rootCVadcopFinal"]}, open(dst, "w"), indent=1)
PY
python3 -I $OUT/zisk_calldata_to_ours.py $OUT/echo/L123.json $REPO/contracts/calldata/echo_L123.json aggregate
```

The converter was run on the first shared vector leaf with a dummy proof: its stream equals `stream_hex` of the vector, and the output has 24 proof words. Write the result under `contracts/calldata/`: `foundry.toml` grants `forge script` read access only to that directory (`contracts/foundry.toml`). The file shape matches the driver's `calldata.json` (`backend`, `wrapperId`, `leaf` are not read by `submitJson`).

## The verifier swap replaces the mock verifier and the test keys

### Deploy the real verifier, the adapter and the range verifier

The Foundry flags below come from `forge create --help` of forge 1.10.1 and from `contracts/script/anvil_demo.sh`. Start anvil first (`anvil --port 18700`), then:

```
cd $REPO/contracts && ./script/fetch_deps.sh && forge build
export RPC=http://127.0.0.1:18700
export SENDER=$(cast rpc --rpc-url $RPC eth_accounts | jq -r '.[0]')
FC="--rpc-url $RPC --broadcast --unlocked --from $SENDER"      # forge create
FS="--rpc-url $RPC --broadcast --unlocked --sender $SENDER"    # forge script, as anvil_demo.sh
forge create $FC lib/zisk-contracts/ZiskVerifier.sol:ZiskVerifier
export ZISK_VERIFIER=0x...                     # "Deployed to:" of the line above
cast call --rpc-url $RPC $ZISK_VERIFIER 'getRootCVadcopFinal()(bytes32)'   # must equal LEAF_ROOTC
cast call --rpc-url $RPC $ZISK_VERIFIER 'VERSION()(string)'                # "v1.3.2-alpha"
forge create $FC src/ZiskVerifierAdapter.sol:ZiskVerifierAdapter --constructor-args $ZISK_VERIFIER
export VERIFIER=0x...                          # adapter address
```

| Fact | Detail |
|---|---|
| Unverified | The `forge create` source path of the fetched verifier and the `Deployed to:` output were not run here (U8). `contracts/test/UpstreamPlonkProof.t.sol` deploys the same contracts with `new ZiskVerifier()` and `new ZiskVerifierAdapter(address(verifier))` |
| Licences | The fetched verifier is AGPL-3.0 and GPL-3.0. Get a legal reading before publishing a deployment (`docs/rollup/wrapper.md`) |
| `getRootCVadcopFinal()` | The constant `0x6b2490fb...09b265` in `ZiskVerifier.sol@v1.3.2-alpha:22-29`. It is the `rootC` of every leaf proof and must equal `LEAF_ROOTC` |

Then deploy `GnosisRangeVerifier` with the real keys through the existing script. With `VERIFIER` set the script skips the mock branch and its chain-31337 requirement (`contracts/script/DeployAndSubmit.s.sol:25-39`):

```
export POSTER=$SENDER CHAIN_ID=10200
export LEAF_ROOTC=0x6b2490fba336fb00f0c8719a961de309a8db6f43a9bfb7575ca5f014d609b265
export LEAF_VK RECURSER_VK                     # stage 0: ECHO_VK and the echo recurser VK; stage 1: the real ones
export ANCHOR_NUMBER=17000000 ANCHOR_HASH=$(jq -r '.leaves[0].fields.anchor_hash' $REPO/rollup/vectors/public_values_v1.json)
export ANCHOR_STATE_ROOT=$(jq -r '.leaves[0].fields.anchor_state_root' $REPO/rollup/vectors/public_values_v1.json)
forge script script/DeployAndSubmit.s.sol:DeployAndSubmit $FS 2>&1 | tee $OUT/deploy.log
export RANGE_VERIFIER=$(sed -n 's/.*RANGE_VERIFIER=\(0x[0-9a-fA-F]*\).*/\1/p' $OUT/deploy.log | tail -1)
```

For stage 1 replace the anchor variables with the values of `A=<store>/10200/ranges/<from>-<to>/anchor.json` (the block before `<from>`): `export ANCHOR_NUMBER=$(jq -r .number $A) ANCHOR_HASH=$(jq -r .hash $A) ANCHOR_STATE_ROOT=$(jq -r .stateRoot $A)`. `ANCHOR_JSON` does not work for a store path: `contracts/foundry.toml` grants `forge script` read access only to `calldata`, `../rollup/vectors` and the fetched test proof, so copy the file under `contracts/calldata/` if you want it. `e2e_anvil.sh` exports the three variables the same way. The constructor rejects zero keys, equal keys and a zero verifier (`GnosisRangeVerifier.sol:49-65`). Run the nine pre-submission checks of `docs/rollup/settlement.md` before the first submission.

### Every value that changes, and where it is set

| Value | Mock today | Real | Set in |
|---|---|---|---|
| Verifier contract | `MockZiskVerifier`, deployed when `VERIFIER` is unset and chain id is 31337 | `ZiskVerifierAdapter(ZiskVerifier)` | Deploy env `VERIFIER` (`DeployAndSubmit.s.sol`); constructor arg `verifier_` |
| `proofSystem` (immutable, event field) | `mock` | `zisk-plonk-v1.3.2-alpha` | Adapter constant (`ZiskVerifierAdapter.sol`) |
| `leafProgramVK` | `0xe750ad0a...73dfe4`, `sha256("gnosis-l3-test-leaf-vk")` | `LEAF_VK` from the leaf VK step | Constructor `leafProgramVK_`; deploy env `LEAF_VK`; driver and backend CLI `--leaf-vk` |
| `leafRootC` | `0x6b2490fb...09b265` (already the real constant) | Same value, checked against `getRootCVadcopFinal()` | Constructor `leafRootC_`; env `LEAF_ROOTC`; `--root-c` |
| `recurserVK` | `0x83ed6067...864c31`, `sha256("gnosis-l3-test-recurser-vk")` | `RECURSER_VK` from the recurser setup | Constructor `recurserVK_`; env `RECURSER_VK`; `--recurser-vk` |
| `--test-keys` | Used by `e2e_anvil.sh` and the quick start | Removed. Without it the driver exits 2 unless all three keys are given (`rollup/driver/driver.cpp:1041-1043`) | Driver and backend CLI flags |
| `--backend` | `mock` | `zisk` (stub today) | Driver `--backend`; `e2e_anvil.sh` refuses anything but `mock` |
| Proof words | Word 0 `GNL3-MOCK-PROOF-V1`, word 1 digest, words 2..23 zero | 24 PLONK words | `calldata.json` `proof`; the converter above |
| `wrapperId` | `mock` | `plonk` | Backend wrap result |
| Leaf tag in artifacts | `fake` or `external` | `external` | Driver |
| Chain guard | `MockZiskVerifier` and the script refuse chains other than 31337 | Not applicable: the real verifier deploys anywhere | `MockZiskVerifier.sol` constructor, `DeployAndSubmit.s.sol:32` |
| Allow-list | Name only, VK never derived | One entry whose derived VK equals `LEAF_VK` | `gnosis.toml` plus `stage_leaf_elf.sh`; checked with the manifest script |
| Recurser | Not set up | `recurser_id` of the staged leaf, recurser VK | `cargo-zisk setup --aggregation`; baked into `RECURSER_VK` |
| Anchor | Vector leaf or block `FROM-1` | Block `FROM-1` of the real range, preferably finalized | Constructor `anchorNumber/Hash/StateRoot`; env `ANCHOR_NUMBER`, `ANCHOR_HASH`, `ANCHOR_STATE_ROOT` |
| Leaf ELF pin | None; `ROLLUP_ELF_SHA256` in `e2e_anvil.sh` | The leaf-build sha256 | Env `Z6M_ZISK_ELF_SHA256` of `rollup/leaf/z6m_zisk_leaf.sh`; `ROLLUP_ELF_SHA256` of `e2e_anvil.sh` |
| Poster | Anvil account 0 | The production poster address | Constructor `poster_`; env `POSTER` |
| `e2e_anvil.sh` keys | Fixed to the vector example keys | Needs a new script or the manual sequence | `rollup/scripts/e2e_anvil.sh`, variables `LEAF_VK`, `LEAF_ROOTC`, `RECURSER_VK` |

Submit with the same script (the file must sit under `contracts/calldata/`):

```
CALLDATA_JSON=$REPO/contracts/calldata/echo_L123.json forge script script/DeployAndSubmit.s.sol:DeployAndSubmit --sig 'submitJson()' $FS
cast call --rpc-url $RPC $RANGE_VERIFIER 'terminalNumber()(uint64)'
```

## The driver cannot prove yet, so the sequence runs by hand

| Item | State |
|---|---|
| `z6m_rollup --backend zisk` | Constructs, then every operation fails with `zisk backend not available on this machine` (`rollup/backend/zisk_backend.cpp:6-26`). Exit 1 at the first leaf (`docs/rollup/driver.md`) |
| `LeafInput.elf` and `LeafInput.input` | Never set by the driver; the zisk backend would need both (`docs/rollup/driver.md`, "Part 2 must add") |
| Backend operations | `prove_leaf`, `fold`, `wrap`, `verify` are stubs. The command lines they should run are documented in `rollup/backend/zisk_backend.hpp:5-19` and match the commands in this runbook |
| Calldata conversion | `publics_from_solidity_form` exists in C++. The proof-bytes split and the JSON shape do not |
| `e2e_anvil.sh` | Real leaf is the default, but `BACKEND` must be `mock` |
| Rust host | Rollup v1 mode exists (`--rollup-v1`). It has no fold, wrap or export commands |

Manual sequence that works today:

| Step | Command or action |
|---|---|
| 1. Real-leaf driver run with the mock backend | `Z6M_ZISK_ELF=$ELF ZISKEMU=$ZISKEMU $REPO/build_rollup/rollup/driver/z6m_rollup --chain chiado --from <a> --to <b> --backend mock --store $OUT/store --witness-source node --node http://127.0.0.1:18572 --leaf-cmd $REPO/rollup/leaf/z6m_zisk_leaf.sh --test-keys` (build as in `rollup/README.md`; `--witness-generator` is optional). The witnesses come from the live `z6m_node` (`--node` is the default source; the range must lie inside its retained window, about the latest 256 blocks); `--witness-source rpc --rpc <erigon>` or `--witness-dir <samples>` select the others. It leaves `block.mfbd` and the native-checked `leaf.stream` per block and `anchor.json` for the range. A node MFBD makes the leaf run about 3.77 times the steps of an RPC one on empty blocks and about 3.5 times on average over 80 blocks (`driver.md`) |
| 2. Ignore the mock calldata | `<store>/10200/ranges/<a>-<b>/calldata.json` holds mock proofs under test keys. Do not submit it to a real deployment |
| 3. Prove every `block.mfbd` | Leaf section above. Compare each proof's publics with `leaf.stream` |
| 4. Fold along `tree.json` | Fold section above |
| 5. Wrap, export, convert | Wrap section above, with `isAggregate` from `tree.json` (a single block is a leaf wrap with `false`) |
| 6. Submit | Verifier swap section above |

The backend implementation order that removes the manual steps: (1) `LeafInput.elf` and `.input` in the driver, (2) `ZiskBackend::prove_leaf` calling `cargo-zisk prove`, (3) `fold`, `wrap` and calldata export, with the converter above ported to C++, (4) `BACKEND=zisk` in `e2e_anvil.sh` with real keys.

## The M6 gates are numbered and each has one pass condition

| Gate | Action | Pass |
|---|---|---|
| G1 | Echo guest: three leaves, two folds (`(L1+L2)+L3`), PLONK wrap, convert, `submitJson()` on anvil against the real verifier and adapter, `isAggregate=true` | `RangeVerified` event with `proofSystem = zisk-plonk-v1.3.2-alpha`, `terminalNumber` equal to L3's terminal |
| G2 | Echo, leaf path: a second deployment with the same anchor. Wrap L1 alone, submit with `isAggregate=false`, then wrap `L2+L3` and submit with `true` | Both accepted, state advances twice |
| G3 | Real Chiado range of at least 3 blocks: leaves, folds, PLONK, submit (stage 1 keys, anchor from `anchor.json`) | Accepted on anvil. Record steps, times, VRAM and proof sizes with the table of `docs/zisk-docs.md` section 5.1 |
| G4 | Foreign VK, off chain: with the real leaf staged and the real recurser set up, fold the echo-guest proof of the vector stream with a real proof | `cargo-zisk aggregate` fails: the allow-list rejects the echo VK (upstream demonstrates this, `examples/recurser/l2/README.md@v1.3.2-alpha`; error text unverified, U11) |
| G5 | Foreign VK, on chain: wrap the echo L1 leaf and submit it with `isAggregate=false` to the stage 1 deployment | Reverts with `InvalidProof` from the real verifier (the digest holds the pinned `leafProgramVK`; `UpstreamPlonkProof.t.sol: test_wrongProgramVKReverts` covers the same rule) |
| G6 | Non-contiguous fold: `cargo-zisk aggregate` of the proofs of blocks `n` and `n+2` (skip one) | Fails at the circuit link constraint (error text unverified, U11) |
| G7 | Mock proof on the real deployment | Reverts (`test_mockProofRejectedByRealVerifier`); run once on the live deployment with the `calldata.json` of a mock-backend driver run over the same blocks and the same anchor (another anchor reverts `AnchorMismatch` before the verifier runs). Expected `InvalidProof` |
| G8 | Replay and wrong anchor on the real deployment: submit the accepted range again | `AnchorMismatch` |
| G9 | `cargo-zisk-dev verify-constraints -e $ELF -i file://$OUT/leaf.in` on 2 to 3 Chiado blocks, one with transactions (L2 open item F7) | Exits 0 for each. The command is in the dev CLI, not in `cargo-zisk` (`cli/src/commands/dev.rs@v1.3.2-alpha:40-58`; `verify_constraints.rs:18-75`). Never run (U13) |

The M6 exit rule: a real proof accepted on anvil (G3), foreign-VK and non-contiguous folds rejected (G4 to G6).

## Known limits and open items

| Item | State | Owner |
|---|---|---|
| Failed v1 proofs from the stock CLI | With C5b (`91d749c1b`) the host refuses: `prove_block` errors before `save_proof` unless the outcome is `Passed`, and `verify_proof_v1` calls `require_leaf`, which rejects an all-zero or non-v1 stream (wrong schema or chain id) instead of printing "Verified". `zisk_execute.py --v1` without `--native` reports ERROR "not a v1 stream for chain N" for such a stream. `cargo-zisk prove`, `wrap` and `verify` have no such check, so check publics by hand on that path; on a commit without C5b the host also saves failed proofs | M6 |
| Keyed-hash residual risk | Worst Chiado block +2.82% steps (average +1.49%). Pairwise universality bounds the expectation only; a block producer can grind `extraData` against the seed (`docs/rollup/keyed_hash.md`) | owner |
| Recovery header choice | `direct_state.cpp` recovery takes the highest-numbered ancestor header, ties by unordered order. Not a soundness issue: the recovered pre-state is checked against the hash-bound parent root, so a wrong choice only fails the run. Deferred because it changes shared code and default ELFs | owner |
| Licences | `ZiskVerifier.sol` and `IZiskVerifier.sol` are AGPL-3.0, `PlonkVerifier.sol` is GPL-3.0. A deployment carries those terms. Legal reading needed before publication (`docs/rollup/wrapper.md`) | owner |
| PLONK key provenance | Keys from `ziskup setup_snark` have unconfirmed provenance (`docs/rollup/wrapper.md`) | owner |
| 1.4.0 migration | 1.4.0-alpha rewrites the precompile ABI and drops bundled PLONK keys. A migration line precedes any public claim | owner |
| Step cap | The default step cap is 2^36-1 (about 68.7 G, `docs/zisk-docs.md` section 5). Keyed hashing removes the known quadratic block. The code-index scan cost class (analysis D4) is deferred | owner |
| Consensus | The contract proves execution, not consensus. The poster picks the fork (`docs/rollup/settlement.md`) | design |
| Memory and VRAM of the Recurser and wrap | Not stated upstream. Record them in G1 and G3 | M6 |

### Rollback after a poisoned block

A poisoned block is one the leaf cannot prove: a guest halt with error, an OOM, or a step count above the cap. The contract has no admin, reset or upgrade, and its keys are immutable, so recovery is a new deployment.

| Step | Action |
|---|---|
| 1 | Stop the poster. Record the contract's `terminalNumber`, `terminalHash`, `terminalStateRoot` (views) |
| 2 | Fix the cause in the guest, build a new rollup ELF, record the new sha256 |
| 3 | `cargo-zisk setup -e <new ELF>`, derive the new `LEAF_VK` |
| 4 | `stage_leaf_elf.sh <new ELF>`, `check_config.sh`, `cargo-zisk setup --aggregation`: a new `recurser_id` and a new `RECURSER_VK`. The allow-list changes by staging, the TOML name stays |
| 5 | Run the manifest check: baked leaf VK equals the new `LEAF_VK` |
| 6 | Deploy a new `GnosisRangeVerifier` with the new keys and the old contract's terminal triple as the anchor, exported as `ANCHOR_NUMBER`, `ANCHOR_HASH`, `ANCHOR_STATE_ROOT` from the views `terminalNumber`, `terminalHash`, `terminalStateRoot` (not `ANCHOR_JSON`). `leafRootC` and the verifier address stay |
| 7 | Resume proving from the old terminal. Old proofs under the old VKs do not verify against the new contract |
| 8 | Publish both deployments, the ELF hashes, and the reason (`docs/rollup/aggregator.md`: a new leaf build means a new leaf VK, a new recurser VK and a new deployment) |

## Unverified items

| Id | Item | Why unverified |
|---|---|---|
| U1 | `ziskup --version 1.3.2-alpha --gpu --provingkey` and `ziskup setup_snark` end to end | Run only on 1.3.1-alpha (`docs/zisk-docs.md`); the flags are checked in the 1.3.2-alpha script |
| U2 | The shipped proving key contains the `vadcop_final` files the Recurser setup needs, and no extra `setup --recursive` step exists | Key not available; the CLI has no such flag |
| U3 | Recurser setup finds its circom and source trees on a ziskup install; the proofman clone and env vars are the fallback | The prebuilt binary's baked paths are unknown |
| U4 | Recurser artifact directory is `$ZISK_HOME/recurser/provingKey/recurser/<id>` or `$ZISK_HOME/recurser/<id>` | Source and README disagree |
| U5 | `zisk_vk` limb format in `recurser.manifest.json`. `program_vks` are decimal strings (`sdk/src/recurser.rs@v1.3.2-alpha:86-110`) | No manifest exists yet |
| U6 | `recurser_aggregator.verkey.json` is a 4-element array like `vadcop_final.verkey.json` | Not read from source or a file |
| U7 | `cargo-zisk wrap --plonk` on a recurser proof, and `programVK == rootCVadcopFinal == recurser VK` in the export | Only the SDK path is shown upstream |
| U8 | `forge create lib/zisk-contracts/ZiskVerifier.sol:ZiskVerifier` and its output line | `fetch_deps.sh` and `forge build` not run in this worktree; flags checked with forge 1.10.1 help |
| U9 | Time and memory of Chiado leaf, fold and wrap on the GPU | No 1.3.2-alpha proving numbers exist |
| U10 | `--test-service --prove-every 1` together with `--rollup-v1 --elf` | Flags exist; the combination never ran |
| U11 | Exact error text of a rejected foreign-leaf fold and a rejected non-contiguous fold | Never run |
| U12 | Echo guest build with `cargo-zisk build --release` inside the ZisK checkout | Toolchain not installed here |
| U13 | `cargo-zisk-dev verify-constraints` on the rollup ELF | Never run |
| U14 | ELF sha256 `2f20d4a8...` on the GPU box's compiler and checkout | Built once, on the development machine |
| U15 | `z6m_prover_zisk prove` on the rollup ELF end to end | The rollup ELF has never been proven |
