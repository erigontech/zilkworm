#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# ZisK GPU prover install for a fresh Ubuntu 24.04 CUDA box.
set -euo pipefail

if [ "${1:-}" = -h ] || [ "${1:-}" = --help ]; then
  cat <<'EOF2'
usage: install_zisk_gpu.sh [step...]   (root, re-runnable)
  default steps: apt fetch rustup build install proofman toolchain keys snarkkeys checksetup gpuonly report
env: WORK (/root/z6m), HASHES ("blake3"; first is the primary ZISK_HOME), CUDA_ARCHS (auto), JOBS (nproc),
     GPU_ONLY (1: delete CPU .consttree), ZISK_VERSION, ZISK_KEY_URL, DRY_RUN (1: print the plan, run nothing)
EOF2
  exit 0
fi

ZISK_VERSION="${ZISK_VERSION:-1.4.0-alpha}"
ZISK_TAG="v${ZISK_VERSION}"

declare -A KEY_MD5=(
  ["1.4.0-alpha|blake3"]="6b5ab75f09097b697543d4176250181c 814debe1b47629b0172e67cd5c2c5c45 846634ce08412f69e421433a6014745a"
  ["1.4.0-alpha|poseidon1"]="c4ff018ee2923838c931dac6a0bee115 bda892cdef7b33b01c38fd69e68017f6 3bb23fa4cb0d8d432b58a031040edebc"
)
# version -> tag commit
declare -A TAG_COMMIT=( ["1.4.0-alpha"]="64a1f1664184e76053686745d50c6b9aaa51b034" )
KEY_URL="${ZISK_KEY_URL:-https://storage.googleapis.com/zisk-setup}"
[ -n "${TAG_COMMIT[$ZISK_VERSION]:-}" ] || { echo "install_zisk_gpu: no tag commit pinned for ZisK $ZISK_VERSION" >&2; exit 2; }

WORK="${WORK:-/root/z6m}"
HASHES="${HASHES:-blake3}"
JOBS="${JOBS:-$(nproc)}"
# 1: GPU-only box; drop CPU .consttree (83 GB), never run `cargo-zisk setup`
GPU_ONLY="${GPU_ONLY:-1}"
DRY_RUN="${DRY_RUN:-0}"
if [ -z "${CUDA_ARCHS:-}" ]; then
  CUDA_ARCHS=$(nvidia-smi --query-gpu=compute_cap --format=csv,noheader | tr -d '.' | sort -u | paste -sd,)
fi
export CUDA_ARCHS

Z="$WORK/zisk-$ZISK_VERSION"
SRC="$Z/src"; BIN="$Z/bin"; DL="$Z/dl"
export RUSTUP_HOME="$Z/rustup" CARGO_HOME="$Z/cargo"
export PATH="$BIN:$CARGO_HOME/bin:/usr/local/cuda/bin:$PATH"
export TMPDIR="$WORK/tmp"
export NPM_CONFIG_AUDIT=false NPM_CONFIG_FUND=false  # Ubuntu npm 9.2 audit crash
[ "$DRY_RUN" = 1 ] || mkdir -p "$WORK"/{logs,data,tmp} "$DL" "$BIN"
ulimit -n 65536 2>/dev/null || true
log() { echo "[$(date -u +%FT%TZ)] $*"; }
home_of() { echo "$Z/home-$1"; }
hash_suffix() { [ "$1" = blake3 ] && echo "" || echo "-$1"; }
md5_of() { local a=(${KEY_MD5["$ZISK_VERSION|$1"]}); echo "${a[$2]}"; }
for h in $HASHES; do
  [ -n "${KEY_MD5["$ZISK_VERSION|$h"]:-}" ] || { echo "install_zisk_gpu: no key md5s pinned for $ZISK_VERSION $h" >&2; exit 2; }
done
PRIMARY=${HASHES%% *}
export ZISK_HOME="$(home_of "$PRIMARY")"
export PILFFLONK_JS="$ZISK_HOME/zisk/pilfflonk-js"

step_apt() {
  export DEBIAN_FRONTEND=noninteractive
  local pkgs=(xz-utils jq curl build-essential qemu-system libomp-dev libgmp-dev nlohmann-json3-dev
    protobuf-compiler uuid-dev libgrpc++-dev libsecp256k1-dev libsodium-dev libpqxx-dev nasm
    libopenmpi-dev openmpi-bin openmpi-common libclang-dev clang gcc-riscv64-unknown-elf
    pkg-config libssl-dev cmake ninja-build python3 time rsync tmux git libprotobuf-dev nodejs npm)
  if dpkg -s "${pkgs[@]}" >/dev/null 2>&1; then log "apt: all present"; return; fi
  apt-get -o DPkg::Lock::Timeout=1800 update
  apt-get -o DPkg::Lock::Timeout=1800 install -y --no-install-recommends "${pkgs[@]}"
}

step_rustup() {
  if [ ! -x "$CARGO_HOME/bin/rustup" ]; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --no-modify-path --profile minimal --default-toolchain none
  fi
  # the tag pins rust-toolchain.toml channel; install whatever it names
  local ch=stable
  [ -f "$SRC/rust-toolchain.toml" ] && ch=$(sed -n 's/.*channel *= *"\(.*\)".*/\1/p' "$SRC/rust-toolchain.toml")
  rustup toolchain install "$ch" --profile minimal
  rustup default "$ch"
  rustc --version; cargo --version
}

step_fetch() {
  if [ ! -d "$SRC/.git" ]; then
    git clone --depth 1 --branch "$ZISK_TAG" https://github.com/0xPolygonHermez/zisk "$SRC"
  fi
  local head; head=$(git -C "$SRC" rev-parse HEAD)
  [ "$head" = "${TAG_COMMIT[$ZISK_VERSION]}" ] || { echo "zisk HEAD $head != ${TAG_COMMIT[$ZISK_VERSION]}" >&2; exit 1; }
  log "fetch: $ZISK_TAG at $head"
}

step_build() {
  local stamp="$SRC/target/.built-$CUDA_ARCHS"
  if [ -f "$stamp" ] && [ -x "$SRC/target/release/cargo-zisk" ]; then log "build: done ($stamp)"; return; fi
  command -v nvcc >/dev/null || { echo "nvcc not on PATH" >&2; exit 1; }
  nvcc --version | tail -1
  (cd "$SRC" && cargo build --release --locked -j "$JOBS")
  touch "$stamp"
}

step_install() {
  local t="$SRC/target/release" b
  for b in cargo-zisk cargo-zisk-dev ziskemu riscv2zisk zisk-coordinator zisk-worker libziskclib.a; do
    [ -e "$t/$b" ] && cp -f "$t/$b" "$BIN/"
  done
  [ -e "$SRC/target/zisk-libs/libziskc.a" ] && cp -f "$SRC/target/zisk-libs/libziskc.a" "$BIN/"
  local h home
  for h in $HASHES; do
    home=$(home_of "$h"); mkdir -p "$home/zisk/emulator-asm" "$home/zisk/lib-c/c"
    [ -L "$home/bin" ] || { rm -rf "$home/bin"; ln -s "$BIN" "$home/bin"; }
    rm -rf "$home/zisk/emulator-asm/src" "$home/zisk/lib-c/c/src"
    cp -r "$SRC/emulator-asm/src" "$SRC/emulator-asm/Makefile" "$home/zisk/emulator-asm/"
    cp -r "$SRC/lib-c/c/src" "$home/zisk/lib-c/c/"
  done
  cargo-zisk --version
  cargo-zisk --version | grep -q "$ZISK_VERSION.*\[gpu\]" || { echo "not a $ZISK_VERSION [gpu] build" >&2; exit 1; }
}

# release.yml "Copy proofman files": recurser setup sources, circom, pilfflonk JS verifier
step_proofman() {
  local meta dir vcs root p h home
  meta=$(cd "$SRC" && cargo metadata --format-version 1 --locked)
  dir=$(dirname "$(jq -r '.packages[]|select(.name=="pil2-stark-setup")|.manifest_path' <<<"$meta")")
  vcs="$dir/.cargo_vcs_info.json"
  if [ -f "$vcs" ]; then
    local sha; sha=$(jq -r .git.sha1 "$vcs"); root="$Z/pil2-proofman-$sha"
    if [ ! -d "$root/setup" ]; then
      mkdir -p "$root"
      curl -fsSL --retry 3 "https://codeload.github.com/0xPolygonHermez/pil2-proofman/tar.gz/$sha" | tar -xz -C "$root" --strip-components=1
    fi
  else
    root="$dir/../.."
  fi
  for p in setup/circom setup/final_snark_circom setup/stark-recurser/stark2circom/circom_verifier \
           setup/stark-recurser/plonk2pil/pil pil2-components/lib/std/pil pil2-stark/src/goldilocks/src; do
    [ -d "$root/$p" ] || { echo "pil2-proofman has no $p" >&2; exit 1; }
    rm -rf "${BIN:?}/$p"; mkdir -p "$BIN/$(dirname "$p")"; cp -R "$root/$p" "$BIN/$p"
  done
  rm -f "$BIN/setup/circom/circom_mac"; test -x "$BIN/setup/circom/circom"
  dir=$(dirname "$(jq -r '.packages[]|select(.name=="proofman-pilfflonk")|.manifest_path' <<<"$meta")")/js
  for h in $HASHES; do
    home=$(home_of "$h"); rm -rf "$home/zisk/pilfflonk-js"; mkdir -p "$home/zisk/pilfflonk-js"
    cp -R "$dir/bin" "$dir/src" "$dir/package.json" "$home/zisk/pilfflonk-js/"
    (cd "$home/zisk/pilfflonk-js" && npm install --omit=dev --no-audit --no-fund >/dev/null)
    test -f "$home/zisk/pilfflonk-js/bin/verify.js"
  done
  node --version
}

step_toolchain() {
  if rustup toolchain list | grep -q '^zisk'; then log "toolchain: zisk present"; return; fi
  cargo-zisk toolchain install
  rustup toolchain list
}

fetch_key() { # url-file md5 dest-home marker-dir
  local f=$1 md5=$2 home=$3 dir=$4
  if [ -f "$home/$dir/.md5-$md5" ]; then log "key $f: installed"; return; fi
  cd "$DL"
  if ! { [ -f "$f" ] && echo "$md5  $f" | md5sum -c --quiet; }; then
    curl -fL --retry 5 -C - -o "$f" "$KEY_URL/$f" || curl -fL --retry 5 -o "$f" "$KEY_URL/$f"
  fi
  curl -fsL "$KEY_URL/$f.md5" | grep -q "^$md5 " || { echo "published md5 for $f != table" >&2; exit 1; }
  echo "$md5  $f" | md5sum -c
  rm -rf "${home:?}/$dir"
  tar --no-same-owner -xzf "$f" -C "$home"
  touch "$home/$dir/.md5-$md5"
  rm -f "$f"
}

step_keys() {
  local h home sfx
  for h in $HASHES; do
    home=$(home_of "$h"); sfx=$(hash_suffix "$h")
    fetch_key "zisk-provingkey-$ZISK_VERSION$sfx.tar.gz" "$(md5_of "$h" 0)" "$home" provingKey
    # verify key unpacks into provingKey/zisk/vadcop_final*/
    if [ ! -f "$home/.vk-$(md5_of "$h" 2)" ]; then
      cd "$DL"; local vf="zisk-verifykey-$ZISK_VERSION$sfx.tar.gz"
      curl -fsL -o "$vf" "$KEY_URL/$vf"; echo "$(md5_of "$h" 2)  $vf" | md5sum -c
      tar --no-same-owner -xzf "$vf" -C "$home"; rm -f "$vf"; touch "$home/.vk-$(md5_of "$h" 2)"
    fi
  done
}

step_snarkkeys() {
  local h home sfx
  for h in $HASHES; do
    home=$(home_of "$h"); sfx=$(hash_suffix "$h")
    fetch_key "zisk-provingkey-pilfflonk-$ZISK_VERSION$sfx.tar.gz" "$(md5_of "$h" 1)" "$home" provingKeySnark
  done
}

step_checksetup() {
  local h home
  for h in $HASHES; do
    home=$(home_of "$h")
    if [ -f "$home/.checksetup-ok" ]; then log "checksetup $h: done"; continue; fi
    ZISK_HOME="$home" cargo-zisk-dev check-setup -k "$home/provingKey" -w "$home/provingKeySnark" -s -g
    touch "$home/.checksetup-ok"
  done
}

# GPU proving needs no CPU .consttree.
step_gpuonly() {
  [ "$GPU_ONLY" = 1 ] || { log "gpuonly: GPU_ONLY=$GPU_ONLY, kept"; return; }
  local h home n
  for h in $HASHES; do
    home=$(home_of "$h")
    n=$(find "$home" -name '*.consttree' | wc -l)
    find "$home" -name '*.consttree' -delete
    log "gpuonly $h: removed $n .consttree files"
  done
}

step_report() {
  local h home keys="" first=1 cg
  cg=$(find "$ZISK_HOME/provingKey" -name '*.const_gpu' -printf '%s\n' | awk '{s+=$1} END{print s+0}')
  for h in $HASHES; do
    home=$(home_of "$h")
    [ $first = 1 ] || keys+=","; first=0
    keys+=$(printf '"%s":{"home":"%s","provingKey":"%s","provingKeySnark":"%s","verifyKey":"%s","bytes":{"provingKey":%s,"provingKeySnark":%s,"cache":%s}}' \
      "$h" "$home" "$home/provingKey" "$home/provingKeySnark" "$home/provingKey/zisk/vadcop_final/vadcop_final.verkey.json" \
      "$(du -sb "$home/provingKey" 2>/dev/null | cut -f1 || echo 0)" \
      "$(du -sb "$home/provingKeySnark" 2>/dev/null | cut -f1 || echo 0)" \
      "$(du -sb "$home/cache" 2>/dev/null | cut -f1 || echo 0)")
  done
  local du_json; du_json=$(for d in "$RUSTUP_HOME" "$CARGO_HOME" "$SRC" "$SRC/target" "$SRC/examples/target" "$BIN" $(for h in $HASHES; do home_of "$h"; echo "$(home_of "$h")/recurser"; echo "$(home_of "$h")/cache"; done) "$WORK/data" "$WORK"; do [ -e "$d" ] && du -sb "$d"; done 2>/dev/null \
    | awk 'BEGIN{printf "{"} {if(NR>1)printf ","; printf "\"%s\":%s",$2,$1} END{printf "}"}')
  cat > "$Z/install.json" <<EOF
{"zisk":"$ZISK_VERSION","tag":"$ZISK_TAG","commit":"$(git -C "$SRC" rev-parse HEAD)","cli":"$(cargo-zisk --version | head -1)",
 "cuda":"$(nvcc --version | sed -n 's/.*release \([0-9.]*\).*/\1/p')","cudaArchs":"$CUDA_ARCHS","driver":"$(nvidia-smi --query-gpu=driver_version --format=csv,noheader | head -1)",
 "primaryHome":"$ZISK_HOME","constGpuBytes":$cg,"keys":{$keys},"duBytes":$du_json,"rootDf":"$(df -B1 --output=used / | tail -1 | tr -d ' ')"}
EOF
  jq . "$Z/install.json"
  for d in "$RUSTUP_HOME" "$CARGO_HOME" "$SRC" "$SRC/target" "$SRC/examples/target" "$BIN" $(for h in $HASHES; do home_of "$h"; done) "$WORK"; do [ -e "$d" ] && du -sh "$d"; done
}

STEPS=("$@")
[ ${#STEPS[@]} -gt 0 ] || STEPS=(apt fetch rustup build install proofman toolchain keys snarkkeys checksetup gpuonly report)
for s in "${STEPS[@]}"; do
  declare -F "step_$s" >/dev/null || { echo "install_zisk_gpu: unknown step $s" >&2; exit 2; }
done
if [ "$DRY_RUN" = 1 ]; then
  echo "zisk $ZISK_VERSION tag $ZISK_TAG commit ${TAG_COMMIT[$ZISK_VERSION]}"
  echo "work $WORK  src $SRC  bin $BIN  cuda_archs $CUDA_ARCHS  gpu_only $GPU_ONLY"
  for h in $HASHES; do
    sfx=$(hash_suffix "$h")
    echo "home $h $(home_of "$h")"
    echo "key  $KEY_URL/zisk-provingkey-$ZISK_VERSION$sfx.tar.gz md5 $(md5_of "$h" 0)"
    echo "key  $KEY_URL/zisk-provingkey-pilfflonk-$ZISK_VERSION$sfx.tar.gz md5 $(md5_of "$h" 1)"
    echo "key  $KEY_URL/zisk-verifykey-$ZISK_VERSION$sfx.tar.gz md5 $(md5_of "$h" 2)"
  done
  echo "steps ${STEPS[*]}"
  exit 0
fi
for s in "${STEPS[@]}"; do
  log "=== step $s"; t0=$(date +%s)
  "step_$s"
  log "=== step $s done in $(( $(date +%s) - t0 )) s"
done
