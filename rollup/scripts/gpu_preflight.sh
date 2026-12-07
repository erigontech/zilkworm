#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Read-only GPU box readiness check.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"

ZISK_VERSION="${ZISK_VERSION:-1.4.0-alpha}"
ZISK_TAG="v${ZISK_VERSION}"
MIN_DRIVER="525.60.13"
MIN_CUDA="12.9"
MIN_NODE=18
# blake3 getRootCVadcopFinal() of the pinned verifier
ROOTC_B3="0xedf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d"
GUEST_SHA256="ebe6c54c8e4a9ffa28987e218c81dbdca48dd144f2b0c8a37bb1e6e14d51f562"
GPU_ONLY="${GPU_ONLY:-1}"
INSTALL="rollup/scripts/install_zisk_gpu.sh"
DOC="docs/zisk-docs.md"

ZHOME="${ZISK_HOME:-$HOME/.zisk}"
BUILD="$REPO/build_rollup"
STORE=""
ELF="$REPO/prover/guest_zisk/build-rollup/z6m_guest.elf"
ZHOST="$REPO/prover/prover_zisk/target/release/z6m_prover_zisk"
ANVIL_PORT=18595
JSON_OUT=""
ZGPU=0

usage() {
  cat <<EOF
Read-only readiness check for a ZisK GPU proving box (installs nothing).
Usage: gpu_preflight.sh [--zisk-home DIR] [--store DIR] [--elf PATH] [--build DIR]
                        [--zisk-host PATH] [--anvil-port N] [--json OUT]
                        [--elf-sha256 HEX] [--zisk-gpu N]
Env: ZISK_VERSION (default $ZISK_VERSION), GPU_ONLY (1: no CPU .consttree, 100 GB disk; 0: 200 GB), PILFFLONK_JS.
Exit: 0 when no check FAILs, 1 otherwise, 2 on bad arguments.
EOF
}
need() { [ $# -ge 2 ] || { echo "gpu_preflight: $1 needs a value" >&2; exit 2; }; }
while [ $# -gt 0 ]; do
  case "$1" in
    --zisk-home) need "$@"; ZHOME="$2"; shift 2 ;;
    --store) need "$@"; STORE="$2"; shift 2 ;;
    --elf) need "$@"; ELF="$2"; shift 2 ;;
    --build) need "$@"; BUILD="$2"; shift 2 ;;
    --zisk-host) need "$@"; ZHOST="$2"; shift 2 ;;
    --anvil-port) need "$@"; ANVIL_PORT="$2"; shift 2 ;;
    --json) need "$@"; JSON_OUT="$2"; shift 2 ;;
    --elf-sha256) need "$@"; GUEST_SHA256="${2#0x}"; shift 2 ;;
    --zisk-gpu) need "$@"; ZGPU="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "gpu_preflight: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
STORE="${STORE:-$BUILD/store}"
case "$ANVIL_PORT" in ''|*[!0-9]*) echo "gpu_preflight: --anvil-port must be a number" >&2; exit 2 ;; esac
case "$ZGPU" in ''|*[!0-9]*) echo "gpu_preflight: --zisk-gpu must be a number" >&2; exit 2 ;; esac
PFJS="${PILFFLONK_JS:-$ZHOME/zisk/pilfflonk-js}"

C_ID=(); C_NAME=(); C_STATUS=(); C_DETAIL=(); C_FIX=()
record() { C_ID+=("$1"); C_NAME+=("$2"); C_STATUS+=("$3"); C_DETAIL+=("$4"); C_FIX+=("${5:-}"); }

run() { if command -v timeout >/dev/null 2>&1; then timeout 30 "$@"; else "$@"; fi; }
version_ge() { [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]; }
first_line() { run "$@" 2>&1 | sed -n '/./{p;q;}'; }
existing_dir() {
  local d="$1"
  while [ ! -d "$d" ] && [ "$d" != "/" ] && [ -n "$d" ]; do d="$(dirname "$d")"; done
  printf '%s' "${d:-/}"
}
find_tool() {
  local t
  t="$(command -v "$1" 2>/dev/null)" && { printf '%s' "$t"; return 0; }
  [ -x "$ZHOME/bin/$1" ] && { printf '%s' "$ZHOME/bin/$1"; return 0; }
  return 1
}

# GPU and driver
GPU_MODEL=(); GPU_MEM=(); GPU_DRV=()
SMI_RC=0; SMI_OUT=""; SMI_BAD=""
if command -v nvidia-smi >/dev/null 2>&1; then
  SMI_OUT="$(run nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader,nounits 2>&1)" || SMI_RC=$?
  while IFS=',' read -r m mem drv; do
    m="$(echo "$m" | xargs)"; mem="$(echo "$mem" | xargs)"; drv="$(echo "$drv" | xargs)"
    [ -n "$m$mem$drv" ] || continue
    if [ "$SMI_RC" -eq 0 ] && [[ "$mem" =~ ^[0-9]+$ ]] && [[ "$drv" =~ ^[0-9]+(\.[0-9]+)+$ ]]; then
      GPU_MODEL+=("$m"); GPU_MEM+=("$mem"); GPU_DRV+=("$drv")
    elif [ -z "$SMI_BAD" ]; then
      SMI_BAD="$m${mem:+,$mem}${drv:+,$drv}"
    fi
  done <<<"$SMI_OUT"
fi
if [ ${#GPU_MODEL[@]} -eq 0 ] || [ -n "$SMI_BAD" ]; then
  if ! command -v nvidia-smi >/dev/null 2>&1; then
    record gpu "GPU" FAIL "nvidia-smi not found" "install an NVIDIA GPU and driver >= $MIN_DRIVER ($DOC 3.3)"
  else
    line="${SMI_BAD:-no GPU listed}"
    record gpu "GPU" FAIL "nvidia-smi exit $SMI_RC: $line" "reboot or reinstall the driver (nvidia-smi: $line) ($DOC 3.3)"
  fi
  record driver "Driver" FAIL "no usable NVIDIA driver" "install NVIDIA driver >= $MIN_DRIVER ($DOC 3.3)"
  GPU_MODEL=(); GPU_MEM=(); GPU_DRV=()
else
  d=""
  for i in "${!GPU_MODEL[@]}"; do d+="${d:+; }#$i ${GPU_MODEL[$i]} ${GPU_MEM[$i]} MiB driver ${GPU_DRV[$i]}"; done
  record gpu "GPU" PASS "${#GPU_MODEL[@]} GPU(s): $d"
  drv="${GPU_DRV[0]}"
  if version_ge "$drv" "$MIN_DRIVER"; then
    record driver "Driver" PASS "$drv (>= $MIN_DRIVER)"
  else
    record driver "Driver" FAIL "$drv (< $MIN_DRIVER)" "upgrade the NVIDIA driver to >= $MIN_DRIVER ($DOC 3.3)"
  fi
fi

# ZisK gets one GPU, no spanning
if [ "$ZGPU" -ge ${#GPU_MODEL[@]} ]; then
  record gpu.zisk "ZisK GPU" FAIL "GPU $ZGPU not listed (${#GPU_MODEL[@]} GPU(s))" "pick a listed card; cards come from the pool ~/locks (docs/rollup/proving_api.md)"
else
  apps="$(run nvidia-smi -i "$ZGPU" --query-compute-apps=pid,used_memory --format=csv,noheader,nounits 2>/dev/null | sed '/^ *$/d')"
  if [ -n "$apps" ]; then
    record gpu.zisk "ZisK GPU" WARN "GPU $ZGPU busy: $(echo "$apps" | tr '\n' ';')" "a ZisK process holds about 41.6 GB of one GPU; stop the other user of GPU $ZGPU before proving"
  else
    record gpu.zisk "ZisK GPU" PASS "GPU $ZGPU ${GPU_MODEL[$ZGPU]} ${GPU_MEM[$ZGPU]} MiB, idle (CUDA_VISIBLE_DEVICES=$ZGPU)"
  fi
fi

# CUDA toolkit
NVCC="$(command -v nvcc 2>/dev/null || true)"
[ -z "$NVCC" ] && [ -x /usr/local/cuda/bin/nvcc ] && NVCC=/usr/local/cuda/bin/nvcc
CUDA=""
if [ -n "$NVCC" ]; then
  CUDA="$(run "$NVCC" --version 2>/dev/null | sed -n 's/.*release \([0-9][0-9.]*\),.*/\1/p' | head -n1)"
  if [ -z "$CUDA" ]; then
    record cuda "CUDA toolkit" FAIL "$NVCC gives no release line" "reinstall CUDA Toolkit >= $MIN_CUDA under /usr/local/cuda ($DOC 3.3)"
  elif version_ge "$CUDA" "$MIN_CUDA"; then
    record cuda "CUDA toolkit" PASS "nvcc $CUDA at $NVCC"
  else
    record cuda "CUDA toolkit" FAIL "nvcc $CUDA (< $MIN_CUDA)" "install CUDA Toolkit >= $MIN_CUDA under /usr/local/cuda ($DOC 3.3)"
  fi
else
  rt=""
  command -v nvidia-smi >/dev/null 2>&1 && rt="$(run nvidia-smi 2>/dev/null | sed -n 's/.*CUDA Version: *\([0-9.]*\).*/\1/p' | head -n1)"
  if [ -n "$rt" ] && [ ${#GPU_MODEL[@]} -gt 0 ]; then
    CUDA="runtime $rt"
    record cuda "CUDA toolkit" WARN "no nvcc; driver runtime CUDA $rt only" "install CUDA Toolkit >= $MIN_CUDA under /usr/local/cuda to build GPU ZisK ($DOC 3.3)"
  else
    record cuda "CUDA toolkit" FAIL "no nvcc and no CUDA driver runtime" "install CUDA Toolkit >= $MIN_CUDA under /usr/local/cuda ($DOC 3.3)"
  fi
fi

# CPU and RAM
CPU_MODEL="$(sed -n 's/^model name[[:space:]]*: //p' /proc/cpuinfo 2>/dev/null | head -n1)"
CPU_CORES="$(nproc 2>/dev/null || echo 0)"
record cpu "CPU" PASS "${CPU_MODEL:-unknown}, $CPU_CORES cores"
MEM_KB="$(sed -n 's/^MemTotal: *\([0-9]*\) kB/\1/p' /proc/meminfo 2>/dev/null)"
MEM_GIB=$(( ${MEM_KB:-0} / 1048576 ))
# Nominal 128/64 GB hosts report about 125/62 GiB.
if [ "$MEM_GIB" -lt 60 ]; then
  record ram "RAM" FAIL "$MEM_GIB GiB (< 60, nominal 64 GB)" "use a host with >= 128 GiB RAM; the ASM emulator wants ~32 GB free ($DOC 3.5)"
elif [ "$MEM_GIB" -lt 120 ]; then
  record ram "RAM" WARN "$MEM_GIB GiB (< 120, nominal 128 GB)" "prefer >= 128 GiB RAM; ~25 GB per prover plus ~32 GB for the ASM emulator ($DOC 3.5)"
else
  record ram "RAM" PASS "$MEM_GIB GiB"
fi

# Keys first: disk threshold depends on them
PK="$ZHOME/provingKey"
PKS="$ZHOME/provingKeySnark"
VERKEY="$PK/zisk/vadcop_final/vadcop_final.verkey.bin"
[ -f "$VERKEY" ] || [ ! -f "${VERKEY%.bin}.json" ] || VERKEY="${VERKEY%.bin}.json"
KEYS_OK=0
KEY_FIX="$INSTALL keys (blake3 $ZISK_TAG proving and verify keys)"
verkey_bytes32() {
  local hex out="" i j limb l
  if [[ "$1" == *.json ]]; then
    mapfile -t l < <(tr -cs '0-9' '\n' <"$1" | grep -v '^$')
    [ ${#l[@]} -eq 4 ] || return 1
    printf '0x%016x%016x%016x%016x' "${l[@]}"
    return 0
  fi
  hex="$(od -An -v -tx1 "$1" 2>/dev/null | tr -d ' \n')"
  [ ${#hex} -eq 64 ] || return 1
  for i in 0 1 2 3; do
    limb="${hex:$((i * 16)):16}"
    for j in 7 6 5 4 3 2 1 0; do out+="${limb:$((j * 2)):2}"; done
  done
  printf '0x%s' "$out"
}
if [ -d "$PK" ]; then
  record keys.pk "Proving key" PASS "$PK"
  if [ -f "$VERKEY" ]; then
    got="$(verkey_bytes32 "$VERKEY" || echo "unreadable ($(wc -c < "$VERKEY") bytes)")"
    if [ "$got" = "$ROOTC_B3" ]; then
      KEYS_OK=1
      record keys.rootc "Key rootC" PASS "vadcop_final verkey = $got (blake3 $ZISK_VERSION)"
    else
      record keys.rootc "Key rootC" FAIL "vadcop_final verkey = $got, want $ROOTC_B3" "install the blake3 $ZISK_VERSION key, not poseidon1 or another version: $KEY_FIX"
    fi
  else
    record keys.rootc "Key rootC" FAIL "missing $VERKEY" "re-extract zisk-verifykey-$ZISK_VERSION.tar.gz: $KEY_FIX"
  fi
  # GPU check-setup writes X.const_gpu per setup
  n_const=0; n_gpu=0; n_tree=0
  while IFS= read -r c; do
    n_const=$((n_const + 1))
    [ -f "${c}_gpu" ] && n_gpu=$((n_gpu + 1))
    [ -f "${c%.const}.consttree_gpu" ] && n_tree=$((n_tree + 1))
  done < <(find "$PK" -name '*.const' 2>/dev/null)
  n_cpu="$(find "$ZHOME" -name '*.consttree' 2>/dev/null | wc -l)"
  if [ "$n_const" -gt 0 ] && [ "$n_gpu" -eq "$n_const" ]; then
    if [ "$GPU_ONLY" = 1 ] && [ "$n_cpu" -gt 0 ]; then
      record keys.trees "Const trees" WARN "GPU check-setup done, but $n_cpu CPU .consttree files remain (about 83 GB)" "GPU_ONLY box: $INSTALL gpuonly; never run cargo-zisk setup on it"
    else
      record keys.trees "Const trees" PASS "GPU check-setup done ($n_gpu/$n_const .const_gpu, $n_cpu CPU .consttree)"
    fi
  else
    record keys.trees "Const trees" WARN "not verified: $n_gpu/$n_const .const_gpu" "cargo-zisk-dev check-setup -k $PK -w $PKS -s -g, or $INSTALL checksetup"
  fi
else
  record keys.pk "Proving key" FAIL "missing $PK" "$KEY_FIX"
  record keys.rootc "Key rootC" FAIL "no proving key" "$KEY_FIX"
  record keys.trees "Const trees" FAIL "no proving key" "after the key: $INSTALL checksetup"
fi
SNARK_OK=0
SNARK_FIX="$INSTALL snarkkeys (pilfflonk SNARK key, 4.7 GB download, 6.4 GB unpacked)"
PFVK="$PKS/final/provingKey/final/pilfflonk/pilfflonk.vkey.json"
if [ ! -d "$PKS" ]; then
  record keys.snark "Pilfflonk key" FAIL "missing $PKS (needed for wrap --pilfflonk)" "$SNARK_FIX"
elif [ ! -s "$PFVK" ]; then
  record keys.snark "Pilfflonk key" FAIL "incomplete $PKS: no final/provingKey/final/pilfflonk/pilfflonk.vkey.json (backend verify needs it)" "$SNARK_FIX"
else
  SNARK_OK=1
  record keys.snark "Pilfflonk key" PASS "$PFVK"
fi
if [ -f "$PFJS/bin/verify.js" ]; then
  record keys.pfjs "Pilfflonk JS" PASS "$PFJS (export PILFFLONK_JS=$PFJS)"
else
  record keys.pfjs "Pilfflonk JS" FAIL "no $PFJS/bin/verify.js (cargo-zisk verify of a SNARK runs it under node)" "$INSTALL proofman, then export PILFFLONK_JS=$PFJS"
fi

# Disk
# Measured: 52.7 GB GPU-only install; +83 GB CPU .consttree; keys 20.2 + 6.4 GB unpacked.
if [ "$GPU_ONLY" = 1 ]; then BASE_GB=100; LEFT_GB=25; else BASE_GB=200; LEFT_GB=110; fi
if [ "$KEYS_OK" = 1 ] && [ "$SNARK_OK" = 1 ]; then MIN_GB=$LEFT_GB; else MIN_GB=$BASE_GB; fi
disk_row() {
  local id="$1" label="$2" path="$3" at avail gb
  at="$(existing_dir "$path")"
  avail="$(df -P -B1 "$at" 2>/dev/null | awk 'NR==2{print $4}')"
  if [ -z "$avail" ]; then
    record "$id" "$label" FAIL "df failed on $at" "create $path on a local filesystem"
    return
  fi
  gb=$(( avail / 1000000000 ))
  if [ "$gb" -lt "$MIN_GB" ]; then
    record "$id" "$label" FAIL "$gb GB free at $at (< $MIN_GB)" "free space or point $label elsewhere; need $MIN_GB GB ($DOC 3.5)"
  else
    record "$id" "$label" PASS "$gb GB free at $at (>= $MIN_GB)"
  fi
}
disk_row disk.zisk "Disk ZISK_HOME" "$ZHOME"
disk_row disk.store "Disk store" "$STORE"

# Locked memory
ML="$(ulimit -l 2>/dev/null)"
if [ "$ML" = unlimited ]; then
  record memlock "ulimit -l" PASS "unlimited"
else
  record memlock "ulimit -l" WARN "$ML kB" "DefaultLimitMEMLOCK=infinity in /etc/systemd/system.conf, memlock unlimited in /etc/security/limits.conf, re-login ($DOC 3.4)"
fi

# Toolchain
tool_row() {
  local name="$1" fix="$2" path ver
  shift 2
  if path="$(command -v "$name" 2>/dev/null)"; then
    ver="$(first_line "$path" "$@")"
    record "tool.$name" "$name" PASS "${ver:-found} ($path)"
  else
    record "tool.$name" "$name" FAIL "not on PATH" "$fix"
  fi
}
PKG="apt install the repo build deps ($DOC 3.2)"
tool_row cargo "rustup toolchain install 1.93.1 ($DOC 3.2)" --version
tool_row rustc "rustup toolchain install 1.93.1 ($DOC 3.2)" --version
tool_row cmake "$PKG" --version
tool_row ninja "$PKG" --version
tool_row gcc "$PKG" --version
tool_row g++ "$PKG" --version
tool_row git "$PKG" --version
tool_row jq "$PKG" --version
tool_row python3 "$PKG" --version
NODE_FIX="install Node.js >= $MIN_NODE (cargo-zisk verify of a pilfflonk proof runs pilfflonk-js under node)"
if path="$(command -v node 2>/dev/null)"; then
  v="$(first_line "$path" --version)"
  major="$(sed -n 's/^v\{0,1\}\([0-9]*\).*/\1/p' <<<"$v")"
  if [ -n "$major" ] && [ "$major" -ge "$MIN_NODE" ]; then
    record tool.node "node" PASS "$v ($path)"
  else
    record tool.node "node" FAIL "${v:-unknown} ($path), want >= $MIN_NODE" "$NODE_FIX"
  fi
else
  record tool.node "node" FAIL "not on PATH" "$NODE_FIX"
fi
CIRCOM="$(command -v circom 2>/dev/null || true)"
[ -n "$CIRCOM" ] || { [ -x "$ZHOME/bin/setup/circom/circom" ] && CIRCOM="$ZHOME/bin/setup/circom/circom"; }
if [ -n "$CIRCOM" ]; then
  v="$(run "$CIRCOM" --version 2>&1 | grep -o '[0-9][0-9.]*' | head -n1)"
  case "$v" in
    2.2.*) record tool.circom "circom" PASS "$v ($CIRCOM)" ;;
    *) record tool.circom "circom" WARN "${v:-unknown} (want 2.2.x)" "install circom 2.2.x from github.com/iden3/circom (recurser setup)" ;;
  esac
else
  record tool.circom "circom" FAIL "not on PATH (recurser setup)" "install circom 2.2.x from github.com/iden3/circom"
fi
# Settlement may run on the local machine's anvil instead.
for t in forge anvil cast; do
  if path="$(command -v "$t" 2>/dev/null)"; then
    record "tool.$t" "$t" PASS "$(first_line "$path" --version) ($path)"
  else
    record "tool.$t" "$t" WARN "not on PATH" "foundryup on this box, or settle from the local machine's anvil over the tunnel"
  fi
done

# ZisK binaries
ZISK_VER=""
zisk_row() {
  local name="$1" path out
  if ! path="$(find_tool "$name")"; then
    record "zisk.$name" "$name" FAIL "not on PATH or in $ZHOME/bin" "$INSTALL ($ZISK_TAG, built with nvcc)"
    return
  fi
  out="$(first_line "$path" --version)"
  if [[ "$out" != *"$ZISK_VERSION"* ]]; then
    record "zisk.$name" "$name" FAIL "$out ($path), want $ZISK_VERSION" "$INSTALL ($ZISK_TAG, built with nvcc)"
  elif [[ "$out" == *"[gpu]"* ]]; then
    record "zisk.$name" "$name" PASS "$out"
  elif [ "$name" = ziskemu ]; then
    record "zisk.$name" "$name" PASS "$out"
  else
    record "zisk.$name" "$name" FAIL "$out ($path) is not a [gpu] build" "$INSTALL build install (nvcc on PATH, CUDA_ARCHS from nvidia-smi)"
  fi
  [ "$name" = cargo-zisk ] && ZISK_VER="$out"
}
zisk_row cargo-zisk
zisk_row cargo-zisk-dev
zisk_row ziskemu

# Guest ELF
if [ -f "$ELF" ]; then
  sha="$(sha256sum "$ELF" | awk '{print $1}')"
  if [ "$sha" = "$GUEST_SHA256" ]; then
    record elf "Guest ELF" PASS "sha256 ${sha:0:16}... ($ELF)"
  else
    record elf "Guest ELF" FAIL "sha256 $sha, want $GUEST_SHA256 ($ELF)" "make z6m_guest_zisk_rollup at the pinned commit, or pass --elf (rollup/README.md)"
  fi
else
  record elf "Guest ELF" FAIL "missing $ELF" "make z6m_guest_zisk_rollup, or pass --elf (rollup/README.md)"
fi

# Host tools
HOST_FIX="(cd prover/prover_zisk && cargo build --release --no-default-features --features gpu,resident) ($DOC 3.7)"
if [ -x "$ZHOST" ]; then
  if run "$ZHOST" inspect --help >/dev/null 2>&1; then
    record host.prover "z6m_prover_zisk" PASS "$ZHOST (has inspect)"
  else
    record host.prover "z6m_prover_zisk" FAIL "$ZHOST has no inspect subcommand" "rebuild from a tree with inspect: $HOST_FIX"
  fi
  # Newest proofman-starks-lib-c build log names the flavor.
  out="$(ls -t "$(dirname "$ZHOST")"/build/proofman-starks-lib-c-*/output 2>/dev/null | head -n1)"
  if [ -z "$out" ]; then
    record host.gpu "Host GPU build" WARN "not verified: no proofman-starks-lib-c build output" "$HOST_FIX"
  elif grep -q "STARKS compiled with GPU support" "$out"; then
    record host.gpu "Host GPU build" PASS "STARKS compiled with GPU support ($out)"
  elif grep -q "CPU-only support" "$out"; then
    record host.gpu "Host GPU build" FAIL "STARKS compiled with CPU-only support ($out)" "$HOST_FIX"
  else
    record host.gpu "Host GPU build" WARN "not verified: no flavor line in $out" "$HOST_FIX"
  fi
else
  record host.prover "z6m_prover_zisk" FAIL "missing $ZHOST" "$HOST_FIX"
  record host.gpu "Host GPU build" FAIL "no host binary" "$HOST_FIX"
fi
ROLLUP="$BUILD/rollup/driver/z6m_rollup"
if [ -x "$ROLLUP" ]; then
  record host.rollup "z6m_rollup" PASS "$ROLLUP"
else
  record host.rollup "z6m_rollup" FAIL "missing $ROLLUP" "cmake -S . -B $BUILD -G Ninja -DCMAKE_BUILD_TYPE=Release -DZILK_ROLLUP_BACKEND=ON && cmake --build $BUILD --target z6m_rollup (docs/rollup/driver.md)"
fi

# Anvil port
port_busy() {
  local s
  if command -v ss >/dev/null 2>&1 && s="$(ss -Hltn "sport = :$1" 2>/dev/null)"; then
    [ -n "$s" ]
  else
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
  fi
}
if port_busy "$ANVIL_PORT"; then
  record port "Anvil port" FAIL "$ANVIL_PORT is in use" "stop the listener on $ANVIL_PORT or pass --anvil-port N"
else
  record port "Anvil port" PASS "$ANVIL_PORT free"
fi

# Report
NP=0; NW=0; NF=0
printf '%-6s  %-18s  %s\n' STATUS CHECK DETAIL
for i in "${!C_ID[@]}"; do
  case "${C_STATUS[$i]}" in PASS) NP=$((NP + 1)) ;; WARN) NW=$((NW + 1)) ;; FAIL) NF=$((NF + 1)) ;; esac
  printf '%-6s  %-18s  %s\n' "${C_STATUS[$i]}" "${C_NAME[$i]}" "${C_DETAIL[$i]}"
done
echo
echo "Summary: $NP PASS, $NW WARN, $NF FAIL"
if [ $((NW + NF)) -gt 0 ]; then
  echo
  echo "What is missing:"
  for i in "${!C_ID[@]}"; do
    [ "${C_STATUS[$i]}" = PASS ] && continue
    printf -- '- [%s] %s: %s\n' "${C_STATUS[$i]}" "${C_NAME[$i]}" "${C_FIX[$i]}"
  done
fi

json_str() {
  local s="$1"
  s="${s//\\/\\\\}"; s="${s//\"/\\\"}"; s="${s//$'\n'/\\n}"; s="${s//$'\t'/\\t}"; s="${s//[[:cntrl:]]/ }"
  printf '"%s"' "$s"
}
if [ -n "$JSON_OUT" ]; then
  {
    printf '{"generated":%s,' "$(json_str "$(date -u +%Y-%m-%dT%H:%M:%SZ)")"
    printf '"summary":{"pass":%d,"warn":%d,"fail":%d},' "$NP" "$NW" "$NF"
    printf '"hardware":{"hostname":%s,"cpuModel":%s,"cpuCores":%d,"memGiB":%d,"gpus":[' \
      "$(json_str "$(hostname 2>/dev/null)")" "$(json_str "$CPU_MODEL")" "$CPU_CORES" "$MEM_GIB"
    for i in "${!GPU_MODEL[@]}"; do
      mem="${GPU_MEM[$i]}"; case "$mem" in ''|*[!0-9]*) mem=null ;; esac
      [ "$i" -gt 0 ] && printf ','
      printf '{"model":%s,"memMiB":%s,"driver":%s}' "$(json_str "${GPU_MODEL[$i]}")" "$mem" "$(json_str "${GPU_DRV[$i]}")"
    done
    printf '],"cuda":%s,"zisk":%s},"checks":[' "$(json_str "$CUDA")" "$(json_str "$ZISK_VER")"
    for i in "${!C_ID[@]}"; do
      [ "$i" -gt 0 ] && printf ','
      printf '{"id":%s,"name":%s,"status":%s,"detail":%s,"fix":%s}' "$(json_str "${C_ID[$i]}")" \
        "$(json_str "${C_NAME[$i]}")" "$(json_str "${C_STATUS[$i]}")" "$(json_str "${C_DETAIL[$i]}")" "$(json_str "${C_FIX[$i]}")"
    done
    printf ']}\n'
  } > "$JSON_OUT" || { echo "gpu_preflight: cannot write $JSON_OUT" >&2; exit 1; }
  echo
  echo "JSON: $JSON_OUT"
fi

[ "$NF" -eq 0 ]
