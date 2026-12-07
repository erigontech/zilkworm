#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Tests gpu_preflight.sh with stub tools.
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: $0 WORKDIR [GUEST_ELF]   (WORKDIR/stub is wiped and refilled)" >&2; exit 2; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PREFLIGHT="$HERE/../gpu_preflight.sh"
W="$1"
ELF="${2:-}"
rm -rf "$W/stub"
mkdir -p "$W/stub/bin" "$W/stub/build/rollup/driver"
BIN="$W/stub/bin"
ZH="$W/stub/zisk_home"

stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$BIN/$1"; chmod +x "$BIN/$1"; }
stub nvidia-smi '[ -n "${STUB_SMI_FAIL:-}" ] && { echo "No devices were found"; exit 6; }
case "$*" in
  *--query-compute-apps*) [ -n "${STUB_GPU_BUSY:-}" ] && echo "4242, 41618" ;;
  *--query-gpu*) for i in 0 1; do echo "NVIDIA RTX PRO 6000 Blackwell, 97887, ${STUB_DRIVER:-580.95.05}"; done ;;
  *) echo "| NVIDIA-SMI ${STUB_DRIVER:-580.95.05}  Driver Version: ${STUB_DRIVER:-580.95.05}  CUDA Version: 13.0 |" ;;
esac'
stub nvcc 'echo "Cuda compilation tools, release ${STUB_CUDA:-12.9}, V${STUB_CUDA:-12.9}.86"'
for t in cargo-zisk cargo-zisk-dev; do
  stub "$t" "echo \"$t 1.4.0-alpha [\${STUB_ZISK_BUILD:-gpu}] (64a1f16 2026-12-04)\""
done
stub ziskemu 'echo "ziskemu 1.4.0-alpha (64a1f16 2026-12-04)"'
stub node 'echo "${STUB_NODE:-v20.11.1}"'
stub z6m_prover_zisk '[ "${1:-}" = inspect ] && [ "${2:-}" = --help ] && { echo "Usage: inspect --proof-path P"; exit 0; }; exit 2'
mkdir -p "$BIN/build/proofman-starks-lib-c-0"
HOST_OUT="$BIN/build/proofman-starks-lib-c-0/output"
echo "cargo:warning=[BUILD INFO] STARKS compiled with GPU support" > "$HOST_OUT"
cp "$BIN/ziskemu" "$W/stub/build/rollup/driver/z6m_rollup"
printf 'not the guest' > "$W/stub/wrong.elf"

# blake3 1.4.0-alpha rootC, stored as 4 u64 LE limbs.
VK="$ZH/provingKey/zisk/vadcop_final/vadcop_final.verkey.bin"
mkdir -p "$(dirname "$VK")" "$ZH/provingKeySnark"
hex=edf3a1f810d95764e99c0db7affc52918f3bbc7444f222891d1675897a63cb2d
esc=""
for i in 0 1 2 3; do
  limb="${hex:$((i * 16)):16}"
  for j in 7 6 5 4 3 2 1 0; do esc+="\\x${limb:$((j * 2)):2}"; done
done
printf '%b' "$esc" > "$VK"
for a in vadcop_final/vadcop_final Zisk/airs/Main/air/Main; do
  mkdir -p "$ZH/provingKey/zisk/$(dirname "$a")"
  : > "$ZH/provingKey/zisk/$a.const"; : > "$ZH/provingKey/zisk/$a.const_gpu"
done
PFVK="$ZH/provingKeySnark/final/provingKey/final/pilfflonk/pilfflonk.vkey.json"
mkdir -p "$(dirname "$PFVK")" "$ZH/zisk/pilfflonk-js/bin"
echo '{"protocol":"pilfflonk"}' > "$PFVK"
: > "$ZH/zisk/pilfflonk-js/bin/verify.js"

ELF_ARGS=()
[ -n "$ELF" ] && ELF_ARGS=(--elf "$ELF")
RC=0
run_pf() {
  RC=0
  OUT="$(PATH="$BIN:$PATH" bash "$PREFLIGHT" --zisk-home "$ZH" --build "$W/stub/build" --store "$W/stub/store" \
    --zisk-host "$BIN/z6m_prover_zisk" --anvil-port 1 "${ELF_ARGS[@]}" "$@" 2>&1)" || RC=$?
}
FAILS=0
check() { if "$@"; then echo "ok   $CASE: $*"; else echo "FAIL $CASE: $*"; FAILS=$((FAILS + 1)); fi; }
row() { grep -Eq "^$1 +$2( |\$)" <<<"$OUT"; }
expect() { check row "$1" "$2"; }

CASE="ready box"
run_pf --json "$W/stub/preflight.json"
echo "$OUT"
echo "--- assertions"
for r in GPU Driver "ZisK GPU" "CUDA toolkit" "Proving key" "Key rootC" "Const trees" "Pilfflonk key" "Pilfflonk JS" node \
  cargo-zisk cargo-zisk-dev ziskemu z6m_prover_zisk "Host GPU build" z6m_rollup "Anvil port"; do
  expect PASS "$r"
done
[ -n "$ELF" ] && expect PASS "Guest ELF"
if [ -n "$ELF" ]; then
  check grep -q "WARN, 0 FAIL" <<<"$OUT"
  check test "$RC" -eq 0
fi
check grep -q '"gpus":\[{"model":"NVIDIA RTX PRO 6000 Blackwell","memMiB":97887' "$W/stub/preflight.json"

CASE="nvidia-smi fails"
STUB_SMI_FAIL=1 run_pf
expect FAIL GPU; expect FAIL Driver; check test "$RC" -eq 1

CASE="driver 550.54.15, CUDA 12.10"
STUB_DRIVER=550.54.15 STUB_CUDA=12.10 run_pf
expect PASS Driver; expect PASS "CUDA toolkit"

CASE="driver 470, CUDA 12.4, cpu ZisK"
STUB_DRIVER=470.57.02 STUB_CUDA=12.4 STUB_ZISK_BUILD=cpu run_pf
expect FAIL Driver; expect FAIL "CUDA toolkit"; expect FAIL cargo-zisk; check test "$RC" -eq 1

CASE="wrong ELF"
run_pf --elf "$W/stub/wrong.elf"
expect FAIL "Guest ELF"

CASE="CPU host build"
echo "cargo:warning=[BUILD INFO] STARKS compiled with CPU-only support (CUDA not detected)" > "$HOST_OUT"
run_pf
expect FAIL "Host GPU build"

CASE="busy port"
PORT_FILE="$W/stub/port"
python3 -c 'import socket,sys,time
s=socket.socket(); s.bind(("127.0.0.1",0)); s.listen(1)
open(sys.argv[1],"w").write(str(s.getsockname()[1])); time.sleep(30)' "$PORT_FILE" &
LPID=$!
for _ in $(seq 50); do [ -s "$PORT_FILE" ] && break; sleep 0.1; done
run_pf --anvil-port "$(cat "$PORT_FILE")"
kill "$LPID" 2>/dev/null || true
wait "$LPID" 2>/dev/null || true
expect FAIL "Anvil port"

CASE="missing .const_gpu"
rm "$ZH/provingKey/zisk/Zisk/airs/Main/air/Main.const_gpu"
run_pf
expect WARN "Const trees"

CASE="no pilfflonk.vkey.json"
mv "$PFVK" "$W/stub/pilfflonk.vkey.json"
run_pf
expect FAIL "Pilfflonk key"
check grep -q "no final/provingKey/final/pilfflonk/pilfflonk.vkey.json" <<<"$OUT"
check grep -Eq "Disk ZISK_HOME .*\(>= 100\)|Disk ZISK_HOME .*\(< 100\)" <<<"$OUT"
GPU_ONLY=0 run_pf
check grep -Eq "Disk ZISK_HOME .*(>=|<) 200\)" <<<"$OUT"
mv "$W/stub/pilfflonk.vkey.json" "$PFVK"

CASE="node 16"
STUB_NODE=v16.20.2 run_pf
expect FAIL node

CASE="no pilfflonk-js"
PILFFLONK_JS="$W/stub/nope" run_pf
expect FAIL "Pilfflonk JS"

CASE="GPU 0 busy"
STUB_GPU_BUSY=1 run_pf
expect WARN "ZisK GPU"

CASE="ZisK GPU index missing"
run_pf --zisk-gpu 5
expect FAIL "ZisK GPU"

CASE="CPU consttree left on a GPU-only box"
: > "$ZH/provingKey/zisk/Zisk/airs/Main/air/Main.consttree"
run_pf
expect WARN "Const trees"
rm "$ZH/provingKey/zisk/Zisk/airs/Main/air/Main.consttree"

CASE="rootC from verkey.json"
mv "$VK" "$W/stub/vk.bin"
echo '[17146226293136250724,16833344589786796689,10321050178608571017,2095991909911874349]' > "${VK%.bin}.json"
run_pf
expect PASS "Key rootC"
rm "${VK%.bin}.json"; mv "$W/stub/vk.bin" "$VK"

CASE="default anvil port"
OUT="$(bash "$PREFLIGHT" 2>&1 || true)"
check grep -Eq "Anvil port +18595 " <<<"$OUT"

CASE="empty provingKeySnark"
rm -r "$ZH/provingKeySnark/final"
run_pf
expect FAIL "Pilfflonk key"

CASE="rootC mismatch"
head -c 32 /dev/zero > "$VK"
run_pf
expect FAIL "Key rootC"

echo "--- $FAILS assertion failure(s)"
[ "$FAILS" -eq 0 ]
