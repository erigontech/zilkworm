#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Tests install_zisk_gpu.sh with stub tools; nothing is downloaded or built.
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: $0 WORKDIR   (WORKDIR/istub is wiped and refilled)" >&2; exit 2; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL="$HERE/../install_zisk_gpu.sh"
W="$1/istub"
rm -rf "$W"
mkdir -p "$W/bin"
BIN="$W/bin"
export STUB_DIR="$W"

stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$BIN/$1"; chmod +x "$BIN/$1"; }
stub nvidia-smi 'case "$*" in
  *compute_cap*) echo 12.0; echo 12.0 ;;
  *driver_version*) echo 610.57.04 ;;
  *) echo "NVIDIA-SMI 610.57.04" ;;
esac'
stub nvcc 'echo "Cuda compilation tools, release 13.3, V13.3.73"'
stub dpkg 'exit 0'
stub apt-get 'echo "apt-get must not run when dpkg reports every package" >&2; exit 9'
stub git 'case "$1" in
  clone) d="${@: -1}"; mkdir -p "$d/.git" "$d/emulator-asm/src" "$d/lib-c/c/src"; : > "$d/emulator-asm/Makefile" ;;
  -C) [ "$3" = rev-parse ] && echo "${STUB_HEAD:-64a1f1664184e76053686745d50c6b9aaa51b034}" ;;
esac'
stub cargo 'if [ "$1" = build ]; then
  mkdir -p target/release
  for b in cargo-zisk cargo-zisk-dev ziskemu; do cp "$STUB_DIR/bin/stub-$b" "target/release/$b"; done
fi'
stub stub-cargo-zisk 'case "$1" in
  --version) echo "cargo-zisk 1.4.0-alpha [${STUB_BUILD:-gpu}] (64a1f16 2026-12-04)" ;;
  *) echo "cargo-zisk $*" >> "$STUB_DIR/calls.log" ;;
esac'
stub stub-cargo-zisk-dev 'case "$1" in
  --version) echo "cargo-zisk-dev 1.4.0-alpha (64a1f16)" ;;
  check-setup) echo "check-setup $*" >> "$STUB_DIR/calls.log"; : > "$ZISK_HOME/provingKey/zisk/Main.const_gpu" ;;
esac'
stub stub-ziskemu 'echo ziskemu'
stub curl 'out=""; url=""
while [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift 2 ;; -C) shift 2 ;; --retry) shift 2 ;; -*) shift ;; *) url="$1"; shift ;; esac; done
echo "curl $url" >> "$STUB_DIR/calls.log"
f="${url##*/}"
if [ -n "$out" ]; then echo "tarball $f" > "$out"
elif [[ "$f" == *.md5 ]]; then m=$(grep " ${f%.md5}$" "$STUB_DIR/md5map" | cut -d" " -f1); echo "${STUB_PUB_MD5:-$m}  ${f%.md5}"
fi'
stub md5sum 'cat >/dev/null; exit "${STUB_MD5_RC:-0}"'
stub tar 'f=""; dst=""
while [ $# -gt 0 ]; do case "$1" in -xzf) f="$2"; shift 2 ;; -C) dst="$2"; shift 2 ;; *) shift ;; esac; done
case "$f" in
  *pilfflonk*) mkdir -p "$dst/provingKeySnark/final/provingKey/final/pilfflonk"; echo "{}" > "$dst/provingKeySnark/final/provingKey/final/pilfflonk/pilfflonk.vkey.json" ;;
  *verifykey*) mkdir -p "$dst/provingKey/zisk/vadcop_final"; echo "[1,2,3,4]" > "$dst/provingKey/zisk/vadcop_final/vadcop_final.verkey.json" ;;
  *) mkdir -p "$dst/provingKey/zisk/air"; : > "$dst/provingKey/zisk/air/Main.consttree"; : > "$dst/provingKey/zisk/air/Main.const" ;;
esac'

FAILS=0
check() { if "$@"; then echo "ok   $CASE: $*"; else echo "FAIL $CASE: $*"; FAILS=$((FAILS + 1)); fi; }
RC=0
STEPS=(apt fetch build install keys snarkkeys checksetup gpuonly report)
run() {  # work-dir [env...] -- [steps...]
  local work=$1; shift
  local envs=()
  while [ $# -gt 0 ] && [ "$1" != -- ]; do envs+=("$1"); shift; done
  [ $# -gt 0 ] && shift
  RC=0
  OUT="$(env PATH="$BIN:/usr/bin:/bin" WORK="$work" JOBS=2 "${envs[@]}" bash "$INSTALL" "$@" 2>&1)" || RC=$?
}

CASE="dry run"
run "$W/dry" DRY_RUN=1 --
echo "$OUT"
check test "$RC" -eq 0
check grep -q "^zisk 1.4.0-alpha tag v1.4.0-alpha commit 64a1f1664184e76053686745d50c6b9aaa51b034" <<<"$OUT"
check grep -q "cuda_archs 120  gpu_only 1" <<<"$OUT"
check grep -q "zisk-provingkey-pilfflonk-1.4.0-alpha.tar.gz md5 814debe1b47629b0172e67cd5c2c5c45" <<<"$OUT"
check test ! -e "$W/dry"
grep '^key ' <<<"$OUT" | awk '{n=split($2,a,"/"); print $4" "a[n]}' > "$W/md5map"

CASE="unknown version"
run "$W/v" DRY_RUN=1 ZISK_VERSION=9.9.9 --
check test "$RC" -eq 2
check grep -q "no tag commit pinned for ZisK 9.9.9" <<<"$OUT"

CASE="unknown step"
run "$W/s" DRY_RUN=1 -- fetch bogus
check test "$RC" -eq 2

CASE="full install"
run "$W/a" -- "${STEPS[@]}"
echo "$OUT" | tail -5
check test "$RC" -eq 0
H="$W/a/zisk-1.4.0-alpha/home-blake3"
check test -f "$H/provingKeySnark/final/provingKey/final/pilfflonk/pilfflonk.vkey.json"
check test -f "$H/provingKey/zisk/vadcop_final/vadcop_final.verkey.json"
check test -x "$W/a/zisk-1.4.0-alpha/bin/cargo-zisk"
check test -z "$(find "$H" -name '*.consttree')"
check grep -q "removed 1 .consttree" <<<"$OUT"
check grep -q "check-setup -k $H/provingKey -w $H/provingKeySnark -s -g" "$W/calls.log"
check test "$(jq -r .zisk "$W/a/zisk-1.4.0-alpha/install.json")" = 1.4.0-alpha
check test "$(jq -r .cudaArchs "$W/a/zisk-1.4.0-alpha/install.json")" = 120

CASE="second run skips"
: > "$W/calls.log"
run "$W/a" -- "${STEPS[@]}"
check test "$RC" -eq 0
check grep -q "build: done" <<<"$OUT"
check grep -q "key zisk-provingkey-1.4.0-alpha.tar.gz: installed" <<<"$OUT"
check grep -q "key zisk-provingkey-pilfflonk-1.4.0-alpha.tar.gz: installed" <<<"$OUT"
check grep -q "checksetup blake3: done" <<<"$OUT"
check test -z "$(grep curl "$W/calls.log" || true)"

CASE="GPU_ONLY=0 keeps const trees"
run "$W/k" GPU_ONLY=0 -- "${STEPS[@]}"
check test "$RC" -eq 0
check test -n "$(find "$W/k" -name '*.consttree')"

CASE="wrong tag commit"
run "$W/h" STUB_HEAD=deadbeef -- fetch
check test "$RC" -ne 0
check grep -q "zisk HEAD deadbeef != 64a1f16" <<<"$OUT"

CASE="published md5 differs"
run "$W/m" STUB_PUB_MD5=00000000000000000000000000000000 -- fetch keys
check test "$RC" -ne 0
check grep -q "published md5 for zisk-provingkey-1.4.0-alpha.tar.gz != table" <<<"$OUT"

CASE="cpu-only build refused"
run "$W/c" STUB_BUILD=cpu -- fetch build install
check test "$RC" -ne 0
check grep -q "not a 1.4.0-alpha \[gpu\] build" <<<"$OUT"

echo "--- $FAILS failures"
[ "$FAILS" = 0 ] && echo PASS || { echo FAIL; exit 1; }
