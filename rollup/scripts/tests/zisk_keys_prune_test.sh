#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Tests zisk_keys.sh --prune on a fake ZisK home; no ZisK tools run.
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: $0 WORKDIR   (WORKDIR/kprune is wiped and refilled)" >&2; exit 2; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
KEYS="$HERE/../zisk_keys.sh"
W="$1/kprune"
rm -rf "$W"
ZH="$W/home" C="$W/home/cache" R="$W/home/recurser/provingKey/recurser" PK="$W/home/provingKey"
mkdir -p "$C" "$R" "$PK/zisk/vadcop_final" "$PK/zisk/Zisk/airs" "$W/home/provingKeySnark"
vk() { printf "%064x" "$2" | xxd -r -p > "$1"; }
for n in 1 2 3; do
  vk "$C/h$n.k_4194304_blake3_2_2.verkey.bin" "$n"; : > "$C/h$n.k_4194304_blake3_2_2_gpu.bin"
  mkdir -p "$R/r$n"; vk "$R/r$n/recurser_aggregator.verkey.bin" $((n + 10))
done
: > "$C/other_poseidon1_gpu.bin"
vk "$PK/zisk/vadcop_final/vadcop_final.verkey.bin" 99
: > "$PK/zisk/Zisk/airs/a.consttree"; : > "$PK/zisk/Zisk/airs/a.const_gpu"; : > "$PK/b.consttree"
echo '{}' > "$W/pf.json"; : > "$W/guest.elf"
vk "$W/old_prog.bin" 2; vk "$W/old_rec.bin" 12
bash "$KEYS" --out "$W/old.json" --elf "$W/guest.elf" --zisk-home "$ZH" --program-verkey "$W/old_prog.bin" \
  --recurser-verkey "$W/old_rec.bin" --pilfflonk-vkey "$W/pf.json" --no-sol-check >/dev/null
bash "$KEYS" --out "$W/new.json" --elf "$W/guest.elf" --zisk-home "$ZH" --program-verkey "$C/h1.k_4194304_blake3_2_2.verkey.bin" \
  --recurser-verkey "$R/r1/recurser_aggregator.verkey.bin" --pilfflonk-vkey "$W/pf.json" --no-sol-check \
  --prune --keep-keys "$W/old.json" >"$W/out.log"

fail=0
want() { if test "${@:1:$#-1}"; then echo "ok   ${!#}"; else echo "FAIL ${!#}"; fail=1; fi; }
want -f "$C/h1.k_4194304_blake3_2_2_gpu.bin" "current program cache kept"
want -f "$C/h2.k_4194304_blake3_2_2_gpu.bin" "rollback program cache kept"
want ! -e "$C/h3.k_4194304_blake3_2_2_gpu.bin" "retired program cache removed"
want ! -e "$C/h3.k_4194304_blake3_2_2.verkey.bin" "retired program verkey removed"
want -f "$C/other_poseidon1_gpu.bin" "other hash family untouched"
want -d "$R/r1" "current recurser kept"
want -d "$R/r2" "rollback recurser kept"
want ! -e "$R/r3" "retired recurser removed"
want ! -e "$PK/b.consttree" ".consttree removed"
want ! -e "$PK/zisk/Zisk/airs/a.consttree" "nested .consttree removed"
want -f "$PK/zisk/Zisk/airs/a.const_gpu" ".const_gpu kept"
if bash "$KEYS" --out "$W/x.json" --elf "$W/guest.elf" --zisk-home "$ZH" --program-verkey "$W/old_prog.bin" \
  --recurser-verkey "$W/old_rec.bin" --pilfflonk-vkey "$W/pf.json" --no-sol-check --keep-keys "$W/old.json" 2>/dev/null; then
  echo "FAIL --keep-keys without --prune accepted"; fail=1
else echo "ok   --keep-keys needs --prune"; fi
exit $fail
