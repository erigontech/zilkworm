#!/bin/sh
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Rollup guest (Chiado 10200, Gnosis 100): ziskemu on the rollup ELF, writes the 256-byte v1 stream.
set -eu

die() { echo "z6m_zisk_guest: $1" >&2; exit "${2:-1}"; }

elf=${Z6M_ZISK_ELF:-}; mfbd=""; out=""; chain=""
while [ $# -gt 0 ]; do
    case "$1" in
        --elf) [ $# -ge 2 ] || die "--elf needs a value" 2; elf=$2; shift 2 ;;
        --mfbd) [ $# -ge 2 ] || die "--mfbd needs a value" 2; mfbd=$2; shift 2 ;;
        --witness-json) [ $# -ge 2 ] || die "--witness-json needs a value" 2; shift 2 ;;
        --out) [ $# -ge 2 ] || die "--out needs a value" 2; out=$2; shift 2 ;;
        --chain-id) [ $# -ge 2 ] || die "--chain-id needs a value" 2; chain=$2; shift 2 ;;
        *) die "unknown argument: $1" 2 ;;
    esac
done

case "$chain" in
    10200|100) ;;
    *) die "unsupported chain id '$chain' (10200 Chiado, 100 Gnosis)" 2 ;;
esac
[ -n "$mfbd" ] && [ -n "$out" ] || die "--mfbd and --out are required" 2
rm -f "$out"
[ -n "$elf" ] || die "no guest ELF: pass --elf or set Z6M_ZISK_ELF" 2
[ -f "$elf" ] || die "guest ELF not found: $elf" 2
if [ -n "${Z6M_ZISK_ELF_SHA256:-}" ]; then
    got_sha=$(sha256sum "$elf" | cut -d' ' -f1)
    [ "$got_sha" = "$Z6M_ZISK_ELF_SHA256" ] || die "guest ELF sha256 $got_sha differs from Z6M_ZISK_ELF_SHA256" 2
fi
[ -f "$mfbd" ] || die "MFBD not found: $mfbd" 2
emu=${ZISKEMU:-ziskemu}
command -v "$emu" >/dev/null 2>&1 || die "ziskemu not found: $emu (set ZISKEMU)" 2

framed=$out.in.$$
emu_out=$out.emu.$$
emu_log=$out.log.$$
trap 'rm -f "$framed" "$emu_out" "$emu_log" "$out.tmp.$$"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

len=$(wc -c < "$mfbd" | tr -d ' ')
{
    i=0
    while [ "$i" -lt 8 ]; do
        printf "\\$(printf '%03o' $(( (len >> (8 * i)) & 255 )))"
        i=$((i + 1))
    done
    cat "$mfbd"
    pad=$(( (8 - (8 + len) % 8) % 8 ))
    [ "$pad" -eq 0 ] || head -c "$pad" /dev/zero
} > "$framed"

emu_rc=0
"$emu" -e "$elf" -i "$framed" -o "$emu_out" -m > "$emu_log" 2>&1 || emu_rc=$?
# 1.4 ziskemu exits 1 on a halt, so check the halt line first.
if grep -q "finished with error at step" "$emu_log"; then
    tail -n 20 "$emu_log" >&2
    die "guest halted with error"
fi
if [ "$emu_rc" -ne 0 ]; then
    tail -n 20 "$emu_log" >&2
    die "ziskemu failed (rc $emu_rc)"
fi
[ -f "$emu_out" ] || die "ziskemu wrote no output"
[ "$(wc -c < "$emu_out" | tr -d ' ')" -ge 256 ] || die "ziskemu output shorter than 256 bytes"

head -c 256 "$emu_out" > "$out.tmp.$$"
if cmp -s -n 256 "$out.tmp.$$" /dev/zero; then
    rm -f "$out.tmp.$$"
    die "all-zero stream: the guest committed nothing (run failed or rejected)"
fi
want="31564e47"
i=0
while [ "$i" -lt 8 ]; do
    want="$want$(printf '%02x' $(( (chain >> (8 * i)) & 255 )))"
    i=$((i + 1))
done
magic=$(od -An -v -tx1 -N12 "$out.tmp.$$" | tr -d ' \n')
if [ "$magic" != "$want" ]; then
    rm -f "$out.tmp.$$"
    die "not a v1 stream for chain $chain (schema magic and chain id expected): wrong guest ELF or chain?"
fi
mv "$out.tmp.$$" "$out"
steps=$(sed -n 's/^process_rom() steps=\([0-9][0-9]*\).*/\1/p' "$emu_log" | tail -n 1)
[ -z "$steps" ] || echo "z6m_zisk_guest: steps $steps"
