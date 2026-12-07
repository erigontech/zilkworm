#!/bin/sh
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# K-block rollup inputs: valid windows match the folded single-block streams; broken chains commit nothing.
# Native runner always; the emulator too when ZISK_GUEST, ZISK_ELF and ZISKEMU are set. Skips (77) unless required.
set -u
runner=$1; conv=$2; forge=$3; chain=$4; samples=$5; block=$6; work=$7; required=${8:-0}; fork=${9:-gnosis}
other_samples=${10:-}; other_block=${11:-}; other_fork=${12:-chiado}
chain_id=100; [ "$fork" = chiado ] && chain_id=10200

fail() { echo "FAIL: $*" >&2; exit 1; }
skip() { [ "$required" != 1 ] || fail "required but missing: $*"; echo "SKIP: $*"; exit 77; }

n1=$((block + 1)); n2=$((block + 2)); n3=$((block + 3))
[ -n "$samples" ] || skip "no samples dir"
for b in "$block" "$n1" "$n2" "$n3"; do
    [ -f "$samples/$b/witness.json" ] || skip "no sample for block $b"
done
command -v jq >/dev/null 2>&1 || skip "jq missing"
emu=0
if [ -n "${ZISK_GUEST:-}" ] && [ -f "${ZISK_ELF:-}" ] && command -v "${ZISKEMU:-ziskemu}" >/dev/null 2>&1; then emu=1; fi
[ "$emu" = 1 ] || echo "NOTE: emulator leg not run, no ELF or ziskemu"

mkdir -p "$work" || fail "cannot create $work"
rm -f "$work"/*.mfbd "$work"/*.out "$work"/*.rc

to_mfbd() { # SAMPLES BLOCK FORK OUT
    jq -c --arg fork "$3" '. + {fork: $fork}' "$1/$2/witness.json" | "$conv" > "$4" 2> "$work/convert.err" \
        || fail "conversion of block $2: $(cat "$work/convert.err")"
}
pv_of() { sed -n 's/^Public Values: 0x//p' "$1"; }

for b in "$block" "$n1" "$n2" "$n3"; do to_mfbd "$samples" "$b" "$fork" "$work/s$b.mfbd"; done
frame() { out=$1; shift; "$chain" "$out" "$@" || fail "framing $out"; }

# native NAME FILE: exit code in NAME.rc, output in NAME.out
native() { "$runner" "$2" > "$work/$1.out" 2>&1; echo $? > "$work/$1.rc"; }
nonzero_stream() { grep -Eq '^Public Values: 0x[0-9a-f]*[1-9a-f]' "$1"; }
# emulate NAME FILE: guest output in NAME.emu (absent on rejection), message in NAME.emu.err
emulate() {
    rm -f "$work/$1.emu"
    ZISKEMU=${ZISKEMU:-ziskemu} sh "$ZISK_GUEST" --elf "$ZISK_ELF" --mfbd "$2" --witness-json "$work/none.json" \
        --out "$work/$1.emu" --chain-id "$chain_id" 2> "$work/$1.emu.err"
}

fold_pv() { # FIRST LAST: anchor from the first stream, terminal from the last
    printf '%s%s%s' "$(printf %s "$1" | cut -c1-168)" "$(printf %s "$2" | cut -c169-312)" "$(printf %s "$1" | cut -c313-512)"
}

accept() { # NAME BLOCK... : window of consecutive blocks starts at the first
    name=$1; shift
    set -- $(for b in "$@"; do echo "$work/s$b.mfbd"; done)
    frame "$work/$name.mfbd" "$@"
    native "$name" "$work/$name.mfbd"
    [ "$(cat "$work/$name.rc")" = 0 ] && nonzero_stream "$work/$name.out" || fail "$name: native rejected: $(tail -n 3 "$work/$name.out" | cut -c1-200)"
    got=$(pv_of "$work/$name.out")
    [ ${#got} -eq 512 ] || fail "$name: native stream is not 512 hex chars"
    nat_first=$(pv_of "$work/first.out"); nat_last=$(pv_of "$work/last_$name.out")
    [ "$got" = "$(fold_pv "$nat_first" "$nat_last")" ] || fail "$name: stream differs from the folded single-block streams"
    if [ "$emu" = 1 ]; then
        emulate "$name" "$work/$name.mfbd" || fail "$name: emulator rejected: $(tail -n 1 "$work/$name.emu.err")"
        [ "$(od -An -v -tx1 "$work/$name.emu" | tr -d ' \n')" = "$got" ] || fail "$name: emulator stream differs from native"
    fi
    echo "ok $name accepted, equals the fold of its single-block streams"
}

single() { # BLOCK: native stream of the one-block input
    native "single_$1" "$work/s$1.mfbd"
    [ "$(cat "$work/single_$1.rc")" = 0 ] && nonzero_stream "$work/single_$1.out" || fail "single block $1 rejected"
}
single "$block"; single "$n1"; single "$n2"; single "$n3"
cp "$work/single_$block.out" "$work/first.out"
if [ "$emu" = 1 ]; then
    emulate single_k1 "$work/s$block.mfbd" || fail "K=1: emulator rejected"
    [ "$(od -An -v -tx1 "$work/single_k1.emu" | tr -d ' \n')" = "$(pv_of "$work/single_$block.out")" ] || fail "K=1: emulator differs from native"
    echo "ok K=1 native equals emulator"
fi

frame "$work/k1.mfbd" "$work/s$block.mfbd"
cmp -s "$work/k1.mfbd" "$work/s$block.mfbd" || fail "K=1 framing differs from the single-block file"
echo "ok K=1 framing is the single-block file"

cp "$work/single_$n1.out" "$work/last_k2.out"; accept k2 "$block" "$n1"
cp "$work/single_$n3.out" "$work/last_k4.out"; accept k4 "$block" "$n1" "$n2" "$n3"

# reject NAME FILE TEXT: native exit 1, all-zero stream, TEXT in the output; emulator commits nothing
reject() {
    native "$1" "$2"
    [ "$(cat "$work/$1.rc")" = 1 ] || fail "$1: native exit $(cat "$work/$1.rc"), expected 1"
    ! nonzero_stream "$work/$1.out" || fail "$1: non-zero public values"
    grep -Eq '^Public Values: 0x0+$' "$work/$1.out" || fail "$1: no all-zero stream"
    grep -qF "$3" "$work/$1.out" || fail "$1: no '$3': $(grep -m2 ERROR "$work/$1.out" | cut -c1-160)"
    if [ "$emu" = 1 ]; then
        if emulate "$1" "$2"; then fail "$1: emulator accepted"; fi
        [ ! -e "$work/$1.emu" ] || fail "$1: emulator wrote an output"
        grep -q "all-zero stream" "$work/$1.emu.err" || fail "$1: emulator did not commit all-zero: $(tail -n 1 "$work/$1.emu.err")"
    fi
    echo "ok $1 rejected ($3)"
}

LINK="does not extend the previous bundle's block"
frame "$work/gap.mfbd" "$work/s$block.mfbd" "$work/s$n2.mfbd"
reject gap "$work/gap.mfbd" "$LINK"
frame "$work/order.mfbd" "$work/s$n1.mfbd" "$work/s$block.mfbd"
reject out_of_order "$work/order.mfbd" "$LINK"
frame "$work/dup.mfbd" "$work/s$block.mfbd" "$work/s$block.mfbd"
reject duplicate "$work/dup.mfbd" "$LINK"
frame "$work/far.mfbd" "$work/s$block.mfbd" "$work/s$n3.mfbd"
reject non_consecutive "$work/far.mfbd" "$LINK"

# Forged bundles: valid then invalid, invalid then valid.
sender_of() { jq -r '.result.transactions[0].from // empty' "$samples/$1/block.json" 2>/dev/null; }
s1=$(sender_of "$n1"); s0=$(sender_of "$block")
if [ -n "$s1" ] && [ -n "$s0" ]; then
    jq -c --arg fork "$fork" '. + {fork: $fork}' "$samples/$n1/witness.json" > "$work/c1.json"
    jq -c --arg fork "$fork" '. + {fork: $fork}' "$samples/$block/witness.json" > "$work/c0.json"
    "$forge" flat-balance "$s1" < "$work/c1.json" > "$work/bad$n1.mfbd" || fail "forge $n1"
    "$forge" flat-balance "$s0" < "$work/c0.json" > "$work/bad$block.mfbd" || fail "forge $block"
    frame "$work/valid_invalid.mfbd" "$work/s$block.mfbd" "$work/bad$n1.mfbd"
    reject valid_then_invalid "$work/valid_invalid.mfbd" "State Root Mismatch"
    frame "$work/invalid_valid.mfbd" "$work/bad$block.mfbd" "$work/s$n1.mfbd"
    reject invalid_then_valid "$work/invalid_valid.mfbd" "State Root Mismatch"
else
    echo "NOTE: forged-bundle cases not run, blocks $block and $n1 need a transaction each"
fi

# Mixed chains: a bundle of the other chain after one of this chain.
if [ -n "$other_samples" ] && [ -f "$other_samples/$other_block/witness.json" ]; then
    to_mfbd "$other_samples" "$other_block" "$other_fork" "$work/other.mfbd"
    frame "$work/mixed.mfbd" "$work/s$block.mfbd" "$work/other.mfbd"
    reject mixed_chains "$work/mixed.mfbd" "bundle is on another chain than the previous one"
    frame "$work/mixed2.mfbd" "$work/other.mfbd" "$work/s$block.mfbd"
    reject mixed_chains_reversed "$work/mixed2.mfbd" "bundle is on another chain than the previous one"
else
    [ "$required" != 1 ] || fail "required but missing: a sample of the other chain"
    echo "NOTE: mixed-chain case not run, no other-chain sample"
fi

# K bounds and truncation.
frame "$work/k0.mfbd"
reject k0 "$work/k0.mfbd" "1 to kRollupMaxBlocks"
"$chain" --count 65 "$work/k65.mfbd" "$work/s$block.mfbd" "$work/s$n1.mfbd" || fail "framing k65"
reject k_above_max "$work/k65.mfbd" "1 to kRollupMaxBlocks"
"$chain" --count 3 "$work/short.mfbd" "$work/s$block.mfbd" "$work/s$n1.mfbd" || fail "framing short"
reject count_above_bundles "$work/short.mfbd" "ERROR"
size=$(wc -c < "$work/k4.mfbd" | tr -d ' ')
head -c $((size / 2)) "$work/k4.mfbd" > "$work/trunc.mfbd"
reject truncated "$work/trunc.mfbd" "ERROR"
head -c $((size - 100)) "$work/k4.mfbd" > "$work/trunc2.mfbd"
reject truncated_tail "$work/trunc2.mfbd" "ERROR"
# Cursor past the end, and bytes after the last bundle.
for cut in 1 2 3 4 5 6 7; do
    "$chain" --count 2 "$work/oob.mfbd" "$work/s$block.mfbd" || fail "framing oob"
    osz=$(wc -c < "$work/oob.mfbd" | tr -d ' ')
    head -c $((osz - cut)) "$work/oob.mfbd" > "$work/oob$cut.mfbd"
    reject "oob_cut$cut" "$work/oob$cut.mfbd" "ERROR"
done
cp "$work/k2.mfbd" "$work/trail1.mfbd"; printf '\001' >> "$work/trail1.mfbd"
reject trailing_byte "$work/trail1.mfbd" "trailing bytes"
cp "$work/k2.mfbd" "$work/trail8.mfbd"; printf '\000\000\000\000\000\000\000\000' >> "$work/trail8.mfbd"
reject trailing_pad "$work/trail8.mfbd" "trailing bytes"
cp "$work/s$block.mfbd" "$work/trail_k1.mfbd"; printf '\000\000\000\000\000\000\000\000' >> "$work/trail_k1.mfbd"
reject trailing_k1 "$work/trail_k1.mfbd" "trailing bytes"
echo "PASS block $block"
