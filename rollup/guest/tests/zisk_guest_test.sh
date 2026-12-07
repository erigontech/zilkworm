#!/bin/sh
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Guest command vs the native rollup runner; skips (77) unless REQUIRED=1.
set -u
guest=$1; elf=$2; build=$3; samples=$4; block=$5; work=$6; required=${7:-0}; chain=${8:-10200}; fork=${9:-chiado}
if [ "$chain" = 10200 ]; then other=100; else other=10200; fi

fail() { echo "FAIL: $*" >&2; exit 1; }
skip() { [ "$required" != 1 ] || fail "required but missing: $*"; echo "SKIP: $*"; exit 77; }

[ -n "$elf" ] && [ -f "$elf" ] || skip "no rollup guest ELF"
[ -n "$build" ] && [ -x "$build/zilk_core/dev/cli/state_transition" ] || skip "no rollup native build"
[ -n "$samples" ] && [ -f "$samples/$block/witness.json" ] || skip "no sample for block $block"
[ -x "$build/zilk_core/dev/cli/json_witness_to_flat_bundle" ] || skip "no converter"
command -v jq >/dev/null 2>&1 || skip "jq missing"
command -v "${ZISKEMU:-ziskemu}" >/dev/null 2>&1 || skip "ziskemu missing"

mkdir -p "$work" || fail "cannot create $work"
cli=$build/zilk_core/dev/cli
jq -c --arg fork "$fork" '. + {fork: $fork}' "$samples/$block/witness.json" | "$cli/json_witness_to_flat_bundle" > "$work/b.mfbd" \
    || fail "conversion"

native=$("$cli/state_transition" "$work/b.mfbd" | sed -n 's/^Public Values: 0x//p')
[ ${#native} -eq 512 ] || fail "native line is not 512 hex chars"

rm -f "$work/out"
sh "$guest" --elf "$elf" --mfbd "$work/b.mfbd" --witness-json "$work/none.json" --out "$work/out" --chain-id "$chain" \
    || fail "guest failed on a good block"
[ "$(wc -c < "$work/out" | tr -d ' ')" -eq 256 ] || fail "out is not 256 bytes"
got=$(od -An -v -tx1 "$work/out" | tr -d ' \n')
[ "$got" = "$native" ] || fail "stream differs from the native line"

rm -f "$work/out2"
if sh "$guest" --elf "$elf" --mfbd "$work/b.mfbd" --witness-json "$work/none.json" --out "$work/out2" --chain-id 1 2>/dev/null; then
    fail "chain id 1 accepted"
fi
[ ! -e "$work/out2" ] || fail "output written for a refused chain id"

rm -f "$work/out2b"
if sh "$guest" --elf "$elf" --mfbd "$work/b.mfbd" --witness-json "$work/none.json" --out "$work/out2b" --chain-id "$other" 2> "$work/err2b"; then
    fail "stream of chain $chain accepted for chain $other"
fi
grep -q "not a v1 stream for chain $other" "$work/err2b" || fail "chain $other refused for another reason: $(tail -n 1 "$work/err2b")"
[ ! -e "$work/out2b" ] || fail "output written for a chain mismatch"

if [ "$fork" = chiado ]; then other_fork=gnosis; else other_fork=chiado; fi
for net in Mainnet NoSuchNetwork "$other_fork"; do
    jq -c --arg net "$net" '. + {fork: $net}' "$samples/$block/witness.json" | "$cli/json_witness_to_flat_bundle" > "$work/$net.mfbd" \
        || fail "conversion for $net"
    rm -f "$work/out_$net"
    if sh "$guest" --elf "$elf" --mfbd "$work/$net.mfbd" --witness-json "$work/none.json" --out "$work/out_$net" --chain-id "$chain" 2> "$work/err_$net"; then
        fail "network $net accepted for a $fork block"
    fi
    grep -q "all-zero stream" "$work/err_$net" || fail "network $net refused for another reason: $(tail -n 1 "$work/err_$net")"
    [ ! -e "$work/out_$net" ] || fail "output written for network $net"
done

head -c 4000 "$work/b.mfbd" > "$work/bad.mfbd"
rm -f "$work/out3"
if sh "$guest" --elf "$elf" --mfbd "$work/bad.mfbd" --witness-json "$work/none.json" --out "$work/out3" --chain-id "$chain" 2> "$work/err3"; then
    fail "corrupted MFBD accepted"
fi
grep -q "all-zero stream" "$work/err3" || fail "truncated MFBD failed for another reason: $(tail -n 1 "$work/err3")"
[ ! -e "$work/out3" ] || fail "output written for a corrupted MFBD"

rm -f "$work/out4"
if sh "$guest" --elf "$work/bad.mfbd" --mfbd "$work/b.mfbd" --witness-json "$work/none.json" --out "$work/out4" --chain-id "$chain" 2> "$work/err4"; then
    fail "garbage ELF accepted"
fi
[ ! -e "$work/out4" ] || fail "output written for a garbage ELF"

if [ -z "${DEFAULT_ELF:-}" ] || [ ! -f "$DEFAULT_ELF" ]; then
    [ "$required" != 1 ] || fail "required but missing: non-rollup guest ELF"
    echo "NOTE: non-rollup ELF case not run, no DEFAULT_ELF"
else
    rm -f "$work/out5"
    if sh "$guest" --elf "$DEFAULT_ELF" --mfbd "$work/b.mfbd" --witness-json "$work/none.json" --out "$work/out5" --chain-id "$chain" 2> "$work/err5"; then
        fail "non-rollup ELF accepted"
    fi
    grep -q "not a v1 stream for chain $chain" "$work/err5" || fail "non-rollup ELF refused for another reason: $(tail -n 1 "$work/err5")"
    [ ! -e "$work/out5" ] || fail "output written for a non-rollup ELF"
fi

rm -f "$work/out6"
if Z6M_ZISK_ELF_SHA256=0000 sh "$guest" --elf "$elf" --mfbd "$work/b.mfbd" --witness-json "$work/none.json" --out "$work/out6" --chain-id "$chain" 2> "$work/err6"; then
    fail "sha pin mismatch accepted"
fi
grep -q "Z6M_ZISK_ELF_SHA256" "$work/err6" || fail "sha pin refused for another reason"
[ ! -e "$work/out6" ] || fail "output written for a sha pin mismatch"

rm -f "$work/out7"
pin=$(sha256sum "$elf" | cut -d' ' -f1)
Z6M_ZISK_ELF_SHA256=$pin Z6M_ZISK_ELF="$elf" sh "$guest" --mfbd "$work/b.mfbd" --witness-json "$work/none.json" --out "$work/out7" --chain-id "$chain" \
    || fail "Z6M_ZISK_ELF env path failed"
cmp -s "$work/out" "$work/out7" || fail "env path stream differs"
echo "PASS block $block"
