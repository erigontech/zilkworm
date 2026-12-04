#!/bin/sh
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Forged witnesses of the given chain must fail the native rollup runner; skips (77) unless required.
set -u
runner=$1; conv=$2; forge=$3; samples=$4; block=$5; work=$6; required=${7:-0}; fork=${8:-chiado}

fail() { echo "FAIL: $*" >&2; exit 1; }
skip() { [ "$required" != 1 ] || fail "required but missing: $*"; echo "SKIP: $*"; exit 77; }

[ -n "$samples" ] && [ -f "$samples/$block/witness.json" ] && [ -f "$samples/$block/block.json" ] || skip "no sample for block $block"
command -v jq >/dev/null 2>&1 || skip "jq missing"

mkdir -p "$work" || fail "cannot create $work"
sender=$(jq -r '.result.transactions[0].from // empty' "$samples/$block/block.json")
[ -n "$sender" ] || fail "block $block has no transaction"
jq -c --arg fork "$fork" '. + {fork: $fork}' "$samples/$block/witness.json" > "$work/control.json" || fail "jq"

# run NAME MFBD: leaves the runner's stdout in $work/NAME.out and its rc in $work/NAME.rc
run() {
    "$runner" --result-json "$2" > "$work/$1.out" 2>&1
    echo $? > "$work/$1.rc"
}
convert() { "$conv" < "$1" > "$2" 2> "$work/convert.err"; }
nonzero_stream() { grep -Eq '^Public Values: 0x[0-9a-f]*[1-9a-f]' "$work/$1.out"; }

convert "$work/control.json" "$work/control.mfbd" || fail "control conversion: $(cat "$work/convert.err")"
run control "$work/control.mfbd"
[ "$(cat "$work/control.rc")" = 0 ] && nonzero_stream control && grep -q '"success":true' "$work/control.out" \
    || fail "control run rejected: $(tail -n 3 "$work/control.out")"

# reject NAME MFBD TEXT: exit 1 (a failed run), no non-zero stream, and TEXT in the output or the
# runner's success:false with an all-zero stream; a crash or usage error does not count
reject() {
    run "$1" "$2"
    [ "$(cat "$work/$1.rc")" = 1 ] || fail "$1: runner exit $(cat "$work/$1.rc"), expected 1"
    ! nonzero_stream "$1" || fail "$1: non-zero public values"
    if ! grep -qF "$3" "$work/$1.out"; then
        grep -q '"success":false' "$work/$1.out" && grep -Eq '^Public Values: 0x0+$' "$work/$1.out" \
            || fail "$1: no '$3' and no all-zero failed stream: $(tail -n 2 "$work/$1.out" | cut -c1-100)"
    fi
    echo "ok $1 rejected ($3)"
}

if [ "$fork" = chiado ]; then other_fork=gnosis; else other_fork=chiado; fi
jq -c --arg f "$other_fork" '. + {fork: $f}' "$work/control.json" > "$work/relabelled.json" || fail "jq"
convert "$work/relabelled.json" "$work/relabelled.mfbd" || fail "relabelled conversion: $(cat "$work/convert.err")"
run relabelled "$work/relabelled.mfbd"
[ "$(cat "$work/relabelled.rc")" = 1 ] && grep -q '"success":false' "$work/relabelled.out" \
    && grep -Eq '^Public Values: 0x0+$' "$work/relabelled.out" \
    || fail "a $fork block labelled $other_fork: no all-zero failed stream: $(tail -n 2 "$work/relabelled.out" | cut -c1-100)"
echo "ok relabelled $other_fork rejected (all-zero stream)"

json_case() {
    "$forge" "$2" "$sender" < "$work/control.json" > "$work/$1.json" || fail "$1: forge"
    convert "$work/$1.json" "$work/$1.mfbd" || fail "$1: conversion: $(cat "$work/convert.err")"
    reject "$1" "$work/$1.mfbd" "$3"
}
flat_case() {
    "$forge" "$2" "$sender" < "$work/control.json" > "$work/$1.mfbd" || fail "$1: forge"
    reject "$1" "$work/$1.mfbd" "$3"
}

json_case altered_node alter-node "account walk hit missing/malformed node"
json_case omitted_account omit-account "account walk hit missing/malformed node"
# The extra header only matters to account recovery: hide the sender's preimage so the guest recovers it.
sender_lc=$(echo "$sender" | tr 'A-F' 'a-f')
jq -c --arg s "$sender_lc" '.keys |= map(select(ascii_downcase != $s))' "$work/control.json" > "$work/recover.json" || fail "jq"
convert "$work/recover.json" "$work/recover.mfbd" || fail "recover conversion: $(cat "$work/convert.err")"
run recover "$work/recover.mfbd"
[ "$(cat "$work/recover.rc")" = 0 ] && [ "$(grep '^Public Values' "$work/recover.out")" = "$(grep '^Public Values' "$work/control.out")" ] \
    || fail "recovery control differs from the control"
"$forge" extra-header "$sender" < "$work/recover.json" > "$work/extra_header.json" || fail "extra_header: forge"
convert "$work/extra_header.json" "$work/extra_header.mfbd" || fail "extra_header: conversion: $(cat "$work/convert.err")"
reject extra_header "$work/extra_header.mfbd" "account walk hit missing/malformed node"
# Without recovery the extra header is unused: the run may only match the control or fail.
"$forge" extra-header "$sender" < "$work/control.json" > "$work/extra_only.json" || fail "extra_only: forge"
convert "$work/extra_only.json" "$work/extra_only.mfbd" || fail "extra_only: conversion: $(cat "$work/convert.err")"
run extra_only "$work/extra_only.mfbd"
if [ "$(cat "$work/extra_only.rc")" = 0 ]; then
    [ "$(grep '^Public Values' "$work/extra_only.out")" = "$(grep '^Public Values' "$work/control.out")" ] \
        || fail "extra_only: accepted with a stream that differs from the control"
    echo "ok extra_only accepted with the control's stream"
else
    reject extra_only "$work/extra_only.mfbd" "account walk hit missing/malformed node"
fi
flat_case forged_balance flat-balance "State Root Mismatch"
flat_case forged_slot flat-slot "storage trie walk failed"
flat_case invented_account flat-invent "missing hash ref in node store"
# Read-only slot: the post root cannot catch it, only the pre-value binding does.
flat_case forged_readonly_slot flat-slot-1 "Pre value mismatch in existing leaf"
echo "PASS block $block"
