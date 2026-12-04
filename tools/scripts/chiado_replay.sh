#!/usr/bin/env bash

# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Replay Chiado blocks, report state-root matches.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD=${CHIADO_BUILD:-$PROJECT_DIR/build}
SAMPLES=${CHIADO_SAMPLES:-}
PROBE=${CHIADO_PROBE:-}
RPC=${CHIADO_RPC:-http://127.0.0.1:8545}
OUT=""
FROM=""; TO=""; LIST=""
FETCH=0; JOBS=8; FETCH_JOBS=2; KEEP=0; CHECK=0; FORK=chiado

usage() {
    cat <<'USAGE'
Usage: chiado_replay.sh --samples DIR (--from A --to B | --list FILE) [options]
  --from A --to B   inclusive block range
  --list FILE       one block number per line (alternative to a range)
  --rpc URL         Erigon node with witness RPC for --fetch (env CHIADO_RPC, default http://127.0.0.1:8545)
  --build DIR       build dir holding zilk_core/dev/cli/{json_witness_to_flat_bundle,state_transition}
                    (env CHIADO_BUILD, default <repo>/build)
  --samples DIR     witness samples dir (<n>/witness.json, <n>/block.json) (env CHIADO_SAMPLES)
  --probe SCRIPT    witness probe script for --fetch, called as SCRIPT <block> <rpc> (env CHIADO_PROBE)
  --fetch           fetch missing samples through --probe (see --fetch-jobs)
  --fetch-jobs N    concurrent fetches (default 2)
  --jobs N          concurrent replays (default 8)
  --out DIR         run dir (default <repo>/temp/chiado_replay/<timestamp>)
  --check-result    run with --result-json and compare the public fields with block.json (status CHECK_FAIL)
  --fork NAME       chain name written into each witness: chiado (default) or gnosis
  --keep-going      keep launching blocks after the first non-PASS (default: stop)
Status: PASS CHECK_FAIL FAIL SKIP CONVERT_ERROR MISSING NOTRUN. Exit 0 only if all PASS.
USAGE
}

die() { echo "error: $*" >&2; exit 2; }
need_val() { [ $# -ge 2 ] || die "$1 needs a value"; }

# worker mode, one block per call
if [ "${1:-}" = "--worker" ]; then
    n=$2; OUT=$CR_OUT; SAMPLES=$CR_SAMPLES; BUILD=$CR_BUILD; KEEP=$CR_KEEP; CHECK=$CR_CHECK; FORK=$CR_FORK
    d=$OUT/$n; mkdir -p "$d"
    w=$SAMPLES/$n/witness.json
    st=PASS; rc=0; txs=-; wd=-; btx=-; bl=-
    t0=$(date +%s.%N)
    if [ -f "$SAMPLES/$n/block.json" ]; then
        feat=$(jq -r '.result | [(.transactions|length),
            ((.withdrawals // [])|length),
            ([.transactions[] | select(.type == "0x3")] | length),
            ([.transactions[] | (.blobVersionedHashes // [])|length] | add // 0)] | @tsv' \
            "$SAMPLES/$n/block.json" 2>/dev/null || true)
        [ -n "$feat" ] && IFS=$'\t' read -r txs wd btx bl <<<"$feat"
    fi
    if [ ! -f "$w" ]; then
        st=MISSING; rc=-
    elif [ -e "$OUT/.stop" ]; then
        st=NOTRUN; rc=-
    else
        jq -c --arg fork "$FORK" '. + {fork: $fork}' "$w" > "$d/witness.json"
        set +e
        "$BUILD/zilk_core/dev/cli/json_witness_to_flat_bundle" < "$d/witness.json" \
            > "$d/witness.mfbd" 2> "$d/convert.log"
        rc=$?
        set -e
        if [ "$rc" -ne 0 ]; then
            st=CONVERT_ERROR
            cp "$d/convert.log" "$d/last.log"
        else
            set +e
            if [ "$CHECK" = 1 ]; then
                "$BUILD/zilk_core/dev/cli/state_transition" --result-json "$d/witness.mfbd" > "$d/state_transition.log" 2>&1
            else
                "$BUILD/zilk_core/dev/cli/state_transition" "$d/witness.mfbd" > "$d/state_transition.log" 2>&1
            fi
            rc=$?
            set -e
            case $rc in 0) st=PASS ;; 2) st=SKIP ;; *) st=FAIL ;; esac
            if [ "$CHECK" = 1 ]; then
                grep -m1 '^{"success"' "$d/state_transition.log" > "$d/result.json" || : > "$d/result.json"
                if [ "$st" = PASS ] && ! python3 -I "$(dirname "$(readlink -f "$0")")/check_result.py" \
                        "$SAMPLES" "$n" "$d/result.json" "$([ "$FORK" = gnosis ] && echo 100 || echo 10200)" > "$d/check.log" 2>&1; then
                    st=CHECK_FAIL; cp "$d/check.log" "$d/state_transition.log"
                fi
            fi
            cp "$d/state_transition.log" "$d/last.log"
        fi
        rm -f "$d/witness.json"
        [ "$st" = PASS ] && rm -f "$d/witness.mfbd"
        if [ "$st" != PASS ] && [ "$st" != SKIP ] && [ "$KEEP" = 0 ]; then : > "$OUT/.stop"; fi
    fi
    t1=$(date +%s.%N)
    printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%.2f\n' "$n" "$st" "$rc" "$txs" "$wd" "$btx" "$bl" \
        "$(echo "$t1 - $t0" | bc -l)" > "$d/result.tsv"
    exit 0
fi

while [ $# -gt 0 ]; do
    case "$1" in
        --from) need_val "$@"; FROM=$2; shift 2 ;;
        --to) need_val "$@"; TO=$2; shift 2 ;;
        --list) need_val "$@"; LIST=$2; shift 2 ;;
        --rpc) need_val "$@"; RPC=$2; shift 2 ;;
        --build) need_val "$@"; BUILD=$2; shift 2 ;;
        --samples) need_val "$@"; SAMPLES=$2; shift 2 ;;
        --probe) need_val "$@"; PROBE=$2; shift 2 ;;
        --out) need_val "$@"; OUT=$2; shift 2 ;;
        --jobs) need_val "$@"; JOBS=$2; shift 2 ;;
        --fetch-jobs) need_val "$@"; FETCH_JOBS=$2; shift 2 ;;
        --fetch) FETCH=1; shift ;;
        --check-result) CHECK=1; shift ;;
        --fork) need_val "$@"; FORK=$2; shift 2 ;;
        --keep-going) KEEP=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown argument: $1" ;;
    esac
done

for t in jq xargs bc; do command -v "$t" >/dev/null || die "$t not found"; done
CLI=$BUILD/zilk_core/dev/cli
for b in json_witness_to_flat_bundle state_transition; do
    [ -x "$CLI/$b" ] || die "missing binary: $CLI/$b"
done
[[ "$JOBS" =~ ^[1-9][0-9]*$ ]] || die "--jobs must be a positive integer"
[[ "$FETCH_JOBS" =~ ^[1-9][0-9]*$ ]] || die "--fetch-jobs must be a positive integer"
[ -n "$SAMPLES" ] || { usage >&2; die "--samples is required"; }
case "$FORK" in chiado|gnosis) ;; *) die "--fork must be chiado or gnosis, got $FORK" ;; esac
[ -d "$SAMPLES" ] || die "samples dir not found: $SAMPLES"
[ "$FETCH" = 0 ] || [ -x "$PROBE" ] || die "--fetch needs an executable --probe script"

if [ -n "$LIST" ]; then
    [ -z "$FROM$TO" ] || die "use --list or --from/--to, not both"
    [ -f "$LIST" ] || die "list file not found: $LIST"
    BLOCKS=$(grep -E '^[0-9]+$' "$LIST" | sort -un)
else
    [[ "$FROM" =~ ^[0-9]+$ && "$TO" =~ ^[0-9]+$ ]] || { usage >&2; die "need --from A --to B or --list FILE"; }
    [ "$FROM" -le "$TO" ] || die "--from must be <= --to"
    BLOCKS=$(seq "$FROM" "$TO")
fi
[ -n "$BLOCKS" ] || die "no blocks requested"

[ -n "$OUT" ] || OUT=$PROJECT_DIR/temp/chiado_replay/$(date +%Y%m%d-%H%M%S)
mkdir -p "$OUT"
rm -f "$OUT/.stop"
echo "run dir: $OUT"

if [ "$FETCH" = 1 ]; then
    mkdir -p "$OUT/fetch"
    export PROBE RPC OUT SAMPLES
    for n in $BLOCKS; do [ -f "$SAMPLES/$n/witness.json" ] || echo "$n"; done > "$OUT/fetch/todo.txt"
    echo "fetching $(wc -l < "$OUT/fetch/todo.txt") missing samples"
    # link probe output into --samples
    xargs -a "$OUT/fetch/todo.txt" -r -P "$FETCH_JOBS" -I{} bash -c \
        '"$PROBE" "$1" "$RPC" > "$OUT/fetch/$1.log" 2>&1 || echo "fetch failed: $1 (see $OUT/fetch/$1.log)" >&2' _ {}
    if [ "$SAMPLES" != "$(dirname "$PROBE")/samples" ]; then
        while read -r n; do
            src=$(dirname "$PROBE")/samples/$n
            [ -f "$src/witness.json" ] && [ ! -e "$SAMPLES/$n" ] && ln -s "$src" "$SAMPLES/$n"
        done < "$OUT/fetch/todo.txt"
    fi
fi

OUT=$(cd "$OUT" && pwd); SAMPLES=$(cd "$SAMPLES" && pwd); BUILD=$(cd "$BUILD" && pwd)
export CR_OUT=$OUT CR_SAMPLES=$SAMPLES CR_BUILD=$BUILD CR_KEEP=$KEEP CR_CHECK=$CHECK CR_FORK=$FORK
echo "$BLOCKS" | xargs -r -P "$JOBS" -I{} "$(readlink -f "$0")" --worker {}

printf 'block\tstatus\texit\ttxs\twithdrawals\tblob_txs\tblobs\tseconds\n' > "$OUT/results.tsv"
for n in $BLOCKS; do cat "$OUT/$n/result.tsv"; done >> "$OUT/results.tsv"

echo
echo "== summary =="
tail -n +2 "$OUT/results.tsv" | awk -F'\t' '{c[$2]++} END {for (s in c) printf "%-14s %d\n", s, c[s]}' | sort
tail -n +2 "$OUT/results.tsv" | awk -F'\t' '
    $2 == "PASS" && prev != "" && $1 == prev + 1 { len++ ; last = $1; prev = $1; if (len > best) { best = len; bs = start; be = last }; next }
    $2 == "PASS" { len = 1; start = $1; last = $1; prev = $1; if (len > best) { best = len; bs = start; be = last }; next }
    { prev = ""; len = 0 }
    END { if (best) printf "longest consecutive PASS run: %d blocks (%s..%s)\n", best, bs, be; else print "longest consecutive PASS run: none" }'
tail -n +2 "$OUT/results.tsv" | awk -F'\t' '$2 == "PASS" { if ($5 > 0 && $5 != "-") w++; if ($6 > 0 && $6 != "-") b++ }
    END { printf "PASS blocks with withdrawals: %d, with blob txs: %d\n", w, b }'

echo
echo "== first 20 non-PASS =="
tail -n +2 "$OUT/results.tsv" | awk -F'\t' '$2 != "PASS" { print $1 "\t" $2 }' | head -n 20 |
while IFS=$'\t' read -r n st; do
    echo "-- $n $st"
    if [ -f "$OUT/$n/last.log" ]; then tail -n 5 "$OUT/$n/last.log"; fi
done

echo
echo "results: $OUT/results.tsv"
[ "$(tail -n +2 "$OUT/results.tsv" | awk -F'\t' '$2 != "PASS"' | wc -l)" -eq 0 ]
