#!/usr/bin/env bash

# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Convert cached Chiado witness samples into an MFBD corpus (<N>/flatWitnessBundle<N>.mfbd).
set -euo pipefail

usage() {
    cat <<'USAGE'
Usage: chiado_corpus.sh --samples DIR --from A --to B --out DIR [--build DIR] [--fork chiado|gnosis]
  --samples DIR   witness samples dir (<n>/witness.json), as for chiado_replay.sh
  --from A --to B inclusive block range
  --out DIR       corpus dir to write (outside the repo)
  --build DIR     build dir holding zilk_core/dev/cli/json_witness_to_flat_bundle (default <repo>/build)
  --fork NAME     chain name written into each witness (default chiado)
USAGE
}

die() { echo "error: $*" >&2; exit 2; }

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BUILD=$PROJECT_DIR/build; SAMPLES=""; FROM=""; TO=""; OUT=""; FORK=chiado
while [ $# -gt 0 ]; do
    case "$1" in
        --samples) SAMPLES=${2:?}; shift 2 ;;
        --from) FROM=${2:?}; shift 2 ;;
        --to) TO=${2:?}; shift 2 ;;
        --out) OUT=${2:?}; shift 2 ;;
        --build) BUILD=${2:?}; shift 2 ;;
        --fork) FORK=${2:?}; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) usage >&2; die "unknown argument: $1" ;;
    esac
done
command -v jq >/dev/null || die "jq not found"
case "$FORK" in chiado|gnosis) ;; *) die "--fork must be chiado or gnosis, got $FORK" ;; esac
[ -d "$SAMPLES" ] || die "samples dir not found: $SAMPLES"
[[ "$FROM" =~ ^[0-9]+$ && "$TO" =~ ^[0-9]+$ && "$FROM" -le "$TO" ]] || die "need --from A --to B"
[ -n "$OUT" ] || die "--out is required"
OUT=$(realpath -m "$OUT")
case "$OUT/" in "$PROJECT_DIR"/*) die "--out must be outside the repo: $OUT" ;; esac
CONV=$BUILD/zilk_core/dev/cli/json_witness_to_flat_bundle
[ -x "$CONV" ] || die "missing binary: $CONV"

n_ok=0
for n in $(seq "$FROM" "$TO"); do
    [ -f "$SAMPLES/$n/witness.json" ] || die "missing sample: $SAMPLES/$n/witness.json"
    mkdir -p "$OUT/$n"
    f=$OUT/$n/flatWitnessBundle$n.mfbd
    if ! jq -c --arg fork "$FORK" '. + {fork: $fork}' "$SAMPLES/$n/witness.json" | "$CONV" > "$f"; then
        rm -f "$f"
        die "conversion failed for block $n"
    fi
    n_ok=$((n_ok + 1))
done
echo "wrote $n_ok bundles to $OUT"
