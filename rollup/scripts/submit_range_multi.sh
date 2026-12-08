#!/usr/bin/env bash
# Submits one range to a GnosisRangeVerifierMulti through settle_signer.py (chain, fee, cost and balance guards).
set -euo pipefail

usage() {
  cat <<'EOF'
usage: submit_range_multi.sh [--chain sepolia] [--rpc URL] --poster-key-file PATH --to ADDR
         --public-values FILE --proof FILE [--proof FILE]... [--aggregate-mask N]
         [--max-fee-gwei 5] [--max-cost-eth 0.05] [--journal FILE]
  --public-values  hex file: the 256-byte v1 public-values stream
  --proof          hex file per leg, in leg order; an empty file skips that leg
  --aggregate-mask bit i set when proof i is an aggregate (default 0)
EOF
  exit 2
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SIGNER="$ROOT/rollup/live/settle_signer.py"
CHAIN=sepolia RPC="" KEY_FILE="" TO="" PV="" MASK=0 MAX_FEE_GWEI=5 MAX_COST_ETH=0.05 JOURNAL=""
PROOFS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --chain) CHAIN="$2"; shift 2 ;;
    --rpc) RPC="$2"; shift 2 ;;
    --poster-key-file) KEY_FILE="$2"; shift 2 ;;
    --to) TO="$2"; shift 2 ;;
    --public-values) PV="$2"; shift 2 ;;
    --proof) PROOFS+=("$2"); shift 2 ;;
    --aggregate-mask) MASK="$2"; shift 2 ;;
    --max-fee-gwei) MAX_FEE_GWEI="$2"; shift 2 ;;
    --max-cost-eth) MAX_COST_ETH="$2"; shift 2 ;;
    --journal) JOURNAL="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "submit_range_multi: unknown argument $1" >&2; usage ;;
  esac
done
die() { echo "submit_range_multi: $*" >&2; exit 1; }
[ -n "$KEY_FILE" ] && [ -n "$TO" ] && [ -n "$PV" ] && [ "${#PROOFS[@]}" -gt 0 ] || usage
[[ "$TO" =~ ^0x[0-9a-fA-F]{40}$ ]] || die "--to is not an address"
[[ "$MASK" =~ ^[0-9]+$ ]] || die "--aggregate-mask is not decimal"
WORK="$(mktemp -d "${TMPDIR:-$ROOT/contracts/deployments}/submit.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
python3 - "$ROOT/rollup/live" "$PV" "$MASK" "${PROOFS[@]}" > "$WORK/data.hex" <<'PY' || die "bad input"
import sys
sys.path.insert(0, sys.argv[1])
import ethtx
def read(path):
    return ethtx.hexb("".join(open(path).read().split()))
pv = read(sys.argv[2])
if len(pv) != 256:
    sys.exit("public values are %d bytes, not 256" % len(pv))
print("0x" + ethtx.submit_multi_calldata(pv, [read(f) for f in sys.argv[4:]], int(sys.argv[3])).hex())
PY
args=(send --chain "$CHAIN" --key-file "$KEY_FILE" --to "$TO" --data-file "$WORK/data.hex"
      --max-fee-wei "${MAX_FEE_GWEI}gwei" --max-cost-wei "${MAX_COST_ETH}eth")
[ -z "$RPC" ] || args+=(--rpc "$RPC")
[ -z "$JOURNAL" ] || args+=(--journal "$JOURNAL")
python3 "$SIGNER" "${args[@]}"
