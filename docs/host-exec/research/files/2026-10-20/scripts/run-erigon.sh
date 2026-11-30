#!/usr/bin/env bash
# Erigon execution layer, minimal-prune, driven by an external consensus client.
#
# Adapted from the reth+lighthouse native guide:
#   https://somnergy.github.io/posts/dev-tools/2026/05/14/running-reth-lighthouse-native/
# Differences that matter:
#   --prune.mode=minimal  is Erigon's analogue of reth's --minimal
#   CL=internal (default) runs Erigon's own Caplin so it self-syncs to tip and
#     maintains the txpool (incl. blob sidecars) that z6m's getBlobs passthrough
#     reads. CL=external hands forkchoice to a separate Lighthouse instead.
#   debug,erigon,trace    exposed on HTTP because this node is the reference the
#                         z6m witness generator is checked against (impl unit 12)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BASE="$PWD"

if [ -f erigon.pid ] && kill -0 "$(cat erigon.pid)" 2>/dev/null; then
  echo "erigon already running (pid $(cat erigon.pid))"; exit 0
fi
mkdir -p "$BASE/logs" "$BASE/data/erigon"

CL="${CL:-internal}"
case "$CL" in
  # attestant's checkpoint sync replaced ethstaker's, which started 403-ing (2026-10-18 recovery)
  internal) CL_FLAGS="--caplin.checkpoint-sync-url=https://mainnet-checkpoint-sync.attestant.io" ;;
  external) CL_FLAGS="--externalcl" ;;
  *) echo "CL must be internal or external" >&2; exit 2 ;;
esac

# HTTP serves the LAN (the local subnet directly; other subnets via the router's
# inter-subnet routing). 0.0.0.0 + wildcard vhosts: a numeric-IP Host header
# from another subnet must not be rejected. No auth — this is a trusted LAN
# by the operator's explicit choice; authrpc stays localhost-only.
# NOTE: comments stay OUTSIDE the setsid continuation -- a # line inside a
# backslash-newline chain eats the continuation and silently truncates the
# command (that is how the 2026-10-20 0.0.0.0 restart first lost its flags).
setsid nohup ./bin/erigon \
  --datadir="$BASE/data/erigon" \
  --chain=mainnet \
  --prune.mode=minimal \
  --prune.include-commitment-history \
  $CL_FLAGS \
  --private.api.addr=127.0.0.1:9095 \
  --authrpc.addr=127.0.0.1 \
  --authrpc.port=8551 \
  --authrpc.vhosts=localhost \
  --authrpc.jwtsecret="$BASE/jwt/jwt.hex" \
  --http \
  --http.addr=0.0.0.0 \
  --http.port=8545 \
  --http.vhosts='*' \
  --http.api=eth,net,web3,debug,erigon,trace \
  --ws \
  --metrics \
  --metrics.addr=127.0.0.1 \
  --metrics.port=6060 \
  --log.dir.path="$BASE/logs" \
  >> "$BASE/logs/erigon.log" 2>&1 &

echo $! > erigon.pid
echo "erigon started (pid $(cat erigon.pid)); log: logs/erigon.log"
