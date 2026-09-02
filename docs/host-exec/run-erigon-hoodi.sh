#!/usr/bin/env bash
# Erigon on hoodi, driving itself with Caplin.
#
# CL=external puts it back under Lighthouse.
#
# Why it drives itself: z6m is meant to be the consensus client's execution
# client, and the moment it is, it has no way to recover from falling behind.
# Lighthouse stores BLINDED beacon blocks and reconstructs execution payloads by
# asking its EL, so a z6m that is behind is asking the CL for blocks the CL will
# only produce by asking z6m -- 500 PayloadBodiesByRangeNotSupported, at any gap
# size, not just large ones. Erigon keeping itself at the tip gives z6m a
# --catchup-el source that does not depend on where Lighthouse is pointed, which
# is what breaks that circle.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BASE="$PWD"

if [ -f erigon-hoodi.pid ] && kill -0 "$(cat erigon-hoodi.pid)" 2>/dev/null; then
  echo "erigon-hoodi already running (pid $(cat erigon-hoodi.pid))"; exit 0
fi
mkdir -p "$BASE/logs" "$BASE/data/erigon-hoodi"

CL="${CL:-internal}"
case "$CL" in
  internal) CL_FLAGS="--caplin.checkpoint-sync-url=https://checkpoint-sync.hoodi.ethpandaops.io" ;;
  external) CL_FLAGS="--externalcl" ;;
  *) echo "CL must be internal or external" >&2; exit 2 ;;
esac

setsid nohup ./bin/erigon \
  --datadir="$BASE/data/erigon-hoodi" \
  --chain=hoodi \
  --prune.mode=minimal \
  --prune.include-commitment-history \
  $CL_FLAGS \
  --private.api.addr=127.0.0.1:9096 \
  --authrpc.addr=127.0.0.1 \
  --authrpc.port=8561 \
  --authrpc.vhosts=localhost \
  --authrpc.jwtsecret="$BASE/jwt/jwt-hoodi.hex" \
  --http \
  --http.addr=127.0.0.1 \
  --http.port=8555 \
  --http.api=eth,net,web3,debug,erigon,trace \
  --port=30403 \
  --torrent.port=42169 \
  --metrics=false \
  --log.dir.path="$BASE/logs" \
  --log.dir.prefix=erigon-hoodi \
  >> "$BASE/logs/erigon-hoodi.log" 2>&1 &

echo $! > erigon-hoodi.pid
echo "erigon-hoodi started (pid $(cat erigon-hoodi.pid)); log: logs/erigon-hoodi.log"
