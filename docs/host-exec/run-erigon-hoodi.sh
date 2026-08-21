#!/usr/bin/env bash
# Erigon on hoodi. Separate datadir and ports from the mainnet stack so both can
# run at once: hoodi is the fast loop for validating the export/import/Engine API
# flow, and mainnet stays up as the reference.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BASE="$PWD"

if [ -f erigon-hoodi.pid ] && kill -0 "$(cat erigon-hoodi.pid)" 2>/dev/null; then
  echo "erigon-hoodi already running (pid $(cat erigon-hoodi.pid))"; exit 0
fi
mkdir -p "$BASE/logs" "$BASE/data/erigon-hoodi"

setsid nohup ./bin/erigon \
  --datadir="$BASE/data/erigon-hoodi" \
  --chain=hoodi \
  --prune.mode=minimal \
  --prune.include-commitment-history \
  --externalcl \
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
