#!/usr/bin/env bash
# Lighthouse on hoodi. Ports and datadir are distinct from the mainnet instance
# so both run at once.
#
# EL_PORT selects what it drives: 8561 is Erigon-hoodi (used to sync and export),
# 8562 is z6m_node (the point of the exercise). Switching it is how the pair is
# handed over from Erigon to z6m without touching anything else.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BASE="$PWD"
EL_PORT="${EL_PORT:-8561}"

if [ -f lighthouse-hoodi.pid ] && kill -0 "$(cat lighthouse-hoodi.pid)" 2>/dev/null; then
  echo "lighthouse-hoodi already running (pid $(cat lighthouse-hoodi.pid))"; exit 0
fi
mkdir -p "$BASE/logs" "$BASE/data/lighthouse-hoodi"

for _ in $(seq 1 150); do
  ss -ltn "sport = :$EL_PORT" 2>/dev/null | grep -q LISTEN && break
  sleep 2
done

CHECKPOINT_URL="${CHECKPOINT_URL:-https://hoodi.checkpoint.sigp.io}"

setsid nohup ./bin/lighthouse beacon_node \
  --network=hoodi \
  --datadir="$BASE/data/lighthouse-hoodi" \
  --disable-upnp \
  --execution-endpoint="http://127.0.0.1:$EL_PORT" \
  --execution-jwt="$BASE/jwt/jwt-hoodi.hex" \
  --checkpoint-sync-url="$CHECKPOINT_URL" \
  --http \
  --http-address=127.0.0.1 \
  --http-port=5062 \
  --port=9909 \
  --discovery-port=9909 \
  --quic-port=9910 \
  >> "$BASE/logs/lighthouse-hoodi.log" 2>&1 &

echo $! > lighthouse-hoodi.pid
echo "lighthouse-hoodi started (pid $(cat lighthouse-hoodi.pid)) driving EL on $EL_PORT"
