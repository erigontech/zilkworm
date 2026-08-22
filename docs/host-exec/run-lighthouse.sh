#!/usr/bin/env bash
# Lighthouse beacon node, checkpoint-synced, driving Erigon over the Engine API.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BASE="$PWD"
# EL_PORT selects which execution client this drives: 8551 is Erigon, 8552 is
# z6m_node. Switching it is the whole handover.
EL_PORT="${EL_PORT:-8551}"

if [ -f lighthouse.pid ] && kill -0 "$(cat lighthouse.pid)" 2>/dev/null; then
  echo "lighthouse already running (pid $(cat lighthouse.pid))"; exit 0
fi

# Wait for the Engine API port before starting: Lighthouse tolerates an absent
# EL, but starting in order keeps the logs readable.
for i in $(seq 1 150); do
  ss -ltn "sport = :$EL_PORT" 2>/dev/null | grep -q LISTEN && break
  sleep 2
done

# Checkpoint sync source. beaconstate.info (used by the reference guide) was
# unreachable on 2026-08-20. sigp.io is Sigma Prime's own checkpointz instance.
# Alternates that probed healthy the same day:
#   https://beaconstate.ethstaker.cc
#   https://mainnet-checkpoint-sync.attestant.io
#   https://checkpointz.pietjepuk.net
CHECKPOINT_URL="${CHECKPOINT_URL:-https://mainnet.checkpoint.sigp.io}"

setsid nohup ./bin/lighthouse beacon_node \
  --network=mainnet \
  --datadir="$BASE/data/lighthouse" \
  --disable-upnp \
  --execution-endpoint="http://127.0.0.1:$EL_PORT" \
  --execution-jwt="$BASE/jwt/jwt.hex" \
  --checkpoint-sync-url="$CHECKPOINT_URL" \
  --http \
  --http-address=127.0.0.1 \
  --http-port=5052 \
  >> "$BASE/logs/lighthouse.log" 2>&1 &

echo $! > lighthouse.pid
echo "lighthouse started (pid $(cat lighthouse.pid)) driving EL on $EL_PORT"
