#!/usr/bin/env bash
# Erigon's standalone sentry (p2p only) for the z6m txpool feed. It learns the
# chain (genesis, forks, head) from whoever calls SetStatus -- z6m-txfeed --
# so no execution client is involved. gRPC on 9091, p2p on 30304 (Erigon's
# own sentry, when it runs, is on 30303).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
if [ -f sentry.pid ] && kill -0 "$(cat sentry.pid)" 2>/dev/null; then
  echo "sentry already running (pid $(cat sentry.pid))"; exit 0
fi
mkdir -p logs data/sentry-mainnet
setsid nohup ./bin/sentry \
  --datadir="$PWD/data/sentry-mainnet" \
  --sentry.api.addr=127.0.0.1:9091 \
  --port=30304 \
  --maxpeers=100 \
  --nat=none \
  --discovery.dns=enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@all.mainnet.ethdisco.net \
  --log.console.verbosity=info \
  >> logs/sentry.log 2>&1 &
echo $! > sentry.pid
echo "sentry started (pid $(cat sentry.pid)); grpc 127.0.0.1:9091, p2p 30304; log logs/sentry.log"
