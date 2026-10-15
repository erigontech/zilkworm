#!/usr/bin/env bash
# z6m-txfeed: sentry gossip -> z6m's pool (z6m_pendingTransactions on 8571).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
if [ -f txfeed.pid ] && kill -0 "$(cat txfeed.pid)" 2>/dev/null; then
  echo "txfeed already running (pid $(cat txfeed.pid))"; exit 0
fi
mkdir -p logs
setsid nohup ./bin/z6m-txfeed -sentry 127.0.0.1:9091 -cl http://127.0.0.1:5053 -z6m http://127.0.0.1:8571 \
  >> logs/txfeed.log 2>&1 &
echo $! > txfeed.pid
echo "txfeed started (pid $(cat txfeed.pid)); log logs/txfeed.log"
