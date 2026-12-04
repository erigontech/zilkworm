#!/usr/bin/env bash
# run-txfeed.sh in a container: sentry gossip -> z6m's pool
# (z6m_pendingTransactions on 8571), restarted by docker after a crash or reboot.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BASE="$PWD"
mkdir -p logs
docker rm -f z6m-txfeed >/dev/null 2>&1 || true
docker run -d --name z6m-txfeed --restart unless-stopped --network host -u 1000:1000 \
  -v "$BASE/bin:$BASE/bin:ro" -v "$BASE/logs:$BASE/logs" \
  --entrypoint sh ubuntu:24.04 -c "exec $BASE/bin/z6m-txfeed -sentry 127.0.0.1:9091 -cl http://127.0.0.1:5053 -z6m http://127.0.0.1:8571 \
  >> $BASE/logs/txfeed.log 2>&1"
echo "z6m-txfeed container started; log logs/txfeed.log"
