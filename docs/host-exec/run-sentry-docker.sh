#!/usr/bin/env bash
# run-sentry.sh in a container: Erigon's standalone sentry for the z6m txpool
# feed (gRPC 9091, p2p 30304), restarted by docker after a crash or reboot.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BASE="$PWD"
mkdir -p logs data/sentry-mainnet
docker rm -f z6m-sentry >/dev/null 2>&1 || true
docker run -d --name z6m-sentry --restart unless-stopped --network host -u 1000:1000 \
  -v "$BASE/bin:$BASE/bin:ro" -v "$BASE/data/sentry-mainnet:$BASE/data/sentry-mainnet" -v "$BASE/logs:$BASE/logs" \
  --entrypoint sh ubuntu:24.04 -c "exec $BASE/bin/sentry \
  --datadir=$BASE/data/sentry-mainnet \
  --sentry.api.addr=127.0.0.1:9091 \
  --port=30304 \
  --maxpeers=100 \
  --nat=none \
  --discovery.dns=enrtree://AKA3AM6LPBYEUDMVNU3BSVQJ5AD45Y7YPOHJLEF6W26QOE4VTUDPE@all.mainnet.ethdisco.net \
  --staticpeers=enode://22c1dd13d7738ae461740bbe1340733bdabe88c0682b5788bb308bb80f0d6281085196600416f187dc0f1d5d9613b1c2590e6e5b4003329a464910f613bd096a@157.180.14.229:30303,enode://392ad17daab7575c42ba7229ff9f37def104e140b1a030cd33414897f76d8fbf43755d0a9834a30210460d9b69cc318958986782a60915497a9d337dda753d0c@206.189.58.47:30303 \
  --log.console.verbosity=info \
  >> $BASE/logs/sentry.log 2>&1"
echo "z6m-sentry container started; grpc 127.0.0.1:9091, p2p 30304; log logs/sentry.log"
