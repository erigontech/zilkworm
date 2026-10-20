#!/usr/bin/env bash
# Iteration 7 A/B (2026-10-20): respec round 3 IN PRODUCTION. Same line as the
# shadow campaign, with --reuse-speculation shadow -> on, so a third-round
# capture is applied instead of only compared. Bundled on this one restart with
# the fork-choice boundary gate (b1bde38b), whose steady-state cost is one
# comparison on the side-payload path.
#
# Stop is SIGTERM, never -9: g_stop -> the clean-shutdown path -> the
# --cache-persist dump. Killing it outright would drop the warm start and cost
# the next launch its 137 ms load.
cd /home/somnath/Documents/code/ethnode || exit 1
PID=$(cat z6m-node-mainnet.pid 2>/dev/null || true)
if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
  kill -TERM "$PID"
  for _ in $(seq 1 90); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
  kill -0 "$PID" 2>/dev/null && { echo "pid $PID still alive after 90 s -- refusing to start a second node" >&2; exit 1; }
fi
NO_HASH_NODES=1 CHAIN=mainnet CATCHUP=cl BLOBS_EL= \
EXTRA_FLAGS="--prewarm-threads 64 --prefetch-threads 32 --reuse-speculation on --reuse-deltas --node-cache-mb 512 --parallel-folds 8 --warm-shared on --warm-width 32 --spec-schedule chains --respec on --respec-rounds 3 --parallel-account-fold on --witness-overlap off --pool-prewarm-threads 16 --witness-dir /mnt/Nodes_Nuc/z6m-state/witnesses-mainnet --cache-persist /home/somnath/z6m-state/cache-persist" \
  ./run-z6m-node.sh
