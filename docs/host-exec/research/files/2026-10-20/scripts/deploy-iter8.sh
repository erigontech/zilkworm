#!/usr/bin/env bash
# Iteration 8 (2026-10-20): --node-cache-mb 512 -> 2048 (backlog item 5, unblocked).
#
# It was gate-blocked on 2026-10-19 with cache_evict == 0 over 640 blocks at
# shared_bytes ~315 MB of 512 MiB: nothing was being evicted, so a bigger cache
# could hold nothing new. That reading is stale -- the warm-start (iteration 6)
# loaded 1.15 M entries at boot, and the cache has since been pinned at 537 MB
# (its full 512 MiB) with cache_evict > 0 on EVERY block, ~3,400 entries/block,
# shared hit rate 88.5 %. The 11.5 % that miss are drive reads, and the drive is
# the box's constraint (41 % of z6m's major faults are MDBX reads on a device
# doing 28 MB/s with 42 GB of RAM sitting idle). The stalled class pays +121 ms
# of prewarm on top of a clean block; at 45 % of blocks that is ~54 ms/block.
#
# Memory: the box has 62 GB; z6m RSS is 10.5 GB and Erigon holds 27 GB, so 1.5 GB
# more is affordable. Revert with deploy-revert-w32.sh's line (512) if free RAM
# goes under ~4 GB or the stalled fraction rises.
#
# Carries the launcher-guard arming fix (the launch left the guard unarmed, which
# is a std::terminate at the next block if anything throws in between) -- a
# correctness change on a path the timing does not see.
cd /home/somnath/Documents/code/ethnode || exit 1
PID=$(cat z6m-node-mainnet.pid 2>/dev/null || true)
if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
  kill -TERM "$PID"
  for _ in $(seq 1 120); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
  kill -0 "$PID" 2>/dev/null && { echo "pid $PID still alive after 120 s -- refusing to start a second node" >&2; exit 1; }
fi
NO_HASH_NODES=1 CHAIN=mainnet CATCHUP=cl BLOBS_EL= \
EXTRA_FLAGS="--prewarm-threads 64 --prefetch-threads 32 --reuse-speculation on --reuse-deltas --node-cache-mb 2048 --parallel-folds 8 --warm-shared on --warm-width 32 --spec-schedule chains --respec on --respec-rounds 3 --parallel-account-fold on --witness-overlap off --pool-prewarm-threads 16 --witness-dir /mnt/Nodes_Nuc/z6m-state/witnesses-mainnet --cache-persist /home/somnath/z6m-state/cache-persist" \
  ./run-z6m-node.sh
