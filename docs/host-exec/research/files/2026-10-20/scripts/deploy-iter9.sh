#!/usr/bin/env bash
# Iteration 9 (2026-10-20): cap the shared warm drain while the speculative barrier is still
# waiting for the block's last transaction, and put counters on the commit thread's phases.
#
# Two changes, one restart, deliberately asymmetric:
#   --warm-barrier alternate --warm-barrier-width 8   the real experiment, A/B'd by BLOCK PARITY so
#       both arms run in the same ambient (this box's windows drift by 2x between hours, which is
#       what made iteration 7's window unreadable). Blocks whose number has bit 5 set run with at
#       most 8 of the 32 warmers reading the drive during the barrier; the rest run today's code.
#   --coalesce-meter on                               log-only, on for every block, so the window
#       gains dirty_kb/retired_kb -- the denominator row 44's "the tail is the drive" verdict lacks.
#       Plus the commit_* counters and the three-way io_stall (us.sync > 50 ms = commit-stalled).
#
# Judged on us.parts.spec_last_ms p50/p90/p99 BETWEEN THE TWO ARMS with us.parts.spec_busy_ms FLAT
# (flat busy + falling last is the only reading that counts). Revert lines: pf_join p99 up >20%
# while spec_last_ms p50 falls <10%, warm_tail p90 over ~110 ms, or io_stall rising at all -- the
# rule that correctly killed rows 46 and 48, both of which narrowed the drain and lost.
cd /home/somnath/Documents/code/ethnode || exit 1
PID=$(cat z6m-node-mainnet.pid 2>/dev/null || true)
if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
  kill -TERM "$PID"
  for _ in $(seq 1 120); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
  kill -0 "$PID" 2>/dev/null && { echo "pid $PID still alive after 120 s -- refusing to start a second node" >&2; exit 1; }
fi
NO_HASH_NODES=1 CHAIN=mainnet CATCHUP=cl BLOBS_EL= \
EXTRA_FLAGS="--prewarm-threads 64 --prefetch-threads 32 --reuse-speculation on --reuse-deltas --node-cache-mb 2048 --parallel-folds 8 --warm-shared on --warm-width 32 --warm-barrier alternate --warm-barrier-width 8 --coalesce-meter on --spec-schedule chains --respec on --respec-rounds 3 --parallel-account-fold on --witness-overlap off --pool-prewarm-threads 16 --witness-dir /mnt/Nodes_Nuc/z6m-state/witnesses-mainnet --cache-persist /home/somnath/z6m-state/cache-persist" \
  ./run-z6m-node.sh
