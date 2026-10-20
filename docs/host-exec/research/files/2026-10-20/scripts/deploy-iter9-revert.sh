#!/usr/bin/env bash
# Iteration 9 REVERTED (2026-10-21): drop --warm-barrier / --warm-barrier-width, keep the instrumentation.
#
# The A/B (160 capped vs 160 uncapped, adjacent blocks, same hour) came back a null with a working mechanism:
# the barrier really does shorten -- spec_last_ms -6.0 ms paired median (p=0.07), prewarm_ms -6.0 ms -- and the
# block's own time does not move at all: exec_ms -1.5 ms paired (p=0.81), gas-matched +0.03 us per M gas
# (p=0.94), us.pipeline -1.4 ms (p=0.81). The two unpaired medians looked like a 6 % win and were two different
# block sets (ON carried 7 % more gas); pairing is what settled it.
#
# What the deferred warming costs is certain, which is why it goes rather than stays as a keeper-on-cost:
# warm_tail +7.1 ms paired median (119/160, p<0.001) and majflt.serial +261 faults per block (121/160,
# p<0.001) -- the serial pass taking the drive from the drain that was moved behind the barrier. IO taken out
# of the barrier does not disappear; it lands on the same QLC drive later, and the block waits for it there.
# Same shape as rows 46 and 48 (both narrowed the drain and lost), and the same root cause: the drive is the
# constraint, so re-timing its work is not the same as reducing it.
#
# Kept, because both are log-only and both earned their place this iteration:
#   --coalesce-meter on    dirty_kb/retired_kb per block (the denominator row 44's "the tail is the drive"
#                          verdict lacked: ~55 MB dirty, ~52 MB retired per block)
#   the us.parts.commit_* phases, which are in the binary regardless and turned out to carry the loop's next
#   question: of the commit thread's ~860 ms, 825-892 ms is db_.commit_block -- the put loop -- and only
#   32-50 ms is w->commit(). The fsync was never the cost.
cd /home/somnath/Documents/code/ethnode || exit 1
PID=$(cat z6m-node-mainnet.pid 2>/dev/null || true)
if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
  kill -TERM "$PID"
  for _ in $(seq 1 120); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
  kill -0 "$PID" 2>/dev/null && { echo "pid $PID still alive after 120 s -- refusing to start a second node" >&2; exit 1; }
fi
NO_HASH_NODES=1 CHAIN=mainnet CATCHUP=cl BLOBS_EL= \
EXTRA_FLAGS="--prewarm-threads 64 --prefetch-threads 32 --reuse-speculation on --reuse-deltas --node-cache-mb 2048 --parallel-folds 8 --warm-shared on --warm-width 32 --spec-schedule chains --respec on --respec-rounds 3 --parallel-account-fold on --witness-overlap off --pool-prewarm-threads 16 --coalesce-meter on --witness-dir /mnt/Nodes_Nuc/z6m-state/witnesses-mainnet --cache-persist /home/somnath/z6m-state/cache-persist" \
  ./run-z6m-node.sh
