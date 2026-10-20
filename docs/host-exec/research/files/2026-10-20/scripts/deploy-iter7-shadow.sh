#!/usr/bin/env bash
# Iteration 7 SHADOW campaign (2026-10-20): respec round 3 in shadow mode.
# Exactly two changes vs the production line: --reuse-speculation on -> shadow,
# plus --respec-rounds 3. In shadow, captures are compared, never applied --
# verdicts/state/receipts/witness are the plain run's. Green signal:
# respec_r3_held > 0 with reuse_mismatch == 0 and no witness_code_fallback.
# Provenance: ff865311 + 46cf14bd (drafter), review fixes 9894b800/13db9a33/
# 458a10ec/718fe27d (reviewer), shadow_ready=true.
cd /home/somnath/Documents/code/ethnode || exit 1
NO_HASH_NODES=1 CHAIN=mainnet CATCHUP=cl BLOBS_EL= \
EXTRA_FLAGS="--prewarm-threads 64 --prefetch-threads 32 --reuse-speculation shadow --reuse-deltas --node-cache-mb 512 --parallel-folds 8 --warm-shared on --warm-width 32 --spec-schedule chains --respec on --respec-rounds 3 --parallel-account-fold on --witness-overlap off --pool-prewarm-threads 16 --witness-dir /mnt/Nodes_Nuc/z6m-state/witnesses-mainnet --cache-persist /home/somnath/z6m-state/cache-persist" \
  ./run-z6m-node.sh
