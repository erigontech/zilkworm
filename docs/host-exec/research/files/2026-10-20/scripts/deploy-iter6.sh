#!/usr/bin/env bash
# Iteration 6 (2026-10-20): warm-start across restarts. --cache-persist
# /home/somnath/z6m-state/cache-persist/ (dump the SharedNodeCache at clean
# shutdown behind an atomic-rename + CRC file tagged head-block AND head-hash;
# reload only on exact equality). Salvage a5c64b8d + review fixes ac2b385c,
# independently verified. Rest of the config unchanged from the revert (width 32).
cd /home/somnath/Documents/code/ethnode || exit 1
NO_HASH_NODES=1 CHAIN=mainnet CATCHUP=cl BLOBS_EL= \
EXTRA_FLAGS="--prewarm-threads 64 --prefetch-threads 32 --reuse-speculation on --reuse-deltas --node-cache-mb 512 --parallel-folds 8 --warm-shared on --warm-width 32 --spec-schedule chains --respec on --parallel-account-fold on --witness-overlap off --pool-prewarm-threads 16 --witness-dir /mnt/Nodes_Nuc/z6m-state/witnesses-mainnet --cache-persist /home/somnath/z6m-state/cache-persist" \
  ./run-z6m-node.sh
