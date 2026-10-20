#!/usr/bin/env bash
# Offline execution harness: a second z6m_node on the idle SATA copy, pulling
# blocks from Lighthouse-3's beacon API (CL backfill) as fast as it can, with
# the per-block timing split on every block. No CL drives it (port 8553 is
# unused), so it just executes forward from the copy's head.
set -u
cd /home/somnath/Documents/code/ethnode
exec /home/somnath/Documents/code/z6m/build-host/zilk_core/node/cli/z6m_node \
  --db /mnt/Nodes_Nuc/z6m-state/state.mdbx \
  --jwt-secret jwt/jwt.hex --authrpc-port 8554 --workers 1 \
  --no-hash-nodes --diff-port 0 \
  --catchup-el 127.0.0.1:8545 --catchup-log-every 1 "$@"
