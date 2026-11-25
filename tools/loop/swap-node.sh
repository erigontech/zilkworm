#!/usr/bin/env bash
# swap-node.sh <binary>: stop the node's user unit cleanly and start it again on <binary>.
# Z6M_LOOP_DIR: the node's directory (start-node.sh, logs/, loop/); Z6M_UNIT: the unit name;
# Z6M_MEMORY_MAX: the unit's memory cap. The env vars listed below reach start-node.sh.
set -euo pipefail
F=${Z6M_LOOP_DIR:-/mnt/nodes_legion/z6m-fresh}; BIN=$1; UNIT=${Z6M_UNIT:-z6m-fresh-node}
ENVS=(-E Z6M_NODE_BIN=$BIN -E PREFETCH=${PREFETCH:-16} -E PREWARM=${PREWARM:-32})
for v in SHARED_CODE_CACHE MALLOC_PRELOAD GLIBC_TUNABLES WITNESS_DEFER PREFETCH_SKIP; do [ -n "${!v:-}" ] && ENVS+=(-E "$v=${!v}"); done
systemctl --user stop $UNIT
echo "$(date -u +%FT%TZ) swap to $BIN ${ENVS[*]} ($(sha256sum $BIN | cut -c1-16))" >> $F/loop/swaps.log
systemd-run --user --unit $UNIT "${ENVS[@]}" -p MemoryMax=${Z6M_MEMORY_MAX:-44G} -p MemorySwapMax=0 -p KillSignal=SIGTERM -p TimeoutStopSec=300 \
  -p StandardOutput=append:$F/logs/node.log -p StandardError=append:$F/logs/node.log /bin/bash $F/start-node.sh
