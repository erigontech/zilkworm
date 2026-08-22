#!/usr/bin/env bash
# z6m as the execution client, driven by a consensus client over the Engine API.
#
# The JWT secret is shared with Lighthouse, exactly as Erigon's is. The Engine
# API is on 8552 rather than 8551 so this can run beside the Erigon stack: that
# stack stays up as the catch-up source and as the reference to compare against.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BASE="$PWD"
BIN=${BIN:-/home/somnath/Documents/code/z6m/build-host/zilk_core/node/cli/z6m_node}
DB=${DB:-/mnt/Nodes_Nuc/z6m-hoodi/state.mdbx}

if [ -f z6m-node.pid ] && kill -0 "$(cat z6m-node.pid)" 2>/dev/null; then
  echo "z6m_node already running (pid $(cat z6m-node.pid))"; exit 0
fi
if [ ! -f "$DB" ]; then
  echo "no state database at $DB -- run z6m_import first" >&2; exit 1
fi
mkdir -p "$BASE/logs"

setsid nohup "$BIN" \
  --db "$DB" \
  --jwt-secret "$BASE/jwt/jwt-hoodi.hex" \
  --authrpc-addr 127.0.0.1 \
  --authrpc-port 8562 \
  --workers 4 \
  --catchup-cl 127.0.0.1:5062 \
  >> "$BASE/logs/z6m-node.log" 2>&1 &

echo $! > z6m-node.pid
echo "z6m_node started (pid $(cat z6m-node.pid)); log: logs/z6m-node.log"
