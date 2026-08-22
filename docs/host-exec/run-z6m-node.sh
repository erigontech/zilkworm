#!/usr/bin/env bash
# z6m as the execution client, driven by a consensus client over the Engine API.
#
#   CHAIN=hoodi   ./run-z6m-node.sh     # authrpc 8562, CL 5062
#   CHAIN=mainnet ./run-z6m-node.sh     # authrpc 8552, CL 5052
#
# The Engine API port is deliberately not the one Erigon uses, so z6m can run
# beside the Erigon stack instead of displacing it -- that stack stays available
# as a reference to diff against.
#
# --catchup-cl backfills from the consensus client's beacon blocks. A freshly
# imported database is always behind by the time the import finishes and the
# Engine API only offers the current head, so without it the node answers
# SYNCING forever.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
BASE="$PWD"
CHAIN="${CHAIN:-hoodi}"
BIN=${BIN:-/home/somnath/Documents/code/z6m/build-host/zilk_core/node/cli/z6m_node}

case "$CHAIN" in
  hoodi)
    DB=${DB:-/mnt/Nodes_Nuc/z6m-hoodi/state.mdbx}
    JWT="$BASE/jwt/jwt-hoodi.hex"; PORT=8562; CL=127.0.0.1:5062 ;;
  mainnet)
    DB=${DB:-/mnt/Nodes_Nuc/z6m-state/state.mdbx}
    JWT="$BASE/jwt/jwt.hex"; PORT=8552; CL=127.0.0.1:5052 ;;
  *) echo "CHAIN must be hoodi or mainnet" >&2; exit 2 ;;
esac
PIDFILE="z6m-node-$CHAIN.pid"
LOG="$BASE/logs/z6m-node-$CHAIN.log"

if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "z6m_node ($CHAIN) already running (pid $(cat "$PIDFILE"))"; exit 0
fi
if [ ! -f "$DB" ]; then
  echo "no state database at $DB -- run z6m_import first" >&2; exit 1
fi
mkdir -p "$BASE/logs"

setsid nohup "$BIN" \
  --db "$DB" \
  --jwt-secret "$JWT" \
  --authrpc-addr 127.0.0.1 \
  --authrpc-port "$PORT" \
  --workers 4 \
  --catchup-cl "$CL" \
  >> "$LOG" 2>&1 &

echo $! > "$PIDFILE"
echo "z6m_node ($CHAIN) started (pid $(cat "$PIDFILE")) on 127.0.0.1:$PORT; log: $LOG"
