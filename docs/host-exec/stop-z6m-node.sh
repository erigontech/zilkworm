#!/usr/bin/env bash
# Stops the z6m node for one chain. CHAIN=hoodi (default) or mainnet.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
CHAIN="${CHAIN:-hoodi}"
PIDFILE="z6m-node-$CHAIN.pid"
if [ -f "$PIDFILE" ]; then
  PID=$(cat "$PIDFILE")
  kill "$PID" 2>/dev/null || true
  for _ in $(seq 1 30); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
  rm -f "$PIDFILE"
  echo "z6m_node ($CHAIN) stopped"
else
  echo "z6m_node ($CHAIN) not running (no $PIDFILE)"
fi
