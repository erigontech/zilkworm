#!/usr/bin/env bash
# Stops ONLY the hoodi stack. (The unqualified stop.sh stops the mainnet
# Erigon+Lighthouse pair -- easy to confuse, so both are named explicitly.)
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
for name in lighthouse-hoodi erigon-hoodi z6m-node-hoodi; do
  if [ -f "$name.pid" ]; then
    PID=$(cat "$name.pid")
    kill "$PID" 2>/dev/null || true
    for _ in $(seq 1 60); do kill -0 "$PID" 2>/dev/null || break; sleep 1; done
    rm -f "$name.pid"
    echo "$name stopped"
  fi
done
