#!/usr/bin/env bash
# Restarts the live loop (LOOP_SRC) 5 s after it exits; config LOOP_CONFIG, or CFG when set.
# shellcheck source=rollup/ops/env.sh
. "$(dirname "${BASH_SOURCE[0]}")/env.sh"
child=0
trap '[ "$child" -gt 0 ] && { kill -TERM $child 2>/dev/null; wait $child 2>/dev/null; }; exit 0' TERM INT
while true; do
  if grep -q '"anvil_rpc"' "$CFG" && [ -n "${ANVIL_START:-}" ]; then
    cast chain-id --rpc-url "http://127.0.0.1:$ANVIL_PORT" >/dev/null 2>&1 || "$ANVIL_START"
  fi
  python3 -I "$LOOP_SRC/rollup/live/z6m_live.py" --config "$CFG" &
  child=$!; wait $child; rc=$?; child=0
  echo "$(date -u +%FT%TZ) z6m_live exited $rc; restart in 5 s"
  sleep 5 & wait $!
done
