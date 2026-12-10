#!/usr/bin/env bash
# Stops the proving stack: loop, anvil, tunnel, box prove server. Leaves node, tracker and dashboards alone.
# shellcheck source=rollup/ops/env.sh
. "$(dirname "${BASH_SOURCE[0]}")/env.sh"
stopg() {  # name pidfile: SIGTERM to the process group, wait 30 s
  local p; [ -f "$2" ] || { echo "$1: not running"; return; }
  p=$(cat "$2")
  if kill -0 "$p" 2>/dev/null; then
    kill -TERM -- -"$p" 2>/dev/null || kill -TERM "$p"
    for _ in $(seq 150); do kill -0 "$p" 2>/dev/null || break; sleep 0.2; done
    if kill -0 "$p" 2>/dev/null; then echo "$1: pid $p still alive"; else echo "$1: stopped $p"; fi
  else echo "$1: not running"; fi
  rm -f "$2"
}
stopg loop "$RUN/loop.pid"
stopg anvil "$RUN/anvil.pid"
stopg tunnel "$RUN/tunnel.pid"
[ "${1:-}" = --keep-box ] && exit 0
$SSHB "[ -f $BOX_D/server.pid ] && kill -TERM \$(cat $BOX_D/server.pid) 2>/dev/null; sleep 8; rm -f $BOX_D/server.pid; pgrep -af '[z]6m_prove_server --jobs-dir $BOX_D' || echo box server stopped; nvidia-smi --query-gpu=index,memory.used --format=csv,noheader"
