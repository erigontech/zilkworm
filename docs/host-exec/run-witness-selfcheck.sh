#!/usr/bin/env bash
# Background replay of every witness z6m serves (see witness-selfcheck.py).
#
# Self-contained: runs from this script's directory (the ops layout: bin/, logs/),
# creates what it writes to, and says so when the checker did not start.
# Environment (all optional; witness-selfcheck.py documents the ones it reads):
#   SELFCHECK_DIR  scratch for the MFBD fetched per block. Default /dev/shm/z6m-selfcheck:
#                  it is rewritten every block, and on a slow NVMe those writes
#                  stall the node's own reads
#   REPLAY_BIN     default ./bin/state_transition-selfcheck, a copy of
#                  build-host/zilk_core/dev/cli/state_transition
#   Z6M_LOG, WITNESS_URL
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
PIDFILE=witness-selfcheck.pid
LOG=logs/witness-selfcheck.log
if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "witness-selfcheck already running (pid $(cat "$PIDFILE"))"; exit 0
fi
export SELFCHECK_DIR="${SELFCHECK_DIR:-/dev/shm/z6m-selfcheck}"
REPLAY_BIN="${REPLAY_BIN:-$PWD/bin/state_transition-selfcheck}"
export REPLAY_BIN
if [ ! -x "$REPLAY_BIN" ]; then
  echo "witness-selfcheck: no replay binary at $REPLAY_BIN" >&2
  echo "  copy build-host/zilk_core/dev/cli/state_transition there, or set REPLAY_BIN" >&2
  exit 1
fi
mkdir -p logs "$SELFCHECK_DIR"
setsid nohup nice -n 10 ionice -c 3 python3 -I witness-selfcheck.py >> "$LOG" 2>&1 &
pid=$!
echo "$pid" > "$PIDFILE"
# A redirect that fails or a checker that dies on its first line leaves a dead
# pid behind; say so instead of reporting a start.
sleep 1
if ! kill -0 "$pid" 2>/dev/null; then
  rm -f "$PIDFILE"
  echo "witness-selfcheck: exited at once; last lines of $LOG:" >&2
  tail -n 5 "$LOG" >&2 || true
  exit 1
fi
echo "witness-selfcheck started (pid $pid); log: $LOG; scratch: $SELFCHECK_DIR"
