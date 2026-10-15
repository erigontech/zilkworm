#!/usr/bin/env bash
# Background replay of every witness z6m serves (see witness-selfcheck.py).
cd "$(dirname "$0")"
PIDFILE=witness-selfcheck.pid
if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
  echo "witness-selfcheck already running (pid $(cat "$PIDFILE"))"; exit 0
fi
setsid nohup nice -n 10 ionice -c 3 python3 -I witness-selfcheck.py >> logs/witness-selfcheck.log 2>&1 &
echo $! > "$PIDFILE"
echo "witness-selfcheck started (pid $(cat "$PIDFILE")); log: logs/witness-selfcheck.log"
