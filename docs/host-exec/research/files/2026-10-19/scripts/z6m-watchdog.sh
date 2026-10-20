#!/usr/bin/env bash
# z6m watchdog: alert when the node stops producing blocks, a payload is INVALID,
# or a witness fails its replay self-check. Notifies via notify-send + a log line.
# Run it in the background:  nohup ./z6m-watchdog.sh >/dev/null 2>&1 &  (or a systemd user unit).
set -u
cd "$(dirname "${BASH_SOURCE[0]}")"

NODE_LOG=logs/z6m-node-mainnet.log
SC_LOG=logs/witness-selfcheck.log
WD_LOG=logs/z6m-watchdog.log
PID_FILE=z6m-node-mainnet.pid
STATE_DIR=/tmp/z6m-watchdog
STALL_SECS=180      # no new self-checked block for this long -> stalled (mainnet slot is 12 s)
REPEAT_SECS=600     # re-emit the same alert at most this often
POLL_SECS=30
mkdir -p "$STATE_DIR"

now=$(date +%s)
alert() { # $1 = kind, $2 = detail
  local kind=$1 detail=$2 last=0
  [ -f "$STATE_DIR/$kind" ] && last=$(cat "$STATE_DIR/$kind")
  (( now - last < REPEAT_SECS )) && return 0
  echo "$now" > "$STATE_DIR/$kind"
  local line="$(date '+%F %T') $kind: $detail"
  echo "$line" >> "$WD_LOG"
  notify-send -u critical -a z6m-watchdog "z6m: $kind" "$detail" 2>/dev/null || true
}

while sleep "$POLL_SECS"; do
  now=$(date +%s)

  # 0. node process alive?
  if [ -f "$PID_FILE" ]; then
    pid=$(cat "$PID_FILE")
    kill -0 "$pid" 2>/dev/null || alert dead "z6m node process $pid is not running"
  else
    alert dead "no pid file $PID_FILE"
  fi

  # 1. stalled? judge by the self-check log's last entry (it carries wall time),
  #    which also implies the node produced a witness for it.
  if [ -s "$SC_LOG" ]; then
    read -r blk ok age < <(python3 -I - "$SC_LOG" "$now" <<'EOF'
import json, sys, time
last = None
with open(sys.argv[1], 'rb') as f:
    for line in f:
        if line: last = line   # cheap: only the last non-empty line matters
try:
    j = json.loads(last)
    h, m, s = map(int, j["t"].split(':'))
    t = time.localtime()
    ts = time.mktime((t.tm_year, t.tm_mon, t.tm_mday, h, m, s, 0, 0, -1))
    if ts > time.time() + 60:  # crossed midnight since the entry was written
        ts -= 86400
    print(j["block"], 1 if (j.get("ok") and j.get("root_match")) else 0, int(time.time() - ts))
except Exception:
    print(0, 0, -1)
EOF
)
    if (( age >= 0 )); then
      if (( age > STALL_SECS )); then
        alert stalled "no new self-checked witness for ${age}s (last block $blk)"
      elif (( ! ok )); then
        alert selfcheck "witness replay FAILED for block $blk (see $SC_LOG; witness kept under logs/selfcheck-failures/)"
      fi
    fi
    echo "$blk $ok" > "$STATE_DIR/last" 2>/dev/null || true
  else
    alert stalled "self-check log $SC_LOG missing or empty"
  fi

  # 2. INVALID payload counter went up?
  inv=$(grep '^head ' "$NODE_LOG" 2>/dev/null | tail -1 | sed -n 's/.* invalid=\([0-9]*\).*/\1/p')
  if [ -n "$inv" ]; then
    if [ -f "$STATE_DIR/invalid" ]; then
      prev=$(cat "$STATE_DIR/invalid")
      if (( inv > prev )); then
        head_line=$(grep '^head ' "$NODE_LOG" | tail -1)
        alert invalid "INVALID payload count rose $prev -> $inv (last: ${head_line:0:80})"
        echo "$inv" > "$STATE_DIR/invalid"
      fi
    else
      echo "$inv" > "$STATE_DIR/invalid"   # first run: record, don't alert on history
    fi
  fi
done
