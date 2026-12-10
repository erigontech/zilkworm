#!/usr/bin/env bash
# Duty-cycle the EEZ prover so the Gnosis loop's lag stays in single digits.
# Wait for lag <= 5, start the server, send a wave; each time a live batch settles send the next wave while lag < 9;
# stop the server by PID once lag reaches 9 with no wave pending (13 in any case), or after 10 min without a live batch.
source "$(dirname "$0")/common.sh"
lag() { eval "$LAG_CMD" 2>/dev/null | grep -o "[0-9]*$" | tail -1; }
WAVES=(${WAVES:-out out out out out both both both both both both both both both both in in in})
i=0
while [ $i -lt ${#WAVES[@]} ]; do
  until l=$(lag) && [ -n "$l" ] && [ "$l" -le 5 ]; do sleep 15; done
  $D/start_server.sh >> $LOGS/server.log 2>&1 & S=$!; echo $S > $STATE/server.pid
  echo "$(date -u +%FT%TZ) on lag=$l server=$S"
  while [ $i -lt ${#WAVES[@]} ]; do
    w=${WAVES[$i]}; n0=$(wc -l < $LOGS/l1_raw.jsonl)
    python3 -I $D/traffic.py wave 1 0 $w >> $LOGS/wave_$w.log 2>&1; i=$((i + 1))
    echo "$(date -u +%FT%TZ) wave $w"
    seen=0
    for t in $(seq 40); do
      sleep 15
      tail -n +$((n0 + 1)) $LOGS/l1_raw.jsonl | grep -q '"live": true' && { seen=1; break; }
      l=$(lag); [ -n "$l" ] && [ "$l" -ge 13 ] && break
    done
    l=$(lag); [ "$seen" = 1 ] && [ -n "$l" ] && [ "$l" -lt 9 ] || break
  done
  sleep 20; kill $S; wait $S 2>/dev/null
  echo "$(date -u +%FT%TZ) off lag=$(lag) live_seen=$seen"
done
echo "$(date -u +%FT%TZ) done"
