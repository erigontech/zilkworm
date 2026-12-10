#!/usr/bin/env bash
# One wave per 120 s slot from SEQ ("none" leaves a timeless slot). Stops the prover server by PID and exits if the Gnosis loop's lag reaches 12.
source "$(dirname "$0")/common.sh"; D=$(cd "$(dirname "$0")" && pwd)
lag() { eval "$LAG_CMD" 2>/dev/null | grep -o "[0-9]*$" | tail -1; }
SEQ=(${SEQ:-out none out none out none out none out none out none out none out none out none out none both both both both both both both both both both both both in in in in})
for w in "${SEQ[@]}"; do
  [ "$w" = none ] || python3 -I $D/traffic.py wave 1 0 $w >> $LOGS/wave_$w.log 2>&1
  echo "$(date -u +%FT%TZ) slot $w lag=$(lag)"
  for t in 1 2 3 4 5 6 7 8; do
    sleep 15
    l=$(lag); if [ -n "$l" ] && [ "$l" -ge 12 ]; then kill $(cat $STATE/server.pid); echo "$(date -u +%FT%TZ) lag $l: server stopped"; exit 1; fi
  done
done
echo "$(date -u +%FT%TZ) done"
