#!/usr/bin/env bash
# Iteration-44 baseline, take 2: wait for the txpool to refill (pending >= 3000),
# then take the mark and measure 320 blocks.
LOG=/home/somnath/Documents/code/ethnode/logs/z6m-node-mainnet.log
while true; do
  P=$(grep -a '^txpool ' "$LOG" | tail -1 | sed -n 's/^txpool pending=\([0-9]*\).*/\1/p')
  [ -n "$P" ] && [ "$P" -ge 3000 ] && break
  sleep 60
done
MARK=$(grep -ac '"newPayload":"VALID"' "$LOG")
echo "mark 57 = $MARK (pool refilled)" > /home/somnath/Documents/code/ethnode/valid_mark57.txt
TARGET=$((MARK + 8 + 320))
while true; do
  C=$(grep -ac '"newPayload":"VALID"' "$LOG")
  [ "$C" -ge "$TARGET" ] && break
  sleep 60
done
python3 -I /tmp/claude-1000/-home-somnath-Documents-code/dd151684-1230-4689-a3f0-26cda7373537/scratchpad/window3.py "$MARK" 320 8 \
  > /home/somnath/Documents/code/ethnode/logs/iteration44-baseline.txt 2>&1
echo "done: $(date)" >> /home/somnath/Documents/code/ethnode/logs/iteration44-baseline.txt
