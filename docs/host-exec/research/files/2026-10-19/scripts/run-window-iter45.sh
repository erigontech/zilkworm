#!/usr/bin/env bash
LOG=/home/somnath/Documents/code/ethnode/logs/z6m-node-mainnet.log
MARK=$(grep -ac '"newPayload":"VALID"' "$LOG")
echo "mark 58 = $MARK" > /home/somnath/Documents/code/ethnode/valid_mark58.txt
TARGET=$((MARK + 8 + 320))
while true; do
  C=$(grep -ac '"newPayload":"VALID"' "$LOG")
  [ "$C" -ge "$TARGET" ] && break
  sleep 60
done
python3 -I /tmp/claude-1000/-home-somnath-Documents-code/dd151684-1230-4689-a3f0-26cda7373537/scratchpad/window3.py "$MARK" 320 8 \
  > /home/somnath/Documents/code/ethnode/logs/iteration45-window.txt 2>&1
echo "done: $(date)" >> /home/somnath/Documents/code/ethnode/logs/iteration45-window.txt
