#!/usr/bin/env bash
# Iteration-44 pinned baseline window: wait for 320 VALID blocks past mark 56, then measure.
TARGET=$((30026 + 8 + 320))
while true; do
  C=$(grep -ac '"newPayload":"VALID"' /home/somnath/Documents/code/ethnode/logs/z6m-node-mainnet.log)
  if [ "$C" -ge "$TARGET" ]; then break; fi
  sleep 60
done
python3 -I /tmp/claude-1000/-home-somnath-Documents-code/dd151684-1230-4689-a3f0-26cda7373537/scratchpad/window3.py 30026 320 8 \
  > /home/somnath/Documents/code/ethnode/logs/iteration44-window.txt 2>&1
echo "window done: $(date)" >> /home/somnath/Documents/code/ethnode/logs/iteration44-window.txt
