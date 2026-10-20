#!/usr/bin/env bash
# Iteration-50 A/B window: 320 blocks after mark+8, then window3.py.
# Measures --respec-rounds 3 ON vs the shadow (rounds=2-equivalent) window.
LOG=/home/somnath/Documents/code/ethnode/logs/z6m-node-mainnet.log
MARK=$(grep -ac '"newPayload":"VALID"' "$LOG")
echo "mark 65 = $MARK" > /home/somnath/Documents/code/ethnode/valid_mark65.txt
TARGET=$((MARK + 8 + 320))
while true; do
  C=$(grep -ac '"newPayload":"VALID"' "$LOG")
  [ "$C" -ge "$TARGET" ] && break
  sleep 60
done
python3 -I /home/somnath/Documents/code/z6m/docs/host-exec/research/files/2026-10-19/scratchpad/dd151684/window3.py "$MARK" 320 8 \
  > /home/somnath/Documents/code/ethnode/logs/iteration50-window.txt 2>&1
echo "done: $(date)" >> /home/somnath/Documents/code/ethnode/logs/iteration50-window.txt
