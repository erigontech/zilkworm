#!/usr/bin/env bash
# Iteration-51 window (--node-cache-mb 2048): 320 blocks after mark+8, then
# window3.py plus the node-cache columns the iteration is judged on.
LOG=/home/somnath/Documents/code/ethnode/logs/z6m-node-mainnet.log
MARK=$(grep -ac '"newPayload":"VALID"' "$LOG")
echo "mark 66 = $MARK" > /home/somnath/Documents/code/ethnode/valid_mark66.txt
TARGET=$((MARK + 8 + 320))
while true; do
  C=$(grep -ac '"newPayload":"VALID"' "$LOG")
  [ "$C" -ge "$TARGET" ] && break
  sleep 60
done
python3 -I /home/somnath/Documents/code/z6m/docs/host-exec/research/files/2026-10-19/scratchpad/dd151684/window3.py "$MARK" 320 8 \
  > /home/somnath/Documents/code/ethnode/logs/iteration51-window.txt 2>&1
python3 -I /home/somnath/Documents/code/ethnode/window-respec.py --mark "$MARK" --n 320 --skip 8 \
  >> /home/somnath/Documents/code/ethnode/logs/iteration51-window.txt 2>&1
echo "done: $(date)" >> /home/somnath/Documents/code/ethnode/logs/iteration51-window.txt
