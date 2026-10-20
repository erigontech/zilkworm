#!/usr/bin/env bash
# Iteration-52 window (--warm-barrier alternate/8 + commit-phase counters): 320 blocks after mark+8.
# The standard window3.py printout, plus the reuse/cache columns, plus the parity A/B score -- which
# is the one that decides this iteration, since both arms ran in the same hour.
LOG=/home/somnath/Documents/code/ethnode/logs/z6m-node-mainnet.log
E=/home/somnath/Documents/code/ethnode
MARK=$(grep -ac '"newPayload":"VALID"' "$LOG")
echo "mark 67 = $MARK" > $E/valid_mark67.txt
TARGET=$((MARK + 8 + 320))
while true; do
  C=$(grep -ac '"newPayload":"VALID"' "$LOG")
  [ "$C" -ge "$TARGET" ] && break
  sleep 60
done
OUT=$E/logs/iteration52-window.txt
python3 -I /home/somnath/Documents/code/z6m/docs/host-exec/research/files/2026-10-19/scratchpad/dd151684/window3.py "$MARK" 320 8 > "$OUT" 2>&1
FIRST=$(python3 -I -c "
import json
L=[l for l in open('$LOG') if '\"newPayload\":\"VALID\"' in l]
print(min(json.loads(l.split('stdout: ',1)[1])['block'] for l in L[$MARK+8:$MARK+8+320]))")
LAST=$(python3 -I -c "
import json
L=[l for l in open('$LOG') if '\"newPayload\":\"VALID\"' in l]
print(max(json.loads(l.split('stdout: ',1)[1])['block'] for l in L[$MARK+8:$MARK+8+320]))")
# bit 1, not 32: kWarmBarrierBit is the low mask now, so the arms interleave block by block (odd treated, even control).
# A high mask is run-granularity -- 32 consecutive blocks on then 32 off -- and the drive's slow states last tens of blocks,
# so which arm gets a slow stretch would depend on where the window started. window-ab.py stratifies by stall kind when it
# is given a high bit; give it the low one.
{ echo; echo "== parity A/B (mask 1 = --warm-barrier alternate, odd blocks capped) =="; python3 -I $E/window-ab.py "$FIRST" "$LAST" 1; } >> "$OUT" 2>&1
{ echo; echo "== serial pass / cache / warming =="; python3 -I $E/window-respec.py "$FIRST" "$LAST"; } >> "$OUT" 2>&1
echo "done: $(date)" >> "$OUT"
