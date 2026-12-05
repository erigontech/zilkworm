#!/usr/bin/env bash
# --zisk-prove-cmd for eez_prover: zisk_prove_remote.sh INPUT.zin OUT
# Needs EEZ_BOX_ENV, an untracked file that defines SSHB and SCPB (ssh and scp with the connection options),
# BOX_TARGET (user@host for scp) and BOX_DIR (work directory on the box, holding box_prove.sh and the ELF).
# Optional: BOX_LOCK_CMD (command on the box that serializes the card and runs its arguments; empty means none), BOX_GPU_ORDER.
set -euo pipefail
in=$1; out=$2
source "${EEZ_BOX_ENV:?EEZ_BOX_ENV is not set}"
id=$(basename "$(dirname "$in")")
ms() { echo $(( ($(date +%s%N) - $1) / 1000000 )); }
t=$(date +%s%N)
SCPB "$in" "$BOX_TARGET:$BOX_DIR/run/$id.zin"
up=$(ms $t)
if ! SSHB "GPU_ORDER='${BOX_GPU_ORDER:-0 1}' BOX_DIR='$BOX_DIR' ${BOX_LOCK_CMD:-} $BOX_DIR/box_prove.sh $id" > "$out.box.log" 2>&1; then
  tail -n 20 "$out.box.log" >&2
  exit 1
fi
t=$(date +%s%N)
SCPB "$BOX_TARGET:$BOX_DIR/out/$id/export.json" "$BOX_TARGET:$BOX_DIR/out/$id/times.txt" "$(dirname "$out")/"
down=$(ms $t)
d=$(dirname "$out")
python3 -I - "$d/export.json" "$out" <<'PY'
import json, sys
e = json.load(open(sys.argv[1]))
open(sys.argv[2] + ".proof.hex", "w").write(e["proofBytes"][2:] + "\n")
open(sys.argv[2] + ".pv.hex", "w").write(e["publicValues"][2:] + "\n")
open(sys.argv[2] + ".vk.hex", "w").write(e["programVK"][2:] + "\n")
PY
echo "$(tr '\n' ' ' < "$d/times.txt") transfer_ms=$((up + down))" > "$out.times"
