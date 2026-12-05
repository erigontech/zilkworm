#!/usr/bin/env bash
# One fresh server per case; prints PASS/FAIL per case.
# env: SERVER (eez_prover_server), REPLAYER_DIR (patched control-rpc copy, built), VECTORS (conformance dir),
#      ORACLE (tsv from make_oracle.py), PORT, WORK (scratch dir for server logs)
set -u
: "${SERVER:?}" "${REPLAYER_DIR:?}" "${VECTORS:?}" "${ORACLE:?}" "${WORK:?}"
PORT=${PORT:-50061}
BIN=$REPLAYER_DIR/target/debug/examples/replay_streaming
mkdir -p "$WORK"

run_case() {  # name file extra-server-args...
  local name=$1 file=$2; shift 2
  "$SERVER" --oracle "$ORACLE" --listen "127.0.0.1:$PORT" "$@" 2>"$WORK/server-$name.log" &
  local pid=$!
  sleep 0.4
  local out
  out=$(cd "$REPLAYER_DIR" && timeout 150 "$BIN" "http://127.0.0.1:$PORT" "$name" "$file" 2>&1)
  local rc=$?
  kill "$pid" 2>/dev/null; wait "$pid" 2>/dev/null
  if [ $rc -eq 0 ]; then echo "PASS $name"; else echo "FAIL $name :: $(echo "$out" | tail -1 | cut -c1-300)"; fi
}

mapfile -t NORMAL < <(python3 -I -c "import json,sys;print('\n'.join(c['name'] for c in json.load(open(sys.argv[1]))['cases']))" "$VECTORS/rollup0-transcripts.json")
for n in "${NORMAL[@]}"; do run_case "$n" "$VECTORS/rollup0-transcripts.json"; done
L=$VECTORS/rollup0-limits-transcripts.json
run_case block-quota "$L" --max-request-blocks 2
run_case payload-quota "$L" --max-request-bytes 6528
run_case witness-quota "$L" --max-request-witness-items 30
run_case message-size-limit "$L" --max-message-bytes 4096
