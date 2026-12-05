#!/usr/bin/env bash
# Sourced by deploy_settlement.sh. call ADDR SIG: cast call that retries only an empty or no-code answer.
# READBACK_RETRY_S (default 60) bounds the wait, READBACK_STEP_S (default 3) spaces the attempts.
call() {
  local deadline=$((SECONDS + ${READBACK_RETRY_S:-60})) out err rc
  err="$(mktemp)"
  while :; do
    rc=0; out="$(cast call "$1" "$2" --rpc-url "$RPC" 2>"$err")" || rc=$?
    if [ "$rc" -eq 0 ] && [ -n "$out" ] && [ "$out" != 0x ]; then rm -f "$err"; printf '%s\n' "$out"; return 0; fi
    if [ "$rc" -ne 0 ] && ! grep -qiE 'does not have any code|contract not found|no code' "$err"; then
      cat "$err" >&2; rm -f "$err"; return "$rc"
    fi
    if [ "$SECONDS" -ge "$deadline" ]; then
      echo "readback: $1 $2 still empty or without code after ${READBACK_RETRY_S:-60}s" >&2; cat "$err" >&2; rm -f "$err"; return 1
    fi
    sleep "${READBACK_STEP_S:-3}"
  done
}
