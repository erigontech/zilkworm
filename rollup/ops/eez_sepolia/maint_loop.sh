#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Keeps the newest KEEP_BATCHES dirs under work/ and work/svc; pauses or resumes posting by the Gnosis loop lag.
# The lag signal is the minimum over LAG_WINDOW_S: the lag a range leaves behind, not the swing before the next one.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
KEEP_BATCHES=${KEEP_BATCHES:-50}
WINDOW=${LAG_WINDOW_S:-60}
declare -a ts=() lags=()
i=0
while true; do
  if [ $((i % 3)) = 0 ]; then
    for w in "$WORK/batches" "$WORK/svc"; do
      [ -d "$w" ] || continue
      # shellcheck disable=SC2012
      ls -1dt "$w"/*/ 2>/dev/null | tail -n +$((KEEP_BATCHES + 1)) | while read -r d; do rm -rf -- "$d"; done
    done
  fi
  i=$((i + 1))
  if [ -n "${LAG_CMD:-}" ]; then
    now=$(date +%s)
    cur=$(eval "$LAG_CMD" 2>/dev/null | tail -1)
    [[ $cur =~ ^[0-9]+$ ]] || cur=999
    ts+=("$now"); lags+=("$cur")
    while [ "${ts[0]}" -lt $((now - WINDOW)) ]; do ts=("${ts[@]:1}"); lags=("${lags[@]:1}"); done
    lag=$cur
    for v in "${lags[@]}"; do [ "$v" -lt "$lag" ] && lag=$v; done
    [ "$cur" = 999 ] && lag=999  # unknown lag pauses
    # Lifts only a pause it set; a manual pause stays.
    if [ "$lag" -gt "${PAUSE_LAG:-10}" ] && [ ! -e "$PAUSE_FILE" ]; then touch "$PAUSE_FILE.lag" "$PAUSE_FILE"
      echo "$(date -u +%FT%TZ) pause lag=$lag now=$cur"
    elif [ "$lag" -le "${RESUME_LAG:-8}" ] && [ -e "$PAUSE_FILE.lag" ]; then rm -f "$PAUSE_FILE" "$PAUSE_FILE.lag"
      echo "$(date -u +%FT%TZ) resume lag=$lag now=$cur"
    fi
  fi
  sleep 5
done
