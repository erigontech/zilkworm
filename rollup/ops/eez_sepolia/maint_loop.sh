#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Every 15 s: keep the newest KEEP_BATCHES batch dirs under work/ and work/svc, pause or resume posting by the Gnosis loop lag.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
KEEP_BATCHES=${KEEP_BATCHES:-50}
while true; do
  for w in "$WORK/batches" "$WORK/svc"; do
    [ -d "$w" ] || continue
    # shellcheck disable=SC2012
    ls -1dt "$w"/*/ 2>/dev/null | tail -n +$((KEEP_BATCHES + 1)) | while read -r d; do rm -rf -- "$d"; done
  done
  if [ -n "${LAG_CMD:-}" ]; then
    lag=$(eval "$LAG_CMD" 2>/dev/null | tail -1)
    [[ $lag =~ ^[0-9]+$ ]] || lag=999  # unknown lag pauses
    if [ -n "$lag" ]; then
      # Lifts only a pause it set; a manual pause stays.
      if [ "$lag" -gt "${PAUSE_LAG:-6}" ] && [ ! -e "$PAUSE_FILE" ]; then touch "$PAUSE_FILE.lag" "$PAUSE_FILE"
        echo "$(date -u +%FT%TZ) pause lag=$lag"
      elif [ "$lag" -le "${RESUME_LAG:-3}" ] && [ -e "$PAUSE_FILE.lag" ]; then rm -f "$PAUSE_FILE" "$PAUSE_FILE.lag"
        echo "$(date -u +%FT%TZ) resume lag=$lag"
      fi
    fi
  fi
  sleep 15
done
