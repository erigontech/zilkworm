#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Every 60 s: keep the newest KEEP_BATCHES batch dirs under work/, pause or resume posting by the Gnosis loop lag.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
KEEP_BATCHES=${KEEP_BATCHES:-50}
while true; do
  if [ -d "$WORK/batches" ]; then
    # shellcheck disable=SC2012
    ls -1dt "$WORK"/batches/*/ 2>/dev/null | tail -n +$((KEEP_BATCHES + 1)) | while read -r d; do rm -rf -- "$d"; done
  fi
  if [ -n "${LAG_CMD:-}" ]; then
    lag=$(eval "$LAG_CMD" 2>/dev/null | grep -o '[0-9]*$' | tail -1)
    if [ -n "$lag" ]; then
      if [ "$lag" -gt "${PAUSE_LAG:-9}" ]; then touch "$PAUSE_FILE"
      elif [ "$lag" -le "${RESUME_LAG:-7}" ]; then rm -f "$PAUSE_FILE"; fi
    fi
  fi
  sleep 60
done
