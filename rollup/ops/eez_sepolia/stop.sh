#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Stops the EEZ stack by PID file, composer first. Never signals by name.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
stopg() {
  local p; [ -f "$2" ] || { echo "$1: not running"; return; }
  p=$(cat "$2")
  if kill -0 "$p" 2>/dev/null; then
    kill -TERM -- -"$p" 2>/dev/null || kill -TERM "$p"
    # Wait for the whole group: the composer's node outlives its wrapper.
    for _ in $(seq 300); do kill -0 -- -"$p" 2>/dev/null || kill -0 "$p" 2>/dev/null || break; sleep 0.2; done
    if kill -0 -- -"$p" 2>/dev/null || kill -0 "$p" 2>/dev/null; then echo "$1: group $p still alive"; else echo "$1: stopped $p"; fi
  else echo "$1: not running"; fi
  rm -f "$2"
}
for n in poster composer forwarder server tunnel maint; do stopg "$n" "$RUN/$n.pid"; done
