#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Read-only: process state, EEZ key balance, spend cap and total spent, last events.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
for n in tunnel server forwarder composer maint poster; do
  printf '%-10s %s\n' "$n" "$(alive "$RUN/$n.pid" && echo "alive pid $(cat "$RUN/$n.pid")" || echo DOWN)"
done
printf '%-10s %s\n' paused "$([ -e "$PAUSE_FILE" ] && echo yes || echo no)"
printf '%-10s %s\n' stopped "$([ -e "$STOP_FILE" ] && echo "yes (balance floor)" || echo no)"
python3 -I - "$UPSTREAM_RPC_FILE" "$EEZ_POSTER_ADDRESS" "${SPEND_CAP_WEI:-200000000000000000}" "${FUNDED_WEI:-200000000000000000}" \
  "${BALANCE_FLOOR_WEI:-5000000000000000}" "$EVENTS" <<'PY'
import json, sys, urllib.request
url_file, addr, cap, funded, floor, events = sys.argv[1:]
cap, funded, floor = int(cap), int(funded), int(floor)
try:
    url = open(url_file).read().strip()
    req = urllib.request.Request(url, json.dumps({"jsonrpc": "2.0", "id": 1, "method": "eth_getBalance", "params": [addr, "latest"]}).encode(),
                                 {"Content-Type": "application/json"})
    bal = int(json.load(urllib.request.urlopen(req, timeout=20))["result"], 16)
    eth = lambda w: "%.6f ETH" % (w / 1e18)
    print("balance    %s (floor %s%s)" % (eth(bal), eth(floor), ", BELOW FLOOR" if bal < floor else ""))
    print("funding    %s of the %s allowance; spent %s (funded minus balance)" % (eth(funded), eth(cap), eth(max(0, funded - bal))))
except Exception as ex:
    print("balance    unavailable: %s" % ex)
try:
    for line in open(events).read().splitlines()[-5:]:
        print("event     ", line)
except OSError:
    print("events     none")
PY
