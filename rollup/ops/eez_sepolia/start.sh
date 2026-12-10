#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Starts the EEZ stack by PID file: tunnel, prover server, forwarder, composer, maintenance (or the ones named). Skips what runs.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
case "${L1_CHAIN_ID:-}" in 11155111|7331|31337) ;; *) echo "L1_CHAIN_ID must be 11155111, 7331 or 31337" >&2; exit 2 ;; esac
WANT=" ${*:-tunnel server forwarder composer maint} "
want() { case "$WANT" in *" $1 "*) return 0 ;; *) return 1 ;; esac; }
DEPLOYED=$EEZ_HOME/deploy/deployments.env
if want server || want composer; then
  [ -r "$DEPLOYED" ] || { echo "no $DEPLOYED (run deploy.sh)" >&2; exit 2; }
  set -a; . "$DEPLOYED"; set +a
  REGISTRY=$EEZ_REGISTRY_ADDRESS CHAIN_CONFIG=$EEZ_CHAIN_CONFIG
fi
mkdir -p "$WORK/svc" "$WORK/batches" "$WORK/blobs"
want tunnel && spawn tunnel "$RUN/tunnel.pid" tunnel.log "$REPO/rollup/scripts/prover_tunnel.sh" --host "$PROVER_HOST" --port "$PROVER_SSH_PORT" \
  --identity "$PROVER_IDENTITY" --known-hosts "$PROVER_KNOWN_HOSTS" --local-port "$TUNNEL_PORT" --remote-port "$PROVER_REMOTE_PORT"
# shellcheck disable=SC2086
want server && spawn server "$RUN/server.pid" server.log "$EEZ_SERVER" --backend real --eez-input "$EEZ_INPUT" --elf "$ELF" --ziskemu "$ZISKEMU" \
  --chain-config "$CHAIN_CONFIG" --l1-chain-id "$L1_CHAIN_ID" --registry "$REGISTRY" --proof-producer zisk-airbender \
  --prover-url "http://127.0.0.1:$TUNNEL_PORT" --program-vk "$ZISK_VK" --zisk-prove-timeout-s 150 \
  --airbender-guest "$AB_BIN" --airbender-program-vk "$AIRBENDER_VK" --airbender-prove-timeout-s 150 \
  --zisk-proof-system "$ZISK_PS" --airbender-proof-system "$AIRBENDER_PS" \
  --events-file "$LOGS/eez_events.jsonl" --work-dir "$WORK/svc" --listen "$SERVER_LISTEN" \
  --pause-file "$PAUSE_FILE" --stop-file "$STOP_FILE" --cadence-s "${CADENCE_S:-300}" ${EEZ_SERVER_EXTRA_ARGS:-}
allow=()
for a in ${ALLOW_TO:-}; do allow+=(--allow-to "$a"); done
want forwarder && spawn forwarder "$RUN/forwarder.pid" forwarder.log python3 -I "$D/poster_guard.py" --listen-ip "${GUARD_IP:-127.0.0.1}" \
  --listen-port "${GUARD_PORT:-18545}" --upstream-file "$UPSTREAM_RPC_FILE" --poster "$EEZ_POSTER_ADDRESS" --chain-id "$L1_CHAIN_ID" \
  --events "$EVENTS" --blob-dir "$WORK/blobs" ${BEACON_GENESIS_TIME:+--beacon-genesis-time "$BEACON_GENESIS_TIME"} --pause-file "$PAUSE_FILE" --stop-file "$STOP_FILE" "${allow[@]}" --max-fee-wei "${FEE_CAP_WEI:-50000000}" \
  --max-tx-cost-wei "${TX_COST_CAP_WEI:-50000000000000000}" --min-balance-wei "${BALANCE_FLOOR_WEI:-5000000000000000}"
want composer && spawn composer "$RUN/composer.pid" composer.log env -i PATH="$PATH" HOME="$HOME" TMPDIR="$TMPDIR" EEZ_SEPOLIA_ENV="$EEZ_SEPOLIA_ENV" \
  bash "$D/composer_launch.sh"
want maint && spawn maint "$RUN/maint.pid" maint.log "$D/maint_loop.sh"
exit 0
