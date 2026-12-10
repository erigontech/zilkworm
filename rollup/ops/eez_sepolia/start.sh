#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Starts the continuous EEZ stack by PID file: tunnel, prover server, forwarder, composer, maintenance. Skips what runs.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
[ "${L1_CHAIN_ID:-}" = 11155111 ] || { echo "L1_CHAIN_ID must be 11155111" >&2; exit 2; }
mkdir -p "$WORK/svc" "$WORK/batches"
spawn tunnel "$RUN/tunnel.pid" tunnel.log "$REPO/rollup/scripts/prover_tunnel.sh" --host "$PROVER_HOST" --port "$PROVER_SSH_PORT" \
  --identity "$PROVER_IDENTITY" --known-hosts "$PROVER_KNOWN_HOSTS" --local-port "$TUNNEL_PORT" --remote-port "$PROVER_REMOTE_PORT"
# shellcheck disable=SC2086
spawn server "$RUN/server.pid" server.log "$EEZ_SERVER" --backend real --eez-input "$EEZ_INPUT" --elf "$ELF" --ziskemu "$ZISKEMU" \
  --chain-config "$CHAIN_CONFIG" --l1-chain-id 11155111 --registry "$REGISTRY" --proof-producer zisk-airbender \
  --prover-url "http://127.0.0.1:$TUNNEL_PORT" --program-vk "$ZISK_VK" --zisk-prove-timeout-s 150 \
  --airbender-guest "$AB_BIN" --airbender-program-vk "$AIRBENDER_VK" --airbender-prove-timeout-s 150 \
  --zisk-proof-system "$ZISK_PS" --airbender-proof-system "$AIRBENDER_PS" \
  --events-file "$LOGS/eez_events.jsonl" --work-dir "$WORK/svc" --listen "$SERVER_LISTEN" \
  --pause-file "$PAUSE_FILE" --stop-file "$STOP_FILE" --cadence-s "${CADENCE_S:-300}" ${EEZ_SERVER_EXTRA_ARGS:-}
allow=()
for a in ${ALLOW_TO:-}; do allow+=(--allow-to "$a"); done
spawn forwarder "$RUN/forwarder.pid" forwarder.log python3 -I "$D/poster_guard.py" --listen-ip "${GUARD_IP:-127.0.0.1}" \
  --listen-port "${GUARD_PORT:-18545}" --upstream-file "$UPSTREAM_RPC_FILE" --poster "$EEZ_POSTER_ADDRESS" --chain-id 11155111 \
  --events "$EVENTS" --blob-dir "$WORK/blobs" --pause-file "$PAUSE_FILE" --stop-file "$STOP_FILE" "${allow[@]}" --max-fee-wei "${FEE_CAP_WEI:-50000000}" \
  --max-tx-cost-wei "${TX_COST_CAP_WEI:-50000000000000000}" --min-balance-wei "${BALANCE_FLOOR_WEI:-5000000000000000}"
spawn composer "$RUN/composer.pid" composer.log env -i PATH="$PATH" HOME="$HOME" TMPDIR="$TMPDIR" EEZ_SEPOLIA_ENV="$EEZ_SEPOLIA_ENV" \
  bash "$D/composer_launch.sh"
spawn maint "$RUN/maint.pid" maint.log "$D/maint_loop.sh"
