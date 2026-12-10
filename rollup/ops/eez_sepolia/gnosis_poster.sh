#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Starts the Gnosis-to-EEZ poster by PID file (stop.sh stops it). Needs the forwarder and $EEZ_HOME/deploy/gnosis.env.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
set -a
# shellcheck source=/dev/null
. "$EEZ_HOME/deploy/gnosis.env"
set +a
export HOME=${DEPLOY_HOME:-$HOME} FOUNDRY_DISABLE_NIGHTLY_WARNING=1 CAST_BIN=$EEZ_BIN/cast
spawn poster "$RUN/poster.pid" poster.log python3 -I "$D/gnosis_eez_poster.py" --rpc-file "$UPSTREAM_RPC_FILE" \
  --loop-status "$LOOP_STATUS" --registry "$REGISTRY" --manager "$MANAGER" --rollup-id "$ROLLUP_ID" --zisk-ps "$ZISK_PS" \
  --airbender-ps "$AIRBENDER_PS" --contracts "$REPO/contracts" --launcher "$D/forge_launch.sh" --guard-url "$GUARD_URL" \
  --forge "${HOST_FORGE:-forge}" --events "$EEZ_HOME/gnosis_events.jsonl" --poster "$EEZ_POSTER_ADDRESS" \
  --stop-file "$STOP_FILE" --floor-wei "${BALANCE_FLOOR_WEI:-5000000000000000}"
