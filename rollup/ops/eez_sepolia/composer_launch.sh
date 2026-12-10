#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Runs the composer with an allowlisted environment (names below plus EEZ_COMPOSER_EXTRA_ENV), the EEZ key read from its file.
# The posting wallet key path never appears here. Started as: env -i PATH=.. HOME=.. TMPDIR=.. EEZ_SEPOLIA_ENV=.. composer_launch.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
DEPLOYED=$EEZ_HOME/deploy/deployments.env
[ -r "$DEPLOYED" ] || { echo "composer: no $DEPLOYED (run deploy.sh)" >&2; exit 2; }
set -a; . "$DEPLOYED"; set +a
export EEZ_PROVERS="$EEZ_PROVER_URL=$ZISK_PS=$ZISK_PS=snark,$EEZ_PROVER_URL=$AIRBENDER_PS=$AIRBENDER_PS=snark"
[ -n "${EEZ_COMPOSER_CMD:-}" ] && [ "${EEZ_L1_CHAIN:-}" = remote ] && [ "${EEZ_TIMELESS_ONLY:-}" = 1 ] || { echo "EEZ_COMPOSER_CMD, EEZ_L1_CHAIN=remote and EEZ_TIMELESS_ONLY=1 are required" >&2; exit 2; }
for v in EEZ_L1_MAX_FEE_PER_GAS EEZ_L1_MAX_HEAD_AGE_SECS; do
  [[ ${!v:-} =~ ^[0-9]+$ ]] || { echo "composer: $v must be a number" >&2; exit 2; }
done
[ "$EEZ_L1_MAX_FEE_PER_GAS" -le "${FEE_CAP_WEI:-50000000}" ] || { echo "composer: EEZ_L1_MAX_FEE_PER_GAS above FEE_CAP_WEI" >&2; exit 2; }
read -r -a argv <<< "$EEZ_COMPOSER_CMD"
GUARD_URL=http://${GUARD_IP:-127.0.0.1}:${GUARD_PORT:-18545}
for v in EEZ_L1_RPC_URL EEZ_L1_BUILDER_RPC_URL; do
  [ "${!v:-}" = "$GUARD_URL" ] || { echo "composer: $v must be the guard URL $GUARD_URL" >&2; exit 2; }
done
for v in EEZ_L1_TARGET_RPC_URL EEZ_L1_TRACE_RPC_URL; do
  [ -z "${!v:-}" ] || [ "${!v}" = "$GUARD_URL" ] || { echo "composer: $v must be unset or the guard URL" >&2; exit 2; }
done
[ "${EEZ_L1_BEACON_URL:-}" = "$GUARD_URL" ] || [ "${EEZ_L1_BEACON_URL:-}" = "$GUARD_URL/" ] || { echo "composer: EEZ_L1_BEACON_URL must be the guard URL $GUARD_URL" >&2; exit 2; }
read_key() {  # file: prints the 0x key after checking it is a regular mode-600 file of ours
  [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%a %u' "$1")" = "600 $(id -u)" ] || { echo "composer: key file must be a regular mode 600 file of ours" >&2; return 1; }
  local k; k=$(tr -d ' \t\r\n' < "$1"); k=${k#0x}
  [[ $k =~ ^[0-9a-fA-F]{64}$ ]] || { echo "composer: key file is not one 32-byte hex line" >&2; return 1; }
  printf '0x%s' "$k"
}
EEZ_L1_POSTER_KEY=$(read_key "$EEZ_POSTER_KEY_FILE") || exit 2
if [ -n "${EEZ_SEQUENCER_KEY_FILE:-}" ]; then EEZ_SEQUENCER_KEY=$(read_key "$EEZ_SEQUENCER_KEY_FILE") || exit 2; fi
export EEZ_L1_POSTER_KEY
[ -z "${EEZ_SEQUENCER_KEY:-}" ] || export EEZ_SEQUENCER_KEY
ALLOW="EEZ_L1_CHAIN EEZ_L1_CHAIN_PATH EEZ_L1_RPC_URL EEZ_L1_TARGET_RPC_URL EEZ_L1_TRACE_RPC_URL EEZ_L1_BEACON_URL
 EEZ_L1_BUILDER_RPC_URL EEZ_L1_POSTER_KEY EEZ_TIMELESS_ONLY EEZ_L1_BLOCK_TIME_MS EEZ_L2_BLOCK_TIME_MS EEZ_PROOF_TIME_MS
 EEZ_SUBMISSION_SLACK_MS EEZ_PROVER_EXCHANGE_TIMEOUT_MS EEZ_L1_MAX_HEAD_AGE_SECS
 EEZ_L1_MAX_FEE_PER_GAS EEZ_L1_MAX_FEE_PER_BLOB_GAS EEZ_L1_POSTBATCH_PRIORITY_FEE EEZ_SETTLEMENT_PROFILE
 EEZ_MAX_BLOCKS_PER_BATCH EEZ_MAX_SPECULATIVE_DEPTH EEZ_PROVERS EEZ_PROVER_URL EEZ_REGISTRY_ADDRESS EEZ_REGISTRY_DEPLOY_BLOCK
 EEZ_ROLLUP_ID EEZL2_ADDRESS EEZ_SEQUENCER_KEY EEZ_ROLLUP_MANAGER_ADDRESS EEZ_L2_FEE_RECIPIENT EEZ_L2_SYSTEM_ADDRESS
 EEZ_L1_CHAIN_ID EEZ_SYNC_L1_ONLY EEZ_L2_RPC_URL EEZ_L2_DATADIR EEZ_WITNESS_DB_PATH ${EEZ_COMPOSER_EXTRA_ENV:-}"
# shellcheck disable=SC2086
ALLOW=" $(echo $ALLOW) "
for v in $(compgen -e); do
  case $v in PATH|HOME|TMPDIR) continue ;; esac
  case "$ALLOW" in *" $v "*) ;; *) unset "$v" ;; esac
done
cd "$RUN"
exec "${argv[@]}"
