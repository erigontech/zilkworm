#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Runs the composer with a pruned environment: the EEZ_L1_* and placeholder names from the env file, plus the EEZ key from its file.
# The posting wallet key path never appears here. Started as: env -i PATH=.. HOME=.. TMPDIR=.. EEZ_SEPOLIA_ENV=.. composer_launch.sh
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
[ -n "${EEZ_COMPOSER_CMD:-}" ] || { echo "EEZ_COMPOSER_CMD is not set" >&2; exit 2; }
cmd=$EEZ_COMPOSER_CMD
key=$(tr -d ' \t\r\n' < "$EEZ_POSTER_KEY_FILE")
[[ ${key#0x} =~ ^[0-9a-fA-F]{64}$ ]] || { echo "composer: key file is not one 32-byte hex line" >&2; exit 2; }
export EEZ_POSTER_KEY=0x${key#0x}
unset key
for v in $(compgen -e); do
  case $v in PATH|HOME|TMPDIR|EEZ_POSTER_KEY|EEZ_L1_*|EEZ_*_PLACEHOLDER) ;; *) unset "$v" ;; esac
done
unset EEZ_COMPOSER_CMD
# shellcheck disable=SC2086
exec $cmd
