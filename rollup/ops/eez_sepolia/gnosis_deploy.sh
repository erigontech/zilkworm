#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Registers Gnosis Chain as a rollup in the existing EEZ registry: manager at threshold 2 plus the ZisK and
# Airbender proof systems over the range verifier's leg adapters and keys. Signs through forge_launch.sh and the guard.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
OUT=$EEZ_HOME/deploy
mkdir -p "$OUT"
[ ! -s "$OUT/gnosis.env" ] || { echo "gnosis_deploy: $OUT/gnosis.env exists; nothing done" >&2; exit 2; }
for v in REGISTRY LOOP_STATUS EEZ_SRC EEZ_BIN ZISK_VERIFIER_ADAPTER ZISK_VK ZISK_ROOTC ZISK_RECURSER_VK AIRBENDER_VERIFIER_ADAPTER AIRBENDER_VK AIRBENDER_ROOTC; do
  [ -n "${!v:-}" ] || { echo "gnosis_deploy: $v is not set" >&2; exit 2; }
done
GURL=${GUARD_URL:-http://${GUARD_IP:-127.0.0.1}:${GUARD_PORT:-18545}}
export GUARD_URL=$GURL HOME=${DEPLOY_HOME:-$HOME} FOUNDRY_DISABLE_NIGHTLY_WARNING=1 CAST_BIN=$EEZ_BIN/cast
unset ALLOW_MOCK
CAST=$EEZ_BIN/cast
LAUNCH=("$D/forge_launch.sh" --key-file "$EEZ_POSTER_KEY_FILE" --rpc-url "$GURL")
[ "$("$CAST" chain-id -r "$GURL")" = "$L1_CHAIN_ID" ] || { echo "gnosis_deploy: guard chain id is not $L1_CHAIN_ID" >&2; exit 2; }
pick() { sed -n "s/.*$1=\([0-9a-fA-Fx]*\).*/\1/p" | tail -1 | tr 'A-F' 'a-f'; }
keep() { cp "$1" "$OUT/$(basename "$(dirname "$(dirname "$1")")")-$(basename "$1")"; }

# Initial root: the range verifier's current terminal; the poster re-anchors if the next range starts elsewhere.
M=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["rangeVerifier"])' "$LOOP_STATUS")
N=$("$CAST" call -r "$GURL" "$M" 'terminalNumber()(uint64)' | cut -d' ' -f1)
H=$("$CAST" call -r "$GURL" "$M" 'terminalHash()(bytes32)')
S=$("$CAST" call -r "$GURL" "$M" 'terminalStateRoot()(bytes32)')
R0=$("$CAST" keccak "$("$CAST" abi-encode 'f(uint64,bytes32,bytes32)' "$N" "$H" "$S")")
echo "gnosis_deploy: initial root $R0 = Gnosis block $N" | tee -a "$OUT/deploy.log"

cp "$D/EezSepoliaDeploy.s.sol" "$EEZ_SRC/contracts/script/EezSepoliaDeploy.s.sol"
o=$(cd "$EEZ_SRC/contracts" && "${LAUNCH[@]}" --forge "$EEZ_BIN/forge" -- script script/EezSepoliaDeploy.s.sol:EezSepoliaDeploy \
  --sig 'gnosisRollup(address,bytes32)' "$REGISTRY" "$R0" --broadcast --slow --skip-simulation 2>&1) || { echo "$o" | tail -20; exit 1; }
echo "$o" >> "$OUT/forge.log"
MANAGER=$(echo "$o" | pick ROLLUP_CONTRACT) RID=$(echo "$o" | pick ROLLUP_ID)
keep "$EEZ_SRC/contracts/broadcast/EezSepoliaDeploy.s.sol/$L1_CHAIN_ID/gnosisRollup-latest.json"
[ -n "$MANAGER" ] && [ -n "$RID" ] || { echo "gnosis_deploy: no manager or rollup id" >&2; exit 1; }
o=$(cd "$REPO/contracts" && "${LAUNCH[@]}" --forge "${HOST_FORGE:-forge}" -- script script/GnosisEez.s.sol:GnosisEez \
  --sig 'legs(address)' "$MANAGER" --broadcast --slow --skip-simulation 2>&1) || { echo "$o" | tail -20; exit 1; }
echo "$o" >> "$OUT/forge.log"
ZPS=$(echo "$o" | pick ZISK_PS) APS=$(echo "$o" | pick AIRBENDER_PS)
keep "$REPO/contracts/broadcast/GnosisEez.s.sol/$L1_CHAIN_ID/legs-latest.json"

c() { "$CAST" call -r "$GURL" "$@"; }
[ "$(c "$MANAGER" 'threshold()(uint256)')" = 2 ] || { echo "gnosis_deploy: threshold is not 2" >&2; exit 1; }
[ "$(c "$MANAGER" 'verificationKey(address)(bytes32)' "$ZPS")" = "$ZISK_VK" ] || { echo "gnosis_deploy: ZisK vkey" >&2; exit 1; }
[ "$(c "$MANAGER" 'verificationKey(address)(bytes32)' "$APS")" = "$AIRBENDER_VK" ] || { echo "gnosis_deploy: Airbender vkey" >&2; exit 1; }
[ "$(c "$REGISTRY" 'rollups(uint64)(address,bytes32,uint256)' "$RID" | head -1 | tr 'A-F' 'a-f')" = "$MANAGER" ] || { echo "gnosis_deploy: registry entry" >&2; exit 1; }
printf 'MANAGER=%s\nROLLUP_ID=%s\nZISK_PS=%s\nAIRBENDER_PS=%s\nINITIAL_ROOT=%s\nINITIAL_BLOCK=%s\n' "$MANAGER" "$RID" "$ZPS" "$APS" "$R0" "$N" | tee "$OUT/gnosis.env"
