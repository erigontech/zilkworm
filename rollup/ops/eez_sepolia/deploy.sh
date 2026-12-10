#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Deploys the EEZ registry, both Zilkworm proof systems and the 2 of 2 rollup manager through the poster guard.
# Every signing step runs under forge_launch.sh (key file into forge's env). Writes $EEZ_HOME/deploy/. Needs the forwarder up.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
OUT=$EEZ_HOME/deploy
mkdir -p "$OUT"
[ ! -s "$OUT/deployments.env" ] || { echo "deploy: $OUT/deployments.env exists; nothing done" >&2; exit 2; }
for v in EEZ_SRC EEZ_BIN EEZ_INPUT VKEY_FIXTURE ZISK_VK ZISK_ROOTC AIRBENDER_VK EEZ_L2_BLOCK_TIME_MS; do
  [ -n "${!v:-}" ] || { echo "deploy: $v is not set" >&2; exit 2; }
done
case "$L1_CHAIN_ID" in
  11155111) [ -n "${ZISK_VERIFIER_ADAPTER:-}" ] && [ -n "${AIRBENDER_VERIFIER_ADAPTER:-}" ] && [ -n "${AIRBENDER_ROOTC:-}" ] ||
    { echo "deploy: Sepolia reuses the verifier adapters; set ZISK_VERIFIER_ADAPTER, AIRBENDER_VERIFIER_ADAPTER, AIRBENDER_ROOTC" >&2; exit 2; } ;;
  7331|31337) ;;
  *) echo "deploy: L1_CHAIN_ID $L1_CHAIN_ID is not allowed" >&2; exit 2 ;;
esac
GURL=http://${GUARD_IP:-127.0.0.1}:${GUARD_PORT:-18545}
export GUARD_URL=$GURL HOME=${DEPLOY_HOME:-$HOME} FOUNDRY_DISABLE_NIGHTLY_WARNING=1 CAST_BIN=$EEZ_BIN/cast
unset ALLOW_MOCK
CAST=$EEZ_BIN/cast
LAUNCH=("$D/forge_launch.sh" --key-file "$EEZ_POSTER_KEY_FILE" --rpc-url "$GURL")
[ "$("$CAST" chain-id -r "$GURL")" = "$L1_CHAIN_ID" ] || { echo "deploy: guard chain id is not $L1_CHAIN_ID" >&2; exit 2; }
OWNER=$(echo "$EEZ_POSTER_ADDRESS" | tr 'A-F' 'a-f')
SYSTEM=0xfffffffffffffffffffffffffffffffffffffffe
log() { echo "$*" | tee -a "$OUT/deploy.log"; }
pick() { sed -n "s/.*$1=\(0x[0-9a-fA-F]*\).*/\1/p" | tail -1 | tr 'A-F' 'a-f'; }
# label dir: appends each receipt of the newest broadcast file under dir to txs.jsonl and the log
receipts() {
  python3 -I - "$1" "$2" "$OUT/txs.jsonl" <<'EOF' | tee -a "$OUT/deploy.log"
import glob, json, os, sys
label, d, out = sys.argv[1:4]
f = max((p for p in glob.glob(os.path.join(d, "**", "*-latest.json"), recursive=True)), key=os.path.getmtime)
with open(out, "a") as o:
    for r in json.load(open(f))["receipts"]:
        rec = {"step": label, "tx": r["transactionHash"], "block": int(r["blockNumber"], 16), "gas": int(r["gasUsed"], 16),
               "status": int(r["status"], 16), "contract": r.get("contractAddress"), "to": r.get("to")}
        o.write(json.dumps(rec) + "\n")
        print("  %s tx %s block %d gas %d status %d%s" % (label, rec["tx"], rec["block"], rec["gas"], rec["status"],
              " contract " + rec["contract"] if rec["contract"] else ""))
        if rec["status"] != 1:
            sys.exit("deploy: %s reverted" % label)
EOF
}
# Node estimates gas; forge underprices state creation
pinned() { (cd "$EEZ_SRC/contracts" && "${LAUNCH[@]}" --forge "$EEZ_BIN/forge" -- "$@" --broadcast --slow --skip-simulation 2>&1) | tee -a "$OUT/forge.log"; }
ours() { (cd "$REPO/contracts" && "${LAUNCH[@]}" --forge "${HOST_FORGE:-forge}" -- "$@" --broadcast --slow --skip-simulation 2>&1) | tee -a "$OUT/forge.log"; }

if [ "$L1_CHAIN_ID" = 11155111 ]; then
  [ -z "${ZISK_VERIFIER:-}" ] || [ "$("$CAST" call -r "$GURL" "$ZISK_VERIFIER" 'getRootCVadcopFinal()(bytes32)')" = "$ZISK_ROOTC" ] ||
    { echo "deploy: ZiskVerifier rootC differs from ZISK_ROOTC" >&2; exit 2; }
  [ -z "${AIRBENDER_WRAP_VERIFIER:-}" ] || [ "$("$CAST" codehash -r "$GURL" "$AIRBENDER_WRAP_VERIFIER")" = "$AIRBENDER_ROOTC" ] ||
    { echo "deploy: Airbender wrap verifier code hash differs from AIRBENDER_ROOTC" >&2; exit 2; }
fi

log "deploy: chain $L1_CHAIN_ID owner $OWNER $(date -u +%FT%TZ)"
cp "$D/EezSepoliaDeploy.s.sol" "$EEZ_SRC/contracts/script/EezSepoliaDeploy.s.sol"
REG=$(pinned script script/EezSepoliaDeploy.s.sol:EezSepoliaDeploy --sig 'registry(address)' "$OWNER" | pick EEZ)
[ -n "$REG" ] || { echo "deploy: no registry address" >&2; exit 1; }
receipts registry "$EEZ_SRC/contracts/broadcast/EezSepoliaDeploy.s.sol"
REG_BLOCK=$(python3 -I -c 'import json,sys; print([json.loads(l) for l in open(sys.argv[1])][-1]["block"])' "$OUT/txs.jsonl")
log "registry $REG block $REG_BLOCK"

GEN=$OUT/l2-genesis.json PROF=$OUT/l2-genesis.profile.json
PATH="$EEZ_BIN:$PATH" "$EEZ_SRC/scripts/update-eezl2-genesis.sh" --render --rollup-id 1 --system-address "$SYSTEM" \
  --recovery-address "$OWNER" --base "$EEZ_SRC/genesis.json" --output "$GEN" --profile-output "$PROF" >> "$OUT/forge.log" 2>&1
ROOT=$(jq -er .genesisStateRoot "$PROF") CODE_HASH=$(jq -er .runtimeCodeHash "$PROF")
FEE_RECIPIENT=$(jq -er '.config.feeCollector' "$EEZ_SRC/genesis.json" | tr 'A-F' 'a-f')
TS=$("$CAST" block "$REG_BLOCK" -r "$GURL" --json | jq -r .timestamp)
jq --arg ts "$TS" --arg fee "$FEE_RECIPIENT" '.timestamp = $ts | .config.feeCollector = $fee | .config += {homesteadBlock: 0,
  eip150Block: 0, eip155Block: 0, eip158Block: 0, byzantiumBlock: 0, constantinopleBlock: 0, petersburgBlock: 0, istanbulBlock: 0,
  muirGlacierBlock: 0, berlinBlock: 0, londonBlock: 0, arrowGlacierBlock: 0, grayGlacierBlock: 0, mergeNetsplitBlock: 0,
  shanghaiTime: 0, cancunTime: 0, pragueTime: 0, osakaTime: 0, terminalTotalDifficulty: 0, terminalTotalDifficultyPassed: true}' \
  "$GEN" > "$GEN.tmp" && mv "$GEN.tmp" "$GEN"
[ "$("$EEZ_BIN/eez-genesis-state-root" "$GEN" | tr 'A-F' 'a-f')" = "$(echo "$ROOT" | tr 'A-F' 'a-f')" ] ||
  { echo "deploy: the timestamp pin changed the genesis state root" >&2; exit 1; }
BLOCK_HASH=$("$EEZ_BIN/eez-genesis-block-hash" "$GEN")
jq --argjson t "$((EEZ_L2_BLOCK_TIME_MS / 1000))" '.config + {l2BlockTimeSecs: $t}' "$GEN" > "$OUT/chain-config.json"
log "genesis root $ROOT block hash $BLOCK_HASH timestamp $TS"

VKEY=$("$EEZ_INPUT" --fixture "$VKEY_FIXTURE" --chain-config "$OUT/chain-config.json" --rollup-id 1 \
  --l1-chain-id "$L1_CHAIN_ID" --registry "$REG" --print-vkey | awk '/^vkey/{print $2}')
[[ $VKEY =~ ^0x[0-9a-fA-F]{64}$ ]] || { echo "deploy: no guest-derived vkey" >&2; exit 1; }
log "guest-derived vkey $VKEY"

PSB=$REPO/contracts/broadcast/DeployZilkwormProofSystem.s.sol
if [ -n "${ZISK_VERIFIER_ADAPTER:-}" ]; then
  ZPS=$(VERIFIER=$ZISK_VERIFIER_ADAPTER PROGRAM_VK=$ZISK_VK ROOTC=$ZISK_ROOTC ours script script/DeployZilkwormProofSystem.s.sol:DeployZilkwormProofSystem | pick ZILKWORM_PROOF_SYSTEM)
else
  ZPS=$(REAL_ZISK=1 PROGRAM_VK=$ZISK_VK ROOTC=$ZISK_ROOTC ours script script/DeployZilkwormProofSystem.s.sol:DeployZilkwormProofSystem | pick ZILKWORM_PROOF_SYSTEM)
fi
receipts zisk_proof_system "$PSB"
if [ -n "${AIRBENDER_VERIFIER_ADAPTER:-}" ]; then
  APS=$(VERIFIER=$AIRBENDER_VERIFIER_ADAPTER AIRBENDER=1 PROGRAM_VK=$AIRBENDER_VK ROOTC=$AIRBENDER_ROOTC ours script script/DeployZilkwormProofSystem.s.sol:DeployZilkwormProofSystem | pick ZILKWORM_PROOF_SYSTEM)
else
  APS=$(AIRBENDER=1 PROGRAM_VK=$AIRBENDER_VK ours script script/DeployZilkwormProofSystem.s.sol:DeployZilkwormProofSystem | pick ZILKWORM_PROOF_SYSTEM)
fi
receipts airbender_proof_system "$PSB"
[ -n "$ZPS" ] && [ -n "$APS" ] || { echo "deploy: missing a proof system address" >&2; exit 1; }
log "zisk proof system $ZPS airbender proof system $APS"

OUTP=$(pinned script script/EezSepoliaDeploy.s.sol:EezSepoliaDeploy --sig 'rollup(address,bytes32,address,address,bytes32)' \
  "$REG" "$BLOCK_HASH" "$ZPS" "$APS" "$VKEY")
MANAGER=$(echo "$OUTP" | pick ROLLUP_CONTRACT)
ROLLUP_ID=$(echo "$OUTP" | sed -n 's/.*L2_ROLLUP_ID=\([0-9]*\).*/\1/p' | tail -1)
receipts rollup "$EEZ_SRC/contracts/broadcast/EezSepoliaDeploy.s.sol"
[ -n "$MANAGER" ] && [ "$ROLLUP_ID" = 1 ] || { echo "deploy: rollup manager or id missing" >&2; exit 1; }
[ "$("$CAST" call -r "$GURL" "$MANAGER" 'threshold()(uint256)')" = 2 ] || { echo "deploy: threshold is not 2" >&2; exit 1; }
for ps in "$ZPS" "$APS"; do
  [ "$("$CAST" call -r "$GURL" "$MANAGER" 'verificationKey(address)(bytes32)' "$ps")" = "$(echo "$VKEY" | tr 'A-F' 'a-f')" ] ||
    { echo "deploy: vkey of $ps is not registered" >&2; exit 1; }
done
log "manager $MANAGER rollup id $ROLLUP_ID threshold 2"

cat > "$OUT/deployments.env.tmp" <<EOF
EEZ_REGISTRY_ADDRESS=$REG
EEZ_REGISTRY_DEPLOY_BLOCK=$REG_BLOCK
EEZ_ROLLUP_MANAGER_ADDRESS=$MANAGER
EEZ_ROLLUP_ID=$ROLLUP_ID
ZISK_PS=$ZPS
AIRBENDER_PS=$APS
EEZ_GUEST_VKEY=$VKEY
EEZ_INITIAL_STATE_ROOT=$ROOT
EEZ_INITIAL_BLOCK_HASH=$BLOCK_HASH
EEZ_L2_GENESIS_PATH=$GEN
EEZ_CHAIN_CONFIG=$OUT/chain-config.json
EEZ_L2_FEE_RECIPIENT=$FEE_RECIPIENT
EEZ_L2_SYSTEM_ADDRESS=$SYSTEM
EEZ_L2_RECOVERY_ADDRESS=$OWNER
EEZ_L2_EEZL2_CODE_HASH=$CODE_HASH
EEZL2_ADDRESS=0x4200000000000000000000000000000000000007
EOF
mv "$OUT/deployments.env.tmp" "$OUT/deployments.env"
log "deploy: wrote $OUT/deployments.env"
