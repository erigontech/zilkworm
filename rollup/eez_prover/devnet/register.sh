#!/usr/bin/env bash
# Deploy the real ZisK and Airbender proof systems (new keys), register both with the guest-derived vkey, drop the signer, threshold 2.
set -euo pipefail
source "$(dirname "$0")/common.sh"
R=$L1_RPC; echo "L1 $R"
VKEY=$($EEZ_INPUT --fixture $REPO/zilk_core/dev/eez/testdata/capture-timeless-blob-205-210 \
  --chain-config $(dirname "$0")/chain-config.json --rollup-id 1 --l1-chain-id 7331 --registry $REGISTRY --print-vkey | awk '/^vkey/{print $2}')
echo "vkey $VKEY"
cd $REPO/contracts
deploy() {
  local out; out=$(FOUNDRY_BROADCAST=$LOGS/broadcast forge script script/DeployZilkwormProofSystem.s.sol:DeployZilkwormProofSystem \
    --rpc-url $R --broadcast --private-key $DEPLOYER_KEY "$@" 2>&1) || { echo "$out" | tail -20 >&2; exit 1; }
  echo "$out" | grep -E "=0x" >&2
  echo "$out" | sed -n 's/.*ZILKWORM_PROOF_SYSTEM=//p' | tail -1
}
if [ "${1:-}" != register ]; then
  [ -n "$(cast code --rpc-url $R $ZISK_PS | sed 's/^0x$//')" ] || ZPS=$(PROGRAM_VK=$ZISK_VK ROOTC=$ZISK_ROOTC REAL_ZISK=1 deploy)
  [ -n "$(cast code --rpc-url $R $AIRBENDER_PS | sed 's/^0x$//')" ] || APS=$(PROGRAM_VK=$AIRBENDER_VK AIRBENDER=1 deploy)
  [ "${ZPS:-$ZISK_PS}" = "$ZISK_PS" ] || { echo "ZisK proof system $ZPS differs from $ZISK_PS"; exit 1; }
  [ "${APS:-$AIRBENDER_PS}" = "$AIRBENDER_PS" ] || { echo "Airbender proof system $APS differs from $AIRBENDER_PS"; exit 1; }
fi
[ "${1:-}" != deploy ] || exit 0
send() { local o; for i in $(seq 1 60); do o=$(send1 "$@" 2>&1) && { echo "$o"; return; }; sleep 3; done; echo "FAILED $o"; }
send1() { cast send --rpc-url $R --private-key $OWNER_KEY --gas-price 100gwei --priority-gas-price 50gwei $MANAGER "$@" --json | python3 -I -c 'import json,sys; r=json.load(sys.stdin); print(r["status"], r["blockNumber"], int(r["gasUsed"],16))'; }
echo "addProofSystem zisk $(send 'addProofSystem(address,bytes32)' $ZISK_PS $VKEY)"
echo "addProofSystem airbender $(send 'addProofSystem(address,bytes32)' $AIRBENDER_PS $VKEY)"
echo "removeProofSystem ecdsa $(send 'removeProofSystem(address)' $ECDSA_PS)"
echo "setThreshold $(send 'setThreshold(uint256)' 2)"
echo "threshold $(cast call --rpc-url $R $MANAGER 'threshold()(uint256)')"
