#!/usr/bin/env bash
# Sourced by the scripts here: loads env, exports the enclave endpoints.
D=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
source "${DEVNET_ENV:-$D/env}"
mkdir -p "$STATE" "$LOGS" "$TMPDIR"
export PATH=$FOUNDRY_BIN:$PATH FOUNDRY_DISABLE_NIGHTLY_WARNING=1
L1_SLOT_MS=$((L1_SLOT_S * 1000))
export L1_SLOT_MS ENC STATE LOGS KEY0 KEY2 ZISK_PS AIRBENDER_PS PROVE_URL
port() { kurtosis port print $ENC "$1" "$2" 2>/dev/null | sed -E 's#^(https?://)?#http://#'; }
export L1_RPC=$(port el-1-reth-lighthouse rpc) L1_BEACON=$(port cl-1-lighthouse-reth http)
export L2_RPC=$(port eez-node l2-rpc) L1F=$(port eez-node l1-xchain) L2F=$(port eez-node l2-xchain)
