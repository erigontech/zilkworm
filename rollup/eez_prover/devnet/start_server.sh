#!/usr/bin/env bash
# eez_prover_server (real backend, zisk-airbender producer) on the enclave bridge gateway; proofs from the prove server job API.
source "$(dirname "$0")/common.sh"
D=$(cd "$(dirname "$0")" && pwd)
mkdir -p $WORK/svc
exec $EEZ_SERVER --backend real \
  --eez-input $EEZ_INPUT --elf $ELF --ziskemu $ZISKEMU \
  --chain-config $D/chain-config.json --l1-chain-id 7331 --registry $REGISTRY \
  --proof-producer zisk-airbender --prover-url $PROVE_URL \
  --program-vk $ZISK_VK --zisk-prove-timeout-s 150 \
  --airbender-guest $AB_BIN --airbender-program-vk $AIRBENDER_VK --airbender-prove-timeout-s 150 \
  --zisk-proof-system $ZISK_PS --airbender-proof-system $AIRBENDER_PS \
  --events-file $LOGS/eez_events.jsonl --work-dir $WORK/svc --listen $GW:$PORT "$@"
