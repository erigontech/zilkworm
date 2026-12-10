#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# usage: forge_launch.sh --key-file FILE --rpc-url GUARD_URL [--forge PATH] -- forge-args...
# --rpc-url must be the loopback poster guard (GUARD_URL when set); fees come from MAX_FEE_WEI and
# PRIORITY_FEE_WEI, bounded by the caps (0.05 gwei, 0.01 gwei tip), never from forge flags.
# Reads the EEZ key into this process's env only, checks the chain, then execs forge. No --private-key on argv.
set -euo pipefail
usage() { echo "usage: forge_launch.sh --key-file FILE --rpc-url URL [--forge PATH] -- forge-args..." >&2; exit 2; }
KEY_FILE="" RPC="" FORGE=${FORGE_BIN:-forge} CAST=${CAST_BIN:-cast}
while [ $# -gt 0 ]; do
  case "$1" in
    --key-file) [ $# -ge 2 ] || usage; KEY_FILE=$2; shift 2 ;;
    --rpc-url) [ $# -ge 2 ] || usage; RPC=$2; shift 2 ;;
    --forge) [ $# -ge 2 ] || usage; FORGE=$2; shift 2 ;;
    --) shift; break ;;
    *) usage ;;
  esac
done
[ -n "$KEY_FILE" ] && [ -n "$RPC" ] && [ $# -gt 0 ] || usage
for a in "$@"; do
  case "$a" in
    --private-key|--private-key=*|--mnemonic*|--keystore*|--interactive|--ledger|--trezor|-i)
      echo "forge_launch: $a is not allowed; the key comes from the key file" >&2; exit 2 ;;
    --gas-price*|--with-gas-price*|--priority-gas-price*|--gas-limit*|--legacy|--rpc-url*|--fork-url*|-f)
      echo "forge_launch: $a is not allowed; fees and the RPC are set here" >&2; exit 2 ;;
  esac
done
[[ $RPC =~ ^http://(127\.0\.0\.1|localhost):[0-9]+/?$ ]] || { echo "forge_launch: --rpc-url must be the loopback poster guard" >&2; exit 2; }
[ -z "${GUARD_URL:-}" ] || [ "${RPC%/}" = "${GUARD_URL%/}" ] || { echo "forge_launch: --rpc-url is not GUARD_URL" >&2; exit 2; }
export ETH_RPC_URL=$RPC
chain=$("$CAST" chain-id) || { echo "forge_launch: cannot read the chain id" >&2; exit 3; }
case "$chain" in
  11155111|7331|31337) ;;
  *) echo "forge_launch: chain id $chain is not allowed (11155111, 7331, 31337)" >&2; exit 3 ;;
esac
case "${ALLOW_MOCK:-}" in
  ""|0|false) ;;
  *) [ "$chain" = 31337 ] || { echo "forge_launch: ALLOW_MOCK is only for chain 31337" >&2; exit 3; } ;;
esac
[ -f "$KEY_FILE" ] && [ ! -L "$KEY_FILE" ] || { echo "forge_launch: key file is not a regular file" >&2; exit 2; }
[ "$(stat -c '%a %u' "$KEY_FILE")" = "600 $(id -u)" ] || { echo "forge_launch: key file must be mode 600 and ours" >&2; exit 2; }
key=$(tr -d ' \t\r\n' < "$KEY_FILE")
key=${key#0x}
[[ $key =~ ^[0-9a-fA-F]{64}$ ]] || { echo "forge_launch: key file is not one 32-byte hex line" >&2; exit 2; }
export ETH_PRIVATE_KEY=0x$key PRIVATE_KEY=0x$key DEPLOYER_KEY=0x$key
unset key
sub=$1
if [ "$sub" = script ] || [ "$sub" = create ]; then
  max=${MAX_FEE_WEI:-50000000} prio=${PRIORITY_FEE_WEI:-10000000}
  [[ $max =~ ^[0-9]+$ ]] && [ "$max" -le 50000000 ] || { echo "forge_launch: MAX_FEE_WEI must be at most 50000000" >&2; exit 2; }
  [[ $prio =~ ^[0-9]+$ ]] && [ "$prio" -le 10000000 ] && [ "$prio" -le "$max" ] || {
    echo "forge_launch: PRIORITY_FEE_WEI must be at most 10000000 and MAX_FEE_WEI" >&2; exit 2; }
  exec "$FORGE" "$@" --rpc-url "$RPC" --with-gas-price "$max" --priority-gas-price "$prio"
fi
exec "$FORGE" "$@"
