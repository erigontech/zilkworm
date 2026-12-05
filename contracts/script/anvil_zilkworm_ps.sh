#!/usr/bin/env bash
# Local only: anvil + mock verifier + ZilkwormProofSystem, then verify() via cast.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOGS="${LOGS:-$ROOT/out/anvil_zilkworm_ps}"
mkdir -p "$LOGS"
cd "$ROOT"
PORT=""
for p in $(seq 18601 18650); do
  if ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then PORT=$p; break; fi
done
[ -n "$PORT" ] || { echo "no free port"; exit 1; }
RPC="http://127.0.0.1:$PORT"
anvil --port "$PORT" >"$LOGS/anvil.log" 2>&1 &
ANVIL_PID=$!
trap 'kill $ANVIL_PID 2>/dev/null || true' EXIT
for _ in $(seq 50); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.2; done
SENDER="$(cast rpc --rpc-url "$RPC" eth_accounts | jq -r '.[0]')"
export PROGRAM_VK="${PROGRAM_VK:-$(cast keccak zilkworm-eez-guest)}"
export ROOTC="${ROOTC:-$(cast keccak rootc)}"
export FOUNDRY_BROADCAST="$LOGS/broadcast"
forge script script/DeployZilkwormProofSystem.s.sol:DeployZilkwormProofSystem \
  --rpc-url "$RPC" --broadcast --unlocked --sender "$SENDER" | tee "$LOGS/deploy.log"
grep -q "SMOKE=ok" "$LOGS/deploy.log"
PS="$(sed -n 's/.*ZILKWORM_PROOF_SYSTEM=//p' "$LOGS/deploy.log" | tail -1)"
# a rejected (empty) proof returns false, not a revert
H="$(cast keccak anvil-smoke)"
OUT="$(cast call --rpc-url "$RPC" "$PS" 'verify(bytes,bytes32)(bool)' 0x "$H")"
[ "$OUT" = "false" ] || { echo "expected false, got $OUT"; exit 1; }
echo "anvil_zilkworm_ps: ok ($PS)"
