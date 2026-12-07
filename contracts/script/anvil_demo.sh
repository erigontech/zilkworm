#!/usr/bin/env bash
# Local demo: anvil + mock verifier + L1, L2 from the shared vectors, replay rejected.
# ROLLUP_CHAIN=chiado (default) or gnosis selects the vector file and the deployment chain id.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOGS="${LOGS:-$ROOT/out/anvil_demo}"
mkdir -p "$LOGS" "$ROOT/calldata"
CHAIN="${ROLLUP_CHAIN:-chiado}"
case "$CHAIN" in
  chiado) VEC="$ROOT/../rollup/vectors/public_values_v1.json" ;;
  gnosis) VEC="$ROOT/../rollup/vectors/public_values_v1_gnosis.json" ;;
  *) echo "anvil_demo: CHAIN must be chiado or gnosis, got '$CHAIN'"; exit 2 ;;
esac
export VECTOR_FILE="$VEC"
cd "$ROOT" || exit 1

PORT=""
for p in $(seq 18545 18600); do
  if ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null; then PORT=$p; break; fi
done
[ -n "$PORT" ] || { echo "no free port"; exit 1; }
RPC="http://127.0.0.1:$PORT"

anvil --port "$PORT" >"$LOGS/anvil.log" 2>&1 &
ANVIL_PID=$!
trap 'kill $ANVIL_PID 2>/dev/null || true' EXIT
for _ in $(seq 50); do cast chain-id --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.2; done

SENDER="$(cast rpc --rpc-url "$RPC" eth_accounts | jq -r '.[0]')"
export FOUNDRY_BROADCAST="$LOGS/broadcast"
FS=(--rpc-url "$RPC" --broadcast --unlocked --sender "$SENDER")
S=script/DeployAndSubmit.s.sol:DeployAndSubmit

export POSTER="$SENDER"
export PROGRAM_VK="$(jq -r .constants.example_keys.program_vk "$VEC")"
export ROOT_C="$(jq -r .constants.example_keys.root_c_vadcop_final "$VEC")"
export RECURSER_VK="$(jq -r .constants.example_keys.recurser_vk "$VEC")"
export CHAIN_ID="$(jq -r .constants.chain_id "$VEC")"
export ANCHOR_NUMBER="$(jq -r '.block_proofs[0].fields.anchor_number' "$VEC")"
export ANCHOR_HASH="$(jq -r '.block_proofs[0].fields.anchor_hash' "$VEC")"
export ANCHOR_STATE_ROOT="$(jq -r '.block_proofs[0].fields.anchor_state_root' "$VEC")"

OUT="$(forge script "$S" "${FS[@]}" 2>&1 | tee "$LOGS/deploy.log")"
RANGE_VERIFIER="$(echo "$OUT" | sed -n 's/.*RANGE_VERIFIER=\(0x[0-9a-fA-F]*\).*/\1/p' | tail -1)"
[ -n "$RANGE_VERIFIER" ] || { echo "deploy failed"; exit 1; }
export RANGE_VERIFIER

VECTOR_BLOCK_PROOF=0 forge script "$S" --sig 'submitVectorBlockProof()' "${FS[@]}" 2>&1 | tee "$LOGS/submit_L1.log"
jq '.block_proofs[1] | {publicValues: .stream_hex, proof: .mock_proof_words.program_pair, isAggregate: false}' "$VEC" >"$ROOT/calldata/L2_calldata.json"
CALLDATA_JSON="$ROOT/calldata/L2_calldata.json" forge script "$S" --sig 'submitJson()' "${FS[@]}" 2>&1 | tee "$LOGS/submit_L2.log"

if VECTOR_BLOCK_PROOF=0 forge script "$S" --sig 'submitVectorBlockProof()' "${FS[@]}" >"$LOGS/replay.log" 2>&1; then
  echo "replay unexpectedly succeeded"; exit 1
fi
echo "replay rejected: $(grep -m1 -o 'AnchorMismatch\|custom error [0-9a-fx]*\|revert[^"]*' "$LOGS/replay.log" || true)"

TN="$(cast call "$RANGE_VERIFIER" "terminalNumber()(uint64)" --rpc-url "$RPC" | awk "{print \$1}")"
echo "terminalNumber=$TN"
[ "$TN" = "$(jq -r '.block_proofs[1].fields.terminal_number' "$VEC")" ]
for f in "$LOGS"/broadcast/DeployAndSubmit.s.sol/31337/submit*-latest.json; do
  echo "$(basename "$f") gasUsed=$(jq -r '.receipts[].gasUsed' "$f" | tr '\n' ' ')"
done | tee "$LOGS/anvil_gas.log"
