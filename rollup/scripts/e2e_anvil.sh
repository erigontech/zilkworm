#!/usr/bin/env bash
# End-to-end: z6m_rollup on witnesses of one chain (Chiado or Gnosis) -> anvil -> GnosisRangeVerifier (mock proofs), with negative cases.
# Chain: --chain chiado|gnosis (or env ROLLUP_CHAIN, default chiado) picks the chain id, vectors and endpoints; one rollup ELF and one fold circuit serve both chains.
# Env (all optional):
#   WITNESS_SOURCE=node|rpc   witness source, default node: z6m_node at NODE (MFBD from z6m_getWitness); rpc: Erigon at RPC
#   NODE (chiado 18572, gnosis 28572)  RPC (chiado 18545, gnosis 28545) on 127.0.0.1 (RPC is also the block-info oracle in every mode)
#   WITNESS_DIR=<samples dir>   offline source, wins over WITNESS_SOURCE
#   FROM MID TO            block ranges FROM..MID and MID+1..TO (default: densest-in-transactions window)
#   R1_LEN=3 R2_LEN=4   default range sizes
#   SCAN TOP_LAG   blocks scanned, ending at latest minus TOP_LAG; node source 150 and 30, rpc source 1500 and 100
#   LEAF=real|fake   real (default): rollup/leaf/z6m_zisk_leaf.sh on the rollup ELF under ziskemu; fake only on request
#   --allow-fake-leaf   same as LEAF=fake (z6m_fake_leaf, proves nothing)
#   ROLLUP_ELF=<prover/guest_zisk/build-rollup/z6m_guest.elf>  ROLLUP_ELF_SHA256=<pin>  ZISKEMU=<ziskemu>   real leaf inputs
#   LEAF_CMD=<one executable path>   overrides the leaf command in either mode (wrap a command line in a script)
#   LEAF_FLAGS="..."   extra z6m_rollup flags, word-split (default: none for real, --allow-fake-leaf for fake)
#   BACKEND=mock|zisk   zisk: every ZisK role on the fake toolchain z6m_fake_zisk (proves nothing, mimics ZisK $ZISK_TAG),
#                       keys.json written by zisk_keys.sh through the fake setup; settles the first 24 proof words on the mock verifier
#   FAKE_ZISK=<build>/rollup/backend/z6m_fake_zisk  ZISK_LEAF_ELF (default ROLLUP_ELF, else a placeholder)  AGGREGATION_TOML
#   PROVER_URL=http://127.0.0.1:PORT   zisk: prove through a running z6m_prove_server (remote mode)
#   Z6M_PROVE_SERVER=<path>   zisk: start this z6m_prove_server on a free port with the fake toolchain and use it
#   RANGE_JOB=1   with a prover URL: every driver run streams its range as a server range job (--range-job)
#   ROLLUP_CLI  FAKE_LEAF  WITNESS_GENERATOR  BACKEND_CLI
#   OUT STORE LOGS ANVIL_PORT
set -euo pipefail

ZISK_VERSION="${ZISK_VERSION:-1.4.0-alpha}"
ZISK_TAG="v${ZISK_VERSION}"

LEAF="${LEAF:-real}"
CHAIN="${ROLLUP_CHAIN:-chiado}"
LEAF_CMD_GIVEN="${LEAF_CMD:+1}"
while [ $# -gt 0 ]; do
  case "$1" in
    --allow-fake-leaf) LEAF=fake; shift ;;
    --chain) [ $# -ge 2 ] || { echo "e2e_anvil: --chain needs a value"; exit 2; }; CHAIN="$2"; shift 2 ;;
    *) echo "e2e_anvil: unknown argument: $1"; exit 2 ;;
  esac
done
case "$CHAIN" in
  chiado) VEC_NAME=public_values_v1.json; RPC_PORT=18545; NODE_PORT=18572 ;;
  gnosis) VEC_NAME=public_values_v1_gnosis.json; RPC_PORT=28545; NODE_PORT=28572 ;;
  *) echo "e2e_anvil: chain must be chiado or gnosis, got '$CHAIN'"; exit 2 ;;
esac
[ "$LEAF" = real ] || [ "$LEAF" = fake ] || { echo "e2e_anvil: LEAF must be real or fake, got '$LEAF'"; exit 2; }

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
BUILD="${BUILD:-$REPO/build_rollup}"
RUNID="${RUNID:-$(date +%Y%m%d-%H%M%S)-$$}"
OUT="${OUT:-$BUILD/e2e_anvil}"
STORE="${STORE:-$OUT/store-$RUNID}"
LOGS="${LOGS:-$OUT/logs-$RUNID}"
RPC="${RPC:-http://127.0.0.1:$RPC_PORT}"
NODE="${NODE:-http://127.0.0.1:$NODE_PORT}"
WITNESS_SOURCE="${WITNESS_SOURCE:-node}"
[ "$WITNESS_SOURCE" = node ] || [ "$WITNESS_SOURCE" = rpc ] || { echo "e2e_anvil: WITNESS_SOURCE must be node or rpc, got '$WITNESS_SOURCE'"; exit 2; }
WITNESS_DIR="${WITNESS_DIR:-}"
BACKEND="${BACKEND:-mock}"
RANGE_JOB="${RANGE_JOB:-0}"
ROLLUP_CLI="${ROLLUP_CLI:-$BUILD/rollup/driver/z6m_rollup}"
FAKE_LEAF="${FAKE_LEAF:-$BUILD/rollup/leaf/z6m_fake_leaf}"
WITNESS_GENERATOR="${WITNESS_GENERATOR:-$REPO/rollup/circuits/build/fold_test_main_cpp/fold_test_main}"
BACKEND_CLI="${BACKEND_CLI:-$BUILD/rollup/backend/z6m_rollup_backend}"
ROLLUP_ELF="${ROLLUP_ELF:-$REPO/prover/guest_zisk/build-rollup/z6m_guest.elf}"
if [ "$LEAF" = fake ]; then
  LEAF_CMD="${LEAF_CMD:-$FAKE_LEAF}"
  LEAF_FLAGS="${LEAF_FLAGS---allow-fake-leaf}"
else
  LEAF_CMD="${LEAF_CMD:-$REPO/rollup/leaf/z6m_zisk_leaf.sh}"
  LEAF_FLAGS="${LEAF_FLAGS-}"
  ZISKEMU="${ZISKEMU:-ziskemu}"
fi
R1_LEN="${R1_LEN:-3}"
R2_LEN="${R2_LEN:-4}"
if [ "$WITNESS_SOURCE" = node ]; then SCAN="${SCAN:-150}"; TOP_LAG="${TOP_LAG:-30}"; else SCAN="${SCAN:-1500}"; TOP_LAG="${TOP_LAG:-100}"; fi
VEC="$REPO/rollup/vectors/$VEC_NAME"

[ "$BACKEND" = mock ] || [ "$BACKEND" = zisk ] || { echo "e2e_anvil: BACKEND must be mock or zisk (fake toolchain), got '$BACKEND'"; exit 2; }
if [ "$BACKEND" = zisk ]; then
  [ "$LEAF" = fake ] || { echo "e2e_anvil: BACKEND=zisk runs the fake ZisK toolchain and needs LEAF=fake (or --allow-fake-leaf)"; exit 2; }
  FAKE_ZISK="${FAKE_ZISK:-$BUILD/rollup/backend/z6m_fake_zisk}"
  AGGREGATION_TOML="${AGGREGATION_TOML:-$REPO/rollup/circuits/aggregations/gnosis.toml}"
  if [ ! -x "$FAKE_ZISK" ] && [ "$FAKE_ZISK" = "$BUILD/rollup/backend/z6m_fake_zisk" ]; then
    cmake --build "$BUILD" --target z6m_fake_zisk >/dev/null || { echo "e2e_anvil: cannot build z6m_fake_zisk in $BUILD"; exit 2; }
  fi
  for f in "$FAKE_ZISK" "$FAKE_LEAF"; do [ -x "$f" ] || { echo "e2e_anvil: not executable: $f"; exit 2; }; done
  [ -f "$AGGREGATION_TOML" ] || { echo "e2e_anvil: aggregation TOML missing: $AGGREGATION_TOML"; exit 2; }
fi
if [ -n "${FROM:-}" ] && [ -n "${MID:-}" ] && [ -n "${TO:-}" ]; then
  [ $((TO - FROM + 1)) -ge 3 ] || { echo "e2e_anvil: FROM..TO must span at least 3 blocks (the non-adjacent fold row needs block FROM+2)"; exit 2; }
else
  [ $((R1_LEN + R2_LEN)) -ge 3 ] || { echo "e2e_anvil: R1_LEN+R2_LEN must be at least 3 (the non-adjacent fold row needs block FROM+2)"; exit 2; }
fi
for t in jq curl cast anvil forge sha256sum; do
  command -v "$t" >/dev/null || { echo "e2e_anvil: $t not in PATH (source the tools env)"; exit 2; }
done
for f in "$ROLLUP_CLI" "$LEAF_CMD" "$WITNESS_GENERATOR" "$BACKEND_CLI"; do
  [ -x "$f" ] || { echo "e2e_anvil: not executable: $f"; exit 2; }
done
if [ "$LEAF" = real ]; then
  [ -f "$ROLLUP_ELF" ] || { echo "e2e_anvil: rollup ELF missing: $ROLLUP_ELF (make z6m_guest_zisk_rollup, or set ROLLUP_ELF; LEAF=fake for the fake leaf)"; exit 2; }
  command -v "$ZISKEMU" >/dev/null 2>&1 || { echo "e2e_anvil: ziskemu not found: $ZISKEMU (set ZISKEMU; LEAF=fake for the fake leaf)"; exit 2; }
  LEAF_ELF_SHA256="$(sha256sum "$ROLLUP_ELF" | cut -d' ' -f1)"
  if [ -n "${ROLLUP_ELF_SHA256:-}" ] && [ "$ROLLUP_ELF_SHA256" != "$LEAF_ELF_SHA256" ]; then
    echo "e2e_anvil: rollup ELF sha256 $LEAF_ELF_SHA256 differs from ROLLUP_ELF_SHA256"; exit 2
  fi
  export Z6M_ZISK_ELF="$ROLLUP_ELF" Z6M_ZISK_ELF_SHA256="$LEAF_ELF_SHA256" ZISKEMU
else LEAF_ELF_SHA256=-; fi
mkdir -p "$STORE" "$LOGS"
export TMPDIR="${TMPDIR:-$LOGS}"

ROWS=()
FAILED=0
ANVIL_PID=""
GUARD_PID=""
SERVER_PID=""
row() { ROWS+=("$1|$2|${3:--}|${4:--}"); [ "$2" = PASS ] || [ "$2" = INFO ] || FAILED=1; }
MAIN_PID=$BASHPID
# A die inside $(...) cannot add a row to the parent; it leaves the reason in a file.
die() {
  echo "e2e_anvil: $*" >&2
  if [ "$BASHPID" = "$MAIN_PID" ]; then row "fatal" FAIL "$*"; else echo "$*" >"$LOGS/fatal.txt"; fi
  exit 1
}

print_table() {
  echo
  echo "== e2e_anvil result (logs: $LOGS, store: $STORE) =="
  printf '%-46s %-5s %-8s %s\n' step result gas detail
  local r
  for r in "${ROWS[@]}"; do
    IFS='|' read -r n res gas d <<<"$r"
    printf '%-46s %-5s %-8s %s\n' "$n" "$res" "${gas%%@*}" "${d}"
  done
  [ "$FAILED" = 0 ] && echo "E2E PASS" || echo "E2E FAIL"
}
cleanup() {
  local rc=$?
  [ "$BASHPID" = "$MAIN_PID" ] || exit "$rc"
  [ ! -s "$LOGS/fatal.txt" ] || row "fatal" FAIL "$(cat "$LOGS/fatal.txt")"
  [ -z "$ANVIL_PID" ] || kill "$ANVIL_PID" 2>/dev/null || true
  [ -z "$GUARD_PID" ] || kill "$GUARD_PID" 2>/dev/null || true
  [ -z "$SERVER_PID" ] || { kill "$SERVER_PID" 2>/dev/null; wait "$SERVER_PID" 2>/dev/null; } || true
  [ "$rc" = 0 ] || FAILED=1
  print_table | tee "$LOGS/summary.txt"
  [ "$FAILED" = 0 ] || exit 1
}
trap cleanup EXIT
trap 'exit 130' INT TERM

if [ "$LEAF" = real ]; then LEAF_DESC="leaf=real cmd=$LEAF_CMD elf=$ROLLUP_ELF elf_sha256=$LEAF_ELF_SHA256 ziskemu=$ZISKEMU"
else LEAF_DESC="leaf=fake cmd=$LEAF_CMD"; fi
LEAF_DESC="chain=$CHAIN $LEAF_DESC"
echo "$LEAF_DESC" | tee "$LOGS/leaf.txt"
row "leaf" INFO - "${LEAF_CMD_GIVEN:+custom }$LEAF elf_sha256=$LEAF_ELF_SHA256"

# ---- block info: "hash stateRoot gasUsed txCount" ----
rpc_block() {
  curl -sf -m 30 -X POST -H 'content-type: application/json' \
    --data "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getBlockByNumber\",\"params\":[\"$(printf '0x%x' "$1")\",false]}" "$RPC"
}
binfo() {
  local n=$1
  if [ -n "$WITNESS_DIR" ]; then
    jq -r '.result | "\(.hash) \(.stateRoot) \(.gasUsed) ?"' "$WITNESS_DIR/$n/block.json"
  else
    rpc_block "$n" | jq -r '.result | "\(.hash) \(.stateRoot) \(.gasUsed) \(.transactions|length)"'
  fi
}
has_tx() {
  local g
  g=$(binfo "$1") || die "block info failed for $1"
  g=$(awk '{print $3}' <<<"$g")
  [ -n "$g" ] && [ "$g" != null ] || die "no gasUsed for block $1"
  [ "$g" != "0x0" ] && echo 1 || echo 0
}
export -f rpc_block binfo
export RPC WITNESS_DIR

# ---- range selection ----
if [ -z "${FROM:-}" ] || [ -z "${MID:-}" ] || [ -z "${TO:-}" ]; then
  SPAN=$((R1_LEN + R2_LEN))
  if [ -n "$WITNESS_DIR" ]; then
    ls "$WITNESS_DIR" | grep -E '^[0-9]+$' | sort -n | tail -n "$SCAN" >"$LOGS/scan_numbers.txt"
  else
    LATEST=$(curl -sf -m 30 -X POST -H 'content-type: application/json' \
      --data '{"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]}' "$RPC" | jq -r '.result')
    TOP=$((LATEST - TOP_LAG))
    seq $((TOP - SCAN + 1)) "$TOP" >"$LOGS/scan_numbers.txt"
  fi
  xargs -P4 -I{} bash -c 'echo "{} $(binfo {} | awk "{print \$3}")"' <"$LOGS/scan_numbers.txt" | sort -n >"$LOGS/scan_gas.txt"
  [ "$(wc -l <"$LOGS/scan_gas.txt")" = "$(wc -l <"$LOGS/scan_numbers.txt")" ] && ! awk 'NF < 2 || $2 == "null"' "$LOGS/scan_gas.txt" | grep -q . \
    || die "block info failed during the range scan (see $LOGS/scan_gas.txt)"
  PICK=$(awk -v r1="$R1_LEN" -v span="$SPAN" '
    { t[$1] = ($2 != "0x0" && $2 != ""); have[$1] = 1; if (min == "" || $1 < min) min = $1; if ($1 > max) max = $1 }
    END {
      best = -1
      for (s = min + 1; s + span + 2 <= max; s++) {
        ok = 1; for (k = s - 1; k <= s + span + 2; k++) if (!(k in have)) { ok = 0; break }
        if (!ok) continue
        sc = 0; for (k = s; k < s + span; k++) sc += t[k]; sc += t[s + span + 1] + t[s + span + 2]
        if (sc >= best) { best = sc; bs = s }
      }
      if (best >= 0) print bs, bs + r1 - 1, bs + span - 1
    }' "$LOGS/scan_gas.txt")
  [ -n "$PICK" ] || die "no contiguous window of $((SPAN + 4)) blocks found in the scanned set"
  read -r FROM MID TO <<<"$PICK"
fi
[ "$FROM" -le "$MID" ] && [ "$MID" -lt "$TO" ] || die "need FROM <= MID < TO"
W3A=$((TO + 2)); W3B=$((TO + 3))
echo "ranges: $FROM..$MID, $((MID + 1))..$TO, wrong-anchor $W3A..$W3B"

range_txs() {  # a b -> "blocks with transactions / blocks"
  local n c=0 t=0 v
  for ((n = $1; n <= $2; n++)); do
    v=$(has_tx "$n") || exit 1  # die inside has_tx ended its subshell; end this one too
    t=$((t + 1)); c=$((c + v))
  done
  echo "$c/$t"
}
TX1=$(range_txs "$FROM" "$MID"); TX2=$(range_txs $((MID + 1)) "$TO"); TX3=$(range_txs "$W3A" "$W3B")
{
  echo "range1 $FROM..$MID blocks_with_tx=$TX1"
  echo "range2 $((MID + 1))..$TO blocks_with_tx=$TX2"
  echo "range3(wrong anchor) $W3A..$W3B blocks_with_tx=$TX3"
  for ((n = FROM; n <= W3B; n++)); do echo "block $n $(binfo "$n")"; done
} | tee "$LOGS/ranges.txt"

CHAIN_ID="$(jq -r .constants.chain_id "$VEC")"
LEAF_FLAGS_SERVER=()
[ "$LEAF" = fake ] && LEAF_FLAGS_SERVER=(--allow-fake-leaf)
if [ "$BACKEND" = zisk ]; then
  # ---- keys: zisk_keys.sh over the fake toolchain (fake keys: sha256 of the ELF and of two fixed labels) ----
  ZISK_LEAF_ELF="${ZISK_LEAF_ELF:-}"
  if [ -z "$ZISK_LEAF_ELF" ]; then
    if [ -f "$ROLLUP_ELF" ]; then ZISK_LEAF_ELF="$ROLLUP_ELF"
    else ZISK_LEAF_ELF="$LOGS/fake_leaf.elf"; printf 'z6m e2e placeholder leaf elf\n' >"$ZISK_LEAF_ELF"; fi
  fi
  [ -f "$ZISK_LEAF_ELF" ] || die "ZISK_LEAF_ELF missing: $ZISK_LEAF_ELF"
  sha() { sha256sum | cut -d' ' -f1; }
  ELF_SHA="0x$(sha <"$ZISK_LEAF_ELF")"
  export ZISK_HOME="$LOGS/zisk_home" ZISK_VERSION
  PFVK="$ZISK_HOME/provingKeySnark/final/provingKey/final/pilfflonk/pilfflonk.vkey.json"
  mkdir -p "$(dirname "$PFVK")" && echo '{"protocol":"pilfflonk","fake":true}' >"$PFVK"
  # bytes32 hex -> 32-byte verkey.bin (4 u64 LE limbs)
  verkey_bin() { local h=${1#0x} i j e=""; for i in 0 1 2 3; do for j in 7 6 5 4 3 2 1 0; do e+="\\x${h:$((16 * i + 2 * j)):2}"; done; done; printf '%b' "$e" >"$2"; }
  FAKE_ROOTC="0x$(printf %s z6m-fake-rootc | sha)"
  verkey_bin "$FAKE_ROOTC" "$LOGS/fake_rootc.verkey.bin"
  KEYS_JSON="$LOGS/keys.json"
  (cd "$(dirname "$AGGREGATION_TOML")" && "$REPO/rollup/scripts/zisk_keys.sh" --out "$KEYS_JSON" --elf "$ZISK_LEAF_ELF" \
    --aggregation-toml "$AGGREGATION_TOML" --zisk-home "$ZISK_HOME" --zisk-cli "$FAKE_ZISK" \
    --root-c-verkey "$LOGS/fake_rootc.verkey.bin" --no-sol-check) >"$LOGS/zisk_keys.log" 2>&1 \
    || { tail -5 "$LOGS/zisk_keys.log"; die "zisk_keys.sh failed (see $LOGS/zisk_keys.log)"; }
  LEAF_VK="$(jq -r .leafProgramVK "$KEYS_JSON")"
  LEAF_ROOTC="$(jq -r .leafRootC "$KEYS_JSON")"
  RECURSER_VK="$(jq -r .recurserVK "$KEYS_JSON")"
  if [ "$LEAF_VK" = "$ELF_SHA" ] && [ "$LEAF_ROOTC" = "$FAKE_ROOTC" ] && [ "$RECURSER_VK" = "0x$(printf %s z6m-fake-recurser | sha)" ] \
     && jq -e --arg v "$ZISK_VERSION" --arg p "0x$(sha <"$PFVK")" \
          '.zisk == $v and .hash == "blake3" and .snark == "pilfflonk" and .pilfflonkVk == $p and .leafElfSha256 == .leafProgramVK' \
          "$KEYS_JSON" >/dev/null; then
    row "keys.json via zisk_keys.sh (fake setup)" PASS - "zisk $ZISK_VERSION blake3 pilfflonk"
  else row "keys.json via zisk_keys.sh (fake setup)" FAIL - "$(jq -c . "$KEYS_JSON")"; fi
  export Z6M_FAKE_ZISK_EXEC="$FAKE_LEAF --fake-leaf-i-understand-this-proves-nothing --mfbd {input} --witness-json {dir}/witness.json --out {out} --chain-id $CHAIN_ID"
  KEY_ARGS=(--keys-json "$KEYS_JSON" --zisk-cli "$FAKE_ZISK" --zisk-dev-cli "$FAKE_ZISK" --zisk-host "$FAKE_ZISK"
            --leaf-elf "$ZISK_LEAF_ELF" --aggregation-toml "$AGGREGATION_TOML")
  row "zisk backend" INFO - "fake toolchain, elf_sha256=${ELF_SHA#0x}"
  PROVER_URL="${PROVER_URL:-}"
  if [ -n "${Z6M_PROVE_SERVER:-}" ] && [ -z "$PROVER_URL" ]; then
    [ -x "$Z6M_PROVE_SERVER" ] || die "Z6M_PROVE_SERVER is not executable: $Z6M_PROVE_SERVER"
    PP=""
    for p in $(seq 18901 18999); do ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && { PP=$p; break; }; done
    [ -n "$PP" ] || die "no free port for z6m_prove_server"
    "$Z6M_PROVE_SERVER" --listen "127.0.0.1:$PP" --jobs-dir "$LOGS/prove_jobs" "${KEY_ARGS[@]}" \
      --leaf-cmd "$LEAF_CMD" "${LEAF_FLAGS_SERVER[@]}" >"$LOGS/prove_server.log" 2>&1 &
    SERVER_PID=$!
    for _ in $(seq 100); do curl -sf -m 2 "http://127.0.0.1:$PP/v1/health" >"$LOGS/prove_server_health.json" 2>/dev/null && break; sleep 0.2; done
    kill -0 "$SERVER_PID" 2>/dev/null && [ -s "$LOGS/prove_server_health.json" ] || die "z6m_prove_server did not start (see $LOGS/prove_server.log)"
    PROVER_URL="http://127.0.0.1:$PP"
  fi
  if [ -n "$PROVER_URL" ]; then
    KEY_ARGS+=(--prover-url "$PROVER_URL" --prover-poll-ms 100)
    row "remote prover" INFO - "$PROVER_URL${SERVER_PID:+ (z6m_prove_server started by this script)}"
    [ "$RANGE_JOB" = 1 ] && row "range job" INFO - "driver runs use --range-job"
  else
    [ "$RANGE_JOB" = 1 ] && die "RANGE_JOB=1 needs PROVER_URL or Z6M_PROVE_SERVER"
    row "remote prover (skipped)" INFO - "neither PROVER_URL nor Z6M_PROVE_SERVER set; local mode"
  fi
else
  # ---- keys: example keys of the shared vectors, same as the driver's --test-keys ----
  LEAF_VK="$(jq -r .constants.example_keys.leaf_program_vk "$VEC")"
  LEAF_ROOTC="$(jq -r .constants.example_keys.root_c_vadcop_final "$VEC")"
  RECURSER_VK="$(jq -r .constants.example_keys.recurser_vk "$VEC")"
  KEY_ARGS=(--leaf-vk "$LEAF_VK" --root-c "$LEAF_ROOTC" --recurser-vk "$RECURSER_VK")
fi

if [ -n "$WITNESS_DIR" ]; then SRC=(--witness-dir "$WITNESS_DIR")
elif [ "$WITNESS_SOURCE" = node ]; then SRC=(--witness-source node --node "$NODE")
else SRC=(--witness-source rpc --rpc "$RPC"); fi
echo "witness source: ${SRC[*]}" | tee -a "$LOGS/leaf.txt"
# shellcheck disable=SC2206
LEAF_EXTRA=($LEAF_FLAGS)
[ "$RANGE_JOB" = 1 ] && LEAF_EXTRA+=(--range-job)
driver() {  # name from to [store] [leaf-cmd] [source args...]
  local name=$1 a=$2 b=$3 st=${4:-$STORE} leaf=${5:-$LEAF_CMD}
  local src=("${SRC[@]}")
  if [ $# -gt 5 ]; then shift 5; src=("$@"); fi
  "$ROLLUP_CLI" --chain "$CHAIN" --from "$a" --to "$b" --backend "$BACKEND" --store "$st" "${src[@]}" \
    --leaf-cmd "$leaf" "${LEAF_EXTRA[@]}" "${KEY_ARGS[@]}" \
    --witness-generator "$WITNESS_GENERATOR" >"$LOGS/driver_$name.log" 2>&1
}
rdir() { echo "$STORE/$CHAIN_ID/ranges/$1-$2"; }

# ---- driver runs 1 and 2 ----
driver run1 "$FROM" "$MID" || { tail -5 "$LOGS/driver_run1.log"; die "driver run 1 failed"; }
CD1="$(rdir "$FROM" "$MID")/calldata.json"; AN1="$(rdir "$FROM" "$MID")/anchor.json"
[ -s "$CD1" ] && [ -s "$AN1" ] || die "run 1 wrote no calldata/anchor"
row "driver run 1 ($FROM..$MID)" PASS - "blocks_with_tx=$TX1"
driver run2 $((MID + 1)) "$TO" || { tail -5 "$LOGS/driver_run2.log"; die "driver run 2 failed"; }
CD2="$(rdir $((MID + 1)) "$TO")/calldata.json"
[ -s "$CD2" ] || die "run 2 wrote no calldata"
row "driver run 2 ($((MID + 1))..$TO)" PASS - "blocks_with_tx=$TX2"
if [ "$BACKEND" = zisk ]; then
  EVROW="events: prover, tool, real, proofBytes, proveMs, hardwareId"
  NJOB="$(jq -c 'select(.event == "job" and (.kind | IN("leaf","fold","wrap","calldata")) and (.result | IN("done","skipped")))' "$STORE/events.jsonl" | wc -l)"
  NBAD="$(jq -c 'select(.event == "job" and (.kind | IN("leaf","fold","wrap","calldata")) and (.result | IN("done","skipped")))
    | select(.tool != "fake" or .prover != "zisk" or .real != false
             or (.proofBytes | type) != "number" or .proofBytes <= 0 or (.hardwareId | type) != "string"
             or (if .kind == "calldata" then has("proveMs") else (.proveMs | type) != "number" end)
             or (.kind == "leaf" and .result == "done" and .proofBytes == .outputBytes))' \
    "$STORE/events.jsonl" | wc -l)"
  HWOK='.zisk == "fake" and (.gpus | type) == "array"'
  [ -z "${PROVER_URL:-}" ] || HWOK='(.proverUrl | type) == "string" and (.local | type) == "object"'
  if [ "$NJOB" -gt 0 ] && [ "$NBAD" = 0 ] && jq -e "$HWOK" "$STORE/hardware.json" >/dev/null 2>&1; then
    row "$EVROW" PASS - "$NJOB job events; $(jq -r 'select(.hardwareId) | .hardwareId' "$STORE/events.jsonl" | head -1)"
  else row "$EVROW" FAIL - "jobs=$NJOB bad=$NBAD hardware.json=$([ -s "$STORE/hardware.json" ] && echo yes || echo no)"; fi
  if [ -n "${PROVER_URL:-}" ]; then
    # Range job: block proofs are inspected locally at the lazy fetch.
    INSPECTED='(.kind != "wrap" and .localInspect != true)'
    [ "$RANGE_JOB" = 1 ] && INSPECTED='(.kind == "leaf" and ([$f[] | select(.remoteJob == $j.remoteJob and .localInspect == true)] | length) == 0)'
    NREM="$(jq -s -c '[.[] | select(.event == "proof_fetch" and .result == "done")] as $f
      | .[] | select(.event == "job" and (.kind | IN("leaf","fold","wrap")) and .result == "done") | . as $j
      | select((.remoteJob | type) != "string" or (.remoteJob | length) != 64 or '"$INSPECTED"')' "$STORE/events.jsonl" | wc -l)"
    NDONE="$(jq -c 'select(.event == "job" and (.kind | IN("leaf","fold","wrap")) and .result == "done")' "$STORE/events.jsonl" | wc -l)"
    if [ "$NDONE" -gt 0 ] && [ "$NREM" = 0 ]; then row "events: remoteJob, localInspect on remote stages" PASS - "$NDONE stage events"
    else row "events: remoteJob, localInspect on remote stages" FAIL - "done=$NDONE missing=$NREM"; fi
  fi
fi

# anchor.json must be block FROM-1 as the source reports it
read -r PH PR _ <<<"$(binfo $((FROM - 1)) 2>/dev/null || true)"
if [ -n "${PH:-}" ] && [ "$(jq -r .number "$AN1")" = $((FROM - 1)) ] && [ "$(jq -r .hash "$AN1")" = "$PH" ] \
   && [ "$(jq -r .stateRoot "$AN1")" = "$PR" ]; then
  row "anchor.json == block $((FROM - 1))" PASS - "$PH"
else row "anchor.json == block $((FROM - 1))" FAIL - "$(jq -c . "$AN1")"; fi

# ---- anvil ----
if [ -z "${ANVIL_PORT:-}" ]; then
  for p in $(seq 18700 18800); do
    [ "$p" != 18545 ] && ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && { ANVIL_PORT=$p; break; }
  done
fi
[ -n "${ANVIL_PORT:-}" ] && [ "$ANVIL_PORT" != 18545 ] || die "no free anvil port"
if (exec 3<>"/dev/tcp/127.0.0.1/$ANVIL_PORT") 2>/dev/null; then die "port $ANVIL_PORT is already in use"; fi
ARPC="http://127.0.0.1:$ANVIL_PORT"
anvil --port "$ANVIL_PORT" >"$LOGS/anvil.log" 2>&1 &
ANVIL_PID=$!
for _ in $(seq 100); do cast chain-id --rpc-url "$ARPC" >/dev/null 2>&1 && break; sleep 0.2; done
kill -0 "$ANVIL_PID" 2>/dev/null && cast chain-id --rpc-url "$ARPC" >/dev/null 2>&1 || die "anvil did not start (see $LOGS/anvil.log)"
POSTER="$(cast rpc --rpc-url "$ARPC" eth_accounts | jq -r '.[0]')"

export POSTER LEAF_VK LEAF_ROOTC RECURSER_VK CHAIN_ID
export ANCHOR_NUMBER="$(jq -r .number "$AN1")" ANCHOR_HASH="$(jq -r .hash "$AN1")" ANCHOR_STATE_ROOT="$(jq -r .stateRoot "$AN1")"
export FOUNDRY_BROADCAST="$LOGS/broadcast"
DEPLOY_OUT="$(cd "$REPO/contracts" && forge script script/DeployAndSubmit.s.sol:DeployAndSubmit \
  --rpc-url "$ARPC" --broadcast --unlocked --sender "$POSTER" 2>&1 | tee "$LOGS/deploy.log")" || die "forge deploy failed (see $LOGS/deploy.log)"
RV="$(sed -n 's/.*RANGE_VERIFIER=\(0x[0-9a-fA-F]*\).*/\1/p' <<<"$DEPLOY_OUT" | tail -1)"
[ -n "$RV" ] || die "no RANGE_VERIFIER in deploy output"
[ "$(cast call "$RV" 'terminalNumber()(uint64)' --rpc-url "$ARPC" | awk '{print $1}')" = $((FROM - 1)) ] \
  || die "deployed anchor is not $((FROM - 1))"
row "deploy mock + verifier @ $((FROM - 1))" PASS - "$RV"

# ---- submit helpers ----
SIG='submitRange(bytes,bytes,bool)'
# fake pilfflonk proof: its first 24 words are the mock proof
NWORDS=24
cd_args() { jq -r --argjson n "$NWORDS" '.publicValues, ("0x" + (.proof[:$n] | map(ltrimstr("0x")) | join(""))), (.isAggregate | tostring)' "$1"; }
if [ "$BACKEND" = zisk ]; then WANT_W=211 WANT_ID=pilfflonk; else WANT_W=24 WANT_ID=mock; fi
if jq -e --argjson w "$WANT_W" --arg id "$WANT_ID" '.wrapperId == $id and (.proof | length) == $w
     and (.proofBytes == null or .proofBytes == ("0x" + (.proof | map(ltrimstr("0x")) | join(""))))' "$CD1" >/dev/null; then
  row "calldata: wrapperId $WANT_ID, $WANT_W proof words" PASS - "$([ "$BACKEND" = zisk ] && echo "settles words 0..23 on the mock verifier" || echo "mock proof")"
else row "calldata: wrapperId $WANT_ID, $WANT_W proof words" FAIL - "$(jq -c '{wrapperId, words: (.proof | length)}' "$CD1")"; fi
submit() {  # name calldata.json -> prints gasUsed (decimal); fails on revert
  local name=$1 f=$2 pv pr ag
  { read -r pv; read -r pr; read -r ag; } < <(cd_args "$f")
  cast send "$RV" "$SIG" "$pv" "$pr" "$ag" --from "$POSTER" --unlocked --rpc-url "$ARPC" --json >"$LOGS/send_$name.json" 2>"$LOGS/send_$name.err" || return 1
  [ "$(jq -r .status "$LOGS/send_$name.json")" = 0x1 ] || return 1
  printf '%d' "$(jq -r .gasUsed "$LOGS/send_$name.json")"
}
expect_revert() {  # name pv proof agg error-name
  local name=$1 pv=$2 pr=$3 ag=$4 err=$5 out sel
  sel="$(cast sig "$err()" | tr 'A-F' 'a-f')"
  if out="$(cast call "$RV" "$SIG" "$pv" "$pr" "$ag" --from "$POSTER" --rpc-url "$ARPC" 2>&1)"; then
    echo "$out" >"$LOGS/revert_$name.log"; return 1
  fi
  echo "$out" >"$LOGS/revert_$name.log"
  tr A-Z a-z <<<"$out" | grep -qE "${sel#0x}|$(tr A-Z a-z <<<"$err")"
}
state_is() {  # number hash root
  [ "$(cast call "$RV" 'terminalNumber()(uint64)' --rpc-url "$ARPC" | awk '{print $1}')" = "$1" ] &&
  [ "$(cast call "$RV" 'terminalHash()(bytes32)' --rpc-url "$ARPC")" = "$2" ] &&
  [ "$(cast call "$RV" 'terminalStateRoot()(bytes32)' --rpc-url "$ARPC")" = "$3" ]
}

G1="$(submit s1 "$CD1")" || die "submit 1 reverted (see $LOGS/send_s1.err)"
read -r H_MID R_MID _ <<<"$(binfo "$MID")"
state_is "$MID" "$H_MID" "$R_MID" && row "submit 1 ($FROM..$MID)" PASS "$G1" "terminal=$MID" || row "submit 1 ($FROM..$MID)" FAIL "$G1" "terminal != block $MID"
G2="$(submit s2 "$CD2")" || die "submit 2 reverted (see $LOGS/send_s2.err)"
read -r H_TO R_TO _ <<<"$(binfo "$TO")"
state_is "$TO" "$H_TO" "$R_TO" && row "submit 2 ($((MID + 1))..$TO)" PASS "$G2" "terminal=$TO $H_TO" || row "submit 2 ($((MID + 1))..$TO)" FAIL "$G2" "terminal != block $TO"

# ---- negatives (eth_call; state must stay at TO) ----
{ read -r PV1; read -r PR1; read -r AG1; } < <(cd_args "$CD1")
expect_revert replay "$PV1" "$PR1" "$AG1" AnchorMismatch && row "replay range 1 -> AnchorMismatch" PASS || row "replay range 1 -> AnchorMismatch" FAIL

driver run3 "$W3A" "$W3B" || { tail -5 "$LOGS/driver_run3.log"; die "driver run 3 (wrong anchor range) failed"; }
CD3="$(rdir "$W3A" "$W3B")/calldata.json"
{ read -r PV3; read -r PR3; read -r AG3; } < <(cd_args "$CD3")
expect_revert wrong_anchor "$PV3" "$PR3" "$AG3" AnchorMismatch && row "skip block $((TO + 1)) -> AnchorMismatch" PASS - "$W3A..$W3B" || row "skip block $((TO + 1)) -> AnchorMismatch" FAIL

state_is "$TO" "$H_TO" "$R_TO" || die "state moved by negative cases"
row "state unchanged by negatives" PASS - "terminal=$TO"
# tamper range 1 (terminal hash is stream bytes 92..123) against a freshly deployed twin anchored at FROM-1
TW_OUT="$(cd "$REPO/contracts" && forge script script/DeployAndSubmit.s.sol:DeployAndSubmit \
  --rpc-url "$ARPC" --broadcast --unlocked --sender "$POSTER" 2>&1 | tee "$LOGS/deploy_twin.log")" || die "twin deploy failed"
RV_MAIN="$RV"
RV="$(sed -n 's/.*RANGE_VERIFIER=\(0x[0-9a-fA-F]*\).*/\1/p' <<<"$TW_OUT" | tail -1)"
[ -n "$RV" ] || die "no twin RANGE_VERIFIER"
POS=$((2 + 2 * 100)); C="${PV1:$POS:1}"; NEWC="$(printf '%x' $(((16#$C + 1) % 16)))"
PVT="${PV1:0:$POS}${NEWC}${PV1:$((POS + 1))}"
expect_revert tampered "$PVT" "$PR1" "$AG1" BadMockProof \
  && row "tampered terminal byte -> BadMockProof" PASS - "byte 100 of the stream" || row "tampered terminal byte -> BadMockProof" FAIL
if cast call "$RV" "$SIG" "$PV1" "$PR1" "$AG1" --from "$POSTER" --rpc-url "$ARPC" >"$LOGS/revert_untampered_control.log" 2>&1; then
  row "tamper control (untampered call succeeds)" PASS
else row "tamper control (untampered call succeeds)" FAIL - "$(head -1 "$LOGS/revert_untampered_control.log")"; fi
RV="$RV_MAIN"

# ---- non-contiguous input ----
GAPB=$((FROM + 1))
GAPDIR="$LOGS/gap_witness"
mkdir -p "$GAPDIR"
for ((n = FROM; n <= TO; n++)); do
  mkdir -p "$GAPDIR/$n"
  # a node source stores block.mfbd only
  cp "$STORE/$CHAIN_ID/jobs/block/$n/witness.json" "$GAPDIR/$n/witness.json" 2>/dev/null || cp "$STORE/$CHAIN_ID/jobs/block/$n/block.mfbd" "$GAPDIR/$n/block.mfbd"
done
driver gap_control "$FROM" "$TO" "$LOGS/store_gap_control" "$LEAF_CMD" --witness-dir "$GAPDIR" \
  && row "gap control: full dir folds" PASS || row "gap control: full dir folds" FAIL - "see driver_gap_control.log"
GAPSTORE="$LOGS/store_gap"
mv "$GAPDIR/$GAPB" "$LOGS/gap_removed_$GAPB"
if driver gap "$FROM" "$TO" "$GAPSTORE" "$LEAF_CMD" --witness-dir "$GAPDIR"; then
  row "dir missing block $GAPB: driver fails" FAIL - "driver exited 0"
elif grep -qE "block $GAPB stops the range \(witness\)" "$LOGS/driver_gap.log" && [ -z "$(find "$GAPSTORE" -name calldata.json 2>/dev/null)" ]; then
  row "dir missing block $GAPB: driver fails" PASS - "$(head -1 "$LOGS/driver_gap.log" | cut -c1-90); no calldata"
else row "dir missing block $GAPB: driver fails" FAIL - "$(head -1 "$LOGS/driver_gap.log")"; fi

# fold of non-adjacent leaves (blocks FROM and FROM+2): C++ rule and circuit generator must both reject
FOLDROW="fold non-adjacent leaves: C++ rule + circuit reject"
[ "$BACKEND" = mock ] || FOLDROW="fold non-adjacent leaves: C++ rule rejects"
LA="$((FROM - 1))-$FROM"; LB="$((FROM + 1))-$((FROM + 2))"
LEAFDIR="$STORE/$CHAIN_ID/$BACKEND/leaf"
if [ ! -x "$WITNESS_GENERATOR" ]; then row "$FOLDROW" FAIL - "witness generator not executable"
elif [ ! -s "$LEAFDIR/$LA.bin" ] || [ ! -s "$LEAFDIR/$LB.bin" ]; then row "$FOLDROW" FAIL - "leaf artifact missing: $LA or $LB"
else
  # a range job keeps its folds on the server
  FOLD_BEFORE="$( (ls "$STORE/$CHAIN_ID/$BACKEND/fold" 2>/dev/null || true) | sha256sum)"
  if "$BACKEND_CLI" fold --store "$STORE" --backend "$BACKEND" --chain-id "$CHAIN_ID" "${KEY_ARGS[@]}" \
       --witness-generator "$WITNESS_GENERATOR" --a "$LA" --b "$LB" >"$LOGS/fold_gap.log" 2>&1; then
    row "$FOLDROW" FAIL - "backend fold exited 0"
  elif grep -q "disagreement" "$LOGS/fold_gap.log" || ! grep -qx "error: fold rejected: number_link" "$LOGS/fold_gap.log"; then
    row "$FOLDROW" FAIL - "$(head -1 "$LOGS/fold_gap.log")"
  elif [ "$FOLD_BEFORE" != "$( (ls "$STORE/$CHAIN_ID/$BACKEND/fold" 2>/dev/null || true) | sha256sum)" ]; then
    row "$FOLDROW" FAIL - "fold artifact written"
  else row "$FOLDROW" PASS - "$(head -1 "$LOGS/fold_gap.log")"; fi
fi

# ---- restart ----
H_BEFORE="$(sha256sum <"$CD1")"
EV_BEFORE="$(wc -l <"$STORE/events.jsonl")"
driver run1_again "$FROM" "$MID" || die "driver rerun failed"
# range-job open and done events are bookkeeping, not work
REDONE="$(tail -n +$((EV_BEFORE + 1)) "$STORE/events.jsonl" | jq -r 'select(.kind != "run" and .kind != "range" and .result != "skipped") | .kind' | wc -l)"
SKIPPED="$(tail -n +$((EV_BEFORE + 1)) "$STORE/events.jsonl" | jq -r 'select(.result == "skipped") | .kind' | wc -l)"
if [ "$REDONE" = 0 ] && [ "$SKIPPED" -gt 0 ] && [ "$H_BEFORE" = "$(sha256sum <"$CD1")" ]; then
  row "restart: nothing redone, same bytes" PASS - "skipped=$SKIPPED"
else row "restart: nothing redone, same bytes" FAIL - "redone=$REDONE skipped=$SKIPPED"; fi

# ---- single-block range: leaf path, isAggregate=false ----
SB=$((TO + 1))
if driver single "$SB" "$SB"; then
  CDS="$(rdir "$SB" "$SB")/calldata.json"
  read -r H_SB R_SB _ <<<"$(binfo "$SB")"
  GS="$(submit s3 "$CDS")" || GS=""
  if [ -n "$GS" ] && [ "$(jq -r .isAggregate "$CDS")" = false ] && state_is "$SB" "$H_SB" "$R_SB"; then
    row "single-block range ($SB) isAggregate=false accepted" PASS "$GS" "terminal=$SB"
  else row "single-block range ($SB) isAggregate=false accepted" FAIL "${GS:--}" "see send_s3.err"; fi
else row "single-block range ($SB) isAggregate=false accepted" FAIL - "driver failed: $(tail -1 "$LOGS/driver_single.log")"; fi

# ---- mock verifier refused off anvil's default chain ----
GP="$((ANVIL_PORT + 1))"
if (exec 3<>"/dev/tcp/127.0.0.1/$GP") 2>/dev/null; then GP=""; for p in $(seq 18801 18900); do ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && { GP=$p; break; }; done; fi
anvil --port "$GP" --chain-id "$CHAIN_ID" >"$LOGS/anvil_guard.log" 2>&1 &
GUARD_PID=$!
GRPC="http://127.0.0.1:$GP"
for _ in $(seq 100); do cast chain-id --rpc-url "$GRPC" >/dev/null 2>&1 && break; sleep 0.2; done
if [ "$(cast chain-id --rpc-url "$GRPC" 2>/dev/null)" = "$CHAIN_ID" ]; then
  GPOSTER="$(cast rpc --rpc-url "$GRPC" eth_accounts | jq -r '.[0]')"
  MOCKCODE="$(cd "$REPO/contracts" && forge inspect src/MockZiskVerifier.sol:MockZiskVerifier bytecode 2>"$LOGS/guard_inspect.err")"
  if cast send --from "$GPOSTER" --unlocked --rpc-url "$GRPC" --create "$MOCKCODE" >"$LOGS/guard_mock_deploy.log" 2>&1; then
    row "mock verifier deploy on chain $CHAIN_ID refused" FAIL - "deployment succeeded"
  elif tr A-Z a-z <"$LOGS/guard_mock_deploy.log" | grep -qE "notlocalchain|$(cast sig 'NotLocalChain()' | tr 'A-F' 'a-f' | sed 's/^0x//')"; then
    row "mock verifier deploy on chain $CHAIN_ID refused" PASS - "NotLocalChain: $(grep -m1 -iE 'revert|NotLocalChain|error' "$LOGS/guard_mock_deploy.log" | cut -c1-80)"
  else row "mock verifier deploy on chain $CHAIN_ID refused" FAIL - "$(head -1 "$LOGS/guard_mock_deploy.log")"; fi
  if (cd "$REPO/contracts" && forge script script/DeployAndSubmit.s.sol:DeployAndSubmit --rpc-url "$GRPC" --broadcast --unlocked --sender "$GPOSTER" >"$LOGS/guard_script.log" 2>&1); then
    row "deploy script on chain $CHAIN_ID refused" FAIL - "script succeeded"
  elif grep -q "mock verifier only on chain 31337" "$LOGS/guard_script.log"; then
    row "deploy script on chain $CHAIN_ID refused" PASS - "mock verifier only on chain 31337"
  else row "deploy script on chain $CHAIN_ID refused" FAIL - "$(tail -1 "$LOGS/guard_script.log")"; fi
else row "mock verifier chain guard" FAIL - "guard anvil did not start (see $LOGS/anvil_guard.log)"; fi
kill "$GUARD_PID" 2>/dev/null || true

row "ranges (blocks with tx)" INFO - "r1=$TX1 r2=$TX2 r3=$TX3"
exit 0
