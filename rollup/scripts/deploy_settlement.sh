#!/usr/bin/env bash
# Deploys ZiskVerifier (blake3 or poseidon1 pilfflonk), the adapter and GnosisRangeVerifier on the configured settlement chain.
# With --airbender-program: the Airbender L1 wrap verifier stack and a 2 of 2 GnosisRangeVerifierMulti instead.
set -euo pipefail

SOURCE_CHAIN_ID=100
ZISK_VERSION="${ZISK_VERSION:-1.4.0-alpha}"
HASH_FAMILY=blake3
GATED_ELF=ebe6c54c8e4a9ffa28987e218c81dbdca48dd144f2b0c8a37bb1e6e14d51f562

usage() {
  cat <<'EOF'
usage: deploy_settlement.sh [--chain sepolia] [--rpc URL] --poster-key-file PATH
         --guest-elf-sha256 HEX --program-vk 0x.. --root-c 0x.. --recurser-vk 0x..
         --anchor-block N (--gnosis-rpc URL | --beacon-api URL | --anchor-json FILE)
         [--zisk-verifier ADDR [--adapter ADDR]] [--airbender-program 0x..]
         [--airbender-setup ADDR --airbender-registry ADDR --airbender-wrap-verifier ADDR --airbender-adapter ADDR]
         [--airbender-batches]
         [--poster ADDR] [--max-fee-gwei 5] [--max-cost-eth 0.05] [--priority-gwei G]
         [--zisk-version 1.4.0-alpha] [--hash-family blake3]
         [--out FILE] [--state-dir DIR] [--record FILE]... [--no-tree-record]
  --chain            entry of rollup/live/settlement_chains.json (sepolia 11155111; local 31337 for tests)
  --rpc              override of the entry's RPC; eth_chainId must equal the entry's chainId
  --poster-key-file  hex key file; only rollup/live/settle_signer.py opens it
  --zisk-verifier    reuse this deployed ZiskVerifier (its rootC and VERSION are still checked)
  --adapter          reuse this deployed adapter over --zisk-verifier (its readback is still checked)
  --airbender-program  2 of 2 mode: deploy the Airbender setup data contract, null registry, wrap verifier and
                     adapter, then GnosisRangeVerifierMulti over the ZisK leg and an Airbender leg whose program
                     key is this auxInput (recursion chain hash of the Airbender rollup guest program's L1 wrap)
  --airbender-setup, --airbender-registry, --airbender-wrap-verifier, --airbender-adapter
                     2 of 2 mode: reuse these deployed Airbender contracts (code hash, wrap verifier link still
                     checked); with all six reuse flags only GnosisRangeVerifierMulti is deployed
  --airbender-batches  2 of 2 mode: the Airbender leg is AirbenderBatchAdapter (two aggregated batch proofs per range,
                     proof = 72-byte mid triple || wrap calldata); --airbender-program is then the aggregated key
  --poster           expected wallet; must equal the chain entry's pinned wallet
  --gnosis-rpc       loopback Gnosis node (chain id 100) to read block N's hash and state root
  --beacon-api       loopback Gnosis beacon API (DEPOSIT_CHAIN_ID 100) to read block N's hash and state root
                     from the canonical execution payload header; no execution client needed
  --anchor-json      file with number, hash, stateRoot (number must equal --anchor-block)
  --max-fee-gwei     maxFeePerGas cap; refused when base fee + priority exceeds it
  --max-cost-eth     cap on gas limit x max fee, per transaction
  --zisk-version     expected ZiskVerifier VERSION(), v-prefix optional (default $ZISK_VERSION or 1.4.0-alpha)
  --hash-family      expected adapter FAMILY and proofSystem family: blake3 or poseidon1 (default blake3)
  --out              deployment JSON (default contracts/deployments/<chain>-<utc>.json)
  --state-dir        journals live in DIR/journal/<chain>-<wallet>-<contract set>; a rerun of the same
                     contract set resumes and never deploys twice (default contracts/deployments)
  --record           also append the record to FILE (repeatable)
  --no-tree-record   do not append to docs/rollup/settlement_deployments.md
EOF
  exit 2
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
C="$ROOT/contracts"
SIGNER="$ROOT/rollup/live/settle_signer.py"
AB_PROGRAM="" AB_SD="" AB_NR="" AB_WV="" AB_AA="" AB_ADAPTER=AirbenderVerifierAdapter CHAIN=sepolia RPC="" KEY_FILE="" REUSE_ZV="" REUSE_AD="" ELF_SHA="" PROGRAM_VK="" ROOT_C="" REC_VK="" AN="" GNOSIS_RPC="" BEACON_API="" ANCHOR_JSON="" POSTER=""
MAX_FEE_GWEI=5 MAX_COST_ETH=0.05 PRIO_GWEI="" OUT="" STATE_DIR="" TREE_RECORD=1
RECORDS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --chain) CHAIN="$2"; shift 2 ;;
    --rpc) RPC="$2"; shift 2 ;;
    --poster-key-file) KEY_FILE="$2"; shift 2 ;;
    --guest-elf-sha256) ELF_SHA="$2"; shift 2 ;;
    --program-vk) PROGRAM_VK="$2"; shift 2 ;;
    --root-c) ROOT_C="$2"; shift 2 ;;
    --recurser-vk) REC_VK="$2"; shift 2 ;;
    --anchor-block) AN="$2"; shift 2 ;;
    --gnosis-rpc) GNOSIS_RPC="$2"; shift 2 ;;
    --beacon-api) BEACON_API="$2"; shift 2 ;;
    --anchor-json) ANCHOR_JSON="$2"; shift 2 ;;
    --poster) POSTER="$2"; shift 2 ;;
    --zisk-verifier) REUSE_ZV="$2"; shift 2 ;;
    --adapter) REUSE_AD="$2"; shift 2 ;;
    --airbender-program) AB_PROGRAM="$2"; shift 2 ;;
    --airbender-setup) AB_SD="$2"; shift 2 ;;
    --airbender-registry) AB_NR="$2"; shift 2 ;;
    --airbender-wrap-verifier) AB_WV="$2"; shift 2 ;;
    --airbender-adapter) AB_AA="$2"; shift 2 ;;
    --airbender-batches) AB_ADAPTER=AirbenderBatchAdapter; shift ;;
    --max-fee-gwei) MAX_FEE_GWEI="$2"; shift 2 ;;
    --max-cost-eth) MAX_COST_ETH="$2"; shift 2 ;;
    --priority-gwei) PRIO_GWEI="$2"; shift 2 ;;
    --zisk-version) ZISK_VERSION="$2"; shift 2 ;;
    --hash-family) HASH_FAMILY="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --state-dir) STATE_DIR="$2"; shift 2 ;;
    --record) RECORDS+=("$2"); shift 2 ;;
    --no-tree-record) TREE_RECORD=0; shift ;;
    -h|--help) usage ;;
    *) echo "deploy_settlement: unknown argument $1" >&2; usage ;;
  esac
done
die() { echo "deploy_settlement: $*" >&2; exit 1; }
lc() { printf '%s' "$1" | tr 'A-F' 'a-f'; }
[ -n "$KEY_FILE" ] && [ -n "$ELF_SHA" ] && [ -n "$PROGRAM_VK" ] && [ -n "$ROOT_C" ] && [ -n "$REC_VK" ] && [ -n "$AN" ] || usage
n_anchor=0; for v in "$GNOSIS_RPC" "$BEACON_API" "$ANCHOR_JSON"; do [ -n "$v" ] && n_anchor=$((n_anchor + 1)); done
[ "$n_anchor" = 1 ] || die "give exactly one of --gnosis-rpc, --beacon-api, --anchor-json"
for v in "$PROGRAM_VK" "$ROOT_C" "$REC_VK" ${AB_PROGRAM:+"$AB_PROGRAM"}; do [[ "$v" =~ ^0x[0-9a-fA-F]{64}$ ]] || die "not a bytes32: '$v'"; done
PROGRAM_VK=$(lc "$PROGRAM_VK"); ROOT_C=$(lc "$ROOT_C"); REC_VK=$(lc "$REC_VK"); AB_PROGRAM=$(lc "$AB_PROGRAM")
ELF_SHA=$(lc "${ELF_SHA#0x}")
[[ "$ELF_SHA" =~ ^[0-9a-f]{64}$ ]] || die "--guest-elf-sha256 is not 32 hex bytes"
[[ "$AN" =~ ^[0-9]+$ ]] || die "--anchor-block is not decimal: '$AN'"
for v in "$REUSE_ZV" "$REUSE_AD"; do [ -z "$v" ] || [[ "$v" =~ ^0x[0-9a-fA-F]{40}$ ]] || die "not an address: '$v'"; done
[ -z "$REUSE_AD" ] || [ -n "$REUSE_ZV" ] || die "--adapter needs --zisk-verifier"
REUSE_ZV=$(lc "$REUSE_ZV"); REUSE_AD=$(lc "$REUSE_AD")
for v in "$AB_SD" "$AB_NR" "$AB_WV" "$AB_AA"; do [ -z "$v" ] || [[ "$v" =~ ^0x[0-9a-fA-F]{40}$ ]] || die "not an address: '$v'"; done
[ -z "$AB_SD$AB_NR$AB_WV$AB_AA" ] || [ -n "$AB_PROGRAM" ] || die "Airbender reuse flags need --airbender-program"
[ -z "$AB_WV" ] || { [ -n "$AB_SD" ] && [ -n "$AB_NR" ]; } || die "--airbender-wrap-verifier needs --airbender-setup and --airbender-registry"
[ -z "$AB_AA" ] || [ -n "$AB_WV" ] || die "--airbender-adapter needs --airbender-wrap-verifier"
AB_SD=$(lc "$AB_SD"); AB_NR=$(lc "$AB_NR"); AB_WV=$(lc "$AB_WV"); AB_AA=$(lc "$AB_AA")
[ -f "$KEY_FILE" ] || die "no key file at $KEY_FILE"
ZISK_TAG="v${ZISK_VERSION#v}"
case "$HASH_FAMILY" in blake3) FAMILY_ID=0 PROOF_WORDS=211 ;; poseidon1) FAMILY_ID=1 PROOF_WORDS=69 ;;
  *) die "--hash-family must be blake3 or poseidon1, not '$HASH_FAMILY'" ;; esac
[[ "$MAX_FEE_GWEI" =~ ^[0-9]+(\.[0-9]+)?$ ]] && [[ "$MAX_COST_ETH" =~ ^[0-9]+(\.[0-9]+)?$ ]] || die "caps must be decimal numbers"

CFG="$(python3 -c 'import json, sys; sys.path.insert(0, sys.argv[1]); import settle_signer as s; print(json.dumps(s.load_chain(sys.argv[2])))' "$ROOT/rollup/live" "$CHAIN")" ||
  die "settlement chain $CHAIN refused"
WANT_CID="$(jq -r .chainId <<<"$CFG")"
WALLET="$(jq -r .wallet <<<"$CFG")"
LOCAL_ONLY="$(jq -r .loopbackOnly <<<"$CFG")"
RPC="${RPC:-$(jq -r .rpc <<<"$CFG")}"
EXPLORER_TX="$(jq -r '.explorerTx // ""' <<<"$CFG")"; EXPLORER_ADDR="$(jq -r '.explorerAddress // ""' <<<"$CFG")"
if [ "$LOCAL_ONLY" = true ] && ! [[ "$RPC" =~ ^https?://(127\.0\.0\.1|localhost)(:[0-9]+)?(/.*)?$ ]]; then
  die "$CHAIN is local only; $RPC is not loopback"
fi
cid="$(cast chain-id --rpc-url "$RPC")" || die "no RPC at the settlement URL"
[ "$cid" = "$WANT_CID" ] || die "refusing chain id $cid (the configured $CHAIN is $WANT_CID; the mock verifier deploys only through deploy_zisk_verifier.sh)"

# Anchor: local Gnosis node or a file, read only.
if [ -n "$GNOSIS_RPC" ]; then
  [[ "$GNOSIS_RPC" =~ ^https?://(127\.0\.0\.1|localhost)(:[0-9]+)?(/.*)?$ ]] || die "--gnosis-rpc must be loopback"
  gcid="$(cast chain-id --rpc-url "$GNOSIS_RPC")" || die "no Gnosis RPC at $GNOSIS_RPC"
  [ "$gcid" = "$SOURCE_CHAIN_ID" ] || die "--gnosis-rpc reports chain id $gcid, not $SOURCE_CHAIN_ID"
  blk="$(cast rpc --rpc-url "$GNOSIS_RPC" eth_getBlockByNumber "$(printf '0x%x' "$AN")" false)" || die "cannot read block $AN"
  AH="$(jq -r .hash <<<"$blk")"; AS="$(jq -r .stateRoot <<<"$blk")"
  [ "$(jq -r .number <<<"$blk")" = "$(printf '0x%x' "$AN")" ] || die "Gnosis node returned another block for $AN"
  ANCHOR_SRC="gnosis rpc $GNOSIS_RPC" ANCHOR_REC="Loopback Gnosis node"
elif [ -n "$BEACON_API" ]; then
  [[ "$BEACON_API" =~ ^https?://(127\.0\.0\.1|localhost)(:[0-9]+)?(/.*)?$ ]] || die "--beacon-api must be loopback"
  bcid="$(curl -sf --max-time 10 "${BEACON_API%/}/eth/v1/config/spec" | jq -r .data.DEPOSIT_CHAIN_ID)" || die "no beacon API at $BEACON_API"
  [ "$bcid" = "$SOURCE_CHAIN_ID" ] || die "--beacon-api reports deposit chain id $bcid, not $SOURCE_CHAIN_ID"
  blk="$(python3 -I "$ROOT/tools/beacon/beacon_blocks.py" --beacon "$BEACON_API" --number "$AN")" || die "cannot read block $AN from the beacon API"
  AH="$(jq -r .hash <<<"$blk")"; AS="$(jq -r .stateRoot <<<"$blk")"
  [ "$(jq -r .number <<<"$blk")" = "$AN" ] || die "beacon API returned another block for $AN"
  ANCHOR_SRC="beacon api $BEACON_API slot $(jq -r .slot <<<"$blk")" ANCHOR_REC="Loopback Gnosis beacon API, slot $(jq -r .slot <<<"$blk")"
else
  [ -f "$ANCHOR_JSON" ] || die "no anchor json at $ANCHOR_JSON"
  [ "$(jq -r .number "$ANCHOR_JSON")" = "$AN" ] || die "anchor json number $(jq -r .number "$ANCHOR_JSON") != --anchor-block $AN"
  AH="$(jq -r .hash "$ANCHOR_JSON")"; AS="$(jq -r .stateRoot "$ANCHOR_JSON")"
  ANCHOR_SRC="$ANCHOR_JSON" ANCHOR_REC="Anchor file"
fi
[[ "$AH" =~ ^0x[0-9a-fA-F]{64}$ ]] && [[ "$AS" =~ ^0x[0-9a-fA-F]{64}$ ]] || die "anchor hash or state root is not a bytes32"
AH=$(lc "$AH"); AS=$(lc "$AS")

addr="$(python3 "$SIGNER" address --key-file "$KEY_FILE" | jq -r '.address // empty')"
[[ "$addr" =~ ^0x[0-9a-f]{40}$ ]] || die "cannot derive the poster address from the key file"
[ "$addr" = "$WALLET" ] || die "key file address $addr is not the $CHAIN wallet $WALLET"
if [ -n "$POSTER" ] && [ "$(lc "$POSTER")" != "$WALLET" ]; then die "--poster $POSTER is not the $CHAIN wallet $WALLET"; fi
POSTER="$WALLET"

"$C/script/fetch_deps.sh" >/dev/null
# poseidon1 builds under its own foundry profile (own out and cache dirs); blake3 is the default profile.
FPROFILE=default; [ "$HASH_FAMILY" = blake3 ] || FPROFILE="$HASH_FAMILY"
(cd "$C" && FOUNDRY_PROFILE="$FPROFILE" forge build --skip test --skip script >/dev/null) || die "forge build failed"
[ -z "$AB_PROGRAM" ] || (cd "$C" && forge build --skip test --skip script >/dev/null && FOUNDRY_PROFILE=airbender forge build --skip test --skip script >/dev/null) ||
  die "forge build of the Airbender contracts failed"

STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${OUT:-$C/deployments/$CHAIN-$STAMP.json}"
mkdir -p "$(dirname "$OUT")"
STATE_DIR="${STATE_DIR:-$C/deployments}"
# The initcode the signer checks against, so the two cannot disagree.
art() { python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import settle_signer; print("0x" + settle_signer.initcode(*sys.argv[2:]).hex())' "$ROOT/rollup/live" "$C" "$1" "$HASH_FAMILY"; }
AB_SET=(); [ -z "$AB_PROGRAM" ] || AB_SET=(AirbenderSetupData AirbenderNullRegistry GkrWhirVerifier "$AB_ADAPTER" GnosisRangeVerifierMulti)
SET_KEY="$( { printf '%s\n' "$CHAIN" "$cid" "$POSTER" "$PROGRAM_VK" "$ROOT_C" "$REC_VK" "$AN" "$AH" "$AS" "$ZISK_TAG" "$HASH_FAMILY" "$REUSE_ZV" "$REUSE_AD" "$AB_PROGRAM" "$AB_SD" "$AB_NR" "$AB_WV" "$AB_AA"
  for n in ZiskVerifier ZiskVerifierAdapter GnosisRangeVerifier ${AB_SET[@]+"${AB_SET[@]}"}; do art "$n"; done; } | sha256sum | cut -c1-16)"
JDIR="$STATE_DIR/journal/$CHAIN-$POSTER-$SET_KEY"
mkdir -p "$JDIR"
echo "deploy_settlement: journal $JDIR"
MAX_FEE_WEI="${MAX_FEE_GWEI}gwei" MAX_COST_WEI="${MAX_COST_ETH}eth"
source "$(dirname "${BASH_SOURCE[0]}")/readback.sh"

deploy() {  # deploy NAME CTOR_SIG [ARGS...]; prints the signer JSON
  local name=$1 sig=$2; shift 2
  local code args="" data="$JDIR/$name.initcode.hex" state=fresh
  [ ! -s "$JDIR/$name.journal.json" ] || state=resumed
  echo "deploy_settlement: $name $state" >&2
  code="$(art "$name")"
  [[ "$code" =~ ^0x[0-9a-fA-F]+$ ]] || die "no bytecode for $name"
  [ -z "$sig" ] || args="$(cast abi-encode "$sig" "$@")"
  printf '%s%s' "$code" "${args#0x}" > "$data"
  local prio=()
  [ -z "$PRIO_GWEI" ] || prio=(--priority-fee-wei "${PRIO_GWEI}gwei")
  local out rc=0
  out="$(python3 "$SIGNER" send --chain "$CHAIN" --rpc "$RPC" --key-file "$KEY_FILE" --create "$name" --hash-family "$HASH_FAMILY" \
    --contracts-dir "$C" --data-file "$data" --max-fee-wei "$MAX_FEE_WEI" --max-cost-wei "$MAX_COST_WEI" \
    --min-balance-multiple 1 --journal "$JDIR/$name.journal.json" "${prio[@]}")" || rc=$?
  echo "$out" >> "$JDIR/signer.log"
  [ "$rc" -eq 0 ] && [ "$(jq -r .ok <<<"$out")" = true ] || die "$name deploy refused or failed (exit $rc): $(jq -r '.error + ": " + (.message // "")' <<<"$out")"
  echo "$out"
}
field() { jq -r ".$2" <<<"$1"; }
reuse() {  # reuse NAME ADDRESS; prints a signer-shaped JSON
  [ "$(cast code --rpc-url "$RPC" "$2")" != 0x ] || die "no $1 code at $2 on $CHAIN"
  echo "deploy_settlement: $1 reused at $2" >&2
  jq -nc --arg a "$2" '{ok: true, contractAddress: $a, txHash: "reused", blockNumber: null, gasUsed: null, effectiveGasPrice: null}'
}

echo "deploy_settlement: chain $CHAIN ($cid), poster $POSTER, anchor $AN $AH ($ANCHOR_SRC)"
if [ -n "$REUSE_ZV" ]; then ZV_OUT="$(reuse ZiskVerifier "$REUSE_ZV")"; else ZV_OUT="$(deploy ZiskVerifier "")"; fi; ZV="$(field "$ZV_OUT" contractAddress)"
# Gates before any later deploy: rootC, version, then the adapter's family.
zrc="$(lc "$(call "$ZV" 'getRootCVadcopFinal()(bytes32)')")"
[ "$zrc" = "$ROOT_C" ] || die "ZiskVerifier $ZV rootC $zrc != --root-c $ROOT_C; not deploying the adapter or GnosisRangeVerifier"
zver="$(call "$ZV" 'VERSION()(string)' | tr -d '"')"
[ "v${zver#v}" = "$ZISK_TAG" ] || die "ZiskVerifier $ZV VERSION $zver != ZisK $ZISK_TAG; not deploying the adapter or GnosisRangeVerifier"
echo "ZiskVerifier $ZV VERSION=$zver rootC=$zrc tx $(field "$ZV_OUT" txHash)"

if [ -n "$REUSE_AD" ]; then AD_OUT="$(reuse ZiskVerifierAdapter "$REUSE_AD")"; else AD_OUT="$(deploy ZiskVerifierAdapter "constructor(address)" "$ZV")"; fi; AD="$(field "$AD_OUT" contractAddress)"
pw="$(call "$AD" 'proofWords()(uint256)')"; fam="$(call "$AD" 'FAMILY()(uint8)')"
azv="$(lc "$(call "$AD" 'zisk()(address)')")"; azver="$(call "$AD" 'ZISK_VERSION()(string)' | tr -d '"')"
PS="$(cast parse-bytes32-string "$(call "$AD" 'proofSystem()(bytes32)')")"
[ "$fam" = "$FAMILY_ID" ] || die "adapter $AD FAMILY $fam is not $HASH_FAMILY ($FAMILY_ID); not deploying GnosisRangeVerifier"
case "$PS" in "zisk-pilfflonk-$HASH_FAMILY-"*) ;; *) die "adapter proofSystem $PS is not $HASH_FAMILY pilfflonk; not deploying GnosisRangeVerifier" ;; esac
[ "$pw" = "$PROOF_WORDS" ] && [ "$azv" = "$(lc "$ZV")" ] || die "adapter readback: proofWords $pw zisk $azv; not deploying GnosisRangeVerifier"
echo "checks passed before GnosisRangeVerifier: rootC $zrc, VERSION $zver, family $HASH_FAMILY"
echo "ZiskVerifierAdapter $AD proofWords=$pw proofSystem=$PS tx $(field "$AD_OUT" txHash)"

if [ -n "$AB_PROGRAM" ]; then
  MANIFEST="$C/airbender/setup.json"
  if [ -n "$AB_SD" ]; then SD_OUT="$(reuse AirbenderSetupData "$AB_SD")"; else SD_OUT="$(deploy AirbenderSetupData "")"; fi
  SD="$(field "$SD_OUT" contractAddress)"
  SD_HASH="$(lc "$(cast codehash --rpc-url "$RPC" "$SD")")"
  [ "$SD_HASH" = "$(lc "$(jq -r .contract.runtime_hash "$MANIFEST")")" ] || die "setup data $SD code hash $SD_HASH is not the manifest's"
  if [ -n "$AB_NR" ]; then NR_OUT="$(reuse AirbenderNullRegistry "$AB_NR")"; else NR_OUT="$(deploy AirbenderNullRegistry "")"; fi
  NR="$(field "$NR_OUT" contractAddress)"
  FINAL_PC="$(jq -r .final_pc "$MANIFEST")"
  if [ -n "$AB_WV" ]; then WV_OUT="$(reuse GkrWhirVerifier "$AB_WV")"
  else WV_OUT="$(deploy GkrWhirVerifier "constructor(address,address,bytes32,uint32)" "$NR" "$SD" "$SD_HASH" "$FINAL_PC")"; fi
  WV="$(field "$WV_OUT" contractAddress)"
  AB_ROOT="$(lc "$(cast codehash --rpc-url "$RPC" "$WV")")"
  if [ -n "$AB_AA" ]; then AA_OUT="$(reuse "$AB_ADAPTER" "$AB_AA")"; else AA_OUT="$(deploy "$AB_ADAPTER" "constructor(address)" "$WV")"; fi
  AA="$(field "$AA_OUT" contractAddress)"
  [ "$(lc "$(call "$AA" 'wrapVerifier()(address)')")" = "$(lc "$WV")" ] || die "Airbender adapter $AA does not call $WV"
  ABPS="$(cast parse-bytes32-string "$(call "$AA" 'proofSystem()(bytes32)')")"
  echo "Airbender: setup data $SD, registry $NR, wrap verifier $WV (code hash $AB_ROOT), adapter $AA ($ABPS)"
  MULTI_SIG="constructor(uint64,(address,bytes32,bytes32,bytes32)[],uint256,address,uint64,bytes32,bytes32)"
  LEGS="[($AD,$PROGRAM_VK,$ROOT_C,$REC_VK),($AA,$AB_PROGRAM,$AB_ROOT,0x$(printf '%064d' 0))]"
  RV_OUT="$(deploy GnosisRangeVerifierMulti "$MULTI_SIG" "$SOURCE_CHAIN_ID" "$LEGS" 2 "$POSTER" "$AN" "$AH" "$AS")"
  RV="$(field "$RV_OUT" contractAddress)"
  chk() { local got; got="$(lc "$(call "$RV" "$1" | awk '{print $1}')")"; [ "$got" = "$(lc "$2")" ] || die "range verifier $1 = $got, want $2"; }
  chk 'chainId()(uint64)' "$SOURCE_CHAIN_ID"
  chk 'legCount()(uint256)' 2
  chk 'threshold()(uint256)' 2
  chk 'poster()(address)' "$POSTER"
  chk 'terminalNumber()(uint64)' "$AN"
  chk 'terminalHash()(bytes32)' "$AH"
  chk 'terminalStateRoot()(bytes32)' "$AS"
  for i in 0 1; do
    got="$(lc "$(cast call --rpc-url "$RPC" "$RV" 'leg(uint256)((address,bytes32,bytes32,bytes32))' "$i" | tr -d ' ')")"
    want="$(lc "$(jq -r ".[$i]" <<<"[\"($AD,$PROGRAM_VK,$ROOT_C,$REC_VK)\",\"($AA,$AB_PROGRAM,$AB_ROOT,0x$(printf '%064d' 0))\"]")")"
    [ "$got" = "$want" ] || die "range verifier leg $i = $got, want $want"
  done
  RPS="2 of 2: $PS + $ABPS"
  echo "GnosisRangeVerifierMulti $RV legs 2 threshold 2 terminal=$AN tx $(field "$RV_OUT" txHash)"
else
  GRV_SIG="constructor(uint64,bytes32,bytes32,bytes32,address,address,uint64,bytes32,bytes32)"
  RV_OUT="$(deploy GnosisRangeVerifier "$GRV_SIG" "$SOURCE_CHAIN_ID" "$PROGRAM_VK" "$ROOT_C" "$REC_VK" "$AD" "$POSTER" "$AN" "$AH" "$AS")"
  RV="$(field "$RV_OUT" contractAddress)"
  chk() { local got; got="$(lc "$(call "$RV" "$1" | awk '{print $1}')")"; [ "$got" = "$(lc "$2")" ] || die "range verifier $1 = $got, want $2"; }
  chk 'chainId()(uint64)' "$SOURCE_CHAIN_ID"
  chk 'programVK()(bytes32)' "$PROGRAM_VK"
  chk 'rootC()(bytes32)' "$ROOT_C"
  chk 'recurserVK()(bytes32)' "$REC_VK"
  chk 'verifier()(address)' "$AD"
  chk 'poster()(address)' "$POSTER"
  chk 'terminalNumber()(uint64)' "$AN"
  chk 'terminalHash()(bytes32)' "$AH"
  chk 'terminalStateRoot()(bytes32)' "$AS"
  RPS="$(cast parse-bytes32-string "$(call "$RV" 'proofSystem()(bytes32)')")"
  [ "$RPS" = "$PS" ] || die "range verifier proofSystem $RPS != adapter $PS"
  echo "GnosisRangeVerifier $RV proofSystem=$RPS terminal=$AN tx $(field "$RV_OUT" txHash)"
fi
tx() { jq -c "{address: .contractAddress, txHash, blockNumber, gasUsed, effectiveGasPrice}" <<<"$1"; }
jq -n --argjson zv "$(tx "$ZV_OUT")" --argjson ad "$(tx "$AD_OUT")" --argjson rv "$(tx "$RV_OUT")" \
  --arg poster "$POSTER" --arg lvk "$PROGRAM_VK" --arg lrc "$ROOT_C" --arg rvk "$REC_VK" --arg elf "$ELF_SHA" \
  --arg zisk "$zver" --arg ps "$PS" --arg ah "$AH" --arg as "$AS" --arg src "$ANCHOR_SRC" --arg at "$STAMP" --arg chain "$CHAIN" --arg etx "$EXPLORER_TX" \
  --argjson an "$AN" --argjson cid "$cid" --argjson scid "$SOURCE_CHAIN_ID" '{
    chain: $chain, chainId: $cid, explorerTx: $etx, deployedAt: $at, sourceChainId: $scid, poster: $poster,
    ziskVerifier: $zv, verifier: $ad, rangeVerifier: $rv, verifierKind: $ps, ziskVersion: $zisk,
    guestElfSha256: $elf, programVK: $lvk, rootC: $lrc, recurserVK: $rvk,
    anchor: {number: $an, hash: $ah, stateRoot: $as, source: $src}}' > "$OUT"
if [ -n "$AB_PROGRAM" ]; then
  jq --argjson sd "$(tx "$SD_OUT")" --argjson nr "$(tx "$NR_OUT")" --argjson wv "$(tx "$WV_OUT")" --argjson aa "$(tx "$AA_OUT")" \
    --arg prog "$AB_PROGRAM" --arg root "$AB_ROOT" --arg ps "$ABPS" \
    '. + {threshold: 2, airbender: {setupData: $sd, registry: $nr, wrapVerifier: $wv, verifier: $aa, programVK: $prog, rootC: $root, proofSystem: $ps}}' \
    "$OUT" > "$OUT.tmp" && mv "$OUT.tmp" "$OUT"
fi

link() {  # link TEMPLATE PLACEHOLDER VALUE
  if [ -n "$1" ]; then printf '[`%s`](%s)' "$3" "${1//$2/$3}"; else printf '`%s`' "$3"; fi
}
row() {  # row NAME ADDRESS SIGNER_JSON
  [ "$(field "$3" txHash)" != reused ] || { printf '| %s | %s, reused (deployed earlier) |\n' "$1" "$(link "$EXPLORER_ADDR" '<address>' "$2")"; return; }
  printf '| %s | %s, tx %s, block %s, gas %s |\n' "$1" "$(link "$EXPLORER_ADDR" '<address>' "$2")" \
    "$(link "$EXPLORER_TX" '<hash>' "$(field "$3" txHash)")" "$(field "$3" blockNumber)" "$(field "$3" gasUsed)"
}
ab_rows() {
  row AirbenderSetupData "$SD" "$SD_OUT"; row AirbenderNullRegistry "$NR" "$NR_OUT"; row GkrWhirVerifier "$WV" "$WV_OUT"
  row "$AB_ADAPTER" "$AA" "$AA_OUT"; row GnosisRangeVerifierMulti "$RV" "$RV_OUT"
}
ab_ctor() {
  printf '| Wrap verifier constructor | registry `%s`, setup `%s`, setupHash `%s`, finalPc %s; code hash (Airbender rootC) `%s` |\n' "$NR" "$SD" "$SD_HASH" "$FINAL_PC" "$AB_ROOT"
  printf '| Range verifier constructor | 2 of 2; chainId %s; ZisK leg (`%s`, programVK `%s`, rootC `%s`, recurserVK `%s`); Airbender leg (`%s`, programVK `%s`, rootC `%s`, no aggregate key); poster `%s`, anchor %s `%s` stateRoot `%s` |' \
    "$SOURCE_CHAIN_ID" "$AD" "$PROGRAM_VK" "$ROOT_C" "$REC_VK" "$AA" "$AB_PROGRAM" "$AB_ROOT" "$POSTER" "$AN" "$AH" "$AS"
}
record() {
  cat <<EOF

## $STAMP $CHAIN ($cid)

| Item | Value |
|---|---|
$(row ZiskVerifier "$ZV" "$ZV_OUT")
$(row ZiskVerifierAdapter "$AD" "$AD_OUT")
$( if [ -n "$AB_PROGRAM" ]; then ab_rows; else row GnosisRangeVerifier "$RV" "$RV_OUT"; fi )
| Adapter constructor | ziskVerifier \`$ZV\` |
$( if [ -n "$AB_PROGRAM" ]; then ab_ctor; else printf '| Range verifier constructor | chainId %s, programVK `%s`, rootC `%s`, recurserVK `%s`, verifier `%s`, poster `%s`, anchor %s `%s` stateRoot `%s` |' "$SOURCE_CHAIN_ID" "$PROGRAM_VK" "$ROOT_C" "$REC_VK" "$AD" "$POSTER" "$AN" "$AH" "$AS"; fi )
| Guest ELF sha256 | \`$ELF_SHA\`$( [ "$ELF_SHA" = "$GATED_ELF" ] && printf "; rollup guest program ebe6c54c (Gnosis ranges and EEZ batches)" ) |
| ZisK | verifier VERSION $zver, proofSystem $PS, family $HASH_FAMILY |$( [ -z "$AB_PROGRAM" ] || printf '\n| Airbender | proofSystem %s, zksync-airbender 7c1e269 (PR #609 head)%s, pessimistic conjecture |' "$ABPS" "$( [ "$AB_ADAPTER" = AirbenderVerifierAdapter ] || printf ' with PR #586 aggregation, two 5-block batches per range' )" )
| Journal | Resume journal \`$(basename "$JDIR")\` kept on the deploying machine, not in the tree |
| Anchor source | $ANCHOR_REC |
| Explorer source verification | Not submitted |
EOF
}
[ "$TREE_RECORD" -eq 0 ] || RECORDS+=("$ROOT/docs/rollup/settlement_deployments.md")
for f in ${RECORDS[@]+"${RECORDS[@]}"}; do
  [ -f "$f" ] || printf '# Settlement deployments\n\nAppended by `rollup/scripts/deploy_settlement.sh`. No key material.\n' > "$f"
  record >> "$f"
done
echo "VERIFIER=$AD"
echo "RANGE_VERIFIER=$RV"
echo "deployment: $OUT"
