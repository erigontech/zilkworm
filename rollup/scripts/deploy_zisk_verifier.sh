#!/usr/bin/env bash
# Deploys the ZisK verifier stack on anvil.
set -euo pipefail

ZISK_VERSION="${ZISK_VERSION:-1.4.0-alpha}"
ZISK_TAG="v${ZISK_VERSION}"

usage() {
  cat <<'EOF'
usage: deploy_zisk_verifier.sh --rpc-url URL --keys-json FILE --out FILE
         (--anchor-json FILE | --anchor-number N --anchor-hash 0x.. --anchor-state-root 0x..)
         [--chain-id N] [--poster ADDR] [--sender ADDR] [--kind zisk|mock]
  --rpc-url     local anvil (127.0.0.1 or localhost), must report chain id 31337
  --keys-json   keys.json from zisk_keys.sh
  --anchor-json file with number, hash, stateRoot
  --chain-id    source chain id baked into the range verifier (default 10200)
  --poster      submitter address (default: first anvil account)
  --sender      unlocked deployer account (default: first anvil account)
  --kind        zisk (default) deploys zisk-contracts/<family>/ZiskVerifier.sol (family from the
                contracts/foundry.toml zisk/ remapping) and the adapter; mock the local mock
  --out         deployment JSON written here
Use this wrapper, not forge script directly: it checks the RPC's real chain id.
Env passed to DeployZiskVerifier.s.sol: KEYS_JSON, DEPLOY_OUT (under contracts/deployments/),
VERIFIER_KIND, CHAIN_ID, POSTER, ANCHOR_NUMBER, ANCHOR_HASH, ANCHOR_STATE_ROOT, ZISK_VERSION_TAG.
EOF
  exit 2
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
C="$ROOT/contracts"
RPC="" KEYS="" OUT="" ANCHOR_JSON_IN="" AN="" AH="" AS="" CHAIN_ID=10200 POSTER="" SENDER="" KIND=zisk PRINT_FAMILY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --rpc-url) RPC="$2"; shift 2 ;;
    --keys-json) KEYS="$2"; shift 2 ;;
    --anchor-json) ANCHOR_JSON_IN="$2"; shift 2 ;;
    --anchor-number) AN="$2"; shift 2 ;;
    --anchor-hash) AH="$2"; shift 2 ;;
    --anchor-state-root) AS="$2"; shift 2 ;;
    --chain-id) CHAIN_ID="$2"; shift 2 ;;
    --poster) POSTER="$2"; shift 2 ;;
    --sender) SENDER="$2"; shift 2 ;;
    --kind) KIND="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --print-family) PRINT_FAMILY=1; shift ;;
    -h|--help) usage ;;
    *) echo "deploy_zisk_verifier: unknown argument $1" >&2; usage ;;
  esac
done
die() { echo "deploy_zisk_verifier: $*" >&2; exit 1; }
TOML="${FOUNDRY_TOML:-$C/foundry.toml}"
FAMILY="$(sed -n '/^\[profile\.default\]/,/^\[profile\.[a-z0-9]*\]$/{s#.*"zisk/=lib/zisk-contracts/\([a-z0-9]*\)/\?".*#\1#p}' "$TOML" | head -n 1)"
case "$FAMILY" in blake3|poseidon1) ;; *) die "cannot read the zisk/ family remapping from $TOML: '$FAMILY'" ;; esac
if [ "$PRINT_FAMILY" = 1 ]; then echo "$FAMILY"; exit 0; fi
[ -n "$RPC" ] && [ -n "$KEYS" ] && [ -n "$OUT" ] || usage
case "$KIND" in zisk|mock) ;; *) die "--kind must be zisk or mock" ;; esac

[[ "$RPC" =~ ^(https?|wss?)://(127\.0\.0\.1|localhost)(:[0-9]+)?(/.*)?$ ]] ||
  die "refusing non-local RPC $RPC (this increment deploys only to a local anvil)"
cid="$(cast chain-id --rpc-url "$RPC")" || die "no RPC at $RPC"
[ "$cid" = 31337 ] || die "refusing chain id $cid at $RPC (need 31337)"

[[ "$CHAIN_ID" =~ ^[1-9][0-9]*$ ]] || die "--chain-id must be a positive integer"
[ -f "$KEYS" ] || die "no keys.json at $KEYS"
for k in leafProgramVK leafRootC recurserVK; do
  v="$(jq -r ".$k // empty" "$KEYS")"
  [[ "$v" =~ ^0x[0-9a-fA-F]{64}$ ]] || die "keys.json $k is not a bytes32: '$v'"
done

if [ "$KIND" = zisk ]; then
  kh="$(jq -r '.hash // empty' "$KEYS")"
  [ -z "$kh" ] || [ "$kh" = "$FAMILY" ] || die "keys.json hash '$kh' != verifier family '$FAMILY'"
  kz="$(jq -r '.zisk // empty' "$KEYS")"
  [ -z "$kz" ] || [ "$kz" = "$ZISK_VERSION" ] || die "keys.json zisk '$kz' != $ZISK_VERSION"
fi

if [ -n "$ANCHOR_JSON_IN" ]; then
  [ -f "$ANCHOR_JSON_IN" ] || die "no anchor json at $ANCHOR_JSON_IN"
  AN="$(jq -r .number "$ANCHOR_JSON_IN")"; AH="$(jq -r .hash "$ANCHOR_JSON_IN")"; AS="$(jq -r .stateRoot "$ANCHOR_JSON_IN")"
fi
[[ "$AN" =~ ^[0-9]+$ ]] || die "anchor number missing or not decimal: '$AN'"
[[ "$AH" =~ ^0x[0-9a-fA-F]{64}$ ]] || die "anchor hash is not a bytes32: '$AH'"
[[ "$AS" =~ ^0x[0-9a-fA-F]{64}$ ]] || die "anchor state root is not a bytes32: '$AS'"

acct="$(cast rpc --rpc-url "$RPC" eth_accounts | jq -r '.[0]')"
SENDER="${SENDER:-$acct}"
POSTER="${POSTER:-$acct}"

"$C/script/fetch_deps.sh" >/dev/null

# forge fs_permissions allow only contracts/deployments.
run="deployments/run-$$"
mkdir -p "$C/$run"
trap 'rm -f "$C/$run/keys.json" "$C/$run/deployment.json"; rmdir "$C/$run" 2>/dev/null || true' EXIT
cp "$KEYS" "$C/$run/keys.json"

mkdir -p "$(dirname "$OUT")"
stem="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT" .json)"
log="$stem.forge.log"
(
  cd "$C"
  env KEYS_JSON="$run/keys.json" DEPLOY_OUT="$run/deployment.json" VERIFIER_KIND="$KIND" \
    CHAIN_ID="$CHAIN_ID" POSTER="$POSTER" ANCHOR_NUMBER="$AN" ANCHOR_HASH="$AH" ANCHOR_STATE_ROOT="$AS" \
    ZISK_VERSION_TAG="$ZISK_TAG" \
    FOUNDRY_BROADCAST="$stem.broadcast" \
    forge script script/DeployZiskVerifier.s.sol:DeployZiskVerifier \
    --rpc-url "$RPC" --broadcast --unlocked --sender "$SENDER"
) >"$log" 2>&1 || { tail -20 "$log" >&2; die "forge script failed, log $log"; }
cp "$C/$run/deployment.json" "$OUT"

rv="$(jq -r .rangeVerifier "$OUT")"
v="$(jq -r .verifier "$OUT")"
[ "$(cast code "$rv" --rpc-url "$RPC")" != 0x ] || die "no code at range verifier $rv"
ps="$(cast call "$rv" 'proofSystem()(bytes32)' --rpc-url "$RPC")"
tn="$(cast call "$rv" 'terminalNumber()(uint64)' --rpc-url "$RPC" | awk '{print $1}')"
[ "$tn" = "$AN" ] || die "terminalNumber $tn != anchor $AN"
if [ "$KIND" = zisk ]; then
  zv="$(jq -r .ziskVerifier "$OUT")"
  zver="$(cast call "$zv" 'VERSION()(string)' --rpc-url "$RPC" | tr -d '"')"
  [ "$zver" = "$ZISK_TAG" ] || die "ZiskVerifier VERSION $zver != $ZISK_TAG"
  case "$(cast parse-bytes32-string "$ps")" in *"-$FAMILY-"*) ;; *) die "proofSystem $(cast parse-bytes32-string "$ps") is not family $FAMILY" ;; esac
  rc="$(cast call "$zv" 'getRootCVadcopFinal()(bytes32)' --rpc-url "$RPC")"
  [ "${rc,,}" = "$(jq -r '.leafRootC | ascii_downcase' "$OUT")" ] || die "on-chain rootC $rc != keys.json leafRootC"
fi
echo "VERIFIER=$v"
echo "RANGE_VERIFIER=$rv"
echo "zisk=$ZISK_TAG family=$FAMILY verifierKind=$(jq -r .verifierKind "$OUT") proofSystem=$(cast parse-bytes32-string "$ps") terminalNumber=$tn"
echo "deployment: $OUT"
