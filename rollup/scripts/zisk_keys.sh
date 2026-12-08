#!/usr/bin/env bash
# Writes keys.json from a ZisK home.
set -euo pipefail

ZISK_VERSION="${ZISK_VERSION:-1.4.0-alpha}"
ZISK_TAG="v${ZISK_VERSION}"

usage() {
  cat <<EOF
usage: zisk_keys.sh --out keys.json --elf ELF
         (--block-proof FILE | --program-verkey FILE | setup -e)
         (--fold-proof FILE | --recurser-verkey FILE | --recurser-id ID | --aggregation-toml TOML)
         [--zisk-home DIR] [--proving-key DIR] [--root-c-verkey FILE] [--hash blake3|poseidon1]
         [--proving-key-snark DIR | --pilfflonk-vkey FILE]
         [--zisk-cli PATH] [--zisk-verifier-sol FILE | --no-sol-check] [--dry-run]
         [--prune [--keep-keys OLD_keys.json]]
ZisK $ZISK_TAG (env ZISK_VERSION overrides), final SNARK pilfflonk.
  --elf               guest ELF (required, gives guestElfSha256)
  --block-proof        program VK from a block proof file (words 3..6; word 2 must be 1); no setup; the proof is not verified here
  --program-verkey       program VK from this 32-byte verkey.bin; no setup
                      neither: runs \`setup -e ELF [-k PK]\` (writes about 83 GB .consttree; avoid on a GPU box)
  --fold-proof        recurser VK from a fold STARK proof file (words 3..6; word 2 must be 0)
  --recurser-verkey   recurser VK from this 32-byte verkey.bin
  --recurser-id       recurser VK from <zisk home>/recurser/provingKey/recurser/<ID>/ (written by aggregate -g)
  --aggregation-toml  runs \`setup --aggregation TOML [-k PK]\` and reads the recurser verkey
  --zisk-home         ZISK_HOME (default \$ZISK_HOME, else ~/.zisk)
  --proving-key       proving key dir, passed as -k (default <zisk home>/provingKey, not passed)
  --root-c-verkey     rootC verkey (.bin or 4-element .json); default under the proving key
  --hash              key family (default blake3)
  --proving-key-snark pilfflonk key dir (default <zisk home>/provingKeySnark)
  --pilfflonk-vkey    pilfflonk.vkey.json (default <proving key snark>/final/provingKey/final/pilfflonk/pilfflonk.vkey.json)
  --zisk-cli          cargo-zisk (default: cargo-zisk on PATH)
  --zisk-verifier-sol pinned ZiskVerifier.sol for the rootC cross-check (default contracts/lib/zisk-contracts/<hash>/)
  --no-sol-check      skip the rootC cross-check
  --dry-run           print the commands and paths, run nothing
  --prune             after writing keys.json, delete per-guest files of retired guest programs:
                      program cache sets (<Hash ID>_*_gpu.bin, .verkey.bin) and recurser dirs whose VK is
                      neither this program's nor --keep-keys'; and every *.consttree under the proving key
                      (CPU setup output; GPU proving reads .const_gpu)
  --keep-keys         keys.json of the guest program it replaces (one rollback generation), kept by --prune
Path rules (zisk $ZISK_TAG, measured on the GPU box):
  program VK     \${ZISK_CACHE_DIR:-\$ZISK_HOME/cache}/<Hash ID>_<keyhash>_<rows>_<hash>_2_2.verkey.bin
  rootC  <proving key>/zisk/vadcop_final/vadcop_final.verkey.bin (or .json)
  recurser VK \$ZISK_HOME/recurser/provingKey/recurser/<Recurser ID>/recurser_aggregator.verkey.bin
  STARK proof flat u64 LE words: [0] minimal [1] n_publics [2] block-proof flag [3..6] programVK [7..70] user slots
  verkey.bin is 4 u64 little-endian; bytes32 = each limb big-endian, limb 0 first.
  pilfflonkVk is the sha256 of the pilfflonk.vkey.json bytes.
EOF
  exit 2
}

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT="" ELF="" BLOCK_PROOF="" PROGRAM_VK_FILE="" FOLD_PROOF="" TOML="" REC_VK_FILE="" REC_ID="" ZH="${ZISK_HOME:-$HOME/.zisk}"
PK="" ROOTC_FILE="" HASH=blake3 PKS="" PF_VK="" CLI=cargo-zisk SOL="" SOLCHECK=1 DRY=0 PRUNE=0 KEEP_KEYS=""
while [ $# -gt 0 ]; do
  case "$1" in
    --out) OUT="$2"; shift 2 ;;
    --elf) ELF="$2"; shift 2 ;;
    --block-proof) BLOCK_PROOF="$2"; shift 2 ;;
    --program-verkey) PROGRAM_VK_FILE="$2"; shift 2 ;;
    --fold-proof) FOLD_PROOF="$2"; shift 2 ;;
    --aggregation-toml) TOML="$2"; shift 2 ;;
    --recurser-verkey) REC_VK_FILE="$2"; shift 2 ;;
    --recurser-id) REC_ID="$2"; shift 2 ;;
    --zisk-home) ZH="$2"; shift 2 ;;
    --proving-key) PK="$2"; shift 2 ;;
    --root-c-verkey) ROOTC_FILE="$2"; shift 2 ;;
    --hash) HASH="$2"; shift 2 ;;
    --proving-key-snark) PKS="$2"; shift 2 ;;
    --pilfflonk-vkey) PF_VK="$2"; shift 2 ;;
    --zisk-cli) CLI="$2"; shift 2 ;;
    --zisk-verifier-sol) SOL="$2"; shift 2 ;;
    --no-sol-check) SOLCHECK=0; shift ;;
    --dry-run) DRY=1; shift ;;
    --prune) PRUNE=1; shift ;;
    --keep-keys) KEEP_KEYS="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) echo "zisk_keys: unknown argument $1" >&2; usage ;;
  esac
done
die() { echo "zisk_keys: $*" >&2; exit 1; }
warn() { echo "zisk_keys: WARNING: $*" >&2; }
[ -n "$OUT" ] || usage
[ -n "$ELF" ] || usage
case "$HASH" in blake3|poseidon1) ;; *) die "--hash must be blake3 or poseidon1, got '$HASH'" ;; esac
[ -z "$BLOCK_PROOF" ] || [ -z "$PROGRAM_VK_FILE" ] || die "give --block-proof or --program-verkey, not both"
n=0; for v in "$FOLD_PROOF" "$REC_VK_FILE" "$REC_ID" "$TOML"; do [ -z "$v" ] || n=$((n + 1)); done
[ "$n" = 1 ] || die "give exactly one of --fold-proof, --recurser-verkey, --recurser-id, --aggregation-toml"
[ -f "$ELF" ] || die "no ELF at $ELF"
[ -z "$KEEP_KEYS" ] || [ "$PRUNE" = 1 ] || die "--keep-keys needs --prune"
[ -z "$KEEP_KEYS" ] || [ -f "$KEEP_KEYS" ] || die "no keys file at $KEEP_KEYS"

export ZISK_HOME="$ZH"
CACHE="${ZISK_CACHE_DIR:-$ZH/cache}"
PK_DIR="${PK:-$ZH/provingKey}"
PKS="${PKS:-$ZH/provingKeySnark}"
PF_VK="${PF_VK:-$PKS/final/provingKey/final/pilfflonk/pilfflonk.vkey.json}"
SOL="${SOL:-$ROOT/contracts/lib/zisk-contracts/$HASH/ZiskVerifier.sol}"
KARG=()
[ -z "$PK" ] || KARG=(-k "$PK")
if [ -z "$ROOTC_FILE" ]; then
  ROOTC_FILE="$PK_DIR/zisk/vadcop_final/vadcop_final.verkey.bin"
  [ -f "$ROOTC_FILE" ] || ROOTC_FILE="${ROOTC_FILE%.bin}.json"
fi
[ -z "$REC_ID" ] || REC_VK_FILE="$ZH/recurser/provingKey/recurser/$REC_ID/recurser_aggregator.verkey.bin"
LOGDIR="$(dirname "$OUT")"
STEM="$LOGDIR/$(basename "$OUT" .json)"

# 32-byte verkey.bin -> 0x bytes32
vk_bin() {
  [ "$(stat -c %s "$1")" = 32 ] || die "$1 is not 32 bytes"
  echo "0x$(od -An -v -t x8 -N32 --endian=little "$1" | tr -d ' \n')"
}
# four decimal u64 limbs -> 0x bytes32
vk_limbs() {
  [ $# = 4 ] || die "expected 4 limbs, got $#"
  printf '0x%016x%016x%016x%016x\n' "$@"
}
vk_file() {
  case "$1" in
    *.json) mapfile -t l < <(tr -cs '0-9' '\n' <"$1" | grep -v '^$'); vk_limbs "${l[@]}" ;;
    *) vk_bin "$1" ;;
  esac
}
# STARK proof file, expected block-proof flag -> programVK (words 3..6)
vk_proof() {
  local f=$1 flag=$2 w
  [ -f "$f" ] || die "no proof file $f"
  [ "$(stat -c %s "$f")" -ge 568 ] || die "$f is too short for a STARK proof"
  mapfile -t w < <(od -An -v -t u8 -N 56 --endian=little "$f" | tr -s ' ' '\n' | grep -v '^$')
  [ "${#w[@]}" = 7 ] || die "cannot read the header words of $f"
  [ "${w[1]}" = 69 ] || die "$f: n_publics is ${w[1]}, expected 69 (not a $ZISK_TAG STARK proof?)"
  [ "${w[2]}" = "$flag" ] || die "$f: block-proof flag is ${w[2]}, expected $flag ($([ "$flag" = 1 ] && echo block || echo fold) proof)"
  vk_limbs "${w[3]}" "${w[4]}" "${w[5]}" "${w[6]}"
}
strip_ansi() { sed -E 's/\x1b\[[0-9;]*m//g'; }

run_setup() {
  local tag="$1"; shift
  local log="$STEM.setup-$tag.log"
  "$CLI" setup "$@" >"$log" 2>&1 || { tail -20 "$log" >&2; die "$CLI setup $* failed, log $log"; }
  echo "$log"
}
check_cli() {
  local v
  v="$("$CLI" --version 2>/dev/null)" || die "$CLI --version failed"
  [[ "$v" == *" $ZISK_VERSION"* ]] || die "$CLI is not ZisK $ZISK_VERSION: '$v'"
}

if [ "$DRY" = 1 ]; then
  echo "export ZISK_HOME=$ZH"
  if [ -n "$BLOCK_PROOF" ]; then echo "program VK      <- $BLOCK_PROOF words 3..6"
  elif [ -n "$PROGRAM_VK_FILE" ]; then echo "program VK      <- $PROGRAM_VK_FILE"
  else
    echo "$CLI setup -e $ELF ${KARG[*]}"
    echo "program VK      <- $CACHE/<Hash ID>_*_${HASH}_*.verkey.bin"
  fi
  echo "rootC   <- $ROOTC_FILE (cross-check $([ "$SOLCHECK" = 1 ] && echo "$SOL" || echo off))"
  if [ -n "$FOLD_PROOF" ]; then echo "recurser VK  <- $FOLD_PROOF words 3..6"
  elif [ -n "$REC_VK_FILE" ]; then echo "recurser VK  <- $REC_VK_FILE"
  else
    echo "$CLI setup --aggregation $TOML ${KARG[*]}"
    echo "recurser VK  <- $ZH/recurser/provingKey/recurser/<Recurser ID>/recurser_aggregator.verkey.bin"
  fi
  echo "pilfflonkVk  <- sha256 $PF_VK"
  echo "keys.json    -> $OUT (zisk $ZISK_VERSION, hash $HASH, snark pilfflonk)"
  exit 0
fi

[ -f "$PF_VK" ] || die "no pilfflonk vkey at $PF_VK (install the pilfflonk SNARK key or give --pilfflonk-vkey)"
mkdir -p "$LOGDIR"
marker="$STEM.setup-start"
: >"$marker"

if [ -n "$BLOCK_PROOF" ]; then
  PROGRAM_VK="$(vk_proof "$BLOCK_PROOF" 1)"; PROGRAM_VK_SRC="$BLOCK_PROOF"
else
  if [ -z "$PROGRAM_VK_FILE" ]; then
    check_cli
    log="$(run_setup guest -e "$ELF" "${KARG[@]}")"
    hid="$(strip_ansi <"$log" | sed -n 's/.*Hash ID: *\([0-9a-fA-F]\+\).*/\1/p' | tail -1)"
    if [ -n "$hid" ]; then
      mapfile -t m < <(find "$CACHE" -maxdepth 1 -name "${hid}_*_${HASH}_*.verkey.bin" 2>/dev/null)
    else
      mapfile -t m < <(find "$CACHE" -maxdepth 1 -name "*_${HASH}_*.verkey.bin" -newer "$marker" 2>/dev/null)
    fi
    [ "${#m[@]}" = 1 ] || die "need exactly one $HASH program verkey in $CACHE (hash id '${hid:-none}'), found ${#m[@]}; log $log"
    PROGRAM_VK_FILE="${m[0]}"
    [ -f "$PROGRAM_VK_FILE" ] || die "no program verkey in $CACHE (hash id '${hid:-}'), log $log"
  fi
  PROGRAM_VK="$(vk_bin "$PROGRAM_VK_FILE")"; PROGRAM_VK_SRC="$PROGRAM_VK_FILE"
fi

[ -f "$ROOTC_FILE" ] || die "no rootC verkey at $ROOTC_FILE"
ROOTC="$(vk_file "$ROOTC_FILE")"
if [ "$SOLCHECK" = 0 ]; then :
elif [ -f "$SOL" ]; then
  mapfile -t sl < <(grep -A8 'function getRootCVadcopFinal' "$SOL" | grep -o 'uint64([0-9]*)' | sed 's/^uint64(\(.*\))$/\1/')
  if [ "${#sl[@]}" = 4 ]; then
    SOLC="$(vk_limbs "${sl[@]}")"
    [ "$SOLC" = "$ROOTC" ] || die "rootC $ROOTC != getRootCVadcopFinal() $SOLC in $SOL (--no-sol-check to skip)"
  else
    warn "cannot read getRootCVadcopFinal() limbs from $SOL"
  fi
else
  warn "no $SOL (run contracts/script/fetch_deps.sh); rootC not cross-checked"
fi

if [ -n "$FOLD_PROOF" ]; then
  REC_VK="$(vk_proof "$FOLD_PROOF" 0)"; REC_SRC="$FOLD_PROOF"
else
  if [ -n "$TOML" ]; then
    check_cli
    log="$(run_setup recurser --aggregation "$TOML" "${KARG[@]}")"
    rid="$(strip_ansi <"$log" | sed -n 's/.*[Rr]ecurser ID: *\([0-9A-Za-z_-]\+\).*/\1/p' | tail -1)"
    if [ -n "$rid" ]; then
      REC_VK_FILE="$ZH/recurser/provingKey/recurser/$rid/recurser_aggregator.verkey.bin"
    else
      mapfile -t m < <(find "$ZH/recurser" -name recurser_aggregator.verkey.bin -newer "$marker" 2>/dev/null)
      [ "${#m[@]}" = 1 ] || die "no Recurser ID in $log and ${#m[@]} recurser verkeys written by this setup"
      REC_VK_FILE="${m[0]}"
    fi
  fi
  [ -f "$REC_VK_FILE" ] || die "no recurser verkey at '$REC_VK_FILE'"
  REC_VK="$(vk_bin "$REC_VK_FILE")"; REC_SRC="$REC_VK_FILE"
fi
rm -f "$marker"

SHA="0x$(sha256sum "$ELF" | cut -d' ' -f1)"
PFH="0x$(sha256sum "$PF_VK" | cut -d' ' -f1)"
jq -n --arg z "$ZISK_VERSION" --arg h "$HASH" --arg sha "$SHA" --arg l "$PROGRAM_VK" --arg r "$ROOTC" --arg a "$REC_VK" \
  --arg p "$PFH" \
  '{zisk:$z,hash:$h,guestElfSha256:$sha,programVK:$l,rootC:$r,recurserVK:$a,snark:"pilfflonk",pilfflonkVk:$p}' >"$OUT"
echo "programVK $PROGRAM_VK  <- $PROGRAM_VK_SRC"
echo "rootC     $ROOTC  <- $ROOTC_FILE"
echo "recurserVK    $REC_VK  <- $REC_SRC"
echo "pilfflonkVk   $PFH  <- $PF_VK"
echo "keys.json: $OUT"

[ "$PRUNE" = 1 ] || exit 0
keep_p=("$PROGRAM_VK") keep_r=("$REC_VK")
if [ -n "$KEEP_KEYS" ]; then
  keep_p+=("$(jq -r '.programVK // empty' "$KEEP_KEYS")")
  keep_r+=("$(jq -r '.recurserVK // empty' "$KEEP_KEYS")")
fi
kept() {  # vk list...
  local v=${1,,} k; shift
  for k in "$@"; do [ "$v" = "${k,,}" ] && return 0; done
  return 1
}
for f in "$CACHE"/*_"$HASH"_*.verkey.bin; do
  [ -f "$f" ] && [ "$(stat -c %s "$f")" = 32 ] || continue
  kept "$(vk_bin "$f")" "${keep_p[@]}" && continue
  rm -f -- "${f%.verkey.bin}_gpu.bin" "$f"
  echo "pruned program cache $(basename "${f%.verkey.bin}")"
done
for d in "$ZH"/recurser/provingKey/recurser/*/; do
  f="$d/recurser_aggregator.verkey.bin"
  [ -f "$f" ] && [ "$(stat -c %s "$f")" = 32 ] || continue
  kept "$(vk_bin "$f")" "${keep_r[@]}" && continue
  rm -rf -- "$d"
  echo "pruned recurser $(basename "$d")"
done
n=$(find "$PK_DIR" -name '*.consttree' | wc -l)
find "$PK_DIR" -name '*.consttree' -delete
echo "pruned $n .consttree files under $PK_DIR"
