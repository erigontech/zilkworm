#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# Tunnel throughput: scp 3 MB and 30 MB both ways, a timed leaf POST that the server refuses, zstd presence.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage: measure_tunnel.sh --workdir DIR [--prover-url URL] [--sample FILE.mfbd]
                         [--host H --port P --identity FILE --known-hosts FILE [--user U] [--cipher C] [--remote-dir D]]
  --workdir DIR     local scratch for the test files (created)
  --prover-url URL  the tunnel's local end (default http://127.0.0.1:8080)
  --sample FILE     an MFBD to POST and to compress (default: 30 MB of random bytes)
  --host ...        the GPU box for the scp legs; without --host the scp legs are skipped
  --remote-dir D    remote scratch, relative to the remote home (default z6m_measure_tunnel), removed after
Prints one table row per leg; the POST uses a wrong elfSha256, so the server reads the body and answers 400.
EOF
  exit 2
}

WORK="" URL="http://127.0.0.1:8080" SAMPLE="" HOST="" PORT=22 IDENTITY="" KNOWN="" USER_NAME=root CIPHER="" RDIR=z6m_measure_tunnel
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || usage
  case "$1" in
    --workdir) WORK="$2" ;;
    --prover-url) URL="$2" ;;
    --sample) SAMPLE="$2" ;;
    --host) HOST="$2" ;;
    --port) PORT="$2" ;;
    --identity) IDENTITY="$2" ;;
    --known-hosts) KNOWN="$2" ;;
    --user) USER_NAME="$2" ;;
    --cipher) CIPHER="$2" ;;
    --remote-dir) RDIR="$2" ;;
    *) usage ;;
  esac
  shift 2
done
die() { echo "measure_tunnel: $*" >&2; exit 2; }
[ -n "$WORK" ] || usage
[[ "$RDIR" =~ ^[A-Za-z0-9._/-]+$ && "$RDIR" != /* && "$RDIR" != *..* ]] || die "bad --remote-dir '$RDIR'"
[ -z "$CIPHER" ] || [[ "$CIPHER" =~ ^[a-z0-9@.+-]+$ ]] || die "bad --cipher '$CIPHER'"
[ -z "$SAMPLE" ] || [ -f "$SAMPLE" ] || die "--sample $SAMPLE is not a file"
command -v curl >/dev/null || die "curl not found"
mkdir -p "$WORK"

now_ms() { date +%s%3N; }
row() { printf '| %s | %s | %s | %s |\n' "$1" "$2" "$3" "$4"; }
mbps() { awk -v b="$1" -v ms="$2" 'BEGIN { v = 0; if (ms > 0) v = b / 1048576 / (ms / 1000); printf "%.1f", v }'; }

head -c $((3 << 20)) /dev/urandom >"$WORK/m3.bin"
if [ -n "$SAMPLE" ]; then cp "$SAMPLE" "$WORK/m30.bin"; else head -c $((30 << 20)) /dev/urandom >"$WORK/m30.bin"; fi

echo "| leg | bytes | ms | MB/s |"
echo "|---|---|---|---|"
if [ -n "$HOST" ]; then
  [ -f "$IDENTITY" ] && [ -f "$KNOWN" ] || die "--host needs --identity and --known-hosts files"
  [[ "$HOST" =~ ^[A-Za-z0-9.:_-]+$ ]] || die "bad --host '$HOST'"
  SSHO=(-F /dev/null -i "$IDENTITY" -o IdentitiesOnly=yes -o "UserKnownHostsFile=$KNOWN" -o BatchMode=yes -o Compression=no)
  [ -z "$CIPHER" ] || SSHO+=(-c "$CIPHER")
  ssh "${SSHO[@]}" -p "$PORT" "$USER_NAME@$HOST" "mkdir -p '$RDIR'"
  for f in m3.bin m30.bin; do
    b=$(stat -c %s "$WORK/$f")
    t=$(now_ms); scp -q "${SSHO[@]}" -P "$PORT" "$WORK/$f" "$USER_NAME@$HOST:$RDIR/$f"; ms=$(($(now_ms) - t))
    row "scp up $f" "$b" "$ms" "$(mbps "$b" "$ms")"
    t=$(now_ms); scp -q "${SSHO[@]}" -P "$PORT" "$USER_NAME@$HOST:$RDIR/$f" "$WORK/$f.back"; ms=$(($(now_ms) - t))
    row "scp down $f" "$b" "$ms" "$(mbps "$b" "$ms")"
    cmp -s "$WORK/$f" "$WORK/$f.back" || die "$f came back different"
  done
  ssh "${SSHO[@]}" -p "$PORT" "$USER_NAME@$HOST" "rm -rf '$RDIR'"
  NEG=$(ssh "${SSHO[@]}" -o LogLevel=DEBUG1 -p "$PORT" "$USER_NAME@$HOST" true 2>&1 | sed -n 's/.*kex: server->client cipher: \([^ ]*\).*/\1/p' | head -1)
  echo "negotiated cipher: ${NEG:-unknown}"
fi

ZERO="0x$(printf '0%.0s' $(seq 64))"
post() {
  local file=$1 enc=$2 hdr=()
  [ -z "$enc" ] || hdr=(-H "Content-Encoding: $enc")
  curl -s -o "$WORK/post.out" -w '%{http_code} %{time_total} %{size_upload}\n' -X POST -H 'Content-Type: application/octet-stream' \
    "${hdr[@]}" --data-binary @"$file" "$URL/v1/leaf?prover=zisk&chainId=100&block=1&elfSha256=$ZERO"
}
read -r code secs up < <(post "$WORK/m30.bin" "")
ms=$(awk -v s="$secs" 'BEGIN { printf "%d", s * 1000 }')
row "POST raw (HTTP $code)" "$up" "$ms" "$(mbps "$up" "$ms")"
grep -q "differs from the server" "$WORK/post.out" || echo "note: expected a 400 elfSha256 refusal, got: $(head -c 200 "$WORK/post.out")"

HEALTH=$(curl -s "$URL/v1/health" || true)
SERVER_ZSTD=no
grep -q '"encodings":\[[^]]*"zstd"' <<<"$HEALTH" && SERVER_ZSTD=yes
LOCAL_ZSTD=no
command -v zstd >/dev/null && LOCAL_ZSTD=yes
if [ "$LOCAL_ZSTD" = yes ] && [ "$SERVER_ZSTD" = yes ]; then
  t=$(now_ms); zstd -q -3 -f "$WORK/m30.bin" -o "$WORK/m30.zst"; cms=$(($(now_ms) - t))
  read -r code secs up < <(post "$WORK/m30.zst" zstd)
  ms=$(awk -v s="$secs" 'BEGIN { printf "%d", s * 1000 }')
  row "POST zstd -3 (HTTP $code, compress $cms ms)" "$up" "$ms" "$(mbps "$up" "$ms")"
fi
echo "zstd: server ${SERVER_ZSTD}, local zstd binary ${LOCAL_ZSTD}"
