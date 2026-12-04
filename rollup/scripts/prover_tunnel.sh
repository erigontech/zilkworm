#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# SSH tunnel to the GPU proving server.
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
usage: prover_tunnel.sh --host H --port P --identity FILE --known-hosts FILE [options]
  --local-port N      local end, 127.0.0.1:N (default 8080)
  --remote-port N     z6m_prove_server port on the GPU box's 127.0.0.1 (default 8080)
  --user U            ssh user (default root)
  --log FILE          append log lines here (default stderr only)
  --backoff-s N       first restart delay (default 1), doubled up to --max-backoff-s (default 60)
  --max-restarts N    stop after N restarts (default 0: never)
  --ssh CMD           ssh binary (default ssh on PATH)
  --cipher C          force this ssh cipher, e.g. aes128-gcm@openssh.com (default: ssh's choice)
Compression stays off (request bodies are zstd). The negotiated cipher is logged per connection.
EOF
  exit 2
}

HOST="" PORT="" IDENTITY="" KNOWN="" LPORT=8080 RPORT=8080 USER_NAME=root LOG="" BACKOFF0=1 MAXBACK=60 MAXRESTART=0 SSH=ssh CIPHER=""
while [ $# -gt 0 ]; do
  [ $# -ge 2 ] || usage
  case "$1" in
    --host) HOST="$2" ;;
    --port) PORT="$2" ;;
    --identity) IDENTITY="$2" ;;
    --known-hosts) KNOWN="$2" ;;
    --local-port) LPORT="$2" ;;
    --remote-port) RPORT="$2" ;;
    --user) USER_NAME="$2" ;;
    --log) LOG="$2" ;;
    --backoff-s) BACKOFF0="$2" ;;
    --max-backoff-s) MAXBACK="$2" ;;
    --max-restarts) MAXRESTART="$2" ;;
    --ssh) SSH="$2" ;;
    --cipher) CIPHER="$2" ;;
    *) usage ;;
  esac
  shift 2
done

die() { echo "prover_tunnel: $*" >&2; [ -z "$LOG" ] || echo "$(date -u +%FT%TZ) error: $*" >>"$LOG"; exit 2; }
log() { local l; l="$(date -u +%FT%TZ) $*"; echo "$l" >&2; [ -z "$LOG" ] || echo "$l" >>"$LOG"; }
isnum() { [[ "$1" =~ ^[0-9]+$ ]]; }

[ -n "$HOST" ] && [ -n "$PORT" ] && [ -n "$IDENTITY" ] && [ -n "$KNOWN" ] || usage
[[ "$HOST" =~ ^[A-Za-z0-9.:_-]+$ ]] || die "bad --host '$HOST'"
[[ "$USER_NAME" =~ ^[a-z_][a-z0-9_-]*$ ]] || die "bad --user '$USER_NAME'"
[ -z "$CIPHER" ] || [[ "$CIPHER" =~ ^[a-z0-9@.+-]+$ ]] || die "bad --cipher '$CIPHER'"
for v in PORT LPORT RPORT BACKOFF0 MAXBACK MAXRESTART; do
  val="${!v}"
  isnum "$val" && [ "${#val}" -le 9 ] || die "bad number '$val'"
  printf -v "$v" '%d' "$((10#$val))"
done
for v in PORT LPORT RPORT; do
  [ "${!v}" -ge 1 ] && [ "${!v}" -le 65535 ] || die "bad port '${!v}'"
done
[ "$BACKOFF0" -ge 1 ] || die "--backoff-s must be at least 1"
[ "$MAXBACK" -ge "$BACKOFF0" ] || die "--max-backoff-s must be at least --backoff-s"
# ssh splits -o values on spaces and expands %
for v in IDENTITY KNOWN; do
  [[ "${!v}" =~ [[:space:]%] ]] && die "path '${!v}' contains whitespace or %"
done
[ -f "$IDENTITY" ] && [ -r "$IDENTITY" ] || die "--identity $IDENTITY is not a readable file"
[ -f "$KNOWN" ] && [ -r "$KNOWN" ] || die "--known-hosts $KNOWN is not a readable file"
command -v "$SSH" >/dev/null 2>&1 || die "ssh not found: $SSH"
if [ -n "$LOG" ]; then mkdir -p "$(dirname "$LOG")"; : >>"$LOG" || die "cannot write --log $LOG"; fi

port_in_use() {
  local out
  if out=$(ss -Hltn "sport = :$1" 2>/dev/null); then
    [ -n "$out" ]
    return
  fi
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}
port_in_use "$LPORT" && die "local port 127.0.0.1:$LPORT is already in use"

ARGS=(-F /dev/null -p "$PORT" -i "$IDENTITY" -o IdentitiesOnly=yes -o "UserKnownHostsFile=$KNOWN" -o BatchMode=yes
      -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o Compression=no -o LogLevel=DEBUG1)
[ -z "$CIPHER" ] || ARGS+=(-c "$CIPHER")
ARGS+=(-N -L "127.0.0.1:$LPORT:127.0.0.1:$RPORT" "$USER_NAME@$HOST")

# DEBUG1 is only for the kex line; other debug lines are dropped
ssh_log() {
  local l
  while IFS= read -r l; do
    case "$l" in
      *"kex: server->client cipher:"* | *"kex: client->server cipher:"*) log "negotiated ${l#*kex: }" ;;
      debug*) ;;
      *) echo "$l" >>"${LOG:-/dev/stderr}" ;;
    esac
  done
}

CHILD=""
STOPPING=0
on_term() {
  STOPPING=1
  [ -z "$CHILD" ] || kill -TERM "$CHILD" 2>/dev/null || true
}
trap on_term TERM INT HUP

# wait returns early on a trapped signal; KILL after 5 s of TERM
reap() {
  local i=0
  while kill -0 "$CHILD" 2>/dev/null; do
    if [ "$STOPPING" = 1 ]; then
      i=$((i + 1))
      [ "$i" -le 50 ] || kill -KILL "$CHILD" 2>/dev/null || true
      sleep 0.1
    else
      wait "$CHILD" 2>/dev/null || true
    fi
  done
  wait "$CHILD" 2>/dev/null || true
}

log "tunnel 127.0.0.1:$LPORT -> $USER_NAME@$HOST:$PORT 127.0.0.1:$RPORT, cipher ${CIPHER:-ssh default}, compression off"
backoff=$BACKOFF0
restarts=0
while :; do
  started=$(date +%s)
  "$SSH" "${ARGS[@]}" </dev/null >>"${LOG:-/dev/stderr}" 2> >(ssh_log) &
  CHILD=$!
  [ "$STOPPING" = 1 ] && kill -TERM "$CHILD" 2>/dev/null
  rc=0
  wait "$CHILD" || rc=$?
  reap
  CHILD=""
  if [ "$STOPPING" = 1 ]; then log "stopped"; exit 0; fi
  [ $(($(date +%s) - started)) -lt 60 ] || backoff=$BACKOFF0
  restarts=$((restarts + 1))
  if [ "$MAXRESTART" -gt 0 ] && [ "$restarts" -gt "$MAXRESTART" ]; then log "ssh exited $rc; restart limit $MAXRESTART reached"; exit 1; fi
  log "ssh exited $rc; restart $restarts in ${backoff}s"
  sleep "$backoff" &
  CHILD=$!
  [ "$STOPPING" = 1 ] && kill -TERM "$CHILD" 2>/dev/null
  wait "$CHILD" || true
  reap
  CHILD=""
  if [ "$STOPPING" = 1 ]; then log "stopped"; exit 0; fi
  backoff=$((backoff * 2))
  [ "$backoff" -le "$MAXBACK" ] || backoff=$MAXBACK
done
