#!/usr/bin/env bash
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0

# prover_tunnel.sh against a fake ssh.
set -euo pipefail

[ $# -ge 1 ] || { echo "usage: $0 WORKDIR   (WORKDIR/tunnel is wiped and refilled)" >&2; exit 2; }
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TUNNEL="$HERE/../prover_tunnel.sh"
W="$1/tunnel"
rm -rf "$W"
mkdir -p "$W/bin" "$W/home" "$W/keys"
export HOME="$W/home"
CALLS="$W/ssh_calls"
cat >"$W/bin/ssh" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$CALLS"
echo \$\$ >"$W/ssh_pid"
echo "debug1: kex: server->client cipher: chacha20-poly1305@openssh.com MAC: <implicit> compression: none" >&2
echo "debug1: noise" >&2
echo "fake ssh: connection refused" >&2
case "\${FAKE_SSH_MODE:-exit}" in
  hang) trap 'echo term >>"$W/ssh_term"; exit 0' TERM; while :; do sleep 0.05; done ;;
  stubborn) trap 'echo ignored >>"$W/ssh_term"' TERM; while :; do sleep 0.05; done ;;
  *) exit 255 ;;
esac
EOF
chmod +x "$W/bin/ssh"
echo "fake key" >"$W/keys/id"
echo "gpu.example ssh-ed25519 AAAA" >"$W/keys/known"
export PATH="$W/bin:$PATH"

FAILS=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; FAILS=$((FAILS + 1)); }
check() { local name=$1; shift; if "$@"; then ok "$name"; else bad "$name"; fi; }

free_port() {
  local p
  for p in $(seq 18950 19050); do ! (exec 3<>"/dev/tcp/127.0.0.1/$p") 2>/dev/null && { echo "$p"; return; }; done
  return 1
}
LP="$(free_port)"
BASE=(--host gpu.example --port 2222 --identity "$W/keys/id" --known-hosts "$W/keys/known" --local-port "$LP")

# 1. exact option list and restart with backoff
rc=0
"$TUNNEL" "${BASE[@]}" --user u --remote-port 9999 --log "$W/t1.log" --backoff-s 1 --max-backoff-s 1 --max-restarts 2 \
  2>/dev/null || rc=$?
WANT="-F /dev/null -p 2222 -i $W/keys/id -o IdentitiesOnly=yes -o UserKnownHostsFile=$W/keys/known -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o Compression=no -o LogLevel=DEBUG1 -N -L 127.0.0.1:$LP:127.0.0.1:9999 u@gpu.example"
check "exact ssh option list" [ "$(head -1 "$CALLS")" = "$WANT" ]
check "restarted twice, then gave up (3 calls, exit 1)" [ "$(wc -l <"$CALLS")-$rc" = 3-1 ]
check "restarts logged" grep -q "ssh exited 255; restart 2 in 1s" "$W/t1.log"
check "every call identical" [ "$(sort -u "$CALLS" | wc -l)" = 1 ]
check "negotiated cipher logged" grep -q "negotiated server->client cipher: chacha20-poly1305@openssh.com" "$W/t1.log"
check "ssh errors kept, debug lines dropped" bash -c "grep -q 'connection refused' '$W/t1.log' && ! grep -q 'debug1' '$W/t1.log'"

# 1b. --cipher is passed as -c and validated
: >"$CALLS"
"$TUNNEL" "${BASE[@]}" --cipher aes128-gcm@openssh.com --log "$W/t1b.log" --backoff-s 1 --max-restarts 1 2>/dev/null || true
check "--cipher passed to ssh" grep -q -- "-c aes128-gcm@openssh.com -N" "$CALLS"
check "--cipher logged" grep -q "cipher aes128-gcm@openssh.com, compression off" "$W/t1b.log"
check "bad --cipher refused" bash -c "! '$TUNNEL' ${BASE[*]} --cipher 'aes;x' 2>/dev/null"
: >"$CALLS"

# 2. backoff doubles
: >"$CALLS"
"$TUNNEL" "${BASE[@]}" --log "$W/t2.log" --backoff-s 1 --max-backoff-s 2 --max-restarts 3 2>/dev/null || true
check "backoff 1, 2, then capped at 2" [ "$(grep -o 'in [0-9]*s' "$W/t2.log" | tr '\n' ' ')" = "in 1s in 2s in 2s " ]

# 3. local port in use refused, with ss and with the /dev/tcp fallback
python3 -c 'import socket,sys,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(1); time.sleep(30)' "$LP" &
HOLD=$!
for _ in $(seq 50); do (exec 3<>"/dev/tcp/127.0.0.1/$LP") 2>/dev/null && break; sleep 0.1; done
: >"$CALLS"
rc=0
out="$("$TUNNEL" "${BASE[@]}" 2>&1)" || rc=$?
if command -v ss >/dev/null 2>&1; then
  check "port in use refused (ss)" [ "$rc" = 2 ]
  check "port in use message" grep -q "already in use" <<<"$out"
else
  echo "SKIP port in use refused (ss): ss not installed"
fi
mkdir -p "$W/nobin"
for t in bash env date sleep mkdir dirname grep cat; do ln -sf "$(command -v "$t")" "$W/nobin/$t"; done
ln -sf "$W/bin/ssh" "$W/nobin/ssh"
rc=0
out="$(PATH="$W/nobin" "$TUNNEL" "${BASE[@]}" 2>&1)" || rc=$?
check "port in use refused (/dev/tcp, no ss)" [ "$rc" = 2 ]
check "no ssh started while the port is taken" [ ! -s "$CALLS" ]
kill "$HOLD" 2>/dev/null || true
wait "$HOLD" 2>/dev/null || true

# 4. SIGTERM ends ssh and the loop cleanly
: >"$CALLS"
FAKE_SSH_MODE=hang "$TUNNEL" "${BASE[@]}" --log "$W/t4.log" 2>/dev/null &
TP=$!
for _ in $(seq 100); do [ -s "$CALLS" ] && break; sleep 0.05; done
kill -TERM "$TP"
rc=0
wait "$TP" || rc=$?
check "SIGTERM exit 0" [ "$rc" = 0 ]
check "SIGTERM reached ssh" [ -s "$W/ssh_term" ]
check "SIGTERM logged" grep -q "stopped" "$W/t4.log"
check "no fake ssh left" bash -c "! kill -0 $(cat "$W/ssh_pid") 2>/dev/null"

# 4b. TERM during backoff, INT and HUP during ssh
: >"$CALLS"
"$TUNNEL" "${BASE[@]}" --log "$W/t4b.log" --backoff-s 30 --max-backoff-s 30 2>/dev/null &
TP=$!
for _ in $(seq 100); do grep -q "restart 1 in 30s" "$W/t4b.log" 2>/dev/null && break; sleep 0.05; done
t0=$(date +%s)
kill -TERM "$TP"
rc=0
wait "$TP" || rc=$?
check "TERM during backoff exits 0 at once" [ "$rc-$(( $(date +%s) - t0 < 5 ))" = 0-1 ]
check "TERM during backoff starts no new ssh" [ "$(wc -l <"$CALLS")" = 1 ]
for sig in INT HUP; do
  rm -f "$W/ssh_term" "$W/ssh_pid"
  : >"$CALLS"
  # INT is ignored in background jobs, HUP under nohup
  FAKE_SSH_MODE=hang python3 -c 'import os, signal, sys; [signal.signal(s, signal.SIG_DFL) for s in (signal.SIGINT, signal.SIGHUP)]; os.execv(sys.argv[1], sys.argv[1:])' \
    "$TUNNEL" "${BASE[@]}" --log "$W/t4$sig.log" 2>/dev/null &
  TP=$!
  for _ in $(seq 100); do [ -s "$W/ssh_pid" ] && break; sleep 0.05; done
  kill -"$sig" "$TP"
  rc=0
  wait "$TP" || rc=$?
  check "$sig exit 0 and reached ssh" [ "$rc-$(cat "$W/ssh_term" 2>/dev/null)" = 0-term ]
done

# 4c. ssh that ignores TERM is killed
rm -f "$W/ssh_term" "$W/ssh_pid"
FAKE_SSH_MODE=stubborn "$TUNNEL" "${BASE[@]}" --log "$W/t4c.log" 2>/dev/null &
TP=$!
for _ in $(seq 100); do [ -s "$W/ssh_pid" ] && break; sleep 0.05; done
t0=$(date +%s)
kill -TERM "$TP"
rc=0
wait "$TP" || rc=$?
check "stubborn ssh killed within 10 s" [ "$rc-$(( $(date +%s) - t0 < 10 ))" = 0-1 ]
check "stubborn ssh gone" bash -c "! kill -0 $(cat "$W/ssh_pid") 2>/dev/null"

# 5. usage and file checks
check "--backoff-s 0 refused" bash -c "! '$TUNNEL' ${BASE[*]} --backoff-s 0 2>/dev/null"
"$TUNNEL" "${BASE[@]}" --log "$W/t5.log" --backoff-s 08 --max-backoff-s 09 2>/dev/null &
TP=$!
for _ in $(seq 100); do grep -q "restart 1 in" "$W/t5.log" 2>/dev/null && break; sleep 0.05; done
kill -TERM "$TP"
wait "$TP" || true
check "--backoff-s 08 is decimal 8" grep -q "restart 1 in 8s" "$W/t5.log"
mkdir -p "$W/keys/a b"
cp "$W/keys/id" "$W/keys/a b/id"
cp "$W/keys/id" "$W/keys/id%h"
check "identity path with a space refused" bash -c "'$TUNNEL' --host h --port 22 --identity '$W/keys/a b/id' --known-hosts '$W/keys/known' --local-port $LP 2>&1 | grep -q 'whitespace or %'"
check "identity path with % refused" bash -c "'$TUNNEL' --host h --port 22 --identity '$W/keys/id%h' --known-hosts '$W/keys/known' --local-port $LP 2>&1 | grep -q 'whitespace or %'"
check "missing identity refused" bash -c "! '$TUNNEL' --host h --port 22 --identity '$W/keys/none' --known-hosts '$W/keys/known' --local-port $LP 2>/dev/null"
check "bad host refused" bash -c "! '$TUNNEL' --host 'h;x' --port 22 --identity '$W/keys/id' --known-hosts '$W/keys/known' --local-port $LP 2>/dev/null"
check "missing --known-hosts refused" bash -c "! '$TUNNEL' --host h --port 22 --identity '$W/keys/id' 2>/dev/null"

# 6. never touches ~/.ssh
check "HOME/.ssh never created" [ ! -e "$HOME/.ssh" ]
check "no ~/.ssh in any ssh argv" bash -c "! grep -q '\.ssh' '$CALLS' '$W/t1.log'"
check "script names no ~/.ssh path" bash -c "! grep -nE '(~|HOME)/\.ssh' '$TUNNEL'"

echo
[ "$FAILS" = 0 ] && echo "prover_tunnel_test: PASS" || { echo "prover_tunnel_test: $FAILS FAIL"; exit 1; }
