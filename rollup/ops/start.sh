#!/usr/bin/env bash
# Starts the 2 of 2 proving stack: box prove server over SSH, tunnel, optional anvil, loop supervisor. Skips what runs.
# shellcheck source=rollup/ops/env.sh
. "$(dirname "${BASH_SOURCE[0]}")/env.sh"
cd "$OPS_HOME" || exit 2
mkdir -p "$RUN"
BOX_KEYS=$BOX_D/$BOX_KEYS_NAME
BOX_VARS="PORT=$PORT BOX_ENV_SH=$BOX_ENV_SH BOX_SRC=$BOX_SRC BOX_ZISK_SRC=$BOX_ZISK_SRC BOX_D=$BOX_D BOX_ELF=$BOX_ELF"
BOX_VARS+=" BOX_KEYS=$BOX_KEYS BOX_JOBS=$BOX_D/$BOX_JOBS_NAME BOX_AB=$BOX_AB BOX_AB_GUEST=$BOX_AB_GUEST BOX_LOGS=$BOX_LOGS"
BOX_VARS+=" BOX_DISK_PATH=$BOX_DISK_PATH BOX_GPU_POOL=$BOX_GPU_POOL"
$SSHB "mkdir -p $BOX_D/$BOX_JOBS_NAME $BOX_LOGS; sha256sum $BOX_ELF 2>/dev/null" | grep -q "$GUEST_ELF_SHA256" || \
  $SSHB "cat > $BOX_ELF" < "$GUEST_ELF"
$SSHB "cat > $BOX_KEYS" < "$KEYS_JSON"
# New inode: a running copy of the script keeps reading the old file.
$SSHB "cat > $BOX_D/$BOX_SERVER_FILE.new && chmod +x $BOX_D/$BOX_SERVER_FILE.new && mv -f $BOX_D/$BOX_SERVER_FILE.new $BOX_D/$BOX_SERVER_FILE" \
  < "$OPS_DIR/box/run_server.sh"
$SSHB "if [ -f $BOX_D/server.pid ] && kill -0 \$(cat $BOX_D/server.pid) 2>/dev/null && ! tr '\\0' ' ' < /proc/\$(cat $BOX_D/server.pid)/cmdline | grep -q $BOX_SERVER_FILE; then echo stopping other box server \$(cat $BOX_D/server.pid) on port $PORT; kill -TERM \$(cat $BOX_D/server.pid); sleep 8; rm -f $BOX_D/server.pid; fi; if [ -f $BOX_D/server.pid ] && kill -0 \$(cat $BOX_D/server.pid) 2>/dev/null; then echo box server running \$(cat $BOX_D/server.pid); else $BOX_VARS setsid nohup $BOX_D/$BOX_SERVER_FILE >> $BOX_LOGS/$BOX_LOG_NAME 2>&1 < /dev/null & echo \$! > $BOX_D/server.pid; echo box server started \$(cat $BOX_D/server.pid); fi"
if ! alive "$RUN/tunnel.pid"; then
  setsid nohup "$DRIVER_SRC/rollup/scripts/prover_tunnel.sh" --host "$BOX_HOST" --port "$BOX_SSH_PORT" --identity "$SSH_KEY" \
    --known-hosts "$SSH_KNOWN_HOSTS" --local-port "$PORT" --remote-port "$PORT" --log "$LOGS/tunnel.log" \
    > "$LOGS/tunnel.out" 2>&1 < /dev/null &
  echo $! > "$RUN/tunnel.pid"
fi
curl -s --retry 30 --retry-all-errors --retry-connrefused --retry-delay 2 "http://127.0.0.1:$PORT/v1/health" > "$RUN/health_start.json"
python3 -I "$OPS_DIR/check_health.py" "$RUN/health_start.json" "$KEYS_JSON" "$GUEST_ELF_SHA256" "$AB_GUEST_SHA256" || \
  { echo "health check failed" >&2; exit 1; }
if grep -q '"anvil_rpc"' "$CFG"; then
  [ -n "${ANVIL_START:-}" ] || { echo "config names anvil_rpc but ANVIL_START is empty" >&2; exit 1; }
  "$ANVIL_START"
fi
alive "$RUN/loop.pid" || { setsid nohup "$OPS_DIR/supervise_loop.sh" >> "$LOGS/loop.log" 2>&1 < /dev/null & echo $! > "$RUN/loop.pid"; }
echo "loop $(cat "$RUN/loop.pid"), tunnel $(cat "$RUN/tunnel.pid"), anvil $(cat "$RUN/anvil.pid" 2>/dev/null || echo none)"
