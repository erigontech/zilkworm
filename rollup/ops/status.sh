#!/usr/bin/env bash
# Read-only status: per component path, commit marker and sha256; prove server health; loop state; box (unless --no-box).
# shellcheck source=rollup/ops/env.sh
. "$(dirname "${BASH_SOURCE[0]}")/env.sh"
box=1
[ "${1:-}" = --no-box ] && box=0
marker() {  # commit written at deploy, or the git HEAD of a checkout
  local f
  for f in DEPLOYED .commit; do [ -f "$1/$f" ] && { head -c 40 "$1/$f"; return; }; done
  if [ -e "$1/.git" ]; then git -C "$1" rev-parse HEAD; else echo "no marker"; fi
}
sha() { if [ -f "$1" ]; then sha256sum "$1" | cut -c1-64; else echo "missing"; fi; }
cfgval() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))' "$CFG" "$1"; }
row() { printf '%-13s %s\n' "$1" "$2"; }

drv=$(cfgval driver); elf=$(cfgval elf); guest=$(cfgval guest_cmd); cdir=$(cfgval contracts_dir)
echo "components (config $CFG, sha256 $(sha "$CFG"))"
row loop "src $LOOP_SRC commit $(marker "$LOOP_SRC") z6m_live.py $(sha "$LOOP_SRC/rollup/live/z6m_live.py")"
row driver "$drv commit $(marker "$DRIVER_SRC") sha256 $(sha "$drv")"
[ "$drv" = "$DRIVER_SRC/build_rollup/rollup/driver/z6m_rollup" ] || row "" "config driver is not under DRIVER_SRC $DRIVER_SRC"
row guest-script "$guest sha256 $(sha "$guest")"
e=$(sha "$elf")
row guest-elf "$elf sha256 $e $([ "$e" = "$GUEST_ELF_SHA256" ] && echo pin-ok || echo "DIFFERS from pin $GUEST_ELF_SHA256")"
row keys "$KEYS_JSON sha256 $(sha "$KEYS_JSON")"
row contracts "$cdir"
row ziskemu "$ZISKEMU sha256 $(sha "$ZISKEMU")"
tun=$(cat "$RUN/tunnel.pid" 2>/dev/null); sup=$(cat "$RUN/loop.pid" 2>/dev/null)
row tunnel "pid ${tun:-none} $(alive "$RUN/tunnel.pid" && echo alive || echo DOWN) -> 127.0.0.1:$PORT"
row supervisor "pid ${sup:-none} $(alive "$RUN/loop.pid" && echo "alive, loop pid $(pgrep -P "$sup" -f z6m_live.py | tr '\n' ' ')" || echo DOWN)"

echo "prove server (GET http://127.0.0.1:$PORT/v1/health)"
hj=$(curl -s -m 15 "http://127.0.0.1:$PORT/v1/health")
if [ -n "$hj" ]; then
  printf '%s' "$hj" | python3 -I "$OPS_DIR/check_health.py" --verbose - "$KEYS_JSON" "$GUEST_ELF_SHA256" "$AB_GUEST_SHA256" | sed 's/^/  /'
else
  echo "  no answer"
fi

python3 -I - "${LOOP_RUN_DIR:-$RUN/loop}/live/status.json" "${DASHBOARD_URL:-}" <<'PY'
import json, sys, urllib.request
try:
    s = json.load(open(sys.argv[1]))
    print("loop:", {k: s.get(k) for k in ("updatedAt", "state", "mode", "chainTip", "provenHead", "provenLag", "settledTerminal", "settledLag", "jumps", "lastError")})
except (OSError, ValueError) as ex:
    print("loop: %s" % ex)
if sys.argv[2]:
    try:
        d = json.load(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(sys.argv[2].rstrip("/") + "/api/proofs?limit=3", timeout=10))
        lp = d.get("loop") or {}
        print("page: head %s, proved through %s (lag %s), settled through %s (lag %s)" % (
            d.get("head"), d.get("proved_through"), lp.get("provenLag"), d.get("settled_through"), lp.get("settledLag")))
    except Exception as ex:
        print("page: %s" % ex)
PY

if [ $box = 1 ]; then
  echo "box"
  P=$BOX_ZISK_SRC/prover/prover_zisk/target/release/z6m_prover_zisk
  # shellcheck disable=SC2016
  $SSHB "p=\$(cat $BOX_D/server.pid 2>/dev/null); if [ -n \"\$p\" ] && kill -0 \$p 2>/dev/null; then echo \"server script pid \$p: \$(tr '\\0' ' ' < /proc/\$p/cmdline)\"; else echo server DOWN; fi
    for d in $BOX_AB $BOX_SRC $BOX_ZISK_SRC; do c=\$(head -c 40 \$d/DEPLOYED 2>/dev/null || head -c 40 \$d/.commit 2>/dev/null || { [ -e \$d/.git ] && git -C \$d rev-parse HEAD; } || echo 'no marker'); echo \"tree \$d commit \$c\"; done
    sha256sum $BOX_AB/bin/z6m_prove_server $BOX_AB/bin/z6m_prover_airbender $P $BOX_ELF $BOX_AB_GUEST.bin 2>&1
    nvidia-smi --query-gpu=index,utilization.gpu,memory.used --format=csv,noheader
    df -h --output=used,avail,pcent $BOX_DISK_PATH | tail -1; du -sh $BOX_D/$BOX_JOBS_NAME 2>/dev/null" 2>&1 | sed 's/^/  /'
fi
echo "local stores:"
du -sh "${LOOP_RUN_DIR:-$RUN/loop}"/stores "${LOOP_RUN_DIR:-$RUN/loop}"/live "${LOOP_RUN_DIR:-$RUN/loop}"/logs "$LOGS" 2>/dev/null | sed 's/^/  /'
