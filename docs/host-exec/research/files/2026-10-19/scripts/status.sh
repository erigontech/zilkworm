#!/usr/bin/env bash
# One-glance health of the EL/CL pair.
cd "$(dirname "${BASH_SOURCE[0]}")"

rpc() {
  curl -s --max-time 6 http://127.0.0.1:8545 -X POST -H 'content-type: application/json' \
       --data "{\"jsonrpc\":\"2.0\",\"method\":\"$1\",\"params\":$2,\"id\":1}" 2>/dev/null
}

for n in erigon lighthouse; do
  if [ -f $n.pid ] && kill -0 "$(cat $n.pid)" 2>/dev/null; then
    printf '%-11s RUNNING (pid %s, up %s)\n' "$n:" "$(cat $n.pid)" \
      "$(ps -o etime= -p "$(cat $n.pid)" 2>/dev/null | tr -d ' ')"
  else
    printf '%-11s NOT RUNNING\n' "$n:"
  fi
done

echo "--- erigon ---"
rpc web3_clientVersion '[]' | python3 -c '
import json,sys
try: print("client   :", json.load(sys.stdin).get("result","-"))
except Exception: print("client   : unreachable")'
rpc eth_blockNumber '[]' | python3 -c '
import json,sys
try:
    r=json.load(sys.stdin).get("result")
    print("head     :", int(r,16) if r else "-")
except Exception: print("head     : unreachable")'
rpc eth_syncing '[]' | python3 -c '
import json,sys
try:
    r=json.load(sys.stdin).get("result")
    if r is False: print("syncing  : SYNCED")
    else:
        cur=int(r.get("currentBlock","0x0"),16); hi=int(r.get("highestBlock","0x0"),16)
        pct=(100.0*cur/hi) if hi else 0.0
        stages=[s["stage_name"] for s in r.get("stages",[]) if int(s.get("block_number","0x0"),16)>0]
        print(f"syncing  : {cur}/{hi} ({pct:.2f}%)  stages_done={len(stages)}")
except Exception: print("syncing  : unreachable")'
# During the initial snapshot fetch the RPC head sits at 0; the downloader line
# in the log is the only real progress signal.
dl=$(grep -oE '\[Downloader\] Syncing[^|]*data="[^"]*"[^|]*' logs/erigon.log 2>/dev/null | tail -1 \
     | grep -oE 'data="[^"]*"|time-left=[^ ]*' | tr '\n' ' ')
[ -n "$dl" ] && echo "download : $dl"

echo "--- lighthouse ---"
curl -s --max-time 6 http://127.0.0.1:5052/eth/v1/node/syncing 2>/dev/null | python3 -c '
import json,sys
try:
    d=json.load(sys.stdin)["data"]
    print("syncing  : head_slot={} distance={} syncing={} optimistic={} el_offline={}".format(
        d["head_slot"], d["sync_distance"], d["is_syncing"], d.get("is_optimistic"), d.get("el_offline")))
except Exception: print("syncing  : beacon API unreachable")'
peers=$(grep -oE 'peers: "[0-9]+"' logs/lighthouse.log 2>/dev/null | tail -1)
[ -n "$peers" ] && echo "peers    : ${peers#peers: }"

echo "--- z6m ---"
if [ -f z6m-node-mainnet.pid ] && kill -0 "$(cat z6m-node-mainnet.pid)" 2>/dev/null; then
  printf 'node     : RUNNING (pid %s, up %s)\n' "$(cat z6m-node-mainnet.pid)" \
    "$(ps -o etime= -p "$(cat z6m-node-mainnet.pid)" | tr -d ' ')"
else
  echo "node     : NOT RUNNING"
fi
head_line=$(grep '^head ' logs/z6m-node-mainnet.log 2>/dev/null | tail -1)
[ -n "$head_line" ] && echo "payloads : $head_line"
sc=$(tail -1 logs/witness-selfcheck.log 2>/dev/null)
echo "$sc" | python3 -c '
import json,sys
try:
    j=json.loads(sys.stdin.read())
    print("selfcheck: block {} ok={} root_match={} replay_ms={}".format(
        j["block"], j["ok"], j.get("root_match"), j.get("replay_ms","-")))
except Exception: print("selfcheck: -")'
if [ -f logs/z6m-watchdog.log ]; then
  echo "watchdog : $(tail -1 logs/z6m-watchdog.log)"
else
  echo "watchdog : no alerts"
fi

echo "--- disk ---"
du -sh data/erigon data/lighthouse 2>/dev/null | sed 's/^/         /'
df -h . | tail -1 | sed 's/^/         /'
