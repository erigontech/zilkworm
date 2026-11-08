#!/usr/bin/env python3
"""Archive eth_getProof for every account/slot block N touched, at N-1 and N.
   Needs <dir>/prestate-diff.json (debug_traceBlockByNumber, prestateTracer diffMode) and <dir>/block.json.
   fetch_truth.py <dir> <N>   writes <dir>/proofs-<block>.jsonl (one getProof result per line)."""
import json, os, sys, time, urllib.request, concurrent.futures as cf
D = sys.argv[1]
N = int(sys.argv[2])
URLS = ["https://eth-mainnet.public.blastapi.io", "https://rpc.mevblocker.io"]
H = {"content-type": "application/json", "user-agent": "z6m-diag/1"}

def rpc(url, method, params):
    q = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    with urllib.request.urlopen(urllib.request.Request(url, q, H), timeout=90) as r:
        return json.load(r)

def proof(addr, slots, block, tries=8):
    for t in range(tries):
        url = URLS[t % len(URLS)]
        try:
            r = rpc(url, "eth_getProof", [addr, slots, hex(block)])
            if "result" in r and r["result"]:
                return r["result"]
            err = r.get("error")
        except Exception as e:
            err = e
        time.sleep(1.5 * (t + 1))
    raise RuntimeError(f"{addr} {block}: {err}")

trace = json.load(open(f"{D}/prestate-diff.json"))["result"]
block = json.load(open(f"{D}/block.json"))["result"]
touched = {}
for tx in trace:
    for side in ("pre", "post"):
        for a, v in tx["result"].get(side, {}).items():
            touched.setdefault(a.lower(), set()).update(v.get("storage", {}).keys())
ts = int(block["timestamp"], 16)
def s(n): return "0x%064x" % n
# EIP-4788, EIP-2935, EIP-7002, EIP-7251
touched.setdefault("0x000f3df6d732807ef1319fb7b8bb8522d0beac02", set()).update([s(ts % 8191), s(ts % 8191 + 8191)])
touched.setdefault("0x0000f90827f1c53a10cb7a02335b175320002935", set()).add(s((N - 1) % 8191))
for q in ("0x00000961ef480eb55e80d19ad83579a64c007002", "0x0000bbddc7ce488642fb579f8b00f3a590007251"):
    touched.setdefault(q, set()).update(s(i) for i in range(4))
touched.setdefault(block["miner"].lower(), set())
for w in block["withdrawals"]:
    touched.setdefault(w["address"].lower(), set())
print("accounts", len(touched), "slots", sum(map(len, touched.values())), flush=True)

for b in (N - 1, N):
    out = f"{D}/proofs-{b}.jsonl"
    done = set()
    if os.path.exists(out):
        done = {json.loads(l)["address"].lower() for l in open(out)}
    todo = [a for a in sorted(touched) if a not in done]
    with open(out, "a") as f, cf.ThreadPoolExecutor(6) as ex:
        futs = {ex.submit(proof, a, sorted(touched[a]), b): a for a in todo}
        for i, fu in enumerate(cf.as_completed(futs)):
            f.write(json.dumps(fu.result()) + "\n"); f.flush()
            if i % 100 == 0: print(b, i, "/", len(todo), flush=True)
    print(b, "done", flush=True)
