#!/usr/bin/env python3
"""Join postAndVerifyBatch records (logs/l1_raw.jsonl) with the server's events (logs/eez_events.jsonl) by terminal L2 block hash;
write logs/onchain.jsonl and print per-shape tables. usage: report.py"""
import json, datetime, os, urllib.request
L2 = os.environ.get("L2_RPC")
def l2(m, p):
    r = urllib.request.Request(L2, json.dumps({"jsonrpc": "2.0", "id": 1, "method": m, "params": p}).encode(), {"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(r, timeout=20)).get("result")
def groups(to):
    b = l2("eth_getBlockByNumber", [hex(to), True]); k = [t["input"][:10] for t in b["transactions"] if t["type"] == "0x45"]
    return k.count("0xbf2eebd3"), k.count("0xc3fb5f3d")
D = os.environ["LOGS"].rstrip("/") + "/"
PS = sorted(["0x948b3c65b89df0b4894abe91e6d02fe579834f8f", "0x1275d096b9dbf2347bd2a131fb6bdab0b4882487"])
ts = lambda s: datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
ev = {}
for l in open(D + "eez_events.jsonl"):
    e = json.loads(l)
    if e.get("p"): ev.setdefault(e["p"], []).append(e)
batches = {}
for p, es in ev.items():
    fin = [e for e in es if e["event"] == "finalize" and e.get("ok")]
    pr = {e["leg"]: e for e in es if e["event"] == "proof"}
    if not fin or len(pr) < 2: continue
    start = min(ts(e["ts"]) - e["ms"] / 1000 for e in fin)
    both = max(ts(e["ts"]) for e in pr.values())
    batches[fin[0]["terminalHash"][2:].lower()] = dict(p=p, window=f'{fin[0]["from"]}..{fin[0]["to"]}', blocks=fin[0]["to"] - fin[0]["from"] + 1,
        request_both_ms=round((both - start) * 1000), zisk_ms=pr["zisk"]["ms"], airbender_ms=pr["airbender"]["ms"], emu_steps=fin[0]["emuSteps"],
        emu_ms=fin[0]["emuMs"], zisk_queue_ms=pr["zisk"].get("queueMs"), airbender_queue_ms=pr["airbender"].get("queueMs"),
        airbender_proof_bytes=pr["airbender"]["proofBytes"], zisk_proof_bytes=pr["zisk"]["proofBytes"])
out = []
for l in open(D + "l1_raw.jsonl"):
    r = json.loads(l)
    two = sorted(p.lower() for p in r["ps_list"]) == PS and r["proofs"] == 2
    m = [v for h, v in batches.items() if h in r["input"].lower()] if two else []
    b = max(m, key=lambda v: int(v["window"].split("..")[1])) if m else {}
    lo, li = groups(int(b["window"].split("..")[1])) if (b and L2) else (None, None)
    shape = "timeless" if not r["live"] else ("live out" if lo and not li else "live in" if li and not lo else "live in+out" if lo and li else "live other")
    o = {k: v for k, v in r.items() if k not in ("input", "ps_list")}
    o.update(two_of_two=two, shape=shape, out_groups=lo, in_deliveries=li, **b)
    out.append(o)
with open(D + "onchain.jsonl", "w") as f:
    for o in out: f.write(json.dumps(o) + "\n")
def q(v, p): v = sorted(v); return v[min(len(v) - 1, int(round(p * (len(v) - 1))))]
two = [o for o in out if o["two_of_two"]]
print("posts", len(out), "settled", sum(o["settled"] for o in out), "2of2 posts", len(two), "2of2 settled", sum(o["settled"] for o in two),
      "2of2 reverted", sum(not o["settled"] for o in two))
for shape in ("timeless", "live out", "live in", "live in+out", "live other"):
    s = [o for o in two if o["settled"] and o["shape"] == shape and "request_both_ms" in o]
    if not s: continue
    print(f"--- {shape}: n={len(s)} entries={sorted(set(o['entries'] for o in s))} out={sorted(set(o['out_groups'] for o in s))} in={sorted(set(o['in_deliveries'] for o in s))} blocks={sorted(set(o['blocks'] for o in s))}")
    for k in ("request_both_ms", "zisk_ms", "airbender_ms", "zisk_queue_ms", "airbender_queue_ms", "emu_steps", "gas_used", "calldata_bytes", "airbender_proof_bytes"):
        v = [o[k] for o in s if o.get(k) is not None]
        if v: print(f"  {k}: median={q(v, .5)} p90={q(v, .9)} min={min(v)} max={max(v)}")
