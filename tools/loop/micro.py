# micro.py <log> <start1> <start2> [n]: every us.* / us.parts.* counter, mean per block, for two windows
import json, sys, statistics as st
log, s1, s2 = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]); n = int(sys.argv[4]) if len(sys.argv) > 4 else 300
lines = open(log, errors="replace").readlines()
def win(s):
    r = []
    for l in lines[s:]:
        i = l.find('{"newPayload":"VALID"')
        if i < 0: continue
        try: j = json.loads(l[i:])
        except Exception: continue
        if "us" in j: r.append(j)
        if len(r) >= n: break
    return r
def flat(j):
    d = {}
    for k, v in j["us"].items():
        if k == "parts": d.update({"p." + a: b for a, b in v.items()})
        else: d["u." + k] = v
    for k, v in j.get("majflt", {}).items(): d["f." + k] = v
    for k, v in j.get("reuse", {}).items():
        if isinstance(v, (int, float)): d["r." + k] = v
    for k in ["txs", "pool_hits", "pool_warmed", "gas", "exec_ms", "prefetched", "prewarm_keys", "shared_hits", "shared_misses"]:
        d["x." + k] = j.get(k, 0)
    return d
A, B = [list(map(flat, win(s))) for s in (s1, s2)]
keys = sorted(set().union(*A, *B))
print(f"blocks: {len(A)} vs {len(B)}")
for k in keys:
    a = st.mean(x.get(k, 0) for x in A); b = st.mean(x.get(k, 0) for x in B)
    pb = sorted(x.get(k, 0) for x in B)[len(B)//2]
    if a == 0 and b == 0: continue
    print(f"{k:<24} {a:12.1f} {b:12.1f}   p50 {pb}")
