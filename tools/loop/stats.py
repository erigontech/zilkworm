# stats.py <log> <first-line> [n]: means over the first n live VALID lines after line <first-line>
import json, sys, statistics as st
log, first = sys.argv[1], int(sys.argv[2]); n = int(sys.argv[3]) if len(sys.argv) > 3 else 300
r = []
for k, l in enumerate(open(log, errors="replace"), 1):
    if k <= first: continue
    i = l.find('{"newPayload":"VALID"')
    if i < 0: continue
    try:
        j = json.loads(l[i:])
        if "exec_ms" in j and "ms" in j: r.append(j)
    except Exception: pass
    if len(r) >= n: break
if not r: sys.exit("no VALID lines")
m = lambda f: st.mean(f(j) for j in r)
p = lambda f, q: sorted(f(j) for j in r)[int(q * (len(r) - 1))]
print(f"{len(r)} blocks {r[0]['block']}..{r[-1]['block']}  gas {m(lambda j: j['gas'])/1e6:.1f} M")
print(f"  exec_ms mean {m(lambda j: j['exec_ms']):.1f}  p50 {p(lambda j: j['exec_ms'], .5)}  p90 {p(lambda j: j['exec_ms'], .9)}  max {max(j['exec_ms'] for j in r)}")
for k in ["prewarm", "exec", "root", "witness", "senders", "prefetch", "parse", "decode", "prev_commit"]:
    print(f"  {k:<12} mean {m(lambda j: j['ms'].get(k, 0)):6.1f}")
mf = lambda k: m(lambda j: j.get("majflt", {}).get(k, 0))
print(f"  majflt total {mf('total'):.0f} spec {mf('spec'):.0f} serial {mf('serial'):.0f}")
print(f"  txs {m(lambda j: j.get('txs', 0)):.0f}  pool_hits {m(lambda j: j.get('pool_hits', 0)):.0f}  pool_warmed {m(lambda j: j.get('pool_warmed', 0)):.0f}")
