import sys,json,statistics as st
import os
NODE_LOG = os.environ.get("NODE_LOG") or sys.exit("set NODE_LOG to the node log path")
# usage: window3.py <mark> [n=32] [skip=8]
mark=int(sys.argv[1]); n=int(sys.argv[2]) if len(sys.argv)>2 else 32; skip=int(sys.argv[3]) if len(sys.argv)>3 else 8
L=[l for l in open(NODE_LOG) if '"newPayload":"VALID"' in l]
rows=[json.loads(l.split("stdout: ",1)[1]) for l in L[mark+skip:mark+skip+n]]
rows=[r for r in rows if 0<r["arrival_lag_ms"]<30000 and "exec" in r["ms"]]
def q(v,p): v=sorted(v); return v[max(0,int(p*len(v))-1)]
stalled=[r for r in rows if r["ms"].get("prefetch",0)>100 or r["ms"].get("prewarm",0)>150]
clean=[r for r in rows if r not in stalled]
def summary(rs,label):
    if not rs: print(label,"none"); return
    tot=[r['exec_ms'] for r in rs]; pm=[r['exec_ms']/(r['gas']/1e6) for r in rs]
    print(f"{label}: n={len(rs)} gas {st.median(r['gas'] for r in rs)/1e6:.1f}M  TOTAL median {st.median(tot):.0f} p90 {q(tot,0.9)} max {max(tot)}  per M gas {st.median(pm):.2f}")
print(f"blocks {rows[0]['block']}..{rows[-1]['block']} (skip {skip} after mark {mark})")
summary(rows,"all  ")
summary(clean,"clean")
print(f"  IO-stalled blocks (prefetch>100 or prewarm>150): {len(stalled)}")
for k in ["parse","decode","senders","prewarm","exec","prefetch","root","root_storage","root_account","witness","wit_codes","wit_blob","wit_nodes","wit_rest","prev_commit"]:
    v=[r["ms"].get(k,0) for r in clean]
    if v: print(f"  {k:12s} median {st.median(v):5.0f}  p90 {q(v,0.9):5.0f}  max {max(v):5.0f}")
ru=[r["reuse"] for r in clean if "reuse" in r]
if ru:
    a=[x["applied"]/max(1,x["ready"]) for x in ru]; w=[x.get("wait",0) for x in ru]
    print(f"  reuse: applied/ready median {100*st.median(a):.0f}%  wait median {st.median(w)}  fallbacks {sum(1 for x in ru if x.get('fallback'))}")
cc=[r["code_cache"] for r in clean if "code_cache" in r]
if cc: print(f"  code cache hit rate {100*sum(x['hits'] for x in cc)/max(1,sum(x['hits']+x['misses'] for x in cc)):.1f}%")
hits=sum(r["pool_hits"] for r in rows); txs=sum(r["txs"] for r in rows); warm=sum(r.get("pool_warmed",0) for r in rows)
print(f"  pool: {100*hits/max(txs,1):.0f}% in pool, {100*warm/max(txs,1):.0f}% pre-executed; arrival lag median {st.median(r['arrival_lag_ms'] for r in rows):.0f}")
