import sys,json,statistics as st
import os
NODE_LOG = os.environ.get("NODE_LOG") or sys.exit("set NODE_LOG to the node log path")
mark=int(sys.argv[1]); n=int(sys.argv[2]) if len(sys.argv)>2 else 32
L=[l for l in open(NODE_LOG) if '"newPayload":"VALID"' in l]
rows=[json.loads(l.split("stdout: ",1)[1]) for l in L[mark+2:mark+2+n] if '"pipeline"' in l]
rows=[r for r in rows if 0<r["arrival_lag_ms"]<30000]
def med(f): return st.median(f(r) for r in rows)
tot=sorted(r['exec_ms'] for r in rows)
print(f"n={len(rows)} blocks {rows[0]['block']}..{rows[-1]['block']} gas median {med(lambda r:r['gas'])/1e6:.1f}M")
for k in ["prewarm","exec","prefetch","cache_merge","root","witness","prev_commit"]:
    v=[r["ms"].get(k,0) for r in rows]; print(f"  {k:11s} median {st.median(v):5.0f}  max {max(v):5.0f}")
hits=sum(r["pool_hits"] for r in rows); txs=sum(r["txs"] for r in rows); warm=sum(r.get("pool_warmed",0) for r in rows)
print(f"  pool: {100*hits/max(txs,1):.0f}% in pool, {100*warm/max(txs,1):.0f}% pre-executed")
print(f"  total median {st.median(tot):.0f}  p90 {tot[int(0.9*len(tot))-1]}  max {tot[-1]}  per M gas {med(lambda r:r['exec_ms']/(r['gas']/1e6)):.2f} ms")
