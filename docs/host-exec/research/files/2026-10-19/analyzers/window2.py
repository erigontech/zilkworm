import sys,json,statistics as st
import os
NODE_LOG = os.environ.get("NODE_LOG") or sys.exit("set NODE_LOG to the node log path")
mark=int(sys.argv[1]); n=int(sys.argv[2]) if len(sys.argv)>2 else 32
L=[l for l in open(NODE_LOG) if '"newPayload":"VALID"' in l]
rows=[json.loads(l.split("stdout: ",1)[1]) for l in L[mark+2:mark+2+n] if '"pipeline"' in l]
rows=[r for r in rows if 0<r["arrival_lag_ms"]<30000]
def med(f): return st.median(f(r) for r in rows)
def q(v,p): v=sorted(v); return v[max(0,int(p*len(v))-1)]
tot=[r['exec_ms'] for r in rows]
print(f"n={len(rows)} blocks {rows[0]['block']}..{rows[-1]['block']} gas median {med(lambda r:r['gas'])/1e6:.1f}M txs median {med(lambda r:r['txs']):.0f}")
for k in ["parse","decode","senders","prewarm","exec","prefetch","root","root_storage","root_account","witness","wit_codes","wit_blob","wit_nodes","wit_rest","prev_commit"]:
    v=[r["ms"].get(k,0) for r in rows]; print(f"  {k:12s} median {st.median(v):5.0f}  p90 {q(v,0.9):5.0f}  max {max(v):5.0f}")
pe=[r["ms"].get("prewarm",0)+r["ms"].get("exec",0) for r in rows]
print(f"  prewarm+exec median {st.median(pe):.0f}  p90 {q(pe,0.9)}")
if any("spec_left" in r for r in rows):
    sl=[r.get("spec_left",0) for r in rows]; print(f"  spec_left median {st.median(sl):.0f} max {max(sl)}  released early in {sum(1 for x in sl if x>0)}/{len(sl)} blocks")
hits=sum(r["pool_hits"] for r in rows); txs=sum(r["txs"] for r in rows); warm=sum(r.get("pool_warmed",0) for r in rows)
print(f"  pool: {100*hits/max(txs,1):.0f}% in pool, {100*warm/max(txs,1):.0f}% pre-executed; arrival lag median {med(lambda r:r['arrival_lag_ms']):.0f}")
print(f"  TOTAL median {st.median(tot):.0f}  p90 {q(tot,0.9)}  max {max(tot)}  per M gas {med(lambda r:r['exec_ms']/(r['gas']/1e6)):.2f} ms")
