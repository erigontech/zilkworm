import sys,json,statistics as st
import os
NODE_LOG = os.environ.get("NODE_LOG") or sys.exit("set NODE_LOG to the node log path")
# usage: window4.py <mark> [n=200] [skip=8]   tail-aware summary for long windows
mark=int(sys.argv[1]); n=int(sys.argv[2]) if len(sys.argv)>2 else 200; skip=int(sys.argv[3]) if len(sys.argv)>3 else 8
L=[l for l in open(NODE_LOG) if '"newPayload":"VALID"' in l]
rows=[json.loads(l.split("stdout: ",1)[1]) for l in L[mark+skip:mark+skip+n]]
rows=[r for r in rows if 0<r["arrival_lag_ms"]<30000 and "exec" in r["ms"]]
if not rows: sys.exit("no rows")
def q(v,p): v=sorted(v); return v[min(len(v)-1,max(0,int(round(p*len(v)))-1))]
stalled=[r for r in rows if r["ms"].get("prefetch",0)>100 or r["ms"].get("prewarm",0)>150]
clean=[r for r in rows if r not in stalled]
tot=[r["exec_ms"] for r in rows]; e2e=[r["arrival_lag_ms"]+r["exec_ms"] for r in rows]
print(f"blocks {rows[0]['block']}..{rows[-1]['block']}  n={len(rows)}  gas median {st.median(r['gas'] for r in rows)/1e6:.1f}M")
print(f"  TOTAL p50 {q(tot,.5)}  p90 {q(tot,.9)}  p99 {q(tot,.99)}  max {max(tot)}   per M gas {st.median(r['exec_ms']/(r['gas']/1e6) for r in rows if r['gas']>0):.2f}")
print(f"  stalled {len(stalled)} ({100*len(stalled)/len(rows):.1f}%)   clean p50 {q([r['exec_ms'] for r in clean],.5) if clean else '-'}  clean p90 {q([r['exec_ms'] for r in clean],.9) if clean else '-'}")
print(f"  ts->witness p50 {q(e2e,.5)}  p90 {q(e2e,.9)}")
for k in ["senders","prewarm","exec","prefetch","root","witness","prev_commit"]:
    v=[r["ms"].get(k,0) for r in rows]; print(f"  {k:12s} p50 {q(v,.5):5d}  p90 {q(v,.9):5d}  p99 {q(v,.99):5d}")
ru=[r["reuse"] for r in rows if "reuse" in r]
if ru: print(f"  reuse applied/ready p50 {100*st.median(x['applied']/max(1,x['ready']) for x in ru):.0f}%  fallbacks {sum(1 for x in ru if x.get('fallback'))}")
