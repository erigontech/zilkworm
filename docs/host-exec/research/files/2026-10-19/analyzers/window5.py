import sys,json,statistics as st
import os
NODE_LOG = os.environ.get("NODE_LOG") or sys.exit("set NODE_LOG to the node log path")
# usage: window5.py <mark> [n=200] [skip=8]  -- microsecond phases and major faults (needs the 9095c17a log fields)
mark=int(sys.argv[1]); n=int(sys.argv[2]) if len(sys.argv)>2 else 200; skip=int(sys.argv[3]) if len(sys.argv)>3 else 8
L=[l for l in open(NODE_LOG) if '"newPayload":"VALID"' in l]
rows=[json.loads(l.split("stdout: ",1)[1]) for l in L[mark+skip:mark+skip+n]]
rows=[r for r in rows if 0<r["arrival_lag_ms"]<30000 and "us" in r]
def q(v,p): v=sorted(v); return v[min(len(v)-1,max(0,int(round(p*len(v)))-1))]
print(f"n={len(rows)} gas median {st.median(r['gas'] for r in rows)/1e6:.1f}M")
keys=["senders","prewarm","exec","prefetch","root","witness","teardown","setup","ancestors","sync","tail","untimed","pipeline","payload"]
for k in keys:
    v=[r["us"].get(k,0)/1000 for r in rows]
    print(f"  us.{k:10s} p50 {q(v,.5):8.2f} ms  p90 {q(v,.9):8.2f}  p99 {q(v,.99):8.2f}")
for k in ["spec_setup","launch","spec_wait","pf_join","pf_warm","wit_assemble","db_account","db_slot","db_code"]:
    v=[r["us"]["parts"].get(k,0)/1000 for r in rows]
    print(f"  parts.{k:12s} p50 {q(v,.5):8.2f} ms  p90 {q(v,.9):8.2f}")
for k in ["total","spec","serial","prefetch","fold","witness","engine"]:
    v=[r["majflt"].get(k,0) for r in rows]
    print(f"  majflt.{k:8s} p50 {q(v,.5):6d}  p90 {q(v,.9):6d}  p99 {q(v,.99):6d}")
