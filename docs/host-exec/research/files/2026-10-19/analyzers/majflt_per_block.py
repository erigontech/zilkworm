import json, os, sys, time
# usage: majflt_per_block.py <n_blocks>  -- samples z6m's cumulative major faults at each new VALID line
LOG="/home/somnath/Documents/code/ethnode/logs/z6m-node-mainnet.log"
pid=int(open("/home/somnath/Documents/code/ethnode/z6m-node-mainnet.pid").read())
def majflt():
    f=open(f"/proc/{pid}/stat").read().rsplit(")",1)[1].split()
    return int(f[9])   # field 12 overall: majflt
n=int(sys.argv[1]); f=open(LOG); f.seek(0,2); prev=majflt(); got=0; rows=[]
while got<n:
    l=f.readline()
    if not l: time.sleep(0.05); continue
    if '"newPayload":"VALID"' not in l: continue
    m=majflt(); r=json.loads(l.split("stdout: ",1)[1]); got+=1
    rows.append((r["block"], m-prev, r["exec_ms"], r["ms"].get("prewarm",0), r["ms"].get("prefetch",0)))
    print(r["block"], "majflt_since_prev", m-prev, "exec_ms", r["exec_ms"], "prewarm", r["ms"].get("prewarm",0), "prefetch", r["ms"].get("prefetch",0), flush=True)
    prev=m
import statistics as st
print("median majflt per block interval:", st.median(x[1] for x in rows))
