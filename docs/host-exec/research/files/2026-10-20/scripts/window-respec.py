import sys, json, statistics as st
# usage: window-respec.py <first_block> <last_block>
#        window-respec.py --mark <n> [--n 320] [--skip 8]   (same indexing as window3.py)
# The A/B columns for iteration 7 (--respec-rounds 3): what window3.py does not
# show -- the serial pass's re-execution cost (the thing round 3 removes) and the
# re-speculation funnel of both rounds. Same stall definition as window3.py so
# "clean" means the same thing in both printouts.
import os
P = os.environ.get("NODE_LOG") or sys.exit("set NODE_LOG to the node log path")
if sys.argv[1] == "--mark":
    mark = int(sys.argv[2])
    n = int(sys.argv[sys.argv.index("--n") + 1]) if "--n" in sys.argv else 320
    skip = int(sys.argv[sys.argv.index("--skip") + 1]) if "--skip" in sys.argv else 8
    VALID = [l for l in open(P) if '"newPayload":"VALID"' in l]
    pick = VALID[mark + skip:mark + skip + n]
    a, b = None, None
    for l in pick:
        try:
            k = json.loads(l.split("stdout: ", 1)[1]).get("block", -1)
        except Exception:
            continue
        a = k if a is None else min(a, k)
        b = k if b is None else max(b, k)
    if a is None:
        print("no rows"); sys.exit(1)
else:
    a, b = int(sys.argv[1]), int(sys.argv[2])
rows = []
for l in open(P):
    if '"newPayload":"VALID"' not in l:
        continue
    try:
        r = json.loads(l.split("stdout: ", 1)[1])
    except Exception:
        continue
    if a <= r.get("block", -1) <= b and 0 < r.get("arrival_lag_ms", 1e9) < 30000 and "exec" in r.get("ms", {}):
        rows.append(r)
if not rows:
    print("no rows"); sys.exit(1)
q = lambda v, p: (sorted(v)[max(0, int(p * len(v)) - 1)] if v else 0)
stalled = [r for r in rows if r["ms"].get("prefetch", 0) > 100 or r["ms"].get("prewarm", 0) > 150]
clean = [r for r in rows if r not in stalled]
print(f"blocks {a}..{b}: n={len(rows)} (clean {len(clean)}, IO-stalled {len(stalled)}), "
      f"gas median {st.median(r['gas'] for r in rows)/1e6:.1f}M, "
      f"TOTAL median {st.median(r['exec_ms'] for r in rows):.0f} p90 {q([r['exec_ms'] for r in rows],0.9)} "
      f"max {max(r['exec_ms'] for r in rows)}")


def block_sum(rs, keys, label, per=1000.0, unit="ms"):
    """Sums a us counter over the window, and what one block pays for it."""
    tot = sum(r["us"]["parts"].get(k, 0) for r in rs for k in keys)
    per_block = tot / max(1, len(rs)) / per
    print(f"  {label:26s} total {tot/per:9.0f} {unit}   per block {per_block:7.2f} {unit}")


p = lambda r, k: r["us"]["parts"].get(k, 0)
print("SERIAL PASS (what round 3 is meant to shrink):")
block_sum(rows, ["ser_reexec"], "ser_reexec")
block_sum(rows, ["ser_reexec_n"], "ser_reexec_n (txns)", per=1.0, unit="tx")
block_sum(rows, ["ser_nocap"], "ser_nocap")
block_sum(rows, ["ser_reexec_db"], "ser_reexec_db (wait)")
print("RE-SPECULATION FUNNEL:")
for pre in ("respec", "respec_r3"):
    keys = {k: p(rows[0], k) for r in rows for k in (pre + "_predicted", pre + "_run", pre + "_held",
            pre + "_applied", pre + "_failed", pre + "_clean", pre + "_skipped", pre + "_stolen",
            pre + "_missed", pre + "_late") if k in r["us"]["parts"]}
    agg = {}
    for r in rows:
        for k in list(keys):
            agg[k] = agg.get(k, 0) + p(r, k)
    line = "  " + pre.ljust(10)
    for k in (pre + "_predicted", pre + "_run", pre + "_held", pre + "_applied", pre + "_failed",
              pre + "_clean", pre + "_skipped", pre + "_stolen", pre + "_missed", pre + "_late"):
        if k in agg:
            line += f" {k.replace(pre+'_','')}={agg[k]}"
    print(line)
    block_sum(rows, [pre + "_wait_us"], pre + "_wait")
    block_sum(rows, [pre + "_check_us"], pre + "_check", per=1.0, unit="us")
print("REUSE:")
ru = [r["reuse"] for r in rows if "reuse" in r]
if ru:
    a2 = [x["applied"] / max(1, x["ready"]) for x in ru]
    print(f"  applied/ready median {100*st.median(a2):.0f}%  fallbacks {sum(1 for x in ru if x.get('fallback'))}"
          f"  mismatches {sum(1 for x in ru if x.get('mismatch'))}")
print("  witness_code_fallback total " + str(sum(r.get("witness_code_fallback", 0) for r in rows)))
print("NODE CACHE (--node-cache-mb):")
sb = [r.get("shared_bytes", 0) for r in rows]
ev = [p(r, "cache_evict") for r in rows]
h = sum(r.get("shared_hits", 0) for r in rows)
m = sum(r.get("shared_misses", 0) for r in rows)
print(f"  shared_bytes median {st.median(sb)/1e6:.0f} MB (max {max(sb)/1e6:.0f}) | entries median "
      f"{st.median(r.get('shared_entries',0) for r in rows):.0f} | evictions on {sum(1 for x in ev if x)}/{len(rows)} "
      f"blocks, {sum(ev)/max(1,len(rows)):.0f} per block | hit rate {100*h/max(1,h+m):.1f}%")
print("SHARED WARMING (us, the drain the serial pass waits behind):")
for k in ["warm_jobs", "warm_done", "warm_mean", "warm_span", "warm_tail", "warm_peak"]:
    v = [p(r, k) for r in rows]
    if any(v):
        print(f"  {k:11s} median {st.median(v):7.0f}  p90 {q(v,0.9):7.0f}  max {max(v):7.0f}")
print("OTHER COLUMNS (clean blocks, ms):")
for k in ["prewarm", "exec", "prefetch", "root", "witness", "prev_commit"]:
    v = [r["ms"].get(k, 0) for r in clean]
    if v:
        print(f"  {k:12s} median {st.median(v):5.0f}  p90 {q(v,0.9):5.0f}  max {max(v):5.0f}")
