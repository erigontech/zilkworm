import sys, json, statistics as st
# usage: window-ab.py <first_block> <last_block> [bit]      (bit default 1 = --warm-barrier alternate)
# One A/B run scored two ways. The arms are read from the LOG, not from the block number: us.parts.warm_barrier is the
# limit the shared warm queue was actually held to while the speculative barrier waited, which is the only thing that says
# what a block ran (the bit says what was asked for, and nothing at all about a block that had no shared queue). The bit
# is kept as a cross-check and the two are compared; if they disagree, the run is not the run that was started.
# The parity is on a LOW bit on purpose (--warm-barrier alternate is bit 0, one block on and one off): the QLC drive's slow
# state lasts tens of consecutive blocks (~63 s every ~7 min), so an arm that is on for 32 blocks at a time is measured on
# a different drive from the arm that is off for those 32, and which gets the slow stretch depends on where the window
# started. Passing a high bit asks for that run-granularity split anyway, and then the arms are stratified by the stall
# kind so the confound is at least visible.
# What decides it is the block's own time, gas matched. What does NOT decide it is pf_join / warm_tail / io_stall: the
# treatment defers three quarters of the barrier's warming into the window after the barrier, which is exactly what those
# figures measure (pf_join is the join that wait is, warm_tail is warming that ended after the last transaction, and
# prewarm > 150 is one of io_stall's two terms). Read as revert lines they undo the change on the arm where it works, so
# they are printed as a budget to state before the run, not as guards.
import os
P = os.environ.get("NODE_LOG") or sys.exit("set NODE_LOG to the node log path")
a, b = int(sys.argv[1]), int(sys.argv[2])
bit = int(sys.argv[3]) if len(sys.argv) > 3 else 1
rows, no_arm_field, fell_back, no_queue = [], 0, 0, 0
for l in open(P):
    if '"newPayload":"VALID"' not in l:
        continue
    try:
        r = json.loads(l.split("stdout: ", 1)[1])
    except Exception:
        continue
    if not (a <= r.get("block", -1) <= b):
        continue
    if not (0 < r.get("arrival_lag_ms", 1e9) < 30000) or "exec" not in r.get("ms", {}):
        continue
    p = r.get("us", {}).get("parts", {})
    if "warm_barrier" not in p:
        no_arm_field += 1
        continue
    if p.get("warm_mode", 0) != 1:
        no_queue += 1  # no shared queue: nothing was narrowed, in either arm
        continue
    if r.get("reuse", {}).get("fallback") or r.get("witness_code_fallback", 0) > 0:
        fell_back += 1  # its warm figures (and its stretches) are the re-run's, which is other work
        continue
    rows.append(r)
if no_arm_field:
    print(f"  !! {no_arm_field} VALID lines carry no us.parts.warm_barrier: they are not from this binary and were dropped. "
          "An old binary's arms cannot be verified after the fact.")
if not rows:
    print("no rows")
    sys.exit(1)


def treated(r):
    """True if the cap bound: the limit the queue ran at is below the width it could have run at. A cap at or above
    --warm-width binds nothing, and then the treated arm is its own control."""
    p = r["us"]["parts"]
    lim, wid = p["warm_barrier"], p.get("warm_width", 0)
    return lim != 0 and (wid == 0 or lim < wid)


on = [r for r in rows if treated(r)]
off = [r for r in rows if not treated(r)]
# A block the flags said to narrow that was not narrowed is not a control: it is a null arm. Counted loudly.
asked_but_did_not = [r for r in rows if (r["block"] & bit) != 0 and not treated(r)]
mismatch = [r for r in rows if ((r["block"] & bit) != 0) != treated(r)]
q = lambda v, p: (sorted(v)[min(len(v) - 1, max(0, round(p * (len(v) - 1))))] if v else 0)
P_ = lambda r, k: r["us"]["parts"].get(k, 0)
U_ = lambda r, k: r["us"].get(k, 0)
M_ = lambda r, k: r["ms"].get(k, 0)
print(f"blocks {a}..{b}: n={len(rows)}, arm ON (cap bound) {len(on)}, arm OFF {len(off)}; "
      f"excluded: no shared queue {no_queue}, re-run {fell_back}, no warm_barrier field {no_arm_field}")
if not on or not off:
    print("  one arm is empty -- the flag did not take, or the bit is wrong")
if asked_but_did_not:
    print(f"  !! {len(asked_but_did_not)} blocks the bit said to cap ran at the full width: the cap is at or above "
          f"--warm-width ({sorted(set(P_(r, 'warm_width') for r in asked_but_did_not))}), so it narrows nothing and the "
          "window measures one arm twice. It cannot answer its question.")
if mismatch:
    print(f"  !! the log's arm and the block's bit disagree on {len(mismatch)} of {len(rows)} blocks: the flags changed "
          "mid-window, or the bit is not the one the run used. Treat the two arms as unaligned.")


def col(name, f, unit=""):
    def fmt(rs):
        v = [f(r) for r in rs]
        if not v:
            return "        -                 "
        return f"{st.median(v):8.0f} {q(v,0.9):7.0f} {q(v,0.99):8.0f} {max(v):8.0f}"
    print(f"  {name:22s} OFF {fmt(off)}   ON {fmt(on)}   {unit}")


print("  (each arm: median  p90     p99      max)")
print("DECIDES IT -- the block's own time, gas matched, and the wait the change claims to shorten:")
col("exec_ms per M gas", lambda r: 1_000_000_000 * r["exec_ms"] / max(1, r["gas"]), "us per M gas; must FALL in ON")
col("TOTAL exec_ms", lambda r: r["exec_ms"], "read with the gas above it")
col("us.pipeline", lambda r: U_(r, "pipeline"), "all of execute()")
col("spec_last_ms", lambda r: P_(r, "spec_last_ms"), "the mechanism: must FALL in ON")
print("WHAT THE CHANGE OWES (a budget stated before the run, NOT a revert line -- the treatment moves these by definition):")
col("pf_join", lambda r: P_(r, "pf_join"), "the join that waits for the drain")
col("warm_tail", lambda r: P_(r, "warm_tail"), "warming after the last transaction")
col("warm_span", lambda r: P_(r, "warm_span"))
col("warm_mean", lambda r: P_(r, "warm_mean"))
col("prewarm", lambda r: M_(r, "prewarm"), "ms")
col("prefetch", lambda r: M_(r, "prefetch"), "ms")
print("INDEPENDENT TRIPWIRES (the change cannot move these by definition; a RISE is evidence of a second variable):")
col("majflt.serial", lambda r: r.get("majflt", {}).get("serial", 0), "the serial pass losing the drive")
col("us.exec", lambda r: U_(r, "exec"), "us")
col("db_slot", lambda r: P_(r, "db_slot"), "us")
col("ser_reexec", lambda r: P_(r, "ser_reexec"), "us")
col("io_stall_commit", lambda r: r.get("io_stall_commit", 0), "this block's sync held by the commit before")
col("io_stall", lambda r: r.get("io_stall", 0), "prefetch>100 or prewarm>150: the OLD classifier, moved by the change")
print("THE WORK MUST BE THE SAME in both arms (a rise here, or a fall in one of these, says the arms were not the same block):")
col("gas", lambda r: r["gas"] // 1000, "k")
col("txs", lambda r: r.get("txs", 0))
col("spec_chains", lambda r: P_(r, "spec_chains"))
col("spec_left_out", lambda r: P_(r, "spec_left_out"))
col("warm_jobs", lambda r: P_(r, "warm_jobs"))
col("warm_distinct", lambda r: P_(r, "warm_distinct"))
col("prefetched", lambda r: r.get("prefetched", 0))
col("spec_busy_ms", lambda r: P_(r, "spec_busy_ms"), "worker-ms: a FALL is the change working; only a RISE is a question")
print("THE ARMS, FROM THE LINE:")
for tag, rs in (("ON ", on), ("OFF", off)):
    if not rs:
        continue
    lim = sorted(set(P_(r, "warm_barrier") for r in rs))
    wid = sorted(set(P_(r, "warm_width") for r in rs))
    # The chunk a take() hands out is remaining / (2 * limit), capped at 16: the limit is the divisor, so the size of the
    # reads each arm put on the drive can be worked out from these two numbers rather than argued about.
    print(f"  {tag} limit {lim}, width {wid}, "
          f"chunk divisor {', '.join(str(2 * l) if l else 'unlimited' for l in lim)}, "
          f"median paths/block {st.median([P_(r, 'warm_distinct') for r in rs]):.0f}")
if bit > 1:
    print("STRATIFIED (asked for a run-granularity bit: the drive's slow states span tens of blocks, so read the arms "
          "within a stall class, not across the window)")
    for kind in ("io_stall_prefetch", "io_stall_prewarm", "io_stall_commit"):
        for val in (0, 1):
            sel = [r for r in rows if r.get(kind, 0) == val]
            o = [r for r in sel if treated(r)]
            f_ = [r for r in sel if not treated(r)]
            if not o or not f_:
                continue
            e = lambda rs: st.median([r["exec_ms"] for r in rs])
            print(f"  {kind}={val}: n {len(sel)}  exec_ms OFF {e(f_):6.0f}  ON {e(o):6.0f}")
