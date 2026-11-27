# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Per-block timing stats from z6m_node's VALID lines: blockstats.py <log> <n> [from_block]
import json, sys, statistics as st
log, n = sys.argv[1], int(sys.argv[2]); lo = int(sys.argv[3]) if len(sys.argv) > 3 else 0
rows = []
for l in open(log, errors="replace"):
    i = l.find('{"newPayload":"VALID"')
    if i < 0: continue
    try: j = json.loads(l[i:])
    except Exception: continue
    if j["block"] < lo: continue
    rows.append(j)
rows = rows[-n:]
if not rows: print("no rows"); sys.exit()
def col(f):
    v = []
    for j in rows:
        try: v.append(f(j))
        except Exception: pass
    return sorted(v)
def show(name, f):
    v = col(f)
    if not v: return
    q = lambda p: v[min(len(v) - 1, int(p * len(v)))]
    print(f"  {name:<22} p50 {q(.5):>8.1f}  p90 {q(.9):>8.1f}  mean {st.mean(v):>8.1f}")
print(f"{len(rows)} blocks {rows[0]['block']}..{rows[-1]['block']}")
show("payload ms", lambda j: j["exec_ms"])
# the us stretches, in ms (the ms block is gone from the line; old logs carry both).
# A --log-detail off log has no "us.parts" and no "db": those columns are left out.
show("pipeline ms", lambda j: j["us"]["pipeline"] / 1000)
show("prewarm ms", lambda j: j["us"]["prewarm"] / 1000)
show("exec (serial) ms", lambda j: j["us"]["exec"] / 1000)
show("root ms", lambda j: j["us"]["root"] / 1000)
show("witness ms", lambda j: j["us"]["witness"] / 1000)
if "parts" in rows[0].get("us", {}):
    show("prev_commit ms", lambda j: sum(j["us"]["parts"]["commit_" + p] for p in
                                         ["begin_write", "block", "txn", "shared", "flat", "after"]) / 1000)
    show("commit_block ms", lambda j: j["us"]["parts"]["commit_block"] / 1000)
if "db" in rows[0]:
    show("db reads (acct+slot+code)", lambda j: j["db"]["accounts"] + j["db"]["slots"] + j["db"]["codes"])
show("major faults", lambda j: j["majflt"]["total"])
show("trie-cache miss %", lambda j: 100 * j["shared_misses"] / max(1, j["shared_hits"] + j["shared_misses"]))
show("gas (M)", lambda j: j["gas"] / 1e6)
