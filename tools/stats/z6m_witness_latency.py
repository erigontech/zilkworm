# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
# Time-to-witness stats from z6m_node's newPayload lines: witstats.py <log> [n]
import json, sys
log = sys.argv[1]; n = int(sys.argv[2]) if len(sys.argv) > 2 else 300
rows = []
for l in open(log, errors="replace"):
    i = l.find('{"newPayload":"')
    if i < 0: continue
    try: rows.append(json.loads(l[i:]))
    except Exception: pass
valid = [j for j in rows if j["newPayload"] == "VALID"]
last = valid[-n:]
other = [j["newPayload"] for j in rows[-2000:] if j["newPayload"] != "VALID"]
print(f"last 2000 payloads: {len(other)} not VALID {sorted(set(other))}")
def q(v, p): v = sorted(v); return v[min(len(v) - 1, int(p * len(v)))]
for name, f in [("slot start -> payload in", lambda j: j["arrival_lag_ms"]),
                ("payload in -> VALID + witness", lambda j: j["exec_ms"]),
                ("slot start -> witness ready", lambda j: j["arrival_lag_ms"] + j["exec_ms"]),
                ("witness assembly (ms)", lambda j: j["us"]["witness"] / 1000),
                ("witness size (MB)", lambda j: j["witness_bytes"] / 1e6),
                ("gas (M)", lambda j: j["gas"] / 1e6)]:
    v = [f(j) for j in last]
    print(f"  {name:<32} p50 {q(v,.5):>7.1f}  p90 {q(v,.9):>7.1f}  p99 {q(v,.99):>7.1f}  max {max(v):>7.1f}")
print(f"blocks {last[0]['block']}..{last[-1]['block']} ({len(last)})")
slow = sorted(last, key=lambda j: -j["exec_ms"])[:3]
print("slowest:", ", ".join(f"{j['block']} {j['exec_ms']} ms ({j['gas']/1e6:.0f} M gas)" for j in slow))
