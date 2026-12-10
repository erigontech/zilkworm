#!/usr/bin/env python3
"""Build tracker history rows (eez.history JSONL) for one devnet run from its kept records: the L1 watcher's l1_raw.jsonl
(rollup/eez_prover/devnet/watch.py), the service's --events-file and, when kept, report.py's onchain.jsonl and register.sh's log.
Every value comes from those files; a field they do not record is left out.
usage: eez_history.py --run LABEL --l1 l1_raw.jsonl --events eez_events.jsonl [--onchain onchain.jsonl] [--register register.log]
       [--since ISO] [--until ISO] [--l1-slot-s N] [--l2-block-s N] > history.jsonl"""
import argparse
import json
import re
import sys

import eez

STAGES = {"zisk": eez.ZISK_STAGES, "airbender": eez.AIRBENDER_STAGES}


def jsonl(path):
    with open(path) as f:
        return [json.loads(ln) for ln in f if ln.strip()]


def service_batches(events, since=None, until=None):
    """Batches by P from the service events inside [since, until): finalize fields and the last proof of each leg."""
    out = {}
    for e in events:
        t = eez.ts(e["ts"])
        if (since is not None and t < since) or (until is not None and t >= until) or not e.get("p"):
            continue
        b = out.setdefault(e["p"].lower(), {"p": e["p"].lower()})
        if e["event"] == "proof" and e.get("leg") in STAGES:
            b[e["leg"]] = eez.leg_of(e, STAGES[e["leg"]])
        elif e["event"] == "finalize" and e.get("ok"):
            b.update(first=e["from"], last=e["to"], terminal_hash=(e.get("terminalHash") or "").lower() or None,
                     input_bytes=e.get("inputBytes", b.get("input_bytes")), emu_steps=e.get("emuSteps", b.get("emu_steps")),
                     request_ms=max(e.get("ms") or 0, b.get("request_ms") or 0), at=min(t, b.get("at", t)))
    return {p: b for p, b in out.items() if "first" in b}


def threshold_from(register):
    """(L1 block of setThreshold, threshold read after it) from register.sh's log, or None."""
    blk = thr = None
    for ln in register.splitlines():
        m = re.match(r"setThreshold (0x[01]) (0x[0-9a-f]+) \d+", ln.strip())
        if m and m.group(1) == "0x1":
            blk = int(m.group(2), 16)
        m = re.match(r"threshold (\d+)$", ln.strip())
        if m:
            thr = int(m.group(1))
    return (blk, thr) if blk is not None and thr is not None else None


def shape_of(raw, oc):
    if not raw.get("live"):
        return "timeless blob" if raw.get("blobs") else "timeless calldata"
    lo, li = (oc or {}).get("out_groups"), (oc or {}).get("in_deliveries")
    if lo is None or li is None:
        return "live"
    return "live mixed" if lo and li else "live outbound" if lo else "live inbound" if li else "live, no groups"


def rows(run, l1, events, onchain=(), register=None, since=None, until=None, l1_slot_s=None, l2_block_s=None):
    batches = service_batches(events, since, until)
    oc = {r["l1_tx"].lower(): r for r in onchain}
    thr = threshold_from(register) if register else None
    used, out = set(), []
    for raw in sorted(l1, key=lambda r: r["l1_block"]):
        tx, data = raw["l1_tx"].lower(), raw.get("input", "").lower()
        # the batch's own terminal hash: the anchor (an earlier batch's terminal) also appears, so take the latest unused
        hits = [b for p, b in batches.items() if p not in used and b["terminal_hash"] and b["terminal_hash"][2:] in data]
        b = max(hits, key=lambda b: b["last"]) if hits else {}
        if b:
            used.add(b["p"])
        o = oc.get(tx)
        r = {"run": run, "l1_tx": tx, "l1_block": raw["l1_block"], "at": raw["ts"], "status": "accepted" if raw["settled"] else "reverted",
             "gas_used": raw.get("gas_used"), "calldata_bytes": raw.get("calldata_bytes"), "proofs": raw.get("proofs"),
             "proof_systems": [a.lower() for a in raw.get("ps_list") or []] or None, "entries": raw.get("entries"), "shape": shape_of(raw, o)}
        if o and raw.get("live"):
            r.update(out_groups=o.get("out_groups"), in_deliveries=o.get("in_deliveries"))
        if thr and raw["l1_block"] > thr[0]:
            r["threshold"] = thr[1]
        r.update({k: v for k, v in b.items() if k != "at"})
        out.append(r)
    for p, b in batches.items():
        if p not in used:
            out.append(dict(b, run=run, status="proved"))
    for r in out:
        if l1_slot_s is not None:
            r["l1_slot_s"] = l1_slot_s
        if l2_block_s is not None:
            r["l2_block_s"] = l2_block_s
    out.sort(key=lambda r: (r["at"], r.get("l1_block") or 0))
    return [{k: v for k, v in r.items() if v is not None} for r in out]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--run", required=True)
    ap.add_argument("--l1", required=True)
    ap.add_argument("--events", required=True)
    ap.add_argument("--onchain")
    ap.add_argument("--register")
    ap.add_argument("--since", help="ISO time; events before it belong to another run")
    ap.add_argument("--until", help="ISO time; events from it on belong to another run")
    ap.add_argument("--l1-slot-s", type=int)
    ap.add_argument("--l2-block-s", type=int)
    a = ap.parse_args(argv)
    reg = open(a.register).read() if a.register else None
    out = rows(a.run, jsonl(a.l1), jsonl(a.events), jsonl(a.onchain) if a.onchain else (), reg, eez.ts(a.since) if a.since else None,
               eez.ts(a.until) if a.until else None, a.l1_slot_s, a.l2_block_s)
    for r in out:
        sys.stdout.write(json.dumps(r) + "\n")


if __name__ == "__main__":
    main()
