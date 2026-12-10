"""Per-block proof membership: block proofs, range proofs and settlement of every block in a window."""
import json
import time

# prover ids; "id:run" picks one run
ROLES = {"zisk_block": ["zilkworm-zisk"],
         "airbender_block": ["zilkworm-airbender-block", "zilkworm-airbender"],
         "zisk_range": ["zilkworm-zisk"],
         "airbender_range": ["zilkworm-airbender"]}
BLOCK_ROLES = ("zisk_block", "airbender_block")
RANGE_ROLES = ("zisk_range", "airbender_range")
STALE_S = 1800  # unproved this long: none
SETTLEMENT = "settlement"  # or eez_gnosis_settlement: the EEZ registry is the settlement (config settlement_source)
EEZ_LABEL = "accepted by the EEZ registry on Sepolia"
RANK = {"done": 0, "running": 1, "failed": 2, "abandoned": 3}
FILTERS = ("all", "pending", "open")


def matches(spec, prover, run):
    p, _, r = spec.partition(":")
    return p == prover and (":" not in spec or r == (run or ""))


def role_of(roles, role, prover, run=None):
    return any(matches(s, prover, run) if run is not None else s.partition(":")[0] == prover for s in roles[role])


def covers(rows, n):
    return next((r for r in rows if r[0] <= n <= (r[1] if r[1] is not None else 1 << 62)), None)


def threshold_of(ps):
    ps = ps or ""
    return (int(ps[0]), 2) if ps.endswith("of2") and ps[0].isdigit() else (1, 1)


class Window:
    """Rows of every table touching blocks [lo, hi], fetched once."""

    def __init__(self, db, lo, hi, roles):
        self.roles = roles
        ids = sorted({s.partition(":")[0] for v in roles.values() for s in v})
        qm = ",".join("?" * len(ids))
        self.proofs = db.execute(f"""SELECT p.* FROM proof p JOIN block b ON b.number=p.block_number AND b.hash=p.claimed_hash
            WHERE p.block_number BETWEEN ? AND ? AND p.prover_id IN ({qm}) AND p.is_mock=0""", (lo, hi, *ids)).fetchall()
        self.skips = db.execute(f"SELECT * FROM block_skip WHERE block_number BETWEEN ? AND ? AND prover_id IN ({qm})",
                                (lo, hi, *ids)).fetchall()
        self.aggs = db.execute(f"""SELECT * FROM aggregate WHERE range_to>=? AND range_from<=? AND prover_id IN ({qm})
            AND is_mock=0 ORDER BY id DESC""", (lo, hi, *ids)).fetchall()
        self.sett = db.execute(f"""SELECT * FROM {SETTLEMENT} WHERE terminal_number>=? AND anchor_number<? AND coalesce(proof_system,'')<>'mock'
            ORDER BY chain_id DESC, anvil_time""", (lo, hi)).fetchall()
        self.spans = db.execute(f"""SELECT first_block, last_block, reason, prover_id FROM skipped_span
            WHERE last_block>=? AND first_block<=? AND prover_id IN ({qm})""", (lo, hi, *ids)).fetchall()
        self.segs = db.execute("SELECT prover_id, run, first_block, last_block FROM segment").fetchall()
        self.failed = db.execute(f"""SELECT prover_id, block_from, detail FROM incident WHERE type='block_failed' AND status='open'
            AND block_from BETWEEN ? AND ? AND prover_id IN ({qm})""", (lo, hi, *ids)).fetchall()


def block_proof(p):
    f, l = p["proof_first"] or p["block_number"], p["proof_last"] or p["block_number"]
    return {"state": "proved", "prover": p["prover_id"], "first": f, "last": l, "ms": p["proof_prove_ms"] or p["proving_ms"],
            "share_ms": p["proving_ms"], "size": p["proof_size_bytes"], "gpu": p["gpu"], "check": p["publics_check"],
            "verified": p["verification_status"], "at": p["proven_at"]}


def range_proof(a):
    sr = json.loads(a["stage_real"] or "{}")
    size = next((sr[k].get("proofBytes") for k in ("wrap", "calldata") if (sr.get(k) or {}).get("proofBytes")), None)
    state = {"done": "proved", "running": "pending", "failed": "failed", "abandoned": "none"}.get(a["status"], "pending")
    out = {"state": state, "prover": a["prover_id"], "first": a["range_from"], "last": a["range_to"], "ms": a["total_ms"],
           "steps": json.loads(a["durations"]) if a["durations"] else None, "size": size or a["calldata_bytes"],
           "check": a["publics_check"], "at": a["proven_at"], "tx": a["tx_hash"], "note": a["settle_note"]}
    keys = a.keys()
    if a["tx_hash"] and "settle_block" in keys:
        out.update(l1_block=a["settle_block"], contract=a["settle_contract"])
    if state == "none":
        out["reason"] = "abandoned at a jump"
    return out


def none_or_pending(w, role, n, ts, now, what):
    sp = covers([(s[0], s[1], s[2]) for s in w.spans], n)
    if sp:
        return {"state": "none", "reason": "skipped: " + (sp[2] or "jump to the head")}
    ids = w.roles[role]
    if not any(matches(s, g["prover_id"], g["run"]) and covers([(g["first_block"], g["last_block"])], n) for s in ids for g in w.segs):
        return {"state": "none", "reason": "prover not running"}
    if ts is not None and now - ts > STALE_S:
        return {"state": "none", "reason": "no " + what}
    return {"state": "pending"}


def build(db, blocks, now=None, roles=ROLES, explorers=None):
    """Membership of each block row (newest first); ranges and settlements are shared by their blocks."""
    now = now or time.time()
    if not blocks:
        return {"items": [], "ranges": {}}
    lo, hi = min(b["number"] for b in blocks), max(b["number"] for b in blocks)
    w = Window(db, lo, hi, roles)
    by = {}
    for p in w.proofs:
        for role in BLOCK_ROLES:
            if role_of(roles, role, p["prover_id"], p["run"] or ""):
                cur = by.get((role, p["block_number"]))
                if not cur or (p["proven_at"] or 0) > (cur["proven_at"] or 0):
                    by[(role, p["block_number"])] = p
    skips = {(s["prover_id"], s["block_number"]): s for s in w.skips}
    failed = {(f["prover_id"], f["block_from"]): f["detail"] for f in w.failed}
    ranges = {}
    items = []
    for b in blocks:
        n, ts = b["number"], b["timestamp"]
        row = {"number": n, "hash": b["hash"], "timestamp": ts, "gas_used": b["gas_used"], "tx_count": b["tx_count"]}
        for role in BLOCK_ROLES:
            p = by.get((role, n))
            ids = [s.partition(":")[0] for s in roles[role]]
            sk = next((skips[(i, n)] for i in ids if (i, n) in skips), None)
            fl = next((failed[(i, n)] for i in ids if (i, n) in failed), None)
            if p:
                row[role] = block_proof(p)
            elif fl:
                row[role] = {"state": "failed", "reason": fl}
            elif sk:
                row[role] = {"state": "skipped", "reason": (sk["reason"] or "stale").replace("skipped: ", "")}
            else:
                row[role] = none_or_pending(w, role, n, ts, now, "block proof")
        key = None
        for role in RANGE_ROLES:
            cand = sorted((a for a in w.aggs if role_of(roles, role, a["prover_id"]) and a["range_from"] <= n <= a["range_to"]),
                          key=lambda a: (RANK.get(a["status"], 9), -a["id"]))
            if cand:
                r = range_proof(cand[0])
                if r["state"] == "pending":
                    gone = none_or_pending(w, role, n, ts, now, "range proof")
                    if gone["state"] == "none":
                        r = dict(r, **gone)
                k = "%d-%d" % (r["first"], r["last"])
                key = key or (k if r["state"] != "none" else None)
                row[role] = dict(r, range=k)
                ranges.setdefault(k, {"first": r["first"], "last": r["last"]})[role] = r
            else:
                row[role] = none_or_pending(w, role, n, ts, now, "range proof")
        st = [s for s in w.sett if s["anchor_number"] < n <= s["terminal_number"]]
        if st:
            k2 = "%d-%d" % (st[0]["anchor_number"] + 1, st[0]["terminal_number"])
            key = key or k2
            rg = ranges.setdefault(key, {"first": st[0]["anchor_number"] + 1, "last": st[0]["terminal_number"]})
            rg["settlements"] = [settlement(s) for s in st]
        row["range"] = key
        row["settlement"] = settle_state(row, ranges.get(key) if key else None, explorers or {})
        row["state"] = overall(row)
        items.append(row)
    for k, rg in ranges.items():
        rg.setdefault("settlements", [])
        legs = [rg.get(r) for r in RANGE_ROLES]
        rg["legs_proved"] = sum(1 for x in legs if x and x["state"] == "proved")
    return {"items": items, "ranges": ranges}


def settlement(s):
    got, need = threshold_of(s["proof_system"])
    out = {"chain": "Sepolia" if s["chain_id"] == 11155111 else ("local" if s["chain_id"] == 31337 else s["chain"]),
           "chain_id": s["chain_id"], "tx": s["tx_hash"], "url": s["explorer_url"], "legs": got, "threshold": need,
           "status": s["status"], "check": s["terminal_check"], "at": s["anvil_time"], "gas": s["gas_used"]}
    if "rollup_id" in s.keys():
        out.update(via="eez", label=EEZ_LABEL, rollup_id=s["rollup_id"], registry=s["contract"])
    return out


def reported(row, explorers):
    """Settlement the loop reported before the tracker read its RangeVerified log: confirming, never settled."""
    for r in RANGE_ROLES:
        x = row[r]
        m = (x.get("note") or "").split(" on ", 1) if x.get("state") == "proved" else None
        if m and len(m) == 2 and m[0] in ("", "2 of 2") and x.get("tx"):
            url = (explorers.get(m[1]) or "").replace("<hash>", x["tx"]) or None
            return {"state": "confirming", "chain": m[1], "tx": x["tx"], "url": url, "legs": 2 if m[0] else 1,
                    "threshold": 2 if m[0] else 1, "status": "reported", "at": x.get("at"), "l1_block": x.get("l1_block"),
                    "contract": x.get("contract")}
        if x.get("state") == "proved" and (x.get("note") or "").startswith("queued"):
            return {"state": "pending", "reason": x["note"]}
    return None


def settle_state(row, rg, explorers=None):
    ss = (rg or {}).get("settlements") or []
    if not any(s["chain_id"] != 31337 for s in ss):
        got = reported(row, explorers or {})
        if got and (got["state"] == "confirming" or not ss):
            return got
    ok = [s for s in ss if s["status"] == "confirmed" and s["legs"] >= s["threshold"]]
    if ok:
        best = max(ok, key=lambda s: s["chain_id"] != 31337)
        return dict(best, state="proved")
    if ss:
        return dict(ss[-1], state="failed" if ss[-1]["status"] != "confirmed" else "pending")
    legs = [row[r]["state"] for r in RANGE_ROLES]
    if all(s == "none" for s in legs):
        return {"state": "none", "reason": row[RANGE_ROLES[0]].get("reason") or "no range proof"}
    if "failed" in legs:
        return {"state": "none", "reason": "range proof failed"}
    return {"state": "pending"}


def overall(row):
    if row["settlement"]["state"] == "proved":
        return "settled"
    states = [row[r]["state"] for r in BLOCK_ROLES + RANGE_ROLES]
    if "proved" in states:
        return "proving"
    if all(s in ("none", "skipped") for s in states):
        return "none"
    return "pending"


def keep(row, flt):
    return flt == "all" or (flt == "pending" and row["state"] == "pending") or (flt == "open" and row["state"] != "settled")


def window(db, before, limit, flt="all", now=None, roles=ROLES, scan=5000, explorers=None):
    """Newest `limit` blocks below `before` that pass the filter; scans at most `scan` blocks."""
    out, ranges, seen, nxt = [], {}, 0, before
    step = max(limit, 200)
    while len(out) < limit and seen < scan:
        rows = db.execute("SELECT * FROM block WHERE number<? ORDER BY number DESC LIMIT ?", (nxt, step)).fetchall()
        if not rows:
            nxt = None
            break
        seen += len(rows)
        res = build(db, rows, now, roles, explorers)
        for r in res["items"]:
            if len(out) >= limit:
                break
            nxt = r["number"]
            if keep(r, flt):
                out.append(r)
        else:
            nxt = rows[-1]["number"]
        ranges.update(res["ranges"])
    used = {r["range"] for r in out if r["range"]}
    lowest = db.execute("SELECT min(number) FROM block").fetchone()[0]
    return {"items": out, "ranges": {k: v for k, v in ranges.items() if k in used},
            "next_before": nxt if nxt is not None and lowest is not None and nxt > lowest else None,
            "scanned": seen, "filter": flt}
