"""Range lines for the Proofs page: each range with its two range proofs and its settlement; its blocks on demand."""
import bisect
import json
import math
import re
import time

import membership as mb

SYSTEMS = (("zisk", "zisk_range", "zisk_block"), ("airbender", "airbender_range", "airbender_block"))
GRACE_S = 180  # a range this young is not late yet
FAILURES = ("range_failed", "block_failed", "publics_mismatch", "settlement_mismatch", "prover_verify_failed", "settle_halted",
            "settle_dropped")
CONFIRM_S = 600  # posted this long without a RangeVerified log: failed
DROPPED = "the L1 block that held the transaction was replaced, or the transaction was dropped"
WINDOWS = {"1h": (3600, 300), "6h": (6 * 3600, 900), "24h": (86400, 3600)}  # span, chart bucket
WORST = ("mismatch", "pending", "unavailable", "match")
NOTE_DONE = re.compile(r"^((2 of 2 )?on |queued)")


def scans(db):
    """Last L1 block the tracker has scanned for RangeVerified logs, per contract."""
    out = {}
    for name, v in db.execute("SELECT name, value FROM cursor WHERE name LIKE 'chain:%'"):
        try:
            out[name.rsplit(":", 1)[1].lower()] = int(json.loads(v))
        except (ValueError, TypeError):
            pass
    return out


def dropped(l1_block, contract, at, now, scanned):
    """A posted range is dropped once it is CONFIRM_S old and the tracker's scan of its contract, if any, is well past its block."""
    if at is None or now - at <= CONFIRM_S:
        return False
    c = scanned.get((contract or "").lower())
    return c is None or l1_block is None or c >= l1_block + 10


def failure_class(typ, detail):
    """One word for why a range or block failed."""
    d = (detail or "").lower()
    if typ in ("settle_dropped", "settle_halted", "settlement_mismatch") or d.startswith(("settle ", "calldata ")):
        return "settlement"
    if "reorg" in d or "replaced" in d or "not canonical" in d or "continuity" in d:
        return "reorg"
    if typ == "jump":
        return "lag" if "lag" in d else "restart" if d.startswith(("start", "restart")) else failure_class("range_failed", d)
    if "settle" in d:
        return "settlement"
    if "guest executor" in d or "guest halted" in d:
        return "guest program"
    if typ == "publics_mismatch":
        return "public values"
    return "prover"


def ids_of(roles, which):
    """Prover id to system name for range provers (which=1) or every prover of a system (which=None)."""
    out = {}
    for sy in SYSTEMS:
        for role in (sy[which],) if which else sy[1:]:
            for s in roles.get(role, []):
                out.setdefault(s.partition(":")[0], sy[0])
    return out


def best_legs(db, roles, lo, hi):
    """Best real range proof per range and system among ranges ending in [lo, hi]."""
    ids = ids_of(roles, 1)
    out = {}
    for a in db.execute(f"""SELECT * FROM aggregate WHERE is_mock=0 AND prover_id IN ({",".join("?" * len(ids))})
            AND range_to BETWEEN ? AND ? ORDER BY id DESC""", (*ids, lo, hi)):
        legs = out.setdefault((a["range_from"], a["range_to"]), {})
        cur = legs.get(ids[a["prover_id"]])
        if not cur or mb.RANK.get(a["status"], 9) < mb.RANK.get(cur["status"], 9):
            legs[ids[a["prover_id"]]] = a
    return out


def settlements(db, lo, hi, table=None):
    out = {}
    for s in db.execute(f"""SELECT * FROM {table or mb.SETTLEMENT} WHERE terminal_number BETWEEN ? AND ? AND coalesce(proof_system,'')<>'mock'
            ORDER BY chain_id DESC, anvil_time""", (lo, hi)):
        out.setdefault((s["anchor_number"] + 1, s["terminal_number"]), []).append(s)
    return out


def standalone(db, lo, hi):
    """The standalone contract's settlements, kept as a secondary fact while the EEZ registry is the settlement."""
    return settlements(db, lo, hi, "settlement") if mb.SETTLEMENT != "settlement" else {}


def via_eez(st, std):
    """The EEZ registry is the settlement: the standalone transaction is a secondary fact, and until the registry accepts, confirming."""
    ok = [s for s in std or [] if s["status"] == "confirmed"]
    keys = ("chain", "tx", "url", "gas", "at")
    if ok:
        s = mb.settlement(ok[-1])
        alt = dict({k: s[k] for k in keys}, contract=ok[-1]["contract"])
    else:
        alt = dict({k: st.get(k) for k in keys}, contract=st.get("contract")) if st.get("tx") and st.get("via") != "eez" else None
    if st["state"] == "proved":
        return dict(st, standalone=alt)
    if alt or st["state"] == "confirming":
        return {"state": "confirming", "via": "eez", "label": mb.EEZ_LABEL, "chain": "Sepolia", "tx": None, "url": None, "standalone": alt}
    return st


def work_of(system, a, durations, sr):
    """Real work per stage in ms: the loop's own figures, else what older events carry; absent stages are left out."""
    w = {k: v for k, v in json.loads(a["work"] or "{}").items() if k != "v"} if a["work"] else {}
    stage = lambda k, *names: next((((sr.get(k) or {}).get("remoteStageMs") or {}).get(n) for n in names
                                    if ((sr.get(k) or {}).get("remoteStageMs") or {}).get(n) is not None), None)
    prove = lambda k: (sr.get(k) or {}).get("proveMs")
    if system == "zisk":
        for k, v in (("blockMs", prove("block")), ("foldMs", stage("fold", "aggregate") or prove("fold")),
                     ("wrapMs", stage("wrap", "wrap") or prove("wrap"))):
            if v and k not in w:
                w[k] = v
    else:
        parts = [stage("wrap", n) for n in ("recursion", "compression", "l1Wrap")]
        for k, v in (("uploadMs", (durations or {}).get("upload")), ("joinMs", stage("wrap", "aggregation")),
                     ("wrapMs", sum(parts) if all(x is not None for x in parts) else None)):
            if v and k not in w:
                w[k] = v
        if "wrapMs" not in w and prove("wrap"):
            w["proveMs"] = prove("wrap")
    return {k: v for k, v in w.items() if v not in (None, 0) or k == "chainMs"}


ZISK_PROOF_BYTES = 6752


def l1_bytes(system, a, sr):
    """Bytes of the leg's proof in the settle calldata; the ZisK calldata file is JSON, its pilfflonk proof is a fixed size."""
    if system == "zisk":
        return ZISK_PROOF_BYTES if a["calldata_bytes"] else None
    return (sr.get("wrap") or {}).get("proofBytes")


def gpu_work_ms(system, work, batches=()):
    """GPU work of one range proof in ms, the sum of its work stages; None unless every stage was recorded."""
    if system == "zisk":
        return sum(work[k] for k in ("blockMs", "foldMs", "wrapMs") if work.get(k)) if work.get("blockMs") and work.get("wrapMs") else None
    bm = work.get("batchMs")
    bm = bm if isinstance(bm, list) else list(batches)
    return sum(bm) + (work.get("joinMs") or 0) + work["wrapMs"] if work.get("wrapMs") and len(bm) >= 2 else None


def pctl(xs, q):
    """Nearest-rank percentile (the smallest value with at least q of the list at or below it), None when empty.
    The one percentile of the tracker: the Proofs and EEZ pages and /api/summary use it."""
    xs = sorted(x for x in xs if x is not None)
    return xs[max(0, math.ceil(q * len(xs)) - 1)] if xs else None


def spread(xs):
    return {"n": len(xs), "p50": pctl(xs, .5), "p90": pctl(xs, .9), "p99": pctl(xs, .99), "max": max(xs) if xs else None}


def batch_proofs(db, roles, lo, hi):
    """Airbender proofs of part of a range, as (first, last, ms), by first block."""
    ids = [i for i, n in ids_of(roles, None).items() if n == "airbender"]
    if not ids:
        return []
    return db.execute(f"""SELECT proof_first, proof_last, max(coalesce(proof_prove_ms, proving_ms)) FROM proof WHERE is_mock=0
        AND prover_id IN ({",".join("?" * len(ids))}) AND block_number BETWEEN ? AND ? AND proof_last>proof_first
        GROUP BY proof_first, proof_last ORDER BY proof_first""", (*ids, lo, hi)).fetchall()


def leg(a, full=False, system="zisk"):
    r = mb.range_proof(a)
    out = {"state": r["state"], "ms": r["ms"], "at": r["at"], "check": r["check"], "reason": r.get("reason"), "attempt": a["attempt"]}
    if full:
        sr = json.loads(a["stage_real"] or "{}")
        wrap = sr.get("wrap") or {}
        stages = {("block" if k == "leaf" else k): v for k, v in (r["steps"] or {}).items()} or None  # older events' name
        out.update(work=work_of(system, a, json.loads(a["durations"] or "null"), sr), stages=stages, size=r["size"], gpu=wrap.get("gpu"), tool=wrap.get("tool"), wrapper=a["wrapper"],
                   l1_bytes=l1_bytes(system, a, sr), file_bytes=wrap.get("proofBytes") if system == "zisk" else None,
                   steps=a["steps_total"], witness_bytes=a["witness_bytes"], calldata_bytes=a["calldata_bytes"],
                   check_detail=a["publics_detail"], verified=a["verification_status"], verified_detail=a["verification_detail"],
                   prover=a["prover_id"])
    return out


def ready_at(a):
    """When the leg's own proof was ready: its wrap done event, else the range done time."""
    w = (json.loads(a["stage_real"] or "{}").get("wrap") or {}).get("at")
    return w if w is not None else a["proven_at"]


def line(key, legs, sett, last_ts, now, active, explorers, full=False, scanned=None, std=None):
    """One range: legs by system, settlement, state and the two delays after its last block."""
    first, last = key
    out = {"first": first, "last": last, "blocks": last - first + 1, "last_ts": last_ts}
    row = {}
    for name, role, _ in SYSTEMS:
        a = legs.get(name)
        if a:
            row[role] = dict(mb.range_proof(a))
            out[name] = leg(a, full, name)
        elif active.get(name, 0) >= first - 200 and not sett:
            row[role] = {"state": "pending"}
            out[name] = {"state": "pending"}
        else:
            row[role] = {"state": "none"}
            out[name] = None
    stale = last_ts is not None and now - last_ts > mb.STALE_S
    for name, role, _ in SYSTEMS:
        if out[name] and out[name]["state"] == "pending" and stale and not sett:
            out[name] = dict(out[name], state="none", reason="not finished")
            row[role] = {"state": "none"}
    for name, _, _ in SYSTEMS:
        x = out[name]
        if x is not None:
            at = ready_at(legs[name]) if x.get("state") == "proved" else None
            x["ready_ms"] = round((at - last_ts) * 1000) if at is not None and last_ts is not None else None
    st = mb.settle_state(row, {"settlements": [mb.settlement(s) for s in sett]}, explorers)
    if st.get("status") == "reported" and mb.SETTLEMENT == "settlement" and dropped(st.get("l1_block"), st.get("contract"), st.get("at"), now, scanned or {}):
        st = dict(st, state="failed", reason="posted, but no RangeVerified log on chain: " + DROPPED)
    if mb.SETTLEMENT != "settlement":
        st = via_eez(st, std)
    note = next((row[r]["note"] for _, r, _ in SYSTEMS if row[r].get("note") and not NOTE_DONE.match(row[r]["note"])), None)
    out["note"] = note.replace("skipped: ", "not posted: ") if note else None
    out["settlement"] = st if st["state"] != "none" or sett else None
    bd = next((b for a in legs.values() for b in [(json.loads(a["stage_real"] or "{}").get("settle") or {}).get("breakdown")] if b), None)
    if out["settlement"] and bd:
        out["settlement"] = dict(out["settlement"], breakdown=bd)
    states = [x["state"] for x in (out[n] for n, _, _ in SYSTEMS) if x]
    if st["state"] == "proved":
        out["state"] = "settled"
    elif st["state"] == "confirming":
        out["state"] = "settling"
    elif st["state"] == "failed" or "failed" in states:
        out["state"] = "failed"
    elif not states or all(s == "none" for s in states):
        out["state"] = "abandoned"
    elif "none" in states:
        out["state"] = "failed"
    elif all(s == "proved" for s in states):
        out["state"] = "settling"
    else:
        out["state"] = "proving"
    if stale and out["state"] in ("proving", "settling"):
        out["state"] = "unsettled"
    at = [x["at"] for x in (out[n] for n, _, _ in SYSTEMS) if x and x["state"] == "proved" and x["at"]]
    out["proved_s"] = round(max(at) - last_ts, 1) if at and last_ts and len(at) == len(states) else None
    seen = st["state"] == "proved"
    out["settle_s"] = round(st["at"] - last_ts, 1) if seen and st.get("at") and last_ts else None
    return out


def actives(db, roles):
    ids = ids_of(roles, 1)
    out = {}
    for pid, top in db.execute("SELECT prover_id, max(range_to) FROM aggregate WHERE is_mock=0 GROUP BY prover_id"):
        if pid in ids:
            out[ids[pid]] = max(out.get(ids[pid], 0), top or 0)
    return out


def stamps(db, numbers):
    numbers = sorted(set(numbers))
    out = {}
    for i in range(0, len(numbers), 500):
        part = numbers[i:i + 500]
        out.update(db.execute(f"SELECT number, timestamp FROM block WHERE number IN ({','.join('?' * len(part))})", part).fetchall())
    return out


def gap_reason(db, lo, hi):
    r = db.execute("SELECT reason FROM skipped_span WHERE last_block>=? AND first_block<=? ORDER BY at DESC LIMIT 1", (lo, hi)).fetchone()
    return (r[0] or "jump to the head") if r else None


def lines(db, before=None, limit=40, now=None, roles=mb.ROLES, explorers=None, head=None, from_block=None):
    """Newest ranges ending below block `before`, with gap lines between them and the unranged blocks at the head."""
    now = now or time.time()
    ids = ids_of(roles, 1)
    qm = ",".join("?" * len(ids))
    keys = [tuple(r) for r in db.execute(f"""SELECT DISTINCT range_from, range_to FROM aggregate WHERE is_mock=0 AND prover_id IN ({qm})
        AND status<>'abandoned' AND range_to<? AND range_from>=? ORDER BY range_to DESC, range_from DESC LIMIT ?""", (*ids, before or 1 << 62, from_block or 0, limit))]
    if not keys:
        return {"items": [], "next_before": None}
    lo, hi = min(k[1] for k in keys), max(k[1] for k in keys)
    legs, sett, act, sc = best_legs(db, roles, lo, hi), settlements(db, lo, hi), actives(db, roles), scans(db)
    std = standalone(db, lo, hi)
    ts = stamps(db, [k[1] for k in keys])
    items, prev, newer = [], before or hi + 1, db.execute(f"""SELECT 1 FROM {mb.SETTLEMENT} WHERE terminal_number>? AND status='confirmed'
        AND coalesce(proof_system,'')<>'mock' LIMIT 1""", (hi,)).fetchone() is not None
    if not before and head and head > hi:
        items.append({"kind": "head", "first": hi + 1, "last": head, "blocks": head - hi})
    for k in keys:
        ln = line(k, legs.get(k, {}), sett.get(k, []), ts.get(k[1]), now, act, explorers or {}, scanned=sc, std=std.get(k))
        if ln["state"] == "abandoned":  # its blocks show as a gap line
            continue
        if ln["state"] in ("proving", "settling") and newer and not (ln["settlement"] or {}).get("status") == "reported":  # a later range settled
            ln["state"] = "unsettled"
        newer = newer or ln["state"] == "settled"
        why(db, k, legs.get(k, {}), ln)
        if ln["state"] in ("proving", "settling"):
            got = dict(db.execute(f"""SELECT prover_id, count(DISTINCT block_number) FROM proof WHERE is_mock=0
                AND block_number BETWEEN ? AND ? GROUP BY prover_id""", k).fetchall())
            every = ids_of(roles, None)
            ln["progress"] = {n: max([v for p, v in got.items() if every.get(p) == n] or [0]) for n, _, _ in SYSTEMS}
        if prev > k[1] + 1:
            items.append({"kind": "gap", "first": k[1] + 1, "last": prev - 1, "blocks": prev - k[1] - 1,
                          "reason": gap_reason(db, k[1] + 1, prev - 1)})
        items.append(ln)
        prev = min(prev, k[0])
    low = min(k[0] for k in keys)
    more = db.execute(f"SELECT 1 FROM aggregate WHERE is_mock=0 AND prover_id IN ({qm}) AND status<>'abandoned' AND range_to<? AND range_from>=? LIMIT 1",
                      (*ids, low, from_block or 0)).fetchone()
    return {"items": items, "next_before": low if more else None}


def why(db, key, legs, ln):
    """Failed legs carry the error of their range_failed incident."""
    for name, a in legs.items():
        if ln.get(name) and ln[name]["state"] == "failed":
            r = db.execute("SELECT detail FROM incident WHERE key=?", ("range_failed:%s:%d-%d" % (a["prover_id"], *key),)).fetchone()
            ln[name]["reason"] = (r[0] or "")[:300] if r else None


def proofs_of(rows, ids, first, last):
    """Distinct proofs behind the block rows of one range, each with the column it is drawn in."""
    by = {}
    for p in rows:
        f, l = p["proof_first"] or p["block_number"], p["proof_last"] or p["block_number"]
        k = (p["prover_id"], p["run"] or "", f, l)
        d = by.get(k)
        if not d:
            d = by[k] = {"system": ids[p["prover_id"]], "prover": p["prover_id"], "first": f, "last": l, "blocks": l - f + 1,
                         "ms": p["proof_prove_ms"] or p["proving_ms"], "size": p["proof_size_bytes"], "gpu": p["gpu"], "tool": p["tool"],
                         "check": p["publics_check"], "verified": p["verification_status"], "verified_detail": p["verification_detail"],
                         "at": p["proven_at"], "_steps": [],
                         "covers": []}
        d["covers"].append(p["block_number"])
        d["_steps"].append(p["steps"])
        d["at"] = max(d["at"] or 0, p["proven_at"] or 0) or None
        c = p["publics_check"]
        if c in WORST and (d["check"] not in WORST or WORST.index(c) < WORST.index(d["check"])):
            d["check"] = c
    out = []
    for d in sorted(by.values(), key=lambda d: (d["system"], d["first"], d["blocks"])):
        st = [s for s in d.pop("_steps") if s is not None]
        d["steps"] = sum(st) if st else None
        d["covers"].sort()
        d["whole"] = d["first"] == first and d["last"] == last
        out.append(d)
    return out


def detail(db, first, last, now=None, roles=mb.ROLES, explorers=None):
    """One range: its line with full range proof facts, its blocks newest first and the proofs that cover them."""
    now = now or time.time()
    blocks = db.execute("SELECT * FROM block WHERE number BETWEEN ? AND ? ORDER BY number DESC", (first, last)).fetchall()
    legs = best_legs(db, roles, last, last).get((first, last), {})
    sett = settlements(db, last, last).get((first, last), [])
    if not legs and not sett:
        return None
    ts = {b["number"]: b["timestamp"] for b in blocks}
    std = standalone(db, last, last).get((first, last), [])
    ln = line((first, last), legs, sett, ts.get(last), now, actives(db, roles), explorers or {}, full=True, scanned=scans(db), std=std)
    why(db, (first, last), legs, ln)
    stamp = [ts.get(n) for n in (first, last)]
    ln["chain_ms"] = next((w["chainMs"] for n in ("zisk", "airbender") for w in [(ln.get(n) or {}).get("work") or {}] if w.get("chainMs")), None)
    if ln["chain_ms"] is None and None not in stamp and last > first:
        ln["chain_ms"] = (stamp[1] - stamp[0]) * 1000
    ln["settlements"] = [dict(mb.settlement(s), l1_block=s["anvil_block"], contract=s["contract"]) for s in sett]
    ln["settlements"] += [dict(mb.settlement(s), l1_block=s["anvil_block"], contract=s["contract"], standalone=True) for s in std]
    ids = ids_of(roles, None)
    rows = db.execute(f"""SELECT p.* FROM proof p JOIN block b ON b.number=p.block_number AND b.hash=p.claimed_hash
        WHERE p.block_number BETWEEN ? AND ? AND p.is_mock=0 AND p.prover_id IN ({",".join("?" * len(ids))})""",
                      (first, last, *ids)).fetchall()
    proofs = proofs_of(rows, ids, first, last)
    failed = {r[0]: r[1] for r in db.execute("""SELECT block_from, detail FROM incident WHERE type='block_failed' AND status='open'
        AND block_from BETWEEN ? AND ?""", (first, last))}
    covered = ln["state"] in ("settled", "settling")
    out = []
    for b in blocks:
        n = b["number"]
        row = {"number": n, "timestamp": b["timestamp"], "gas_used": b["gas_used"], "tx_count": b["tx_count"], "hash": b["hash"]}
        for name, _, _ in SYSTEMS:
            mine = [i for i, p in enumerate(proofs) if p["system"] == name and n in p["covers"]]
            multi = sorted((i for i in mine if proofs[i]["blocks"] > 1), key=lambda i: (proofs[i]["blocks"], -(proofs[i]["at"] or 0)))
            single = [i for i in mine if proofs[i]["blocks"] == 1]
            row[name] = multi[0] if multi else single[0] if single else None
            if multi and single:
                row["single"] = single[0]
        has = any(row.get(k) is not None for k in ("zisk", "airbender", "single"))
        if n in failed:
            row["flag"] = "failed: " + (failed[n] or "")[:160]
        elif not has and not covered and b["timestamp"] is not None and now - b["timestamp"] > mb.STALE_S:
            row["flag"] = "no proof"
        out.append(row)
    for p in proofs:
        del p["covers"]
    return dict(ln, block_rows=out, proofs=proofs)


def find(db, n, roles=mb.ROLES):
    """The range that holds block n, settled or most advanced first."""
    ids = ids_of(roles, 1)
    r = db.execute(f"""SELECT range_from, range_to FROM aggregate WHERE is_mock=0 AND prover_id IN ({",".join("?" * len(ids))})
        AND ? BETWEEN range_from AND range_to ORDER BY (status='done') DESC, (status='abandoned'), id DESC LIMIT 1""", (*ids, n)).fetchone()
    return tuple(r) if r else None


def start_time(db, from_block):
    """Timestamp of the display start block, None without one."""
    if not from_block:
        return None
    r = db.execute("SELECT timestamp FROM block WHERE number>=? ORDER BY number LIMIT 1", (from_block,)).fetchone()
    return r[0] if r else time.time()


def series(db, window="1h", now=None, roles=mb.ROLES, from_block=None):
    """Chart rows and totals for the window, from the display start on: one point per closed range, settled blocks per bucket."""
    now = now or time.time()
    span, bucket = WINDOWS.get(window, WINDOWS["1h"])
    since = max(now - span, start_time(db, from_block) or 0)
    span = now - since
    blocks = db.execute("SELECT number, timestamp FROM block WHERE timestamp>=? AND timestamp<=? AND number>=? ORDER BY number",
                        (since, now, from_block or 0)).fetchall()
    if not blocks:
        return {"window": window, "bucket_s": bucket, "since": since, "points": [], "coverage": [], "totals": {"ranges": 0, "two": 0, "failed": 0}}
    lo, hi = blocks[0][0], blocks[-1][0]
    ts = dict(blocks)
    legs, sett, act, sc = best_legs(db, roles, lo, hi + 64), settlements(db, lo, hi + 64), actives(db, roles), scans(db)
    std = standalone(db, lo, hi + 64)
    points, done, tot = [], [], {"ranges": 0, "two": 0, "failed": 0, "confirming": 0}
    parts = batch_proofs(db, roles, lo, hi + 64)
    firsts = [k[0] for k in sorted(legs)]
    for k in sorted(set(legs) | set(sett), key=lambda k: k[1]):
        if k[1] not in ts or k[0] < (from_block or 0):
            continue
        ln = line(k, legs.get(k, {}), sett.get(k, []), ts[k[1]], now, act, {}, scanned=sc, std=std.get(k))
        if ln["state"] == "abandoned" or (ln["state"] in ("proving", "settling") and now - ts[k[1]] < GRACE_S):
            continue
        tot["confirming"] += int((ln["settlement"] or {}).get("state") == "confirming")
        st = ln["settlement"] or {}
        two = ln["state"] == "settled" and st.get("threshold") == 2 and (st.get("legs") or 0) >= 2
        tot["ranges"] += 1
        tot["two"] += int(two)
        tot["failed"] += int(ln["state"] == "failed")
        if ln["state"] == "settled":
            done.append(k)
            lg = legs.get(k, {})
            gpu, ready = [], []
            for name, _, _ in SYSTEMS:
                a = lg.get(name)
                if not a or ln[name]["state"] != "proved":
                    gpu.append(None)
                    ready.append(None)
                    continue
                inside = [p[2] for p in parts if k[0] <= p[0] and p[1] <= k[1] and (p[0], p[1]) != k and p[2]] if name == "airbender" else []
                w = work_of(name, a, json.loads(a["durations"] or "null"), json.loads(a["stage_real"] or "{}"))
                gpu.append(gpu_work_ms(name, w, inside))
                ready.append(round(a["proven_at"] - ts[k[1]], 1) if a["proven_at"] else None)
            gas = next((a["gas_used"] for a in lg.values() if a["gas_used"]), None)
            points.append([k[0], k[1], ts[k[1]], (ln["zisk"] or {}).get("ms"), (ln["airbender"] or {}).get("ms"),
                           ln["proved_s"], ln["settle_s"], st.get("legs"), st.get("threshold"), st.get("gas"), *gpu, *ready, gas])
    n0 = int(since // bucket)
    cov = {}
    done.sort(key=lambda k: k[1])
    i = 0
    for n, t in blocks:
        if now - t < GRACE_S:
            break
        while i < len(done) and done[i][1] < n:
            i += 1
        c = cov.setdefault(int(t // bucket), [0, 0])
        c[0] += 1
        c[1] += int(i < len(done) and done[i][0] <= n)
    tot["gas_p50"] = pctl([p[9] for p in points if p[9]], .5)
    tot["blocks"], tot["settled_blocks"] = sum(c[0] for c in cov.values()), sum(c[1] for c in cov.values())
    jumps = db.execute("SELECT count(*), coalesce(sum(last_block-first_block+1), 0) FROM skipped_span WHERE at>=? AND first_block>=?",
                       (since, from_block or 0)).fetchone()
    tot["jumps"], tot["skipped_blocks"] = jumps[0], jumps[1]
    tot["unproved_blocks"] = jumps[1]
    tot["latency"] = {"settled": spread([p[6] for p in points if p[6] is not None]), "proved": spread([p[5] for p in points if p[5] is not None])}
    tot["gpu"] = {}
    for i, name in enumerate(("zisk", "airbender")):
        work = [(p[10 + i] / 1000, p[14]) for p in points if p[10 + i]]
        tot["gpu"][name] = {"n": len(work), "range_s": pctl([w for w, _ in work], .5), "per_mgas": pctl([w / (g / 1e6) for w, g in work if g], .5)}
    tot["ranges_per_day"] = len(points) * 86400 / span if points else None
    tot["blocks_per_range"] = pctl([p[1] - p[0] + 1 for p in points], .5)
    return {"window": window, "bucket_s": bucket, "since": since, "points": points, "totals": tot,
            "coverage": [[b * bucket, *cov.get(b, [0, 0])] for b in range(n0, int(now // bucket) + 1)]}


def cost(tot, gwei=None, usd=None):
    """Settle gas per block and per day at the window's rate; ETH and USD only when the price is configured."""
    gas, n, day = tot.get("gas_p50"), tot.get("blocks_per_range"), tot.get("ranges_per_day")
    out = {"gas_per_range": gas, "gas_per_block": gas / n if gas and n else None, "gas_per_day": gas * day if gas and day else None}
    if gas and gwei:
        out["eth_per_range"], out["eth_per_day"] = gas * gwei * 1e-9, out["gas_per_day"] * gwei * 1e-9 if out["gas_per_day"] else None
        if usd:
            out["usd_per_range"], out["usd_per_day"] = out["eth_per_range"] * usd, out["eth_per_day"] * usd if out["eth_per_day"] else None
    out["gas_price_gwei"], out["eth_usd"] = gwei or None, usd if gwei and usd else None
    return out


def incidents(db, now=None, horizon=86400, limit=30, from_block=None):
    """Failures and jumps of the last day from the display start on, newest first; older open incidents are only counted."""
    now = now or time.time()
    t0 = start_time(db, from_block) or 0
    since, fb = max(now - horizon, t0), from_block or 0
    qm = ",".join("?" * len(FAILURES))
    items = [{"kind": "failure", "type": r["type"], "prover": r["prover_id"], "first": r["block_from"], "last": r["block_to"],
              "at": r["opened_at"], "open": r["status"] == "open", "detail": (r["detail"] or "")[:300],
              "class": failure_class(r["type"], r["detail"])}
             for r in db.execute(f"""SELECT * FROM incident WHERE type IN ({qm}) AND opened_at>=? AND status<>'reorged'
                                 AND coalesce(block_from, ?)>=? ORDER BY opened_at DESC LIMIT ?""", (*FAILURES, since, fb, fb, limit))]
    items += [{"kind": "jump", "type": "jump", "prover": r["prover_id"], "first": r["first_block"], "last": r["last_block"],
               "at": r["at"], "open": False, "detail": r["reason"] or "jump to the head", "class": failure_class("jump", r["reason"])}
              for r in db.execute("SELECT * FROM skipped_span WHERE at>=? AND first_block>=? ORDER BY at DESC LIMIT ?", (since, fb, limit))]
    behind = db.execute("SELECT count(*) FROM incident WHERE type='loop_behind' AND opened_at>=?", (since,)).fetchone()[0]
    older = db.execute("SELECT count(*) FROM incident WHERE status='open' AND opened_at<? AND opened_at>=? AND coalesce(block_from, ?)>=?",
                       (now - horizon, t0, fb, fb)).fetchone()[0]
    items.sort(key=lambda i: i["at"] or 0, reverse=True)
    rows = db.execute(f"""SELECT id, block_from, coalesce(block_to, block_from) FROM incident WHERE type IN ({qm}) AND status='open'
                      AND opened_at>=? AND coalesce(block_from, ?)>=?""", (*FAILURES, since, fb, fb)).fetchall()
    spans = {(r[1], r[2]) if r[1] is not None else ("id", r[0]) for r in rows}
    return {"items": items[:limit], "open_ranges": len(spans), "failures": sum(1 for i in items if i["kind"] == "failure"),
            "jumps": sum(1 for i in items if i["kind"] == "jump"), "behind": behind, "older_open": older, "horizon_s": horizon}
