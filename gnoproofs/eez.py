"""EEZ batches for the EEZ page: the ProveStream service's event file, the devnet L1 and imported runs, in one bounded table."""
import datetime
import json
import os
import socket
import threading
import time
import traceback
import urllib.request

import ranges
from loops import forever

POST_BATCH = "0xe4a480e4"  # postAndVerifyBatch selector
ROLLUPS = "0xef678d27"     # rollups(uint64)
THRESHOLD = "0x42cde4e8"   # threshold()
KEEP = 2000
ZISK_STAGES = ("queue", "gpuLock", "start", "prove", "wrap", "export")
AIRBENDER_STAGES = ("queue", "execute", "base", "recursion", "compression", "l1Wrap", "calldata")
SCHEMA = """
CREATE TABLE IF NOT EXISTS eez_batch(key TEXT PRIMARY KEY, run TEXT, at REAL, first_block INTEGER, last_block INTEGER, txs INTEGER,
  terminal_hash TEXT, p TEXT, input_bytes INTEGER, emu_steps INTEGER, request_ms INTEGER, zisk TEXT, airbender TEXT,
  l1_tx TEXT, l1_block INTEGER, status TEXT, proofs INTEGER, threshold INTEGER, proof_systems TEXT, gas_used INTEGER,
  calldata_bytes INTEGER, source TEXT, shape TEXT, entries INTEGER, out_groups INTEGER, in_deliveries INTEGER);
CREATE INDEX IF NOT EXISTS eez_batch_hash ON eez_batch(terminal_hash);
CREATE TABLE IF NOT EXISTS eez_kv(name TEXT PRIMARY KEY, value TEXT);
"""
COLS = ("key", "run", "at", "first_block", "last_block", "txs", "terminal_hash", "p", "input_bytes", "emu_steps", "request_ms", "zisk",
        "airbender", "l1_tx", "l1_block", "status", "proofs", "threshold", "proof_systems", "gas_used", "calldata_bytes", "source", "shape", "entries",
        "out_groups", "in_deliveries")
SHAPES = ("timeless blob", "timeless calldata", "live outbound", "live inbound", "live mixed", "live")


PUBLIC_SLOT_S = 12


def ts(s):
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def rpc(url, method, params, timeout=4):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    with urllib.request.urlopen(urllib.request.Request(url, body, {"content-type": "application/json"}), timeout=timeout) as r:
        d = json.load(r)
    if "error" in d:
        raise RuntimeError(f"{method}: {d['error']}")
    return d["result"]


pct = ranges.pctl


def proof_systems_of(calldata):
    """(proof system addresses, proof count) of a postAndVerifyBatch call; (None, None) if the layout is not the known one."""
    try:
        b = bytes.fromhex(calldata[10:])
        t = int.from_bytes(b[0:32], "big")
        head = [int.from_bytes(b[t + 32 * i:t + 32 * i + 32], "big") for i in range(12)]
        ps, po = t + head[5], t + head[9]
        n, m = int.from_bytes(b[ps:ps + 32], "big"), int.from_bytes(b[po:po + 32], "big")
        if not 0 < n <= 16 or not 0 < m <= 16:
            return None, None
        return ["0x" + b[ps + 32 + 32 * i + 12:ps + 64 + 32 * i].hex() for i in range(n)], m
    except (ValueError, IndexError):
        return None, None


def leg_of(e, stages):
    """One proof event as the page's leg record: total, queue wait, prove, wrap, size."""
    st = {k: e.get(k + "Ms") for k in stages if e.get(k + "Ms") is not None}
    prove = sum(st.get(k, 0) for k in ("prove", "execute", "base", "recursion", "compression")) or None
    return {"ms": e.get("ms"), "queue_ms": st.get("queue"), "prove_ms": prove, "wrap_ms": st.get("wrap", st.get("l1Wrap")),
            "proof_bytes": e.get("proofBytes"), "gpu": e.get("gpu"), "job": e.get("job"), "stages": st}


class Recorder:
    """Keeps eez_batch current; one thread, its own connection."""

    def __init__(self, cfg, connect):
        self.cfg, self.connect = cfg.get("eez") or {}, connect
        self.db_path = cfg["db"]
        self.state = {"l1_up": None, "l1_head": None, "l1_checked": None, "l1_error": None, "service_up": None, "service_checked": None}
        db = connect(self.db_path)
        db.executescript(SCHEMA)
        have = {r[1] for r in db.execute("PRAGMA table_info(eez_batch)")}
        for c in ("shape TEXT", "entries INTEGER", "out_groups INTEGER", "in_deliveries INTEGER"):
            if c.split()[0] not in have:
                db.execute("ALTER TABLE eez_batch ADD COLUMN " + c)
        db.commit()
        db.close()

    # small key-value store
    def kv(self, db, name, default=None):
        r = db.execute("SELECT value FROM eez_kv WHERE name=?", (name,)).fetchone()
        return json.loads(r[0]) if r else default

    def kv_set(self, db, name, value):
        db.execute("INSERT OR REPLACE INTO eez_kv VALUES(?,?)", (name, json.dumps(value)))

    def upsert(self, db, key, **f):
        cur = db.execute("SELECT * FROM eez_batch WHERE key=?", (key,)).fetchone()
        row = dict(cur) if cur else dict.fromkeys(COLS)
        row.update({k: v for k, v in f.items() if v is not None}, key=key)
        db.execute(f"INSERT OR REPLACE INTO eez_batch({','.join(COLS)}) VALUES({','.join('?' * len(COLS))})", [row[c] for c in COLS])

    # the service's --events-file
    def on_event(self, db, e):
        kind, t = e.get("event"), ts(e["ts"])
        if kind == "start":
            self.kv_set(db, "start", dict(e, at=t))
            return
        f, to = e.get("from"), e.get("to")
        if f is None or to is None:
            return
        run = ((self.kv(db, "cursor:l1") or {}).get("genesis") or "")[:18] or (self.kv(db, "start") or {}).get("ts") or "service"
        key = "p:%s" % e["p"].lower() if e.get("p") else "%s:%d-%d" % (run, f, to)
        root = (e.get("terminalHash") or "").lower() or None
        tx = db.execute("SELECT * FROM eez_batch WHERE terminal_hash=? AND first_block IS NULL AND key LIKE 'tx:%'", (root,)).fetchone() if root else None
        if tx:  # L1 row read first joins this batch
            db.execute("DELETE FROM eez_batch WHERE key=?", (tx["key"],))
            self.upsert(db, key, **{c: tx[c] for c in COLS if c not in ("key", "source")})
            run = tx["run"]
        if kind == "proof" and e.get("leg") in ("zisk", "airbender"):
            leg = leg_of(e, ZISK_STAGES if e["leg"] == "zisk" else AIRBENDER_STAGES)
            self.upsert(db, key, run=run, first_block=f, last_block=to, p=e.get("p"), source="service", **{e["leg"]: json.dumps(leg)})
        elif kind == "finalize" and e.get("ok"):
            cur = db.execute("SELECT request_ms, status, at FROM eez_batch WHERE key=?", (key,)).fetchone()
            cur = cur if cur and cur["status"] else None
            self.upsert(db, key, run=run, at=(cur and cur["at"]) or t, first_block=f, last_block=to, p=e.get("p"), terminal_hash=root,
                        input_bytes=e.get("inputBytes"), emu_steps=e.get("emuSteps"), source="service",
                        request_ms=max(e.get("ms") or 0, (cur["request_ms"] if cur else 0) or 0), status=(cur and cur["status"]) or "proved")
            self.kv_set(db, "last_finalize", t)
        elif kind == "finalize":
            self.kv_set(db, "last_error", {"at": t, "from": f, "to": to, "error": (e.get("error") or "")[:300]})

    def read_events(self, db):
        path = self.cfg.get("events")
        try:
            st = os.stat(path) if path else None
        except OSError:
            st = None
        if not st:
            return
        c = self.kv(db, "cursor:events", {"ino": None, "off": 0})
        off = c["off"] if c["ino"] == st.st_ino and st.st_size >= c["off"] else 0
        if off == st.st_size:
            return
        with open(path, "rb") as f:
            f.seek(off)
            data = f.read(16 << 20)
        end = data.rfind(b"\n") + 1
        for line in data[:end].splitlines():
            try:
                self.on_event(db, json.loads(line))
            except ValueError:
                pass
            except Exception:
                traceback.print_exc()
        self.kv_set(db, "cursor:events", {"ino": st.st_ino, "off": off + end})

    # postAndVerifyBatch transactions on the devnet L1
    def read_l1(self, db, now):
        url, reg = self.cfg.get("l1_rpc"), (self.cfg.get("registry") or "").lower()
        if not url or not reg:
            return
        self.state["l1_checked"] = now
        try:
            head = int(rpc(url, "eth_blockNumber", []), 16)
            genesis = rpc(url, "eth_getBlockByNumber", ["0x0", False])["hash"]
        except Exception as e:
            self.state.update(l1_up=False, l1_error=type(e).__name__)
            return
        self.state.update(l1_up=True, l1_head=head, l1_error=None)
        c = self.kv(db, "cursor:l1", {"genesis": None, "next": 1})
        n = c["next"] if c["genesis"] == genesis else max(1, int(self.cfg.get("start_block") or 1))
        step = max(1, int(self.cfg.get("max_blocks_per_step") or 200))
        rid = "%064x" % int(self.cfg.get("rollup_id", 1))
        for n in range(n, min(head, n + step - 1) + 1):
            blk = rpc(url, "eth_getBlockByNumber", [hex(n), True])
            if not blk:
                break  # a lagging node; retry next tick
            for tx in blk["transactions"]:
                if (tx.get("to") or "").lower() != reg or not tx["input"].startswith(POST_BATCH):
                    continue
                rc = rpc(url, "eth_getTransactionReceipt", [tx["hash"]])
                ok = rc["status"] == "0x1"
                systems, proofs = proof_systems_of(tx["input"])
                root = thr = None
                if ok:
                    root = "0x" + rpc(url, "eth_call", [{"to": reg, "data": ROLLUPS + rid}, hex(n)])[66:130]
                    if self.cfg.get("manager"):
                        thr = int(rpc(url, "eth_call", [{"to": self.cfg["manager"], "data": THRESHOLD}, hex(n)]), 16)
                hit = db.execute("SELECT key FROM eez_batch WHERE terminal_hash=? AND l1_tx IS NULL ORDER BY at DESC LIMIT 1",
                                 (root,)).fetchone() if root else None
                first = last = None
                if ok and not hit and self.cfg.get("l2_rpc"):
                    try:
                        last = int(rpc(self.cfg["l2_rpc"], "eth_getBlockByHash", [root, False])["number"], 16)
                        prev = db.execute("SELECT max(last_block) FROM eez_batch WHERE run=? AND status='accepted'", (genesis[:18],)).fetchone()[0]
                        first = (prev or 0) + 1
                    except Exception:
                        pass
                self.upsert(db, hit[0] if hit else "tx:" + tx["hash"].lower(), run=genesis[:18], at=int(blk["timestamp"], 16),
                            l1_tx=tx["hash"].lower(), l1_block=n, status="accepted" if ok else "reverted", proofs=proofs, threshold=thr,
                            proof_systems=json.dumps(systems) if systems else None, gas_used=int(rc["gasUsed"], 16),
                            calldata_bytes=(len(tx["input"]) - 2) // 2, terminal_hash=root, first_block=first, last_block=last,
                            source=None if hit else "l1")
                db.commit()  # no write lock across the next RPC
            self.kv_set(db, "cursor:l1", {"genesis": genesis, "next": n + 1})
            db.commit()

    # earlier runs: JSONL of batch rows in the /api/eez shape, read again when the file changes
    def read_history(self, db):
        for path in self.cfg.get("history") or []:
            try:
                st = os.stat(path)
            except OSError:
                continue
            sig = [st.st_mtime_ns, st.st_size]
            if self.kv(db, "history:" + path) == sig:
                continue
            runs = {}
            with open(path) as f:
                for line in f:
                    if not line.strip():
                        continue
                    r = json.loads(line)
                    run = r.get("run") or os.path.basename(path)
                    tx, p = (r.get("l1_tx") or "").lower() or None, (r.get("p") or "").lower() or None
                    hit = db.execute("SELECT key FROM eez_batch WHERE lower(l1_tx)=?", (tx,)).fetchone() if tx else None
                    hit = hit or (db.execute("SELECT key FROM eez_batch WHERE lower(p)=?", (p,)).fetchone() if p else None)
                    key = hit[0] if hit else "h:%s:%s" % (run, tx or "%s-%s" % (r.get("first"), r.get("last")))
                    self.upsert(db, key, run=run, at=r.get("at"), first_block=r.get("first"), last_block=r.get("last"), txs=r.get("txs"),
                                request_ms=r.get("request_ms"), zisk=json.dumps(r["zisk"]) if r.get("zisk") else None,
                                airbender=json.dumps(r["airbender"]) if r.get("airbender") else None, l1_tx=tx, l1_block=r.get("l1_block"),
                                status=r.get("status"), proofs=r.get("proofs"), threshold=r.get("threshold"),
                                proof_systems=json.dumps(r["proof_systems"]) if r.get("proof_systems") else None, gas_used=r.get("gas_used"),
                                calldata_bytes=r.get("calldata_bytes"), input_bytes=r.get("input_bytes"), emu_steps=r.get("emu_steps"), p=p,
                                terminal_hash=(r.get("terminal_hash") or "").lower() or None, shape=r.get("shape"), entries=r.get("entries"),
                                out_groups=r.get("out_groups"), in_deliveries=r.get("in_deliveries"), source="history")
                    info = runs.setdefault(run, {})
                    for k in ("l1_slot_s", "l2_block_s"):
                        if r.get(k) is not None:
                            info[k] = r[k]
            for run, info in runs.items():
                if info:
                    self.kv_set(db, "run:" + run, info)
            self.kv_set(db, "history:" + path, sig)

    def probe_service(self, db, now):
        listen = self.cfg.get("service") or (self.kv(db, "start") or {}).get("listen")
        self.state["service_checked"] = now
        if not listen or ":" not in listen:
            self.state["service_up"] = None
            return
        host, _, port = listen.rpartition(":")
        try:
            socket.create_connection((host, int(port)), timeout=0.5).close()
            self.state["service_up"] = True
        except (OSError, ValueError):
            self.state["service_up"] = False

    def step(self, now=None):
        now = now or time.time()
        db = self.connect(self.db_path)
        try:
            for fn in (self.read_history, self.read_events, lambda d: self.read_l1(d, now), lambda d: self.probe_service(d, now)):
                try:
                    fn(db)
                    db.commit()
                except Exception:
                    db.rollback()
                    traceback.print_exc()
            keep = int(self.cfg.get("keep", KEEP))
            db.execute("DELETE FROM eez_batch WHERE key NOT IN (SELECT key FROM eez_batch ORDER BY at DESC LIMIT ?)", (keep,))
            db.commit()
        finally:
            db.close()

    def start(self):
        threading.Thread(target=forever, args=("eez", self.step, self.cfg.get("interval_s", 5.0)), daemon=True, name="eez").start()


def item(r):
    two = r["status"] == "accepted" and (r["proofs"] or 0) >= 2 and (r["threshold"] or 2) >= 2
    f, l = r["first_block"], r["last_block"]
    return {"key": r["key"], "run": r["run"], "source": r["source"], "shape": r["shape"], "at": r["at"], "first": f, "last": l,
            "blocks": l - f + 1 if f is not None and l is not None else None, "txs": r["txs"], "status": r["status"], "proofs": r["proofs"],
            "threshold": r["threshold"], "two_of_two": two, "proof_systems": json.loads(r["proof_systems"]) if r["proof_systems"] else None,
            "gas_used": r["gas_used"], "calldata_bytes": r["calldata_bytes"], "l1_tx": r["l1_tx"], "l1_block": r["l1_block"],
            "request_ms": r["request_ms"], "input_bytes": r["input_bytes"], "emu_steps": r["emu_steps"], "p": r["p"], "entries": r["entries"],
            "out_groups": r["out_groups"], "in_deliveries": r["in_deliveries"],
            "zisk": json.loads(r["zisk"]) if r["zisk"] else None, "airbender": json.loads(r["airbender"]) if r["airbender"] else None}


def number(every):
    """seq: place of each accepted batch in its run's order on L1, from 1."""
    order = lambda r: (r["l1_block"] is None, r["l1_block"] or 0, r["at"] or 0, r["first"] or 0)  # noqa: E731
    n = {}
    for r in sorted(every, key=order):
        r["seq"] = None
        if r["status"] == "accepted":
            r["seq"] = n[r["run"]] = n.get(r["run"], 0) + 1
    return every


def shown(every, run):
    """Rows of the display run: accepted and reverted, and proved rows no accepted batch replaced."""
    mine = [r for r in every if r["run"] == run]
    acc = [(r["first"], r["last"]) for r in mine if r["status"] == "accepted" and r["first"] is not None]
    return [r for r in mine if r["status"] != "proved" or r["first"] is None or not any(a <= r["first"] <= b for a, b in acc)]


def dist(xs):
    return {"p50": pct(xs, .5), "p90": pct(xs, .9), "n": len([x for x in xs if x is not None])}


def counts(rows):
    return {"batches": len(rows), "accepted": sum(r["status"] == "accepted" for r in rows), "reverted": sum(r["status"] == "reverted" for r in rows),
            "proved": sum(r["status"] == "proved" for r in rows), "two_of_two": sum(r["two_of_two"] for r in rows),
            "first_at": min((r["at"] for r in rows if r["at"] is not None), default=None),
            "last_at": max((r["at"] for r in rows if r["at"] is not None), default=None)}


PUBLIC_L1 = {1: "Ethereum", 11155111: "Sepolia"}
HISTORY_CHAIN = {"label": "local devnet, L1 chain 7331", "l1_chain_id": 7331}
LEG_KEYS = ("ms", "queue_ms", "prove_ms", "wrap_ms", "proof_bytes", "gpu", "stages")
GPU_STAGES = {"zisk": ("prove", "wrap"), "airbender": ("base", "recursion", "compression", "l1Wrap")}


def gpu_ms(name, x):
    """GPU stages of one proof, as ranges.gpu_work_ms counts them; None unless every stage was recorded."""
    st = (x or {}).get("stages") or {}
    parts = [st.get(k) for k in GPU_STAGES[name]]
    return sum(parts) if all(p is not None for p in parts) else None


def is_history(b):
    return b.get("source") == "history" if b.get("source") else str(b.get("key") or "").startswith("h:")


def chain_of(b, dv):
    """(label, chain id, explorer tx url template) of the chain a batch ran on."""
    if is_history(b):
        h = dv.get("history_chain") or HISTORY_CHAIN
        return h.get("label"), h.get("l1_chain_id"), None
    cid = dv.get("l1_chain_id")
    return PUBLIC_L1.get(cid) or dv.get("label"), cid, dv.get("explorer_tx")


def range_item(b, chain, chain_id, explorer):
    """One batch in the shape of a ranges.line() item; EEZ-only facts under "eez"."""
    st, proofs = b.get("status"), b.get("proofs")
    signer_only = st == "accepted" and (proofs or 0) < 2
    legs = {}
    for n in ("zisk", "airbender"):
        x = b.get(n)
        legs[n] = {"state": "proved", "ms": x.get("ms"), "ready_ms": None} if x else ({"state": "pending", "ms": None, "ready_ms": None} if st is None else None)
    sett = None
    if st in ("accepted", "reverted"):
        tx = b.get("l1_tx")
        sett = {"chain": chain, "chain_id": chain_id, "tx": tx, "url": explorer.replace("<hash>", tx) if explorer and tx else None,
                "legs": 1 if signer_only else proofs, "threshold": 1 if signer_only else b.get("threshold"),
                "status": "confirmed" if st == "accepted" else "reverted", "gas": b.get("gas_used"), "at": b.get("at"),
                "state": "proved" if st == "accepted" else "failed"}
    state = {"accepted": "settled", "reverted": "reverted", "proved": "not posted"}.get(st, "proving")
    rq = b.get("request_ms")
    ex = {k: b.get(k) for k in ("key", "seq", "run", "shape", "status", "l1_block", "l1_tx", "txs", "request_ms", "input_bytes", "emu_steps", "p", "entries",
                                 "out_groups", "in_deliveries", "calldata_bytes", "gas_used", "proofs", "threshold", "proof_systems", "two_of_two")}
    ex.update(signer_only=signer_only, **{n: {k: (b.get(n) or {}).get(k) for k in LEG_KEYS} if b.get(n) else None for n in ("zisk", "airbender")})
    return {"first": b.get("first"), "last": b.get("last"), "blocks": b.get("blocks"), "last_ts": None, "zisk": legs["zisk"], "airbender": legs["airbender"],
            "note": None, "settlement": sett, "state": state, "proved_s": round(rq / 1000, 1) if rq is not None else None, "settle_s": None, "eez": ex}


def ranges_view(out, run=None):
    """Adds the /api/ranges keys (items, series, heads, last settlement) for one run or "all"; existing keys stay as they are."""
    labels = [r["label"] for r in out.get("runs") or []]
    run = run if run is not None else (out.get("run") or {}).get("label")
    if run is not None and run != "all" and run not in labels:
        raise ValueError(run)
    dv = out.get("devnet") or {}
    cid = dv.get("l1_chain_id")
    chain = PUBLIC_L1.get(cid) or dv.get("label")
    every = out.get("batches") or []
    rows = [b for b in out.get("batches") or [] if run == "all" or b.get("run") == run]
    items = [range_item(b, *chain_of(b, dv)) for b in rows]
    hist = {}
    for b in every:
        hist[b.get("run")] = hist.get(b.get("run"), True) and is_history(b)
    for r in out.get("runs") or []:
        h = r["history"] if "history" in r else hist.get(r["label"], True)
        c, i, _ = chain_of({"source": "history"} if h else {}, dv)
        r.update(chain=c, chain_id=i, public=i in PUBLIC_L1, current=not h)
        fa = r.get("first_at")
        day = datetime.datetime.fromtimestamp(fa, datetime.timezone.utc).strftime("%Y-%m-%d") if fa else None
        r["title"] = f"{c}, from {day}" if not h and r["public"] and day else r["label"]
    win = [r for r in out.get("runs") or [] if run == "all" or r["label"] == run]
    two = lambda i: bool(i["eez"]["two_of_two"])  # noqa: E731
    span = [i for i in items if i["last"] is not None]
    top = lambda xs: max((i["last"] for i in xs), default=None)  # noqa: E731
    done = [i for i in items if i["state"] == "settled"]
    last = max(done, key=lambda i: i["settlement"]["at"] or 0, default=None)
    ls = dict({k: last["settlement"][k] for k in ("chain", "chain_id", "tx", "url", "legs", "threshold", "status", "at", "gas")},
              first=last["first"], last=last["last"]) if last else None
    pts = []
    for i in sorted((i for i in items if two(i)), key=lambda i: i["settlement"]["at"] or 0):
        e, s = i["eez"], i["settlement"]
        pts.append([i["first"], i["last"], None, (e["zisk"] or {}).get("ms"), (e["airbender"] or {}).get("ms"), i["proved_s"], None, s["legs"],
                    s["threshold"], s["gas"], gpu_ms("zisk", e["zisk"]), gpu_ms("airbender", e["airbender"]), None, None, None])
    tot = {"ranges": len(items), "two": len(pts), "failed": sum(i["state"] == "reverted" for i in items), "confirming": 0,
           "gas_p50": ranges.pctl([p[9] for p in pts if p[9]], .5), "blocks": sum(i["blocks"] or 0 for i in span),
           "settled_blocks": sum(i["blocks"] or 0 for i in span if i["state"] == "settled"),
           "latency": {"settled": ranges.spread([]), "proved": ranges.spread([p[5] for p in pts if p[5] is not None])},
           "gpu": {n: {"n": len(w), "range_s": ranges.pctl(w, .5), "per_mgas": None}
                   for k, n in ((10, "zisk"), (11, "airbender")) for w in [[p[k] / 1000 for p in pts if p[k]]]},
           "ranges_per_day": None, "blocks_per_range": ranges.pctl([p[1] - p[0] + 1 for p in pts if p[0] is not None], .5)}
    cov = sorted(([b.get("at"), b.get("blocks"), b.get("blocks") if b.get("status") == "accepted" else 0] for b in rows if b.get("last") is not None),
                 key=lambda c: c[0] or 0)
    out.update(items=items, head=top(span), proved_through=top([i for i in span if (i["zisk"] or {}).get("state") == (i["airbender"] or {}).get("state") == "proved"
                                                                  or (i["eez"]["proofs"] or 0) >= 2]),
               settled_through=top([i for i in span if two(i)]), last_settlement=ls,
               series={"window": run, "bucket_s": None, "since": min((b["at"] for b in rows if b.get("at") is not None), default=None),
                       "points": pts, "totals": tot, "coverage": cov},
               window={"selected": run, "choices": labels + ["all"]},
               source_label=dv.get("label") or (f"{chain}, L1 chain {cid}" if cid else None),
               live=any(b.get("status") == "accepted" and chain_of(b, dv)[1] in PUBLIC_L1 for b in every),
               window_public=any(r["public"] for r in win))
    return out


def model(db, cfg, state, now=None, limit=100, window=None):
    """What the EEZ page shows: service and devnet state, proof systems, every recorded batch with its run and shape, per-run and per-shape figures."""
    now = now or time.time()
    c = cfg.get("eez") or {}
    kv = {r[0]: json.loads(r[1]) for r in db.execute("SELECT name, value FROM eez_kv WHERE name IN ('start','last_finalize','last_error') OR name LIKE 'run:%'")}
    start = kv.get("start") or {}
    pending = str((cfg.get("display") or {}).get("eez", "on")).lower() == "off"  # Gnosis not yet in the registry
    every = [] if pending else number([item(r) for r in db.execute("SELECT * FROM eez_batch ORDER BY at DESC, last_block DESC")])
    only = None if pending else (cfg.get("display") or {}).get("eez_run")
    if only:
        every, window = shown(every, only), only
    rows = every[:limit]
    last = next((r for r in every if r["at"] is not None), None)
    run = last["run"] if last else None
    two = [r for r in every if r["two_of_two"]]
    basis = two or [r for r in every if r["status"] in ("accepted", "proved")]
    leg = lambda xs, k, f: [(r[k] or {}).get(f) for r in xs]  # noqa: E731
    runs = {}
    for r in every:
        runs.setdefault(r["run"], []).append(r)
    run_rows = [dict(counts(rs), label=k, shapes=sorted({r["shape"] for r in rs if r["shape"]}),
                          history=all(is_history(r) for r in rs), **(kv.get("run:%s" % k) or {}))
                for k, rs in runs.items()]
    run_rows.sort(key=lambda x: x["last_at"] or 0, reverse=True)
    shapes = []
    for sh in sorted({r["shape"] for r in two}, key=lambda x: (SHAPES.index(x) if x in SHAPES else len(SHAPES), x or "")):
        xs = [r for r in two if r["shape"] == sh]
        shapes.append({"shape": sh, "two_of_two": len(xs), "reverted": sum(r["status"] == "reverted" and r["shape"] == sh for r in every),
                       "runs": sorted({r["run"] for r in xs}), "request_ms": dist([r["request_ms"] for r in xs]), "gas": dist([r["gas_used"] for r in xs]),
                       "calldata": dist([r["calldata_bytes"] for r in xs]), "l1_slot_s": sorted({(kv.get("run:%s" % r["run"]) or {}).get("l1_slot_s") for r in xs} - {None})})
    if pending:  # the Sepolia pair, first per name in config, without the rollup's program keys
        start = {"proofSystems": [s for i, s in enumerate(c.get("proof_systems") or [])
                                  if s.get("name") not in [x.get("name") for x in (c.get("proof_systems") or [])[:i]]]}
        start = {"proofSystems": [{"name": s.get("name"), "address": s.get("address")} for s in start["proofSystems"]]}
        kv = {}
    systems = []
    known = {(s.get("address") or "").lower(): {k: v for k, v in s.items() if not pending or k in ("name", "address", "verifier")}
             for s in c.get("proof_systems") or []}
    for s in start.get("proofSystems") or []:  # the run's registered set; config only adds the verifier name and gas
        k = known.get((s.get("address") or "").lower(), {})
        systems.append(dict(k, name=s.get("name"), address=(s.get("address") or "").lower() or None, program_key=s.get("programKey") or k.get("program_key")))
    systems = systems or list(known.values())
    names = {"zisk": "ZisK", "airbender": "Airbender"}
    for s in systems:
        key = (s.get("name") or "").lower()
        s["name"] = names.get(key, s.get("name"))
        s["proof_bytes"] = pct(leg(basis, key, "proof_bytes"), .5) if key in names else s.get("proof_bytes")
    thr = next((r["threshold"] for r in every if r["threshold"]), None) or c.get("threshold")
    out = {"now": now, "configured": bool(c),
           "service": {"configured": bool(c.get("events")), "up": state.get("service_up"), "started_at": start.get("at"),
                       "producer": start.get("producer"), "rollup_id": start.get("rollupId", c.get("rollup_id")),
                       "last_finalize_at": kv.get("last_finalize"), "last_error": kv.get("last_error"),
                       "paused": os.path.exists(c["pause_file"]) if c.get("pause_file") else None,
                       "paced": os.path.exists(c["pause_file"] + ".lag") if c.get("pause_file") else None},
           "devnet": {"configured": bool(c.get("l1_rpc")), "up": state.get("l1_up"), "head": state.get("l1_head"),
                      "checked_at": state.get("l1_checked"), "label": c.get("label"), "l1_chain_id": start.get("l1ChainId", c.get("l1_chain_id")),
                      "registry": start.get("registry") or c.get("registry"), "explorer_tx": c.get("explorer_tx"),
                      "history_chain": dict(HISTORY_CHAIN, **(c.get("history_chain") or {}))},
           "threshold": thr, "proof_systems": systems,
           "timing": {"public_slot_s": c.get("public_slot_s", PUBLIC_SLOT_S)},
           "run": dict(counts(runs.get(run, [])) if last else counts([]), label=run),
           "all": dict(counts(every), runs=len(runs)), "runs": run_rows, "shapes": shapes,
           "totals": {"request_ms": dist([r["request_ms"] for r in basis]), "zisk_ms": dist(leg(basis, "zisk", "ms")),
                      "airbender_ms": dist(leg(basis, "airbender", "ms")), "gas": dist([r["gas_used"] for r in basis]),
                      "calldata": dist([r["calldata_bytes"] for r in basis])},
           "batches": rows, "notes": [] if only or pending else c.get("notes") or []}
    if pending:
        out["display"] = {"run": None, "pending": True}
        out["service"] = {"configured": False, "rollup_id": None}
    elif only:
        out["display"] = {"run": only}
    elif c.get("status_rows"):
        out["status_rows"] = c["status_rows"]
    return ranges_view(out, window)
