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
        def run():
            while True:
                self.step()
                time.sleep(self.cfg.get("interval_s", 5.0))
        threading.Thread(target=run, daemon=True, name="eez").start()


def item(r):
    two = r["status"] == "accepted" and (r["proofs"] or 0) >= 2 and (r["threshold"] or 2) >= 2
    f, l = r["first_block"], r["last_block"]
    return {"key": r["key"], "run": r["run"], "shape": r["shape"], "at": r["at"], "first": f, "last": l,
            "blocks": l - f + 1 if f is not None and l is not None else None, "txs": r["txs"], "status": r["status"], "proofs": r["proofs"],
            "threshold": r["threshold"], "two_of_two": two, "proof_systems": json.loads(r["proof_systems"]) if r["proof_systems"] else None,
            "gas_used": r["gas_used"], "calldata_bytes": r["calldata_bytes"], "l1_tx": r["l1_tx"], "l1_block": r["l1_block"],
            "request_ms": r["request_ms"], "input_bytes": r["input_bytes"], "emu_steps": r["emu_steps"], "p": r["p"], "entries": r["entries"],
            "out_groups": r["out_groups"], "in_deliveries": r["in_deliveries"],
            "zisk": json.loads(r["zisk"]) if r["zisk"] else None, "airbender": json.loads(r["airbender"]) if r["airbender"] else None}


def dist(xs):
    return {"p50": pct(xs, .5), "p90": pct(xs, .9), "n": len([x for x in xs if x is not None])}


def counts(rows):
    return {"batches": len(rows), "accepted": sum(r["status"] == "accepted" for r in rows), "reverted": sum(r["status"] == "reverted" for r in rows),
            "proved": sum(r["status"] == "proved" for r in rows), "two_of_two": sum(r["two_of_two"] for r in rows),
            "first_at": min((r["at"] for r in rows if r["at"] is not None), default=None),
            "last_at": max((r["at"] for r in rows if r["at"] is not None), default=None)}


def model(db, cfg, state, now=None, limit=100):
    """What the EEZ page shows: service and devnet state, proof systems, every recorded batch with its run and shape, per-run and per-shape figures."""
    now = now or time.time()
    c = cfg.get("eez") or {}
    kv = {r[0]: json.loads(r[1]) for r in db.execute("SELECT name, value FROM eez_kv WHERE name IN ('start','last_finalize','last_error') OR name LIKE 'run:%'")}
    start = kv.get("start") or {}
    every = [item(r) for r in db.execute("SELECT * FROM eez_batch ORDER BY at DESC, last_block DESC")]
    rows = every[:limit]
    last = next((r for r in every if r["at"] is not None), None)
    run = last["run"] if last else None
    two = [r for r in every if r["two_of_two"]]
    basis = two or [r for r in every if r["status"] in ("accepted", "proved")]
    leg = lambda xs, k, f: [(r[k] or {}).get(f) for r in xs]  # noqa: E731
    runs = {}
    for r in every:
        runs.setdefault(r["run"], []).append(r)
    run_rows = [dict(counts(rs), label=k, shapes=sorted({r["shape"] for r in rs if r["shape"]}), **(kv.get("run:%s" % k) or {}))
                for k, rs in runs.items()]
    run_rows.sort(key=lambda x: x["last_at"] or 0, reverse=True)
    shapes = []
    for sh in sorted({r["shape"] for r in two}, key=lambda x: (SHAPES.index(x) if x in SHAPES else len(SHAPES), x or "")):
        xs = [r for r in two if r["shape"] == sh]
        shapes.append({"shape": sh, "two_of_two": len(xs), "reverted": sum(r["status"] == "reverted" and r["shape"] == sh for r in every),
                       "runs": sorted({r["run"] for r in xs}), "request_ms": dist([r["request_ms"] for r in xs]), "gas": dist([r["gas_used"] for r in xs]),
                       "calldata": dist([r["calldata_bytes"] for r in xs]), "l1_slot_s": sorted({(kv.get("run:%s" % r["run"]) or {}).get("l1_slot_s") for r in xs} - {None})})
    systems = []
    known = {(s.get("address") or "").lower(): s for s in c.get("proof_systems") or []}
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
                       "last_finalize_at": kv.get("last_finalize"), "last_error": kv.get("last_error")},
           "devnet": {"configured": bool(c.get("l1_rpc")), "up": state.get("l1_up"), "head": state.get("l1_head"),
                      "checked_at": state.get("l1_checked"), "label": c.get("label"), "l1_chain_id": start.get("l1ChainId", c.get("l1_chain_id")),
                      "registry": start.get("registry") or c.get("registry"), "explorer_tx": c.get("explorer_tx")},
           "threshold": thr, "proof_systems": systems,
           "timing": {"public_slot_s": c.get("public_slot_s", PUBLIC_SLOT_S)},
           "run": dict(counts(runs.get(run, [])) if last else counts([]), label=run),
           "all": dict(counts(every), runs=len(runs)), "runs": run_rows, "shapes": shapes,
           "totals": {"request_ms": dist([r["request_ms"] for r in basis]), "zisk_ms": dist(leg(basis, "zisk", "ms")),
                      "airbender_ms": dist(leg(basis, "airbender", "ms")), "gas": dist([r["gas_used"] for r in basis]),
                      "calldata": dist([r["calldata_bytes"] for r in basis])},
           "batches": rows, "notes": c.get("notes") or []}
    if c.get("status_rows"):
        out["status_rows"] = c["status_rows"]
    return out
