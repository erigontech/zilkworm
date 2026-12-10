"""What is in flight right now: each range's stages from the range prover's own events, and each EEZ batch's from the EEZ prover service."""
import json, os, threading, time
from datetime import datetime

BACK = 1 << 20   # bytes read back from the end at start
KEEP = 12        # ranges or batches kept in memory
LINGER_S = 6     # a settled one stays this long
FAIL_S = 60      # a failed one stays this long
CONFIRM_S = 600  # posted, not yet in the EEZ registry: shown this long
EEZ_BLOCKS = 64


def ts(s):
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


class Tail:
    """New lines of a JSONL file since the last read; starts BACK bytes from the end and follows rotation."""

    def __init__(self, path, back=BACK):
        self.path, self.back, self.ino, self.off, self.buf = path, back, None, 0, b""

    def read(self):
        try:
            st = os.stat(self.path)
        except (OSError, TypeError):
            return []
        if st.st_ino != self.ino or st.st_size < self.off:
            self.ino, self.buf = st.st_ino, b""
            self.off = max(0, st.st_size - self.back) if self.off == 0 and self.back else 0
            skip = self.off > 0
        else:
            skip = False
        if st.st_size == self.off:
            return []
        with open(self.path, "rb") as f:
            f.seek(self.off)
            data = f.read(st.st_size - self.off)
        self.off += len(data)
        data = self.buf + data
        if skip:
            data = data[data.find(b"\n") + 1:]
        end = data.rfind(b"\n") + 1
        self.buf = data[end:]
        out = []
        for ln in data[:end].splitlines():
            try:
                out.append(json.loads(ln))
            except ValueError:
                pass
        return out


def step(name, state="todo", start=None, end=None, ms=None, note=None, **kw):
    return dict({"name": name, "state": state, "start": start, "end": end, "ms": ms, "note": note}, **kw)


def sub(name, state="todo", start=None, ms=None):
    return {"name": name, "state": state, "start": start, "ms": ms}


def group(name, subs, note=None):
    """A step made of sub-steps: running while any runs, done when all are done."""
    st = [s["state"] for s in subs]
    state = ("fail" if "fail" in st else "done" if st and all(s == "done" for s in st) else "now" if any(s in ("now", "done") for s in st)
             else "wait" if "wait" in st else "todo")
    starts = [s["start"] for s in subs if s["start"] is not None]
    ms = sum(s["ms"] or 0 for s in subs) if state == "done" and all(s["ms"] is not None for s in subs) else None
    return step(name, state, start=min(starts) if starts else None, ms=ms, note=note, subs=subs)


class Ranges:
    """Per-range state from the range prover's events.jsonl, settle_journal.json and status.json."""

    def __init__(self, live_dir, size=10, explorer="https://sepolia.etherscan.io/tx/"):
        self.dir, self.size, self.explorer = live_dir, size, explorer
        self.tail = Tail(os.path.join(live_dir, "events.jsonl")) if live_dir else None
        self.r = {}
        self.journal = (None, None)
        self.accepted = None  # () -> {(first, last): registry row} when the EEZ registry is the settlement

    def get(self, f, t):
        k = "%d-%d" % (f, t)
        if k not in self.r:
            self.r[k] = {"first": f, "last": t, "z": {}, "a": {}, "s": {}, "seen": None}
            for old in sorted(self.r, key=lambda x: self.r[x]["first"])[:-KEEP]:
                del self.r[old]
        return self.r[k]

    def of_block(self, n):
        return next((r for r in self.r.values() if r["first"] <= n <= r["last"]), None)

    def feed(self, e):
        t, stg, st = ts(e.get("ts")), e.get("stage"), e.get("status")
        if t is None:
            return
        if stg == "block" and st == "proven" and e.get("block") is not None:
            r = self.of_block(int(e["block"]))
            if r:
                z = r["z"]
                z.setdefault("first_proof", t)
                k, _, n = str(e.get("rangeProgress") or "").partition("/")
                z["proven"] = int(k) if k.isdigit() else z.get("proven", 0) + 1
                if e.get("proofFirst") is not None and e.get("proofLast") is not None:
                    z["k"] = int(e["proofLast"]) - int(e["proofFirst"]) + 1
                    z["pl"] = max(z.get("pl") or 0, int(e["proofLast"]))
            return
        if e.get("from") is None or e.get("to") is None:
            return
        r = self.get(int(e["from"]), int(e["to"]))
        r["seen"] = t
        z, a, s = r["z"], r["a"], r["s"]
        if stg == "range":
            if st in ("prefeed", "open"):
                r.setdefault("opened", t)
            elif st == "failed":
                r["failed"] = (t, e.get("error") or e.get("failedStage") or "failed")
        elif stg == "witness" and st == "done":
            r["blocks_at"] = t
        elif stg == "block" and e.get("range"):
            if st == "running":
                z["start"] = t
            elif st == "done":
                z["done"], z["ms"] = t, e.get("durationMs")
            elif st == "failed":
                r["failed"] = (t, e.get("error") or "ZisK proof failed")
        elif stg in ("fold", "wrap", "calldata"):
            z.setdefault(stg, {})["start" if st == "running" else "done" if st == "done" else st] = t
            if st == "done":
                z[stg]["ms"] = e.get("durationMs")
        elif stg == "airbender":
            if st == "submitted":
                if e.get("batch"):
                    a["b1_sub"], a["split"] = t, True
                    lo, _, hi = str(e["batch"]).partition("-")
                    a["b1"] = (int(lo), int(hi)) if lo.isdigit() and hi.isdigit() else None
                else:
                    a["sub"] = t
            elif st == "running":
                a["run"] = t
            elif st == "done":
                a["done"], a["ms"], a["sm"] = t, e.get("proveMs"), e.get("remoteStageMs") or {}
                a["bms"] = [b.get("proveMs") for b in e.get("batches") or []]
            elif st == "failed":
                a["failed"] = t
                r["failed"] = (t, e.get("error") or "Airbender proof failed")
        elif stg == "settle":
            if st in ("waiting", "queued", "running"):
                s.setdefault(st, t)
            elif st == "posted":
                s["posted"], s["tx"] = t, e.get("txHash")
            elif st == "done":
                s["done"], s["tx"], s["block"] = t, e.get("txHash") or s.get("tx"), e.get("blockNumber")
                s["legs"], s["threshold"] = len(e.get("legs") or []) or None, e.get("threshold")
                s["url"] = e.get("explorerUrl")
            elif st == "failed":
                s["failed"] = t
                r["failed"] = (t, e.get("error") or "settlement failed")

    def posted_from_journal(self, r):
        """The transaction the range prover is sending: the journal written while this range settles."""
        s = r["s"]
        if not s.get("running") or s.get("tx") or s.get("done"):
            return
        p = os.path.join(self.dir, "settle_journal.json")
        try:
            m = os.stat(p).st_mtime
        except OSError:
            return
        if m < s["running"]:
            return
        if self.journal[0] != m:
            try:
                with open(p) as fh:
                    txs = json.load(fh).get("txs") or []
                self.journal = (m, txs[-1].get("hash") if txs else None)
            except (OSError, ValueError, AttributeError):
                return
        if self.journal[1]:
            s["posted"], s["tx"] = m, self.journal[1]

    def status(self):
        try:
            with open(os.path.join(self.dir, "status.json")) as fh:
                return json.load(fh)
        except (OSError, ValueError, TypeError):
            return {}

    def view(self, now):
        if self.tail:
            for e in self.tail.read():
                self.feed(e)
        st = self.status()
        tip = st.get("chainTip") or st.get("nodeHead")
        nxt = st.get("nextFrom")
        if tip is not None and nxt is not None and tip >= nxt:
            self.get(nxt, nxt + self.size - 1)
        out = []
        try:
            acc = self.accepted() if self.accepted else None
        except Exception:
            acc = {}
        for r in sorted(self.r.values(), key=lambda x: x["first"]):
            self.posted_from_journal(r)
            s = r["s"]
            reg = (acc or {}).get((r["first"], r["last"]))
            done = s.get("done") if acc is None else reg and reg["at"]
            if done and now - done > LINGER_S or acc is not None and not reg and s.get("done") and now - s["done"] > CONFIRM_S:
                continue
            if r.get("failed") and now - r["failed"][0] > FAIL_S:
                continue
            seen_settle = any(s.get(k) for k in ("waiting", "queued", "running", "done"))
            if settled_terminal(st) is not None and r["last"] <= settled_terminal(st) and not seen_settle and not r.get("failed"):
                continue  # settled before this tail began
            out.append(self.item(r, tip, now, acc))
        return {"items": out, "tip": tip, "status_at": ts(st.get("updatedAt")), "events_at": mtime(self.tail.path if self.tail else None),
                "panels": self.panels(st, tip, now, acc)}

    def panels(self, st, tip, now, acc=None):
        """Three independent views: blocks coming in, what each prover does now, the settlement side."""
        size, term = self.size, settled_terminal(st)
        rs = [r for r in sorted(self.r.values(), key=lambda x: x["first"]) if term is None or r["last"] > term or any(r["s"].get(k) for k in ("waiting", "queued", "running", "done"))]
        nxt = st.get("nextFrom")
        blocks = None
        if tip is not None:
            base = nxt if nxt is not None else tip + 1
            f = base + (tip + 1 - base) // size * size  # the range holding the next block
            blocks = {"first": f, "last": f + size - 1, "have": max(0, min(size, tip - f + 1)), "size": size, "tip": tip,
                      "tip_at": st.get("chainTipTimestamp"), "block_s": st.get("chainBlockTimeS")}
        full = lambda r: bool(r.get("blocks_at")) or (tip is not None and tip >= r["last"])  # noqa: E731
        return {"blocks": blocks, "zisk": self.zisk_lane(rs, full), "airbender": self.air_lane(rs), "settle": self.settle_lane(rs, now, acc)}

    def zisk_lane(self, rs, full):
        def stage(r):
            z = r["z"]
            if zisk_end(z) and (z.get("wrap") or {}).get("done"):
                return None
            # one range proof: the fold window is the SNARK wrap
            after = "folding" if z.get("k") and z["k"] < r["last"] - r["first"] + 1 else "wrapping"
            for k, nm in (("wrap", "wrapping"), ("fold", after)):
                d = z.get(k) or {}
                if d.get("start") and not d.get("done"):
                    return nm, d["start"]
            if z.get("done"):
                return (after, z["done"]) if not (z.get("wrap") or {}).get("start") else None
            if z.get("start") or z.get("first_proof"):
                k = z.get("k")
                nm = "block proofs %d of %d" % (z.get("proven", 0), r["last"] - r["first"] + 1) if k and k < r["last"] - r["first"] + 1 else "proving"
                return nm, z.get("start") if z.get("start") and not z.get("first_proof") else min(x for x in (z.get("start"), z.get("first_proof")) if x)
            return None
        cur = next(((r, s) for r in rs for s in [stage(r)] if s), None)
        queued = sum(1 for r in rs if full(r) and not (r["z"].get("start") or r["z"].get("first_proof")) and not r["s"].get("done") and (not cur or r is not cur[0]))
        done = [r for r in rs if (r["z"].get("wrap") or {}).get("done")]
        last = done[-1] if done else None
        out = {"queued": queued, "prev": {"first": last["first"], "last": last["last"], "at": last["z"]["wrap"]["done"],
                                          "ms": ms_between(last["z"].get("start"), last["z"]["wrap"]["done"])} if last else None}
        if cur:
            r, (nm, start) = cur
            z, f, t = r["z"], r["first"], r["last"]
            lo, hi = f, t  # one proof of the whole range, or the next proof after the last proven
            if nm.startswith("block proofs") and z.get("k") and z.get("pl") and z["pl"] < t:
                lo, hi = z["pl"] + 1, min(t, z["pl"] + z["k"])
            out.update(state="running", first=lo, last=hi, range=[f, t], stage=nm, start=start)
        else:
            out.update(state="idle")
        return out

    def air_lane(self, rs):
        cur = None
        for r in rs:
            a = r["a"]
            if a.get("done") or a.get("failed"):
                continue
            b1 = a.get("b1")
            if a.get("run"):  # one prove-server job: batch 2, then join and wrap
                cur = (r, "batch 2", a["run"], "join, wrap next", (b1[1] + 1, r["last"])) if a.get("split") and b1 else \
                    (r, "batch 2, join, wrap" if a.get("split") else "proving", a["run"], "batch 1 done" if a.get("split") else None, None)
                break
            if a.get("b1_sub") and cur is None:
                cur = (r, "batch 1", a["b1_sub"], "submitted", b1)
            elif a.get("sub") and not a.get("split") and cur is None:
                cur = (r, "queued", a["sub"], None, None)
        busy = [r for r in rs if (r["a"].get("b1_sub") or r["a"].get("sub")) and not r["a"].get("done") and not r["a"].get("failed")]
        done = [r for r in rs if r["a"].get("done")]
        last = done[-1] if done else None
        out = {"queued": max(0, len(busy) - (1 if cur else 0)),
               "prev": {"first": last["first"], "last": last["last"], "at": last["a"]["done"], "ms": last["a"].get("ms")} if last else None}
        if cur:
            r, nm, start, note, sp = cur
            lo, hi = sp or (r["first"], r["last"])
            out.update(state="running", first=lo, last=hi, range=[r["first"], r["last"]], stage=nm, start=start, note=note)
        else:
            out.update(state="idle")
        return out

    def settle_lane(self, rs, now, acc=None):
        if acc is not None:
            return self.registry_lane(rs, now, acc)
        live = [r for r in rs if r["s"].get("running") and not r["s"].get("done") and not r["s"].get("failed")]
        wait = [r for r in rs if (r["s"].get("queued") or r["s"].get("waiting")) and not r["s"].get("running") and not r["s"].get("done")]
        done = [r for r in rs if r["s"].get("done")]
        last = done[-1] if done else None
        out = {"waiting": len(wait), "prev": None, "state": "idle"}
        if last:
            s = last["s"]
            out["prev"] = {"first": last["first"], "last": last["last"], "at": s["done"], "tx": s.get("tx"), "url": s.get("url") or (self.explorer + s["tx"] if s.get("tx") else None),
                           "block": s.get("block"), "ms": ms_between(s.get("running"), s["done"]), "legs": s.get("legs") or 2, "threshold": s.get("threshold") or 2}
        if live:
            r = live[0]
            s = r["s"]
            tx = s.get("tx")
            out.update(state="confirming" if tx else "sending", first=r["first"], last=r["last"], start=s.get("posted") if tx else s["running"],
                       tx=tx, url=self.explorer + tx if tx else None, waiting=len(wait))
        elif wait:
            r = wait[0]
            s = r["s"]
            out.update(state="queued" if s.get("queued") else "waiting", first=r["first"], last=r["last"], start=s.get("queued") or s.get("waiting"),
                       waiting=len(wait) - 1, note=None if s.get("queued") else "waiting for the Airbender proof")
        return out

    def registry_lane(self, rs, now, acc):
        """Settled means accepted by the EEZ registry: sending, then confirming there."""
        by = {(r["first"], r["last"]): r for r in rs}
        out = {"waiting": 0, "prev": None, "state": "idle", "via": "eez"}
        if acc:
            (f, t), reg = max(acc.items(), key=lambda x: x[0][1])
            s = (by.get((f, t)) or {}).get("s") or {}
            out["prev"] = {"first": f, "last": t, "at": reg["at"], "tx": reg["tx"], "url": reg["url"], "block": reg["block"], "via": "eez",
                           "ms": ms_between(s.get("running"), reg["at"]), "legs": 2, "threshold": 2}
        top = max((k[1] for k in acc), default=None) if acc else None
        open_ = [r for r in rs if (r["first"], r["last"]) not in acc and not r["s"].get("failed") and (top is None or r["last"] > top)
                 and (r["s"].get("running") and not r["s"].get("done") or r["s"].get("done") and now - r["s"]["done"] <= CONFIRM_S)]
        wait = [r for r in rs if (r["s"].get("queued") or r["s"].get("waiting")) and not r["s"].get("running") and not r["s"].get("done")]
        if open_:
            r, s = open_[0], open_[0]["s"]
            out.update(state="confirming" if s.get("done") else "sending", first=r["first"], last=r["last"], start=s.get("done") or s["running"],
                       tx=None, url=None, note="in the EEZ registry" if s.get("done") else "to Sepolia", waiting=len(open_) - 1 + len(wait))
        elif wait:
            r, s = wait[0], wait[0]["s"]
            out.update(state="queued" if s.get("queued") else "waiting", first=r["first"], last=r["last"], start=s.get("queued") or s.get("waiting"),
                       waiting=len(wait) - 1, note=None if s.get("queued") else "waiting for the Airbender proof")
        return out

    def item(self, r, tip, now, acc=None):
        f, t, z, a, s = r["first"], r["last"], r["z"], r["a"], r["s"]
        n = t - f + 1
        have = 0 if tip is None else max(0, min(tip, t) - f + 1)
        if r.get("blocks_at") or have >= n:
            blocks = step("Blocks", "done", start=r.get("opened"), end=r.get("blocks_at"), note="%d of %d" % (n, n))
        else:
            blocks = step("Blocks", "now", start=r.get("opened"), note="%d of %d" % (have, n))
        zisk = group("ZisK", self.zisk_subs(r, n))
        air = group("Airbender", self.air_subs(r))
        both = zisk["state"] == "done" and air["state"] == "done"
        tx = s.get("tx")
        url = s.get("url") or (self.explorer + tx if tx else None)
        if s.get("failed") and not s.get("done"):
            posted = step("Posted", "fail", start=s.get("running"), note="settlement failed")
        elif tx:
            posted = step("Posted", "done", start=s.get("running"), end=s.get("posted") or s.get("done"), tx=tx, url=url,
                          ms=ms_between(s.get("running"), s.get("posted") or s.get("done")), note="on Sepolia")
        elif s.get("running"):
            posted = step("Posted", "now", start=s["running"], note="sending to Sepolia")
        elif s.get("queued") or s.get("waiting") or both:
            posted = step("Posted", "now", start=s.get("queued") or s.get("waiting") or max(zisk_end(z), a.get("done") or 0) or None,
                          note="queued" if s.get("queued") or both else "waiting for the Airbender proof")
        else:
            posted = step("Posted")
        if s.get("done"):
            settled = step("Settled 2 of 2", "done", start=s.get("posted"), end=s["done"], ms=ms_between(s.get("posted") or s.get("running"), s["done"]),
                           note="Sepolia block %d" % s["block"] if s.get("block") else "receipt read")
        elif tx:
            settled = step("Settled 2 of 2", "now", start=s.get("posted"), note="confirming")
        else:
            settled = step("Settled 2 of 2")
        steps = [blocks, zisk, air, posted, settled]
        state = ("failed" if r.get("failed") and not s.get("done") else "settled" if s.get("done") else "settling" if s.get("running") or tx
                 else "proving" if r.get("blocks_at") or have >= n else "collecting")
        sett = {"tx": tx, "url": url, "status": "confirmed" if s.get("done") else "posted" if tx else None, "at": s.get("done")}
        if acc is not None:
            reg = acc.get((f, t))
            if reg:
                steps[-1] = step("Settled 2 of 2", "done", start=s.get("done"), end=reg["at"], tx=reg["tx"], url=reg["url"],
                                 ms=ms_between(s.get("done"), reg["at"]), note="accepted by the EEZ registry on Sepolia, block %d" % reg["block"])
                state, sett = "settled", {"tx": reg["tx"], "url": reg["url"], "status": "confirmed", "at": reg["at"], "via": "eez",
                                          "standalone": {"tx": tx, "url": url, "at": s.get("done")}}
            else:
                if s.get("done"):
                    steps[-1] = step("Settled 2 of 2", "now", start=s["done"], note="confirming in the EEZ registry")
                    state = "settling"
                sett = {"tx": None, "url": None, "status": "posted" if tx else None, "at": None, "via": "eez",
                        "standalone": {"tx": tx, "url": url, "at": s.get("done")}}
        return {"key": "%d-%d" % (f, t), "kind": "range", "first": f, "last": t, "blocks": n, "state": state, "steps": steps,
                "error": r["failed"][1] if r.get("failed") else None,
                "legs": {"zisk": zisk["state"] == "done", "airbender": air["state"] == "done"},
                "settlement": sett}

    def zisk_subs(self, r, n):
        z = r["z"]
        k = z.get("k")
        out = []
        if k and k < n:  # several block proofs, then a fold
            start = z.get("first_proof") if z.get("start") is None else min(z["start"], z.get("first_proof") or z["start"])
            done = z.get("done") is not None
            out.append(sub("block proofs %d of %d" % (z.get("proven", 0), n) if not done else "%d-block proofs" % k,
                           "done" if done else "now" if start else "todo", start, ms_between(start, z.get("done")) if done else None))
            return out + [stage_sub("fold", z.get("fold")), stage_sub("wrap", z.get("wrap"))]
        out.append(sub("%d-block proof" % n, "done" if z.get("done") else "now" if z.get("start") else "wait" if r.get("blocks_at") else "todo",
                       z.get("start") or r.get("blocks_at"), z.get("ms") if z.get("done") else None))
        f, w = z.get("fold") or {}, z.get("wrap") or {}  # the wrap runs in the fold window
        st = f.get("start") or w.get("start") or (z.get("done") if z.get("done") else None)
        return out + [sub("wrap", "done" if w.get("done") else "now" if st else "todo", st, ms_between(st, w.get("done")) if w.get("done") else None)]

    def air_subs(self, r):
        a = r["a"]
        sm, done, run = a.get("sm") or {}, a.get("done"), a.get("run")
        if not a.get("split"):
            body = sub("%d-block proof" % (r["last"] - r["first"] + 1), "done" if done else "now" if run else "todo", run,
                       sm.get("batch") if done else None)
            return [body, sub("wrap", "done" if done else "todo", None, sm.get("l1Wrap") if done else None)]
        b1s = a.get("b1_sub")
        if run or done:  # the second job starts only after batch 1
            b1 = sub("batch 1", "done", b1s, (a.get("bms") or [None])[0] if done else None)
        else:
            b1 = sub("batch 1", "wait" if b1s else "todo", b1s)
        if done:
            return [b1, sub("batch 2", "done", run, sm.get("batch")), sub("join", "done", None, sm.get("aggregation")), sub("wrap", "done", None, sm.get("l1Wrap"))]
        if run:  # one prove-server job; its parts are timed only when it ends
            return [b1, sub("batch 2, join, wrap", "now", run)]
        return [b1, sub("batch 2"), sub("join"), sub("wrap")]


def stage_sub(name, d):
    d = d or {}
    return sub(name, "done" if d.get("done") else "now" if d.get("start") else "todo", d.get("start"), d.get("ms") if d.get("done") else None)


def zisk_end(z):
    return (z.get("wrap") or {}).get("done") or z.get("done") or 0


def ms_between(a, b):
    return int(round((b - a) * 1000)) if a is not None and b is not None else None


def settled_terminal(st):
    return st.get("settledTerminal")


def mtime(p):
    try:
        return os.stat(p).st_mtime
    except (OSError, TypeError):
        return None


class Eez:
    """EEZ batches in flight: the prover service's proof events, the L2 head and the tracker's L1 rows."""

    def __init__(self, cfg, connect, rpc):
        self.c, self.connect, self.rpc = cfg.get("eez") or {}, connect, rpc
        self.db_path = cfg.get("db")
        self.tail = Tail(self.c.get("events")) if self.c.get("events") else None
        self.b, self.l2 = {}, (0, None)

    def feed(self, e):
        t = ts(e.get("ts"))
        if t is None or e.get("from") is None:
            return
        k = "%d-%d" % (e["from"], e["to"])
        b = self.b.setdefault(k, {"first": int(e["from"]), "last": int(e["to"])})
        if e.get("event") == "proof" and e.get("leg") in ("zisk", "airbender"):
            b[e["leg"]] = (t - (e.get("ms") or 0) / 1000, t, e.get("ms"))
        for old in sorted(self.b, key=lambda x: self.b[x]["first"])[:-KEEP]:
            del self.b[old]

    def l2_head(self, now):
        if now - self.l2[0] < 1 or not self.c.get("l2_rpc"):
            return self.l2[1]
        try:
            self.l2 = (now, int(self.rpc(self.c["l2_rpc"], "eth_blockNumber", []), 16))
        except Exception:
            self.l2 = (now, self.l2[1])
        return self.l2[1]

    def rows(self):
        if not self.db_path:
            return []
        db = self.connect(self.db_path)
        try:
            run = (db.execute("SELECT run FROM eez_batch WHERE at IS NOT NULL ORDER BY at DESC LIMIT 1").fetchone() or [None])[0]
            return [dict(zip(("first", "last", "status", "l1_tx", "l1_block", "at", "proofs", "threshold"), r)) for r in db.execute(
                "SELECT first_block, last_block, status, l1_tx, l1_block, at, proofs, threshold FROM eez_batch WHERE run=? AND first_block IS NOT NULL "
                "ORDER BY first_block DESC LIMIT ?", (run, KEEP))]
        finally:
            db.close()

    def view(self, now):
        if not self.c:
            return {"items": []}
        if self.tail:
            for e in self.tail.read():
                self.feed(e)
        head = self.l2_head(now)
        rows = {(r["first"], r["last"]): r for r in self.rows()}
        acc = [r for r in rows.values() if r["status"] == "accepted"]
        top = max([r["last"] for r in acc] + [0])
        paused = bool(self.c.get("pause_file") and os.path.exists(self.c["pause_file"]))
        explorer = (self.c.get("explorer_tx") or "").replace("<hash>", "")
        out, keys = [], set(self.b) | {"%d-%d" % k for k in rows}
        for k in sorted(keys, key=lambda x: int(x.split("-")[0])):
            f, t = map(int, k.split("-"))
            b, r = self.b.get(k) or {}, rows.get((f, t)) or {}
            if r.get("status") == "accepted" and now - (r.get("at") or 0) > LINGER_S:
                continue
            if r.get("status") == "reverted" and now - (r.get("at") or 0) > FAIL_S:
                continue
            if not b and not r:
                continue
            if t <= top and r.get("status") != "accepted":
                continue  # replaced by an accepted batch
            out.append(self.item(f, t, b, r, head, explorer, paused))
        nf = top + 1
        if head is not None and head >= nf and not any(i["first"] <= nf <= i["last"] for i in out):
            out.append(self.item(nf, nf + EEZ_BLOCKS - 1, {}, {}, head, explorer, paused, collecting=True))
        return {"items": out, "l2_head": head, "events_at": mtime(self.tail.path if self.tail else None), "paused": paused}

    def item(self, f, t, b, r, head, explorer, paused, collecting=False):
        n = t - f + 1
        have = n if not collecting else 0 if head is None else max(0, min(head, t) - f + 1)
        full = have >= n
        blocks = step("L2 blocks", "done" if full else "now", note="%d of %d" % (have, n) if full else "%d of up to %d" % (have, n))

        def leg(name, x):
            if x:
                return step(name, "done", start=x[0], end=x[1], ms=x[2])
            return step(name, "wait", note="paused" if paused else "no Finalize seen yet") if full else step(name)
        z, a = leg("ZisK", b.get("zisk")), leg("Airbender", b.get("airbender"))
        for x, other in ((z, b.get("airbender")), (a, b.get("zisk"))):
            if x["state"] != "done" and other:  # both Finalize requests go out together
                x.update(state="now", start=other[0], note=None)
        st = r.get("status")
        tx = r.get("l1_tx")
        url = explorer + tx if tx and explorer else None
        if st in ("accepted", "reverted"):
            posted = step("Posted", "done", end=r.get("at"), tx=tx, url=url, note="Sepolia block %d" % r["l1_block"] if r.get("l1_block") else None)
            settled = step("Settled 2 of 2", "done" if st == "accepted" else "fail", end=r.get("at"),
                           note="accepted %s of %s" % (r.get("proofs"), r.get("threshold")) if st == "accepted" else "reverted")
            confirm = step("Confirming", "done" if st == "accepted" else "fail", end=r.get("at"), note="in the same block")
        elif b.get("zisk") and b.get("airbender"):
            posted = step("Posted", "now", start=max(b["zisk"][1], b["airbender"][1]), note="posting, read from Sepolia when mined")
            confirm, settled = step("Confirming"), step("Settled 2 of 2")
        else:
            posted, confirm, settled = step("Posted"), step("Confirming"), step("Settled 2 of 2")
        state = "settled" if st == "accepted" else "failed" if st == "reverted" else "settling" if posted["state"] == "now" else "collecting" if collecting else "proving"
        return {"key": "%d-%d" % (f, t), "kind": "batch", "first": f, "last": t, "blocks": n, "state": state,
                "steps": [blocks, z, a, posted, confirm, settled],
                "legs": {"zisk": bool(b.get("zisk")), "airbender": bool(b.get("airbender"))},
                "settlement": {"tx": tx, "url": url, "status": "confirmed" if st == "accepted" else st, "at": r.get("at")}}


def registry_accepted(connect, path, n=50):
    """Newest ranges the EEZ registry accepted: (first, last) -> tx, url, Sepolia block, time."""
    db = connect(path)
    try:
        return {(r[0] + 1, r[1]): {"tx": r[2], "url": r[3], "block": r[4], "at": r[5]} for r in db.execute(
            """SELECT anchor_number, terminal_number, tx_hash, explorer_url, anvil_block, anvil_time FROM eez_gnosis_settlement
            ORDER BY terminal_number DESC LIMIT ?""", (n,))}
    finally:
        db.close()


def eez_off(cfg):
    """display.eez: "off" hides EEZ from every page; the records stay."""
    return str((cfg.get("display") or {}).get("eez", "on")).lower() in ("off", "false", "0")


class InFlight:
    """GET /api/inflight: both panels, read from the files at most every MIN_S."""

    MIN_S = 0.5

    def __init__(self, cfg, connect=None, rpc=None):
        src = next((s for s in cfg.get("sources") or [] if s.get("live_dir") and not s.get("static")), {})
        self.ranges = Ranges(src.get("live_dir"))
        if connect and cfg.get("settlement_source") == "eez" and cfg.get("eez_gnosis"):
            self.ranges.accepted = lambda: registry_accepted(connect, cfg["db"])
        self.eez = Eez(cfg, connect, rpc) if connect and rpc and not eez_off(cfg) else None
        self.lock, self.last = threading.Lock(), (0, None)

    def get(self, now=None):
        now = now or time.time()
        with self.lock:
            if self.last[1] is not None and now - self.last[0] < self.MIN_S:
                return self.last[1]
            out = {"now": now, "ranges": self.ranges.view(now), "eez": self.eez.view(now) if self.eez else {"items": []}}
            self.last = (now, out)
            return out
