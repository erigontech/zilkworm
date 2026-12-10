"""EEZ view for node_dashboard.py (--view): what EEZ is, then the tracker's batch records; earlier phases from their JSONL files."""
import json, os, re, threading, time, urllib.parse, urllib.request

NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))

HERE = os.path.dirname(os.path.abspath(__file__))
ICON = "M2 11l3-4 3 2 3-5 3 3M2 14h12"
PAGE = re.compile(r"^/eez/?$")
RUN = re.compile(r"^[A-Za-z0-9 ._:-]{1,40}$")
KEEP = ("l1_block", "l1_tx", "window", "blocks", "txs", "status", "reason", "emu_steps", "emu_ms", "calldata_bytes")
ONCHAIN = ("l1_tx", "l1_block", "window", "blocks", "txs", "proofs", "emu_ms", "finalize_ms", "prove_ms", "wrap_ms", "gas_used")


class Jsonl:
    def __init__(self, path):
        self.path, self.sig, self.rows, self.err, self.lock = path, None, [], None, threading.Lock()

    def get(self):
        if not self.path:
            return [], "not configured"
        with self.lock:
            try:
                st = os.stat(self.path)
                sig = (st.st_mtime_ns, st.st_size)
                if sig != self.sig:
                    rows = []
                    with open(self.path) as f:
                        for ln in f:
                            if ln.strip():
                                try:
                                    r = json.loads(ln)
                                except ValueError:
                                    continue
                                if isinstance(r, dict):
                                    rows.append(r)
                    self.rows, self.sig, self.err = rows, sig, None
            except OSError as e:
                self.rows, self.sig, self.err = [], None, "cannot read file: " + type(e).__name__
            return self.rows, self.err


class View:
    def __init__(self, cfg, feed, status):
        o = cfg.get("view_opts", {})
        self.cfg, self.shadow, self.onchain = cfg, Jsonl(o.get("eez_shadow")), Jsonl(o.get("eez_onchain"))
        self.tracker, self.cache = (o.get("tracker") or "").rstrip("/"), {}
        self.nav = [dict(href="/eez", label="EEZ", icon=ICON)]

    def batches(self, run=None):
        """The tracker's /api/eez for one run, shared by viewers for 3 s: (data, error name)."""
        now = time.time()
        if not self.tracker:
            return None, "not configured"
        run = run if run and RUN.fullmatch(run) else None
        hit = self.cache.get(run)
        if hit and now - hit[0] < 3:
            return hit[1], hit[2]
        q = "&" + urllib.parse.urlencode({"run": run}) if run else ""
        try:
            with NO_PROXY.open(self.tracker + "/api/eez?limit=500" + q, timeout=10) as r:
                got = (now, json.load(r), None)
        except Exception as e:
            got = (now, None, type(e).__name__)
        if len(self.cache) > 32:
            self.cache.clear()
        self.cache[run] = got
        return got[1], got[2]

    def gnosis(self):
        """The tracker's feed of Gnosis ranges in the EEZ registry, shared for 3 s."""
        now, hit = time.time(), self.cache.get("\0gnosis")
        if hit and now - hit[0] < 3:
            return hit[1]
        try:
            with NO_PROXY.open(self.tracker + "/api/eez_gnosis?limit=200", timeout=10) as r:
                d = json.load(r)
        except Exception as e:
            d = {"error": type(e).__name__}
        d = dict(d, now=now)
        self.cache["\0gnosis"] = (now, d)
        return d

    def page_model(self, run=None):
        d, err = self.batches(run)
        m = self.model()
        out = dict(d or {}, source=dict(ok=err is None, error=err), network=self.cfg.get("network"), now=time.time())
        if out.get("display"):
            return out
        out["earlier"] = dict(shadow={k: m["shadow"][k] for k in ("error", "total", "match", "out_of_scope", "mismatch")},
                              single=dict(error=m["onchain"]["error"], real=len(m["onchain"]["real"]), settled=m["onchain"]["settled"],
                                          reverted=m["onchain"]["reverted"]))
        return out

    def model(self):
        rows, err = self.shadow.get()
        counts = {}
        for r in rows:
            counts[r.get("status")] = counts.get(r.get("status"), 0) + 1
        ok, oos = counts.get("match", 0), counts.get("out_of_scope", 0)
        items = [{k: r.get(k) for k in KEEP} for r in rows[::-1][:60]]
        orows, oerr = self.onchain.get()
        real = [{k: r.get(k) for k in ONCHAIN} for r in orows if r.get("settled") and r.get("zilkworm_proof")]
        return dict(shadow=dict(error=err, total=len(rows), match=ok, out_of_scope=oos, mismatch=len(rows) - ok - oos, items=items),
                    onchain=dict(error=oerr, total=len(orows), settled=sum(1 for r in orows if r.get("settled")),
                                 reverted=sum(1 for r in orows if r.get("settled") is False), real=real[::-1]),
                    now=time.time(), network=self.cfg.get("network"))

    def samples(self, snap):
        m, out = self.model(), []
        sh, oc = m["shadow"], m["onchain"]
        out.append(("z6m_source_up", {"source": "eez_shadow"}, int(sh["error"] is None)))
        out.append(("z6m_source_up", {"source": "eez_onchain"}, int(oc["error"] is None)))
        if sh["error"] is None:
            out += [("z6m_eez_batches_total", {"result": r}, sh[r]) for r in ("match", "mismatch", "out_of_scope")]
            last = next(iter(sh["items"]), None) or {}
            out.append(("z6m_eez_last_batch_emulation_seconds", {}, last.get("emu_ms") and last["emu_ms"] / 1000))
        if oc["error"] is None:
            out += [("z6m_eez_settled_batches_total", {}, oc["settled"]), ("z6m_eez_settlement_reverts_total", {}, oc["reverted"])]
            done = next((r for r in reversed(self.onchain.get()[0]) if r.get("settled")), {})
            out += [("z6m_eez_last_finalize_seconds", {}, done.get("finalize_ms") and done["finalize_ms"] / 1000),
                    ("z6m_eez_last_settlement_gas_used", {}, done.get("gas_used"))]
        return out

    def get(self, path, qs):
        if PAGE.match(path):
            with open(os.path.join(HERE, "eez_view.html"), "rb") as f:
                return f.read(), "text/html; charset=utf-8"
        if path == "/api/eez_gnosis":
            return json.dumps(self.gnosis() if self.tracker else {"error": "not configured"}).encode(), "application/json"
        if path == "/api/eez":
            return json.dumps(self.page_model((qs or {}).get("run"))).encode(), "application/json"
        return None


def view(cfg, feed, status):
    return View(cfg, feed, status)
