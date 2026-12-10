"""Proofs view for node_dashboard.py (--view): one page over the gno-proofs tracker's range lines, and the tracker metrics."""
import calendar, collections, json, math, os, re, threading, time, urllib.error, urllib.parse, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ICON = "M8 1.8l5 2v4c0 3-2.2 5.2-5 6.4C5.2 13 3 10.8 3 7.8v-4zM5.8 8l1.6 1.6 3-3.2"
MOVED = re.compile(r"^/(proving(/proofs)?|blocks|settlement)/?$")  # pages merged into /proofs
MOVED_BLOCK = re.compile(r"^/proving/block/(\d{1,12})/?$")
WINDOWS = ("1h", "6h", "24h")
COLS = ["block", "mock", "proving_ms", "exec_ms", "steps", "first", "last", "proof_prove_ms", "proven_at", "block_ts", "check", "gas"]
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def get_json(base, path, timeout=20):
    with NO_PROXY.open(base + path, timeout=timeout) as r:
        return json.load(r)


def rows_of(series):
    """Per-prover block rows as dicts, from /api/series."""
    out = {}
    cols = series.get("columns") or COLS
    for pid, rs in (series.get("provers") or {}).items():
        out[pid] = [dict(zip(cols, r)) for r in rs]
    return out


def prover_tops(d, since):
    """Per real prover: time of its last proof and the highest block proved since `since`."""
    out = {}
    for pid, rs in rows_of(d.get("series") or {}).items():
        real = [r for r in rs if not r["mock"]]
        if real:
            win = [r["last"] for r in real if (r["proven_at"] or 0) >= since]
            out[pid] = (max((r["proven_at"] or 0 for r in real), default=0) or None, max(win) if win else None)
    return out


class Tracker:
    """Polls the tracker API every EVERY_S for /metrics; the pages ask the tracker directly."""

    EVERY_S = 30
    PATHS = dict(summary="/api/summary", series="/api/series", aggregates="/api/aggregates?limit=500",
                 settlements="/api/settlements?limit=100")

    def __init__(self, base, fetch=get_json, start=True):
        self.base, self.fetch = base.rstrip("/"), fetch
        self.data, self.t, self.err = None, None, None
        self.lock = threading.Lock()
        self.cache = {}
        if start:
            threading.Thread(target=self._run, daemon=True).start()

    def poll(self):
        try:
            d = {k: self.fetch(self.base, p) for k, p in self.PATHS.items()}
            with self.lock:
                self.data, self.t, self.err = d, time.time(), None
        except Exception as e:
            with self.lock:
                self.err = type(e).__name__

    def _run(self):
        while True:
            self.poll()
            time.sleep(self.EVERY_S)

    def get(self):
        with self.lock:
            return self.data, self.t, self.err

    def ask(self, path, ttl=2.0):
        """One tracker GET, shared by viewers for ttl seconds: (data, error name)."""
        now = time.time()
        with self.lock:
            hit = self.cache.get(path)
            if hit and now - hit[0] < ttl:
                return hit[1], None
        try:
            d = self.fetch(self.base, path, timeout=10)
        except urllib.error.HTTPError as e:
            return None, "http %d" % e.code
        except Exception as e:
            return None, type(e).__name__
        with self.lock:
            self.cache = {k: v for k, v in self.cache.items() if now - v[0] < 60}
            self.cache[path] = (now, d)
        return d, None


class Gpus:
    """The prove server's GPU list from <prover_url>/v1/health, polled every EVERY_S; empty when unreachable."""

    EVERY_S = 15
    KEYS = ("index", "model", "memMiB", "memUsedMiB", "temperatureC", "powerW", "utilizationPct")

    def __init__(self, url, fetch=None, start=True):
        import prom_metrics
        self.url, self.fetch, self.items, self.t = url, fetch or prom_metrics.fetch_health, [], None
        if start:
            threading.Thread(target=self._run, daemon=True).start()

    def poll(self):
        try:
            gs = self.fetch(self.url).get("gpus") or []
            self.items, self.t = [{k: g.get(k) for k in self.KEYS} for g in gs if isinstance(g, dict)], time.time()
        except Exception:
            self.items = []

    def _run(self):
        while True:
            self.poll()
            time.sleep(self.EVERY_S)


def metric_samples(d, head, now, tracker_age):
    """Prometheus samples (name, labels, value) from the tracker data; absent fields give no sample."""
    if not d:
        return [("z6m_source_up", {"source": "tracker"}, 0)]
    out = [("z6m_source_up", {"source": "tracker"}, 1), ("z6m_tracker_age_seconds", {}, tracker_age)]
    summ = d.get("summary") or {}
    ref = summ.get("erigon_head")
    if head is not None and ref is not None:
        out.append(("z6m_node_lag_blocks", {}, max(0, ref - head)))
    out.append(("z6m_reference_head_block", {}, ref))
    loop = summ.get("loop") or {}
    if loop:
        upd = loop.get("updatedAt")
        age = None
        if isinstance(upd, str):
            try:
                age = now - calendar.timegm(time.strptime(upd[:19], "%Y-%m-%dT%H:%M:%S"))
            except ValueError:
                pass
        out += [("z6m_loop_state", {"state": loop["state"]}, 1) if loop.get("state") else None,
                ("z6m_loop_chain_tip_block", {}, loop.get("chainTip")), ("z6m_loop_proven_head_block", {}, loop.get("provenHead")),
                ("z6m_loop_settled_terminal_block", {}, loop.get("settledTerminal")),
                ("z6m_proving_lag_blocks", {}, loop.get("provenLag")), ("z6m_settlement_lag_blocks", {}, loop.get("settledLag")),
                ("z6m_settlement_halted", {}, None if loop.get("settleHalted") is None else int(bool(loop["settleHalted"]))),
                ("z6m_loop_status_age_seconds", {}, age), ("z6m_loop_has_error", {}, int(bool(loop.get("lastError"))))]
    heads = summ.get("headline") or {}
    for pid, h in heads.items():
        if pid.startswith("_"):
            continue
        lab = dict(prover=pid, kind=h.get("kind"))
        out += [("z6m_prover_block_proofs_total", lab, h.get("block_proofs")), ("z6m_prover_range_proofs_total", lab, h.get("ranges_done"))]
    st = heads.get("_settlements") or {}
    out += [("z6m_settlements_total", {"target": t}, st.get(k)) for t, k in (("public", "sepolia"), ("local", "local"))]
    for p in summ.get("provers") or []:
        pid, lab = p["id"], dict(prover=p["id"])
        lat = (p.get("latency_1h") or {}).get("proving") or {}
        out += [("z6m_prover_prove_seconds", dict(lab, stat=q), lat.get(k) and lat[k] / 1000) for q, k in (("p50", "p50_ms"), ("p90", "p90_ms"))]
        l1 = p.get("latency_1h") or {}
        out += [("z6m_prover_block_to_proof_seconds", dict(lab, stat=q), l1.get(k) and l1[k] / 1000) for q, k in (("p50", "block_to_proof_p50_ms"), ("p90", "block_to_proof_p90_ms"))]
        out += [("z6m_prover_coverage_ratio", dict(lab, window=w), (p.get("coverage_" + k) or {}).get("share")) for w, k in (("1h", "1h"), ("all", "all"))]
    for pid, (last_at, top) in sorted(prover_tops(d, now - 86400).items()):
        lab = dict(prover=pid)
        out.append(("z6m_prover_last_proof_timestamp_seconds", lab, last_at))
        if ref is not None and top is not None:
            out.append(("z6m_prover_lag_blocks", lab, max(0, ref - top)))
    cnt = collections.Counter((i.get("type"), i.get("prover_id")) for i in summ.get("open_incidents") or [])
    out += [("z6m_incidents_open", dict(type=t or "", prover=p or ""), n) for (t, p), n in sorted(cnt.items(), key=str)]
    seen, runs = set(), collections.Counter()
    for a in (d.get("aggregates") or {}).get("items", []):
        pid, lab = a.get("prover_id"), dict(prover=a.get("prover_id"))
        if a.get("is_mock"):
            continue
        runs[(pid, a.get("status"))] += 1
        if a.get("status") == "done" and pid not in seen:  # items are newest first
            seen.add(pid)
            out += [("z6m_witness_size_bytes", lab, a.get("witness_bytes")),
                    ("z6m_range_witness_stage_seconds", lab, (a.get("durations") or {}).get("witness") and a["durations"]["witness"] / 1000),
                    ("z6m_prover_range_prove_seconds", lab, a.get("total_ms") and a["total_ms"] / 1000)]
    pids = {p for p, _ in runs}
    out += [("z6m_prover_range_proofs_abandoned", dict(prover=p), runs[(p, "abandoned")]) for p in sorted(pids)]
    out += [("z6m_prover_range_proofs_in_flight", dict(prover=p), runs[(p, "running")]) for p in sorted(pids)]
    last = {}
    for s in (d.get("settlements") or {}).get("items", []):
        last.setdefault(s.get("chain_id"), []).append(s)
    for cid, items in sorted(last.items(), key=str):
        top, lab = max(items, key=lambda s: s.get("anvil_time") or 0), dict(settle_chain_id=cid)
        out += [("z6m_settlement_last_settled_block", lab, top.get("terminal_number")),
                ("z6m_settlement_last_timestamp_seconds", lab, top.get("anvil_time")),
                ("z6m_settlement_gas_used", lab, top.get("gas_used")),
                ("z6m_settlement_verified_legs", lab, int(top["proof_system"][0]) if str(top.get("proof_system") or "").endswith("of2")
                 else 1 if top.get("proof_system") else None),
                ("z6m_settlement_unconfirmed", lab, sum(1 for s in items if s.get("status") != "confirmed"))]
    return [x for x in out if x]


LEGS = ("zisk", "airbender")
RUNNING_S = 300


def running(d, now):
    """Provers with a proof in the last RUNNING_S, while the range prover reports a state."""
    if not (d.get("loop") or {}).get("state"):
        return []
    return [k for k in LEGS if any((i.get(k) or {}).get("state") == "proved" and now - ((i.get(k) or {}).get("at") or 0) <= RUNNING_S
                                   for i in d.get("items") or [])]


def health(d, node_head, now):
    """The state pill: how many provers run now; the context line says why settlement lags, if it does."""
    loop, last = d.get("loop") or {}, d.get("last_settlement") or {}
    post = loop.get("posting") or {}
    age = now - last["at"] if last.get("at") else None
    n = len(running(d, now))
    why = ""
    if loop.get("settleHalted"):
        why = "Settlement halted: " + (loop.get("settleHaltReason") or "no reason given")
    elif post.get("state") in ("low_balance", "error"):
        why = "Posting stopped: " + (post.get("reason") or post["state"])
    elif not loop.get("state") or age is None:
        why = "No settlement yet" if age is None else "No range prover status"
    elif age > 900:
        why = "Not settling: last settlement %d min ago" % (age // 60)
    elif post.get("state") in ("gas_price", "cost_cap"):
        why = "Posting skipped: " + (post.get("reason") or post["state"])
    elif loop.get("behind") or age > 300:
        why = "Falling behind: " + (loop.get("behindReason") or "last settlement %d s ago" % age)
    label = "%d prover%s running" % (n, "" if n == 1 else "s") if n else "Provers stopped"
    return dict(kind="good" if n else "idle", label=label, why=why, running=n)


RULE = ("Counts the provers, ZisK and Airbender, with a proof in the last 5 min. Green while one or more runs. "
        "The line beside it says when settlement lags: falling behind, posting skipped or stopped, nothing settled for 15 min. "
        "Past failures, jumps and incidents do not change it.")


def intq(v, lo, hi, default):
    try:
        return min(hi, max(lo, int(v)))
    except (TypeError, ValueError):
        return default


class View:
    def __init__(self, cfg, feed, tracker, gpus=None):
        self.cfg, self.feed, self.tracker, self.gpus = cfg, feed, tracker, gpus
        self.nav = [dict(href="/proofs", label="Proofs", icon=ICON)]

    def head(self):
        with self.feed.lock:
            last = next(reversed(self.feed.rows.values()), None) if self.feed.rows else None
            return (last and last["block"]), self.feed.version

    def chain_id(self):
        d, _, _ = self.tracker.get()
        return d and (d.get("summary") or {}).get("chain_id")

    def samples(self, snap):
        d, t, err = self.tracker.get()
        now = time.time()
        return metric_samples(d if err is None else None, self.head()[0], now, now - t if t else None)

    def get(self, path, qs):
        if path == "/api/proofs/sources":
            out, err = self.tracker.ask("/api/sources", ttl=60)
            return json.dumps(out if err is None else dict(error=err)).encode(), "application/json"
        if path.rstrip("/") == "/proofs":
            with open(os.path.join(HERE, "proofs_view.html"), "rb") as f:
                return f.read(), "text/html; charset=utf-8"
        m = MOVED_BLOCK.match(path)
        if m or MOVED.match(path):
            return 302, "/proofs" + ("?block=" + m.group(1) if m else "")
        if path == "/api/inflight":
            out, err = self.tracker.ask("/api/inflight", ttl=0.5)
            poll = self.cfg.get("public_inflight_poll_s", 3) if self.cfg.get("public") else self.cfg.get("inflight_poll_s", 1)
            return json.dumps(dict(out or {}, poll_s=poll, source=dict(ok=err is None, error=err))).encode(), "application/json"
        if not path.startswith("/api/proofs"):
            return None
        head, version = self.head()
        if path == "/api/proofs":
            q = dict(limit=intq(qs.get("limit"), 1, 200, 40))
            if qs.get("before"):
                q["before"] = intq(qs.get("before"), 1, 1 << 62, 1)
            if qs.get("window") in WINDOWS:
                q["window"] = qs["window"]
            out, err = self.tracker.ask("/api/ranges?" + urllib.parse.urlencode(q))
            out = dict(out or {})  # the tracker answer is shared
            if "loop" in out:
                recent = out if q["limit"] >= 6 and "before" not in q else dict(out, items=(self.tracker.ask("/api/ranges?limit=6")[0] or {}).get("items") or [])
                out["health"] = dict(health(recent, head, out.get("now") or time.time()), rule=RULE)
            out.update(source=dict(ok=err is None, error=err), node_head=head)
            if self.gpus and self.gpus.items:
                out["gpus"] = self.gpus.items
        elif path == "/api/proofs/contracts":
            q = dict(limit=intq(qs.get("limit"), 1, 200, 50))
            if qs.get("before"):
                try:
                    b = float(qs["before"])
                    if math.isfinite(b):
                        q["before"] = repr(b)
                except ValueError:
                    pass
            out, err = self.tracker.ask("/api/contracts?" + urllib.parse.urlencode(q), ttl=30)
            out = dict(out or dict(items=[], next_before=None))
            out["source"] = dict(ok=err is None, error=err)
        else:
            m = re.match(r"^/api/proofs/(range/\d{1,12}-\d{1,12}|block/\d{1,12})$", path)
            if not m:
                return None
            out, err = self.tracker.ask("/api/ranges/" + m.group(1)[6:] if m.group(1).startswith("range/") else "/api/ranges/" + m.group(1))
            out = out or dict(missing=True, error=err)
        out.setdefault("network", self.cfg.get("network"))
        out.setdefault("version", version)
        return json.dumps(out).encode(), "application/json"


def view(cfg, feed, status):
    base = cfg.get("view_opts", {}).get("tracker", "http://127.0.0.1:8592")
    return View(cfg, feed, Tracker(base), Gpus(cfg["prover_url"]) if cfg.get("prover_url") else None)
