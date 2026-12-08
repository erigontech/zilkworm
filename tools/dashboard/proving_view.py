"""Proving and settlement view for node_dashboard.py (--view): a short page over the gno-proofs tracker API."""
import calendar, collections, json, os, re, threading, time, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PAGE = re.compile(r"^/(proving(/proofs|/block/\d+)?|blocks|settlement)/?$")
ICON = "M8 1.8l5 2v4c0 3-2.2 5.2-5 6.4C5.2 13 3 10.8 3 7.8v-4zM5.8 8l1.6 1.6 3-3.2"
BLOCKS_ICON = "M2 3h12M2 8h12M2 13h12M4.5 3v10"
SETTLE_ICON = "M3 6.5h10M3 6.5L8 3l5 3.5M4.5 6.5v5M8 6.5v5M11.5 6.5v5M2.5 13.5h11"
MEMBER_FILTERS = ("all", "pending", "open")
HEAD_ROWS = 20  # unindexed node blocks shown
WINDOWS = {"24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400, "all": None}
ACTIVE_S = 600  # a prover with a proof this recent is proving
BEHIND = 64  # blocks behind the node head that still count as keeping up
COLS = ["block", "mock", "proving_ms", "exec_ms", "steps", "first", "last", "proof_prove_ms", "proven_at", "block_ts", "check", "gas"]
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def get_json(base, path, timeout=20):
    with NO_PROXY.open(base + path, timeout=timeout) as r:
        return json.load(r)


def p50(xs):
    xs = sorted(x for x in xs if x is not None)
    return xs[(len(xs) - 1) // 2] if xs else None


def short_name(p):
    n = (p.get("name") or p.get("id") or "").replace("Zilkworm on ", "")
    return n or p.get("id")


def card(p, tools):
    gpu = str((p.get("hardware") or {}).get("gpu") or "")
    m = re.match(r"^(\d+)\s*x\s*(?:NVIDIA\s+)?([^(]+)", gpu)
    if m:
        return f"{m.group(1)} × {m.group(2).strip()}"
    ids = sorted({str(t.get("gpu")) for t in tools if t.get("gpu") is not None})
    return ("GPU " + ", ".join(ids) + ", model not recorded") if ids else None


def rows_of(series):
    """Per-prover block rows as dicts, from /api/series."""
    out = {}
    cols = series.get("columns") or COLS
    for pid, rs in (series.get("provers") or {}).items():
        out[pid] = [dict(zip(cols, r)) for r in rs]
    return out


def proofs_of(rows):
    """Distinct proofs (one per span) from block rows, oldest first."""
    by = {}
    for r in rows:
        k = (r["first"], r["last"])
        p = by.get(k)
        if not p:
            by[k] = p = dict(first=r["first"], last=r["last"], blocks=r["last"] - r["first"] + 1, mock=bool(r["mock"]),
                             prove_ms=r["proof_prove_ms"], exec_ms=0, proven_at=r["proven_at"], gas=0, check=r["check"], seen=0)
        p["seen"] += 1
        p["gas"] += r["gas"] or 0
        p["exec_ms"] = None if r["exec_ms"] is None or p["exec_ms"] is None else p["exec_ms"] + r["exec_ms"]
        p["proven_at"] = max(p["proven_at"] or 0, r["proven_at"] or 0) or None
        if r["check"] == "mismatch":
            p["check"] = "mismatch"
    out = sorted(by.values(), key=lambda p: p["first"])
    for p in out:
        p["share_ms"] = round(p["prove_ms"] / p["blocks"]) if p["prove_ms"] is not None else None
    return out


def model(d, head, now, window="7d"):
    """The view's data: hero numbers, provers, chart spans, range proofs and incidents."""
    span = WINDOWS.get(window, WINDOWS["7d"])
    since = now - span if span else 0
    rows = rows_of(d.get("series") or {})
    meta = {x["prover"]["id"]: x for x in (d.get("provers") or {}).get("items", [])}
    summ = d.get("summary") or {}
    cov = {x["id"]: x.get("coverage_all") or {} for x in summ.get("provers", [])}
    head = head or summ.get("erigon_head")
    provers, mock_loops, latest = [], [], None
    for pid, rs in rows.items():
        ps = proofs_of(rs)
        real = [p for p in ps if not p["mock"]]
        m = meta.get(pid, {})
        info = m.get("prover") or {"id": pid}
        last_at = max((p["proven_at"] or 0 for p in ps), default=0) or None
        if not real:
            if ps:
                mock_loops.append(dict(id=pid, name=short_name(info), blocks=sum(p["blocks"] for p in ps),
                                       last_block=ps[-1]["last"], last_at=last_at, exec_p50_ms=p50(r["exec_ms"] for r in rs),
                                       in_window=sum(p["blocks"] for p in ps if (p["proven_at"] or 0) >= since)))
            continue
        top = max(real, key=lambda p: p["last"])
        if not latest or top["last"] > latest["block"]:
            latest = dict(block=top["last"], prover=pid, proven_at=top["proven_at"])
        win = [p for p in real if (p["proven_at"] or 0) >= since]
        c = cov.get(pid, {})
        provers.append(dict(
            id=pid, name=short_name(info), aggregates=bool(info.get("aggregates")), card=card(info, m.get("tools") or []),
            active=bool(last_at and now - last_at < ACTIVE_S), last_at=last_at,
            block_p50_ms=p50(r["proving_ms"] for r in rs if not r["mock"] and (r["proven_at"] or 0) >= since),
            proof_p50_ms=p50(p["prove_ms"] for p in win),
            covered=c.get("covered"), coverage_of=c.get("window"),
            proofs=len(win), blocks=sum(p["blocks"] for p in win), multi=sum(1 for p in win if p["blocks"] > 1),
            max_span=max((p["blocks"] for p in win), default=0),
            spans=[[p["first"], p["last"], p["share_ms"], p["prove_ms"], p["proven_at"], p["check"]] for p in win]))
    provers.sort(key=lambda p: (not p["aggregates"], p["id"]))
    entity_slots(provers)

    active = [p for p in provers if p["active"]]
    lag = head - latest["block"] if head and latest else None
    if active:
        state = dict(kind="good" if lag is not None and lag <= BEHIND else "warning",
                     label="Keeping up" if lag is not None and lag <= BEHIND else "Falling behind", real=True)
    elif any(m["last_at"] and now - m["last_at"] < ACTIVE_S for m in mock_loops):
        state = dict(kind="idle", label="Running, MOCK only", real=False)
    else:
        state = dict(kind="idle", label="Idle", real=None)
    last_real = max((p["last_at"] or 0 for p in provers), default=0) or None
    state["last_real_age_s"] = int(now - last_real) if last_real else None

    sett = (d.get("settlements") or {}).get("items", [])
    public = sorted((s for s in sett if s.get("chain_id") != 31337), key=lambda s: s.get("anvil_time") or 0, reverse=True)
    heads = summ.get("headline", {}).get("_settlements", {})
    settled = None
    if public:
        s = public[0]
        settled = dict(chain=s.get("chain"), first=s["anchor_number"] + 1, last=s["terminal_number"],
                       age_s=int(now - s["anvil_time"]) if s.get("anvil_time") else None, url=s.get("explorer_url"),
                       tx=s.get("tx_hash"), check=s.get("terminal_check"),
                       contract=next((c.get("label") for c in (d.get("settlements") or {}).get("contracts", [])
                                      if c.get("address") == s.get("contract")), None))
    settle_counts = dict(public=heads.get("sepolia", len(public)), public_match=heads.get("sepolia_match"), local=heads.get("local"))

    lookup = {(pid, p["first"], p["last"]): p for pid, rs in rows.items() for p in proofs_of(rs)}
    ranges = []
    for a in (d.get("aggregates") or {}).get("items", []):
        spans = a.get("spans") or []
        got = [lookup.get((a["prover_id"], x[0], x[1])) for x in spans]
        pms = [g["prove_ms"] for g in got if g and g["prove_ms"] is not None]
        at = a.get("proven_at") or max((g["proven_at"] or 0 for g in got if g), default=0)
        if at < since:
            continue
        ranges.append(dict(
            prover=a["prover_id"], first=a["range_from"], last=a["range_to"], blocks=a["range_to"] - a["range_from"] + 1,
            mock=bool(a.get("is_mock")), status=a.get("status"), proven_at=a.get("proven_at"),
            proofs=len(spans), multi=sum(1 for x in spans if x[1] > x[0]),
            prove_ms=sum(pms) if pms and len(pms) == len(spans) and not a.get("is_mock") else None,
            public=[dict(chain=c.get("chain"), url=c.get("explorer_url"), tx=c.get("tx_hash")) for c in a.get("public_chain") or []],
            local_tx=a.get("tx_hash"), total_ms=a.get("total_ms"), settle_note=a.get("settle_note")))
    ranges = merge_legs(ranges, [p["id"] for p in provers], {s.get("tx_hash"): s for s in sett})
    kinds = {p["id"]: False for p in provers} | {m["id"]: True for m in mock_loops}
    incidents = [dict(type=i.get("type"), prover=i.get("prover_id"), mock=kinds.get(i.get("prover_id")), first=i.get("block_from"),
                      last=i.get("block_to"), opened_at=i.get("opened_at"), detail=i.get("detail"))
                 for i in summ.get("open_incidents") or []]
    loop = summ.get("loop") or {}
    test = dict(jumps=loop.get("jumps"), max_lag=loop.get("testMaxLag")) if loop.get("mode") == "test" else None
    return dict(now=now, window=window if window in WINDOWS else "7d", head=head, latest=latest, lag=lag, state=state, test_mode=test,
                public_settle=public_settle(loop),
                settled=settled, settle_counts=settle_counts, provers=provers, mock_loops=mock_loops, ranges=ranges,
                incidents=incidents,
                totals=dict(proofs=sum(p["proofs"] for p in provers), blocks=sum(p["blocks"] for p in provers),
                            multi=sum(p["multi"] for p in provers), mock_blocks=sum(m["in_window"] for m in mock_loops)))


def public_settle(loop):
    """Test mode on a public chain: current Multi contract, posting state and why posting stopped."""
    ps = loop.get("publicSettle")
    if not ps:
        return None
    wei = lambda v, d: None if v is None else round(v / d, 6)  # noqa: E731
    return dict(chain="Sepolia" if ps.get("chainId") == 11155111 else ps.get("chain"), chain_id=ps.get("chainId"),
                contract=ps.get("contract"), contract_url=ps.get("contractUrl"), deploy_tx_url=ps.get("deployTxUrl"),
                deploy_reason=ps.get("deployReason"), deploys=ps.get("deploys"), posted=ps.get("posted"), skipped=ps.get("skipped"),
                failed=ps.get("failed"), state=ps.get("state"), reason=ps.get("reason"), queued=ps.get("queued"),
                gas_price_gwei=wei(ps.get("gasPriceWei"), 1e9), cap_gwei=wei(ps.get("maxFeeWei"), 1e9),
                balance_eth=wei(ps.get("balanceWei"), 1e18), floor_eth=wei(ps.get("minBalanceWei"), 1e18), last=ps.get("last"))


def entity_slots(provers):
    """Colour slot per zkVM: a per-block feed (id ending in -block) takes its range prover's slot."""
    base = [re.sub(r"-block$", "", p["id"]) for p in provers]
    order = list(dict.fromkeys(base))
    for p, b in zip(provers, base):
        p["slot"] = order.index(b) + 1


def block_rows(d, lo, hi):
    """Block-level rows in [lo, hi], every prover, for the range drill-down."""
    out = []
    for pid, rs in rows_of(d.get("series") or {}).items():
        for r in rs:
            if lo <= r["block"] <= hi:
                out.append(dict(block=r["block"], prover=pid, mock=bool(r["mock"]), first=r["first"], last=r["last"],
                                share_ms=r["proving_ms"], prove_ms=r["proof_prove_ms"], exec_ms=r["exec_ms"], check=r["check"],
                                gas=r["gas"], proven_at=r["proven_at"]))
    return sorted(out, key=lambda r: (r["block"], r["prover"]))


def proof_list(d, prover=None, offset=0, limit=100):
    """Every distinct proof, newest first."""
    out = []
    for pid, rs in rows_of(d.get("series") or {}).items():
        if prover and pid != prover:
            continue
        out += [dict(p, prover=pid) for p in proofs_of(rs)]
    out.sort(key=lambda p: (p["proven_at"] or 0, p["last"]), reverse=True)
    return dict(total=len(out), offset=offset, items=out[offset:offset + limit],
                provers=sorted(rows_of(d.get("series") or {})))


BLOCK_KEYS = ("number", "hash", "parent_hash", "state_root", "timestamp", "gas_used", "tx_count")
PROOF_KEYS = ("prover_id", "is_mock", "backend", "proving_ms", "proof_prove_ms", "exec_ms", "proof_first", "proof_last",
              "proven_at", "publics_check", "publics_detail", "verification_detail", "tool", "gpu", "run", "proof_size_bytes",
              "block_to_proof_ms")


def block_detail(raw):
    if not raw or not raw.get("block"):
        return None
    out = dict(block={k: raw["block"].get(k) for k in BLOCK_KEYS},
               proofs=[{k: p.get(k) for k in PROOF_KEYS} for p in raw.get("proofs") or []],
               ranges=[{k: a.get(k) for k in ("prover_id", "range_from", "range_to", "status", "is_mock", "tx_hash")}
                       for a in raw.get("aggregates") or []],
               settlements=[{k: s.get(k) for k in ("chain", "chain_id", "anchor_number", "terminal_number", "tx_hash",
                                                   "explorer_url", "terminal_check")} for s in raw.get("settlements") or []])
    return out


class Tracker:
    """Polls the tracker API every EVERY_S; the view reads the last good copy."""

    EVERY_S = 15
    PATHS = dict(summary="/api/summary", provers="/api/provers", series="/api/series",
                 aggregates="/api/aggregates?limit=500", settlements="/api/settlements?limit=100")

    def __init__(self, base, fetch=get_json, start=True):
        self.base, self.fetch = base.rstrip("/"), fetch
        self.data, self.t, self.err = None, None, None
        self.lock = threading.Lock()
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


def merge_legs(ranges, order, sett):
    """Range proofs of one range settled in one transaction become one row with a leg per prover."""
    rank = {p: i for i, p in enumerate(order)}
    by, out = {}, []
    for r in ranges:
        k = (r["first"], r["last"], r["local_tx"]) if r["local_tx"] and not r["mock"] else None
        if k in by:
            by[k]["legs"].append(r)
            continue
        out.append(r)
        if k:
            by[k] = r
            r["legs"] = [r]
    for r in out:
        legs = sorted(r.pop("legs", [r]), key=lambda x: rank.get(x["prover"], len(rank)))
        ps = (sett.get(r["local_tx"]) or {}).get("proof_system") or ""
        r["legs"] = [dict(prover=x["prover"], status=x["status"], prove_ms=x["prove_ms"], total_ms=x["total_ms"]) for x in legs]
        r["threshold"] = int(ps[0]) if ps.endswith("of2") and ps[0].isdigit() else (len(legs) if len(legs) > 1 else None)
        if len(legs) > 1:
            r.update(prover=legs[0]["prover"], proofs=legs[0]["proofs"], multi=legs[0]["multi"], prove_ms=legs[0]["prove_ms"])
    return out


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
        out.append(("z6m_prover_within_5s_ratio", lab, lat.get("share_le_5s")))
        out += [("z6m_prover_coverage_ratio", dict(lab, window=w), (p.get("coverage_" + k) or {}).get("share")) for w, k in (("1h", "1h"), ("all", "all"))]
    m = model(d, head, now, "24h")
    for p in m["provers"]:
        lab = dict(prover=p["id"])
        out.append(("z6m_prover_last_proof_timestamp_seconds", lab, p["last_at"]))
        if ref is not None and p["spans"]:
            out.append(("z6m_prover_lag_blocks", lab, max(0, ref - max(x[1] for x in p["spans"]))))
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
                    ("z6m_witness_generation_seconds", lab, (a.get("durations") or {}).get("witness") and a["durations"]["witness"] / 1000),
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


def membership(raw, node_head, before=None):
    """Tracker membership rows plus node blocks the tracker has not indexed yet, as pending."""
    items = list(raw.get("items") or [])
    top = max([r["number"] for r in items] + [raw.get("head") or 0])
    if node_head and not before and top and node_head > top:
        items = [dict(number=n, state="pending", unindexed=True) for n in range(node_head, max(top, node_head - HEAD_ROWS), -1)] + items
    return dict(items=items, ranges=raw.get("ranges") or {}, next_before=raw.get("next_before"), filter=raw.get("filter"),
                head=raw.get("head"))


def settlement_rows(d, now):
    """Settlements newest first, each with its range proof legs."""
    sett = (d.get("settlements") or {}).get("items", [])
    legs = {}
    for a in (d.get("aggregates") or {}).get("items", []):
        if a.get("tx_hash") and not a.get("is_mock"):
            legs.setdefault(a["tx_hash"], []).append(dict(prover=a["prover_id"], ms=a.get("total_ms"), status=a.get("status"),
                                                          steps=a.get("durations")))
    out = []
    for s in sorted(sett, key=lambda s: s.get("anvil_time") or 0, reverse=True):
        ps = s.get("proof_system") or ""
        got, need = (int(ps[0]), 2) if ps.endswith("of2") and ps[0].isdigit() else (1, 1)
        if ps == "mock":
            continue
        out.append(dict(first=s["anchor_number"] + 1, last=s["terminal_number"], chain_id=s.get("chain_id"),
                        chain="Sepolia" if s.get("chain_id") == 11155111 else "local" if s.get("chain_id") == 31337 else s.get("chain"),
                        legs=got, threshold=need, status=s.get("status"), check=s.get("terminal_check"), gas=s.get("gas_used"),
                        at=s.get("anvil_time"), tx=s.get("tx_hash"), url=s.get("explorer_url"),
                        provers=sorted(legs.get(s.get("tx_hash"), []), key=lambda x: x["prover"], reverse=True)))
    cons = [dict(chain=c.get("chain"), address=c.get("address"), label=c.get("label"), ranges=c.get("ranges"),
                 last=c.get("last_terminal"), url=(c.get("explorer_address") or "").replace("<addr>", c.get("address") or "") or None)
            for c in (d.get("settlements") or {}).get("contracts", [])]
    loop = (d.get("summary") or {}).get("loop") or {}
    return dict(items=out, contracts=cons, public_settle=public_settle(loop), settled_terminal=loop.get("settledTerminal"),
                settled_lag=loop.get("settledLag"), chain_tip=loop.get("chainTip"))


def intq(v, lo, hi, default):
    try:
        return min(hi, max(lo, int(v)))
    except (TypeError, ValueError):
        return default


class View:
    def __init__(self, cfg, feed, tracker):
        self.cfg, self.feed, self.tracker = cfg, feed, tracker
        self.nav = [dict(href="/blocks", label="Blocks", icon=BLOCKS_ICON), dict(href="/proving", label="Proving", icon=ICON),
                    dict(href="/settlement", label="Settlement", icon=SETTLE_ICON)]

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
        if PAGE.match(path):
            with open(os.path.join(HERE, "proving_view.html"), "rb") as f:
                return f.read(), "text/html; charset=utf-8"
        if not path.startswith("/api/proving"):
            return None
        d, t, err = self.tracker.get()
        now = time.time()
        src = dict(ok=d is not None and err is None, age_s=int(now - t) if t else None, error=err)
        head, version = self.head()
        if path == "/api/proving":
            out = model(d, head, now, qs.get("window", "7d")) if d else dict(now=now, head=head)
            out.update(source=src, network=self.cfg.get("network"), version=version)
        elif path == "/api/proving/blocks" and d:
            lo = intq(qs.get("from"), 0, 1 << 62, 0)
            out = dict(items=block_rows(d, lo, intq(qs.get("to"), lo, lo + 499, lo)))
        elif path == "/api/proving/proofs" and d:
            pr = qs.get("prover") if re.match(r"^[A-Za-z0-9._-]{1,64}$", qs.get("prover", "")) else None
            out = proof_list(d, pr, intq(qs.get("offset"), 0, 10 ** 6, 0), intq(qs.get("limit"), 1, 500, 100))
        elif path == "/api/proving/membership":
            flt = qs.get("filter") if qs.get("filter") in MEMBER_FILTERS else "all"
            q = "?filter=%s&limit=%d" % (flt, intq(qs.get("limit"), 1, 500, 200))
            before = intq(qs.get("before"), 1, 1 << 62, None) if qs.get("before") else None
            if before:
                q += "&before=%d" % before
            try:
                out = membership(get_json(self.tracker.base, "/api/membership" + q, timeout=10), head, before)
            except Exception as e:
                out = dict(items=[], ranges={}, error=type(e).__name__)
        elif path == "/api/proving/settlement" and d:
            out = settlement_rows(d, now)
        elif re.match(r"^/api/proving/block/\d{1,12}$", path):
            try:
                out = block_detail(get_json(self.tracker.base, "/api/blocks/" + path.rsplit("/", 1)[1], timeout=10))
            except Exception:
                out = None
            if out is None:
                out = dict(missing=True)
        else:
            return None
        out.setdefault("network", self.cfg.get("network"))
        out.setdefault("version", version)
        return json.dumps(out).encode(), "application/json"


def view(cfg, feed, status):
    base = cfg.get("view_opts", {}).get("tracker", "http://127.0.0.1:8592")
    return View(cfg, feed, Tracker(base))
