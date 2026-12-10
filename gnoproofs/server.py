"""gno-proofs: an Ethproofs-style tracker of Gnosis mainnet proofs, one process (indexer thread + HTTP)."""
import argparse
import ipaddress
import json
import os
import re
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import about  # noqa: E402
import indexer  # noqa: E402
import eez  # noqa: E402
import eez_gnosis  # noqa: E402
import inflight  # noqa: E402
import membership  # noqa: E402
import ranges  # noqa: E402
import sources  # noqa: E402
from indexer import GRACE_S, VERIFICATION_LABELS, connect, decode_publics  # noqa: E402

CSP = ("default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; connect-src 'self'; "
       "frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
PAGES = re.compile(r"^/(|provers|prover/[A-Za-z0-9._-]+|settlement|eez|incidents|method|block/\d+)$")
EXEC_BASIS = "emulator execution time: the driver's block job for the block, the guest run in ziskemu; not proving time"
WALL_BASIS = "block job wall time from the range prover event (witness fetch, emulator run, overhead)"
PROVING_BASIS = "proving time reported by the prover for real proofs (self-reported)"
SETTLE_LABEL = "anvil-local, chain 31337: a local test chain on this machine, not Gnosis"
HIST_EDGES = [0, 500, 1000, 1500, 2000, 2500, 3000, 4000, 5000, 7500, 10000, 15000, 20000]
SEG = "EXISTS (SELECT 1 FROM segment g WHERE g.prover_id=? AND {c} BETWEEN g.first_block AND coalesce(g.last_block, 1<<62))"
ANY_SEG = "EXISTS (SELECT 1 FROM segment g WHERE {c} BETWEEN g.first_block AND coalesce(g.last_block, 1<<62))"
SERIES_COLS = ["block", "mock", "proving_ms", "exec_ms", "steps", "first", "last", "proof_prove_ms", "proven_at", "block_ts", "check", "gas"]
LOCAL_PATH = re.compile(r"^(/home|/root|/tmp|/mnt|/srv|/var|/opt)/")


HOST_TAG = re.compile(r"\bhost:[^/\s\"]+/?")
HOST_KEYS = {"host", "hostname", "hostName"}


def scrub(v):
    """No local file paths or host names in any answer: a path keeps its file name only."""
    if isinstance(v, dict):
        return {k: scrub(x) for k, x in v.items() if k not in HOST_KEYS}
    if isinstance(v, list):
        return [scrub(x) for x in v]
    if isinstance(v, str) and LOCAL_PATH.match(v):
        return ", ".join(os.path.basename(x.strip()) for x in v.split(","))
    if isinstance(v, str) and "host:" in v:
        return HOST_TAG.sub("", v)
    return v


SHARE_BASIS = "per-block share: the span proof time divided by the blocks it covers; the proof itself was one run over the whole span"


pct = ranges.pctl


def label(p, b, now):
    if not p:
        return "pending" if b and now - b["timestamp"] <= GRACE_S else "missed"
    return {"match": "public values match", "unavailable": "block hash matches (public values not available)",
            "mismatch": "MISMATCH", "pending": "checking", "superseded": "superseded (reorg)"}.get(p["publics_check"], p["publics_check"])


def dist(xs):
    return {"count": len(xs), "p50_ms": pct(xs, .5), "p90_ms": pct(xs, .9), "p99_ms": pct(xs, .99),
            "max_ms": max(xs) if xs else None,
            "share_le_2s": sum(1 for x in xs if x <= 2000) / len(xs) if xs else None,
            "share_le_5s": sum(1 for x in xs if x <= 5000) / len(xs) if xs else None,
            "histogram": {"edges_ms": HIST_EDGES, "counts": [sum(1 for x in xs if lo <= x < hi) for lo, hi in
                                                             zip(HIST_EDGES, HIST_EDGES[1:] + [float("inf")])]}}


class Api:
    def __init__(self, cfg, ix, rec=None):
        self.cfg, self.ix, self.rec = cfg, ix, rec
        self.deployed = sources.read_deployed(cfg.get("deployed_file") or sources.deployed_path(HERE))

    def db(self):
        return connect(self.cfg["db"])

    def start(self):
        """First Gnosis block the pages show (display.from_block); earlier rows stay in the database."""
        v = (self.cfg.get("display") or {}).get("from_block")
        return int(v) if v else None

    def provers(self, db):
        gone = set(self.cfg.get("retired_provers") or [])
        return [r[0] for r in db.execute("SELECT id FROM prover ORDER BY id") if r[0] not in gone]

    def window_start(self, db, prover):
        return db.execute("SELECT min(block_number) FROM proof WHERE prover_id=?", (prover,)).fetchone()[0]

    def best_proofs(self, db, lo, hi):
        rows = db.execute("""SELECT p.* FROM proof p JOIN block b ON b.number=p.block_number AND b.hash=p.claimed_hash
            WHERE p.block_number BETWEEN ? AND ?""", (lo, hi)).fetchall()
        out = {}
        for r in rows:
            out.setdefault(r["block_number"], {})[r["prover_id"]] = r
        return out

    def proof_brief(self, p, b, now):
        if not p:
            return None
        return {"id": p["id"], "status": label(p, b, now), "publics_check": p["publics_check"],
                "verification_status": p["verification_status"], "verification_detail": p["verification_detail"],
                "verification_label": VERIFICATION_LABELS.get(p["verification_status"], p["verification_status"]), "is_mock": bool(p["is_mock"]),
                "mock_basis": p["mock_basis"], "backend": p["backend"], "gpu": p["gpu"], "tool": p["tool"], "hardware_id": p["hardware_id"], "exec_ms": p["exec_ms"],
                "proving_ms": p["proving_ms"], "wall_ms": p["wall_ms"], "prover_verified": p["prover_verified"], "steps": p["steps"], "proof_size_bytes": p["proof_size_bytes"],
                "block_to_proof_ms": int((p["proven_at"] - b["timestamp"]) * 1000) if b and p["proven_at"] else None,
                "proven_at": p["proven_at"], "run": p["run"], "proof_first": p["proof_first"] or p["block_number"],
                "proof_last": p["proof_last"] or p["block_number"], "proof_blocks": p["proof_blocks"] or 1,
                "proof_prove_ms": p["proof_prove_ms"]}

    def coverage(self, db, prover, since, now):
        start = self.window_start(db, prover)
        if start is None:
            return {"covered": 0, "window": 0, "share": None, "pending": 0, "note": "no proofs from this prover yet"}
        rows = db.execute("SELECT number, timestamp FROM block b WHERE b.timestamp>=? AND " + SEG.format(c="b.number") +
                          " ORDER BY number", (since, prover)).fetchall()
        have = {r[0]: r[1] for r in db.execute(
            """SELECT p.block_number, p.publics_check FROM proof p JOIN block b ON b.number=p.block_number
               AND b.hash=p.claimed_hash WHERE p.prover_id=? AND b.timestamp>=?""", (prover, since))}
        win = [r for r in rows if now - r["timestamp"] > GRACE_S]
        cov = sum(1 for r in win if have.get(r["number"]) not in (None, "mismatch"))
        pend = sum(1 for r in rows if now - r["timestamp"] <= GRACE_S and r["number"] not in have)
        return {"covered": cov, "window": len(win), "share": cov / len(win) if win else None, "pending": pend,
                "from_block": win[0]["number"] if win else None, "to_block": win[-1]["number"] if win else None}

    def latency(self, db, prover, since):
        rows = db.execute("""SELECT p.exec_ms, p.wall_ms, p.proving_ms, p.is_mock, p.gas_used, p.proven_at, b.timestamp,
            p.run, p.proof_first, p.proof_last, p.proof_prove_ms, p.block_number FROM proof p
            JOIN block b ON b.number=p.block_number AND b.hash=p.claimed_hash
            WHERE p.prover_id=? AND b.timestamp>=? AND p.publics_check<>'mismatch'""", (prover, since)).fetchall()
        ex = [r["exec_ms"] for r in rows if r["exec_ms"] is not None]
        pv = [r["proving_ms"] for r in rows if r["proving_ms"] is not None and not r["is_mock"]]
        b2p = [int((r["proven_at"] - r["timestamp"]) * 1000) for r in rows if r["proven_at"]]
        mpg = [r["exec_ms"] / (r["gas_used"] / 1e6) for r in rows if r["gas_used"] and r["exec_ms"] is not None]
        ppg = [r["proving_ms"] / (r["gas_used"] / 1e6) for r in rows
               if r["gas_used"] and r["proving_ms"] is not None and not r["is_mock"]]
        tpg = sum(r["gas_used"] or 0 for r in rows if r["proving_ms"] is not None and not r["is_mock"])
        tg = sum(r["gas_used"] or 0 for r in rows if r["exec_ms"] is not None)
        pp = {(r["run"], r["proof_first"] or r["block_number"], r["proof_last"] or r["block_number"]): r["proof_prove_ms"]
              for r in rows if not r["is_mock"] and r["proof_prove_ms"] is not None}
        spans = {(r["run"], r["proof_first"] or r["block_number"], r["proof_last"] or r["block_number"]) for r in rows
                 if not r["is_mock"]}
        return {"proofs": len(rows), "real": sum(1 for r in rows if not r["is_mock"]),
                "real_distinct_proofs": len(spans), "multi_block_proofs": sum(1 for k in spans if k[2] > k[1]),
                "proving_per_proof": dict(dist(list(pp.values())), basis="proving time of each real proof (one per span; a multi-block proof counts once)"),
                "mock": sum(1 for r in rows if r["is_mock"]),
                "exec": dict(dist(ex), basis=EXEC_BASIS),
                "wall": dict(dist([r["wall_ms"] for r in rows if r["wall_ms"] is not None]), basis=WALL_BASIS),
                "proving": dict(dist(pv), basis=PROVING_BASIS + "; for a multi-block proof, " + SHARE_BASIS),
                "ms_per_mgas": {"p50": pct(mpg, .5), "p90": pct(mpg, .9),
                                "aggregate": sum(ex) / (tg / 1e6) if tg else None,
                                "basis": "exec_ms / (gas_used / 1e6) per block, zero-gas blocks excluded; aggregate = total exec_ms / total Mgas"},
                "proving_ms_per_mgas": {"p50": pct(ppg, .5), "p90": pct(ppg, .9),
                                        "aggregate": sum(pv) / (tpg / 1e6) if tpg else None,
                                        "basis": "real proving_ms / (gas_used / 1e6) per block, zero-gas blocks excluded"},
                "block_to_proof": dict(dist(b2p), basis="proof event time minus block header timestamp (1 s resolution)")}

    def incidents(self, db, status=None, limit=100, prover=None):
        q, a = "SELECT * FROM incident WHERE 1=1", []
        if status:
            q, a = q + " AND status=?", a + [status]
        if prover:
            q, a = q + " AND prover_id=?", a + [prover]
        return [dict(r) for r in db.execute(q + " ORDER BY opened_at DESC, id DESC LIMIT ?", (*a, limit))]

    def headline(self, db):
        out = {}
        for pid in self.provers(db):
            r = db.execute("""SELECT is_mock, count(*), count(DISTINCT run||':'||coalesce(proof_first,block_number)||':'||
                coalesce(proof_last,block_number)) FROM proof WHERE prover_id=? GROUP BY is_mock""", (pid,)).fetchall()
            multi = db.execute("""SELECT count(DISTINCT run||':'||proof_first||':'||proof_last), count(*) FROM proof
                WHERE prover_id=? AND proof_last>proof_first""", (pid,)).fetchone()
            mx = db.execute("SELECT max(proof_last-proof_first+1) FROM proof WHERE prover_id=?", (pid,)).fetchone()[0]
            real = next((x for x in r if not x[0]), None)
            mock = next((x for x in r if x[0]), None)
            out[pid] = {"kind": "real" if real and not mock else "mock" if mock and not real else "mixed",
                        "block_proofs": (real or mock or (0, 0, 0))[1], "distinct_proofs": (real or mock or (0, 0, 0))[2],
                        "multi_block_proofs": multi[0], "blocks_in_multi_block_proofs": multi[1], "max_span": mx or 1,
                        "runs": db.execute("SELECT count(*) FROM segment WHERE prover_id=?", (pid,)).fetchone()[0],
                        "ranges_done": db.execute("SELECT count(*) FROM aggregate WHERE prover_id=? AND status='done'", (pid,)).fetchone()[0]}
        out["_settlements"] = {
            "sepolia": db.execute("SELECT count(*) FROM settlement WHERE chain_id=11155111").fetchone()[0],
            "local": db.execute("SELECT count(*) FROM settlement WHERE chain_id=31337").fetchone()[0],
            "sepolia_match": db.execute("SELECT count(*) FROM settlement WHERE chain_id=11155111 AND terminal_check='match'").fetchone()[0]}
        return out

    def summary(self, qs):
        now = time.time()
        db = self.db()
        try:
            st = self.ix.state
            loop = st.get("loop_status") or {}
            counts = {k: db.execute(f"SELECT count(*) FROM {k}").fetchone()[0]
                      for k in ("block", "proof", "aggregate", "settlement")}
            counts["real_proofs"] = db.execute("SELECT count(*) FROM proof WHERE is_mock=0").fetchone()[0]
            indexed = db.execute("SELECT max(block_number) FROM proof WHERE prover_id=?",
                                 ((self.ix.settle_src or {}).get("prover"),)).fetchone()[0]
            provers = []
            for p in self.provers(db):
                lat = self.latency(db, p, now - 3600)
                la = self.latency(db, p, 0)
                provers.append({"id": p, "coverage_all": self.coverage(db, p, 0, now),
                                "latency_all": {"proving_p50_ms": la["proving"]["p50_ms"], "proving_count": la["proving"]["count"],
                                                "per_proof_p50_ms": la["proving_per_proof"]["p50_ms"],
                                                "block_to_proof_p50_ms": la["block_to_proof"]["p50_ms"], "real": la["real"],
                                                "mock": la["mock"], "exec_p50_ms": la["exec"]["p50_ms"], "exec_count": la["exec"]["count"]},
                                "coverage_1h": self.coverage(db, p, now - 3600, now),
                                "latency_1h": {"exec": {k: lat["exec"][k] for k in ("count", "p50_ms", "p90_ms", "share_le_2s", "share_le_5s")},
                                               "proving": {k: lat["proving"][k] for k in ("count", "p50_ms", "p90_ms", "share_le_2s", "share_le_5s")},
                                               "block_to_proof_p50_ms": lat["block_to_proof"]["p50_ms"],
                                               "real": lat["real"], "mock": lat["mock"]}})
            return {"now": now, "chain": "gnosis", "chain_id": self.ix.chain_id,
                    "erigon_head": st.get("erigon_head"), "erigon_head_ts": st.get("erigon_head_ts"), "block_source": st.get("block_source"),
                    "loop": {k: loop.get(k) for k in ("state", "backend", "chainTip", "provenHead", "settledTerminal",
                                                      "provenLag", "settledLag", "behind", "settleHalted", "updatedAt",
                                                      "perBlockMs", "lastError", "mode", "jumps", "testMaxLag",
                                                      "settleChain", "settleChainId", "rangeVerifier", "publicSettle")},
                    "indexed_proven_head": indexed,
                    "indexer_lag_blocks": (loop.get("provenHead") - indexed) if loop.get("provenHead") and indexed else None,
                    "indexer": {"last_tick": st.get("last_tick"), "tick_ms": st.get("tick_ms"), "errors": st.get("errors"),
                                "sources": st.get("sources")},
                    "counts": counts, "headline": self.headline(db), "provers": provers, "open_incidents": self.incidents(db, "open", 20)}
        finally:
            db.close()

    def blocks(self, qs):
        now = time.time()
        lim = max(1, min(500, int(qs.get("limit", 50))))
        db = self.db()
        try:
            before = int(qs["before"]) if qs.get("before") else 1 << 62
            rows = db.execute("SELECT * FROM block b WHERE b.number<? AND " + ANY_SEG.format(c="b.number") +
                              " ORDER BY number DESC LIMIT ?", (before, lim)).fetchall()
            best = self.best_proofs(db, rows[-1]["number"], rows[0]["number"]) if rows else {}
            ws = {p: self.window_start(db, p) for p in self.provers(db)}
            segs = db.execute("SELECT prover_id, first_block, last_block FROM segment").fetchall()
            inseg = lambda p, n: any(g[0] == p and g[1] <= n <= (g[2] if g[2] is not None else 1 << 62) for g in segs)
            items = []
            for b in rows:
                bp = best.get(b["number"], {})
                items.append(dict(dict(b), proofs={p: dict(self.proof_brief(bp.get(p), b, now) or {}, status=label(bp.get(p), b, now))
                                                   for p, s in ws.items() if s is not None and inseg(p, b["number"])}))
            return {"provers": list(ws), "items": items, "next_before": rows[-1]["number"] if len(rows) == lim else None}
        finally:
            db.close()

    def membership(self, qs):
        flt = qs.get("filter", "all")
        if flt not in membership.FILTERS:
            raise ValueError(flt)
        lim = max(1, min(500, int(qs.get("limit", 200))))
        before = int(qs["before"]) if qs.get("before") else 1 << 62
        db = self.db()
        try:
            ex = {c["name"]: c.get("explorer_tx") for c in self.cfg.get("settlement_chains", [])}
            out = membership.window(db, before, lim, flt, roles=self.cfg.get("block_roles") or membership.ROLES, explorers=ex)
            out["head"] = self.ix.state.get("erigon_head")
            return out
        finally:
            db.close()

    LOOP_KEYS = ("state", "chainTip", "provenHead", "settledTerminal", "provenLag", "settledLag", "behind", "behindReason",
                 "settleHalted", "settleHaltReason", "updatedAt", "lastError", "mode", "jumps", "settleChain", "settleChainId")
    POST_KEYS = ("chain", "chainId", "contract", "contractUrl", "state", "reason", "queued", "posted", "skipped", "failed")

    def roles(self):
        return self.cfg.get("block_roles") or membership.ROLES

    def explorers(self):
        return {c["name"]: c.get("explorer_tx") for c in self.cfg.get("settlement_chains", [])}

    def ranges(self, qs):
        """Range lines, newest first; the first page adds heads, the last settlement and incidents, `window` adds chart rows."""
        lim = max(1, min(200, int(qs.get("limit", 40))))
        before = int(qs["before"]) if qs.get("before") else None
        win = qs.get("window")
        if win is not None and win not in ranges.WINDOWS:
            raise ValueError(win)
        db = self.db()
        try:
            st = self.ix.state
            loop = st.get("loop_status") or {}
            fb = self.start()
            out = ranges.lines(db, before, lim, roles=self.roles(), explorers=self.explorers(), head=st.get("erigon_head"), from_block=fb)
            out.update(now=time.time(), chain_id=self.ix.chain_id, head=st.get("erigon_head"), head_ts=st.get("erigon_head_ts"))
            eez_src = membership.SETTLEMENT != "settlement"
            out["settlement_source"] = {"source": "eez" if eez_src else "multi", "label": membership.EEZ_LABEL if eez_src else None,
                                        "rollup_id": (self.cfg.get("eez_gnosis") or {}).get("rollup_id") if eez_src else None}
            if not before:
                ids = list(ranges.ids_of(self.roles(), None))
                qm = ",".join("?" * len(ids))
                last = db.execute(f"""SELECT * FROM {membership.SETTLEMENT} WHERE coalesce(proof_system,'')<>'mock' AND status='confirmed'
                    AND anchor_number>=? ORDER BY anvil_time DESC LIMIT 1""", ((fb or 1) - 1,)).fetchone()
                out["loop"] = dict({k: loop.get(k) for k in self.LOOP_KEYS},
                                   posting={k: (loop.get("publicSettle") or {}).get(k) for k in self.POST_KEYS} if loop.get("publicSettle") else None)
                out["proved_through"] = loop.get("provenHead") or db.execute(
                    f"SELECT max(block_number) FROM proof WHERE is_mock=0 AND prover_id IN ({qm})", ids).fetchone()[0]
                out["settled_through"] = last["terminal_number"] if last else None  # only from a RangeVerified log read on chain
                out["last_settlement"] = dict(membership.settlement(last), first=last["anchor_number"] + 1,
                                              last=last["terminal_number"]) if last else None
                out["incidents"] = ranges.incidents(db, from_block=fb)
                day = self.day_totals(db)
                out["incidents"].update(failed_ranges=day.get("failed"), jumps=day.get("jumps"), skipped_blocks=day.get("skipped_blocks"), unproved_blocks=day.get("unproved_blocks"))
                out["contract"], out["contracts_24h"] = self.contracts(db)
                out["verify"] = self.verify()
                out["settle_depth"] = loop.get("settleDepth")
                out["proof_systems"] = about.proof_systems(self.cfg, loop)
                out["hardware"] = self.hardware(loop.get("hardware"))
            if win:
                out["series"] = ranges.series(db, win, roles=self.roles(), from_block=fb)
                out["cost"] = ranges.cost(out["series"]["totals"], self.cfg.get("gas_price_gwei"), self.cfg.get("eth_usd"))
            return out
        finally:
            db.close()

    @staticmethod
    def hardware(hw):
        """The prover host from the loop's status, without its host name."""
        if not hw:
            return None
        gpus = [g.get("model") for g in hw.get("gpus") or []]
        return {"gpus": gpus, "gpu_count": len(gpus), "gpu_mem_mib": next((g.get("memMiB") for g in hw.get("gpus") or []), None),
                "cpu_model": hw.get("cpuModel"), "cpu_cores": hw.get("cpuCores"), "mem_gib": hw.get("memGiB")}

    def day_totals(self, db):
        """24 h totals shared by the incident line and the tiles, computed at most once a minute."""
        c = getattr(self, "_day", None)
        if not c or time.time() - c[0] > 60:
            self._day = c = (time.time(), ranges.series(db, "24h", roles=self.roles(), from_block=self.start())["totals"])
        return c[1]

    def chain_ids(self):
        return [c["chain_id"] for c in self.cfg.get("settlement_chains", []) if c.get("chain_id") is not None]

    def contracts(self, db):
        """The settlement contract in use and every settlement-chain contract the loop deployed in the last 24 h, with why."""
        fb = self.start()
        deps = indexer.contract_list(db, self.chain_ids(), since=time.time() - 86400, anchor_from=fb - 1 if fb else None)
        addr = ((self.ix.state.get("deployment") or {}).get("rangeVerifier") or "")
        addr = addr.lower() if isinstance(addr, str) else ""
        cur = next((d for d in deps if d["address"] == addr), None) or next((d for d in deps if not d.get("retired_at")), None)
        by = {}
        for d in deps:
            by[d["why"]] = by.get(d["why"], 0) + 1
        return cur, {"count": len(deps), "by_reason": by, "items": deps[:30]}

    def contract_page(self, qs):
        """Every recorded settlement contract, newest first, paged by deploy time; `local=1` adds local test chains."""
        lim = max(1, min(500, int(qs.get("limit", 100))))
        before = float(qs["before"]) if qs.get("before") else None
        db = self.db()
        try:
            ids = None if qs.get("local") == "1" else self.chain_ids()
            fb = self.start()
            items = indexer.contract_list(db, ids, before=before, limit=lim, anchor_from=fb - 1 if fb else None)
            total = indexer.contract_list(db, ids, anchor_from=fb - 1 if fb else None)
            by = {}
            for d in total:
                by[d["why"]] = by.get(d["why"], 0) + 1
            return {"count": len(total), "retired": sum(1 for d in total if d["retired_at"]), "by_reason": by,
                    "deploy_gas": sum(d["deploy_gas"] or 0 for d in total), "items": items,
                    "next_before": items[-1]["deployed_at"] if len(items) == lim else None}
        finally:
            db.close()

    def verify(self):
        """Keys pinned in the tracker config next to what the contract in use holds on chain."""
        exp = self.cfg.get("settlement_keys") or {}
        on = self.ix.state.get("onchain") or {}
        return {"expected": exp, "onchain": on, "ci": self.cfg.get("ci_guest_repro"),
                "derive": "docs/rollup/security_sheet.md#derive-the-keys", "derive_url": self.cfg.get("derive_url"),
                "derive_code": "gnoproofs/README.md#code-hashes"} if exp or on else None

    def range(self, first, last):
        if first < (self.start() or 0):
            return None
        db = self.db()
        try:
            return ranges.detail(db, first, last, roles=self.roles(), explorers=self.explorers())
        finally:
            db.close()

    def range_of(self, n):
        db = self.db()
        try:
            k = ranges.find(db, n, self.roles())
            if k and k[0] < (self.start() or 0):
                return None
            return ranges.detail(db, *k, roles=self.roles(), explorers=self.explorers()) if k else None
        finally:
            db.close()

    def block(self, n):
        now = time.time()
        db = self.db()
        try:
            b = db.execute("SELECT * FROM block WHERE number=?", (n,)).fetchone()
            proofs = []
            for p in db.execute("SELECT * FROM proof WHERE block_number=? ORDER BY prover_id, id", (n,)):
                d = dict(p)
                d["status"] = label(p, b, now)
                d["verification_label"] = VERIFICATION_LABELS.get(p["verification_status"], p["verification_status"])
                d["block_to_proof_ms"] = int((p["proven_at"] - b["timestamp"]) * 1000) if b and p["proven_at"] else None
                try:
                    d["public_values_decoded"] = decode_publics(p["public_values"]) if p["public_values"] else None
                except ValueError:
                    d["public_values_decoded"] = None
                d.pop("proof_path", None)
                f, l = p["proof_first"] or n, p["proof_last"] or n
                sib = db.execute("""SELECT block_number, steps, proving_ms, gas_used, tx_count FROM proof WHERE prover_id=? AND run=?
                    AND coalesce(proof_first, block_number)=? AND coalesce(proof_last, block_number)=? ORDER BY block_number""",
                                 (p["prover_id"], p["run"], f, l)).fetchall()
                d["span"] = {"first": f, "last": l, "blocks": l - f + 1, "multi": l > f, "total_prove_ms": p["proof_prove_ms"],
                             "share_ms": p["proving_ms"], "steps_this_block": p["steps"],
                             "steps_span": sum(x["steps"] or 0 for x in sib) if sib and all(x["steps"] is not None for x in sib) else None,
                             "gas_span": sum(x["gas_used"] or 0 for x in sib) if sib else None,
                             "txs_span": sum(x["tx_count"] or 0 for x in sib) if sib else None,
                             "indexed_blocks": [x["block_number"] for x in sib], "share_basis": SHARE_BASIS}
                ab, tb = (db.execute("SELECT * FROM block WHERE number=? AND fetched_at IS NOT NULL", (x,)).fetchone() for x in (f - 1, l))
                d["span_expected"] = {"anchor": dict(ab) if ab else None, "terminal": dict(tb) if tb else None}
                proofs.append(d)
            aggs = []
            for a in db.execute("""SELECT * FROM aggregate WHERE ? BETWEEN range_from AND range_to
                    ORDER BY prover_id, (status='done') DESC, id DESC""", (n,)):
                a = dict(a)
                a.pop("proof_path", None)
                a["durations"] = json.loads(a["durations"]) if a["durations"] else None
                a["stage_real"] = json.loads(a["stage_real"]) if a["stage_real"] else None
                a["verification_label"] = VERIFICATION_LABELS.get(a["verification_status"], a["verification_status"])
                a["public_values_decoded"] = decode_publics(a["public_values"]) if a["public_values"] else None
                s = db.execute("SELECT * FROM settlement WHERE tx_hash=?", ((a["tx_hash"] or "").lower(),)).fetchone()
                a["settlement"] = dict(s, network=SETTLE_LABEL) if s else None
                aggs.append(a)
            sett = [dict(r) for r in db.execute(
                f"SELECT * FROM {membership.SETTLEMENT} WHERE anchor_number<? AND terminal_number>=? ORDER BY chain_id DESC, anvil_block", (n, n))]
            for r in sett:
                r["network"] = SETTLE_LABEL if r["chain_id"] == 31337 else r["chain"]
            exp = {"chain_id": self.ix.chain_id, "number": n, "hash": b["hash"], "parent_hash": b["parent_hash"],
                   "state_root": b["state_root"]} if b else None
            return {"block": dict(b) if b else None, "erigon_expected": exp, "proofs": proofs, "aggregates": aggs, "settlements": sett,
                    "incidents": [dict(r) for r in db.execute(
                        "SELECT * FROM incident WHERE ? BETWEEN block_from AND coalesce(block_to, block_from) ORDER BY id DESC", (n,))]}
        finally:
            db.close()

    def prover_row(self, db, pid):
        r = db.execute("SELECT * FROM prover WHERE id=?", (pid,)).fetchone()
        if not r:
            return None
        p = dict(r)
        p.pop("events_path", None)
        p["hardware"] = json.loads(p["hardware"] or "{}")
        p["self_reported"] = json.loads(p["self_reported"] or "[]")
        p["aggregates"] = bool(p["aggregates"])
        return p

    def tools(self, db, pid):
        return [{"tool": r[0], "hardware_id": r[1], "gpu": r[2], "engine": r[3], "is_mock": bool(r[4]), "proofs": r[5],
                 "last_at": r[6]} for r in db.execute(
            """SELECT tool, hardware_id, gpu, engine, is_mock, count(*), max(proven_at) FROM proof WHERE prover_id=?
               GROUP BY 1,2,3,4,5 ORDER BY 7 DESC""", (pid,))]

    def hardware_line(self, db, pid, tools):
        real = [t for t in tools if not t["is_mock"]]
        if not real:
            return "none: mock proofs, the guest runs in the ZisK emulator on the host CPU"
        ids = list(dict.fromkeys(t["hardware_id"] for t in real if t["hardware_id"]))
        gpus = sorted({str(t["gpu"]) for t in real if t["gpu"] is not None})
        tl = list(dict.fromkeys(t["tool"] for t in real if t["tool"]))
        meta = (self.prover_row(db, pid) or {}).get("hardware") or {}
        sr = ", ".join(str(x) for x in (meta.get("gpu"), meta.get("cpu")) if x)
        return "; ".join(x for x in (", ".join(ids) or ("self-reported: " + sr if sr else "hardware id not in events"),
                                     ("GPU ids used: " + ", ".join(gpus)) if gpus else "",
                                     ("tool: " + ", ".join(tl)) if tl else "") if x)

    def prover_list(self, qs):
        now = time.time()
        db = self.db()
        try:
            out = []
            for pid in self.provers(db):
                lat = self.latency(db, pid, now - 3600)
                last = db.execute("SELECT max(proven_at), count(*) FROM proof WHERE prover_id=?", (pid,)).fetchone()
                tools = self.tools(db, pid)
                la = self.latency(db, pid, 0)
                hl = self.headline(db)[pid]
                out.append({"prover": self.prover_row(db, pid), "coverage_all": self.coverage(db, pid, 0, now), "latency_all": la,
                            "headline": hl, "hardware_line": self.hardware_line(db, pid, tools),
                            "coverage_1h": self.coverage(db, pid, now - 3600, now),
                            "exec_1h": lat["exec"], "proving_1h": lat["proving"], "real_1h": lat["real"],
                            "mock_1h": lat["mock"], "last_proof_at": last[0], "proofs": last[1], "tools": tools,
                            "source": (self.ix.state.get("sources") or {}).get(pid),
                            "skipped_events": (self.ix.state.get("skipped") or {}).get(pid, 0)})
            return {"items": out}
        finally:
            db.close()

    def prover(self, pid):
        now = time.time()
        db = self.db()
        try:
            p = self.prover_row(db, pid)
            if not p:
                return None
            start = self.window_start(db, pid)
            missed = []
            if start is not None:
                missed = [r[0] for r in db.execute("""SELECT b.number FROM block b WHERE b.timestamp<? AND """ + SEG.format(c="b.number") +
                                                  """ AND NOT EXISTS (SELECT 1 FROM proof p WHERE p.prover_id=? AND p.block_number=b.number
                    AND p.claimed_hash=b.hash AND p.publics_check<>'mismatch') ORDER BY b.number DESC LIMIT 500""",
                                                  (now - GRACE_S, pid, pid))]
            return {"prover": p, "tracked_from_block": start, "tools": self.tools(db, pid), "source": (self.ix.state.get("sources") or {}).get(pid),
                    "coverage": {w: self.coverage(db, pid, now - s, now) for w, s in (("1h", 3600), ("24h", 86400), ("all", now))},
                    "missed_blocks": missed, "latency_1h": self.latency(db, pid, now - 3600),
                    "latency_24h": self.latency(db, pid, now - 86400), "latency_all": self.latency(db, pid, 0),
                    "headline": self.headline(db)[pid], "hardware_line": self.hardware_line(db, pid, self.tools(db, pid)),
                    "segments": [dict(r) for r in db.execute("SELECT run, first_block, last_block FROM segment WHERE prover_id=? ORDER BY first_block", (pid,))],
                    "proof_counts": {f"{r[0]}/{'mock' if r[1] else 'real'}": r[2] for r in db.execute(
                        "SELECT publics_check, is_mock, count(*) FROM proof WHERE prover_id=? GROUP BY 1,2", (pid,))},
                    "open_incidents": self.incidents(db, "open", 50, pid)}
        finally:
            db.close()

    def settlements(self, qs):
        lim = max(1, min(500, int(qs.get("limit", 100))))
        db = self.db()
        try:
            before = int(qs["before"]) if qs.get("before") else 1 << 62
            out = []
            for s in db.execute("SELECT * FROM settlement WHERE terminal_number<? ORDER BY chain_id DESC, terminal_number DESC LIMIT ?",
                                (before, lim)):
                a = db.execute("""SELECT prover_id, range_from, range_to, durations, total_ms, gas_used, tx_count,
                    steps_total, folds, wrapper, calldata_bytes, publics_check, verification_status, is_mock, stage_real,
                    attempt FROM aggregate WHERE tx_hash=?""", (s["tx_hash"],)).fetchone()
                a = dict(a) if a else None
                if a:
                    a["durations"] = json.loads(a["durations"]) if a["durations"] else None
                    a["stage_real"] = json.loads(a["stage_real"]) if a["stage_real"] else None
                pr = db.execute("""SELECT is_mock, count(*), min(proof_first), max(proof_last), prover_id, max(proof_blocks), max(elf_sha256)
                    FROM proof WHERE block_number BETWEEN ? AND ? GROUP BY is_mock, prover_id""",
                                (s["anchor_number"] + 1, s["terminal_number"])).fetchall()
                spans = db.execute("""SELECT DISTINCT run, coalesce(proof_first, block_number), coalesce(proof_last, block_number)
                    FROM proof WHERE is_mock=0 AND block_number BETWEEN ? AND ? ORDER BY 2""",
                                   (s["anchor_number"] + 1, s["terminal_number"])).fetchall()
                d = dict(s)
                d["network"] = SETTLE_LABEL if s["chain_id"] == 31337 else s["chain"]
                d["proofs_behind"] = [{"prover": r[4], "mock": bool(r[0]), "block_proofs": r[1]} for r in pr]
                d["real_spans"] = [[x[1], x[2]] for x in spans]
                d["aggregate"] = a
                out.append(d)
            dep = self.ix.state.get("deployment") or {}
            cons = []
            for c in self.ix.settle_contracts(db):
                st = db.execute("SELECT count(*), max(terminal_number), sum(terminal_check='match'), sum(terminal_check='mismatch'), "
                                "sum(gas_used) FROM settlement WHERE contract=?", (c["address"],)).fetchone()
                cons.append({k: c.get(k) for k in ("chain", "chain_id", "address", "from_block", "label", "elf_label", "elf_sha256",
                                                   "verifier", "anchor", "deployed_tx", "explorer_tx", "explorer_address", "retired", "deployed_at",
                                                   "retired_at")} |
                            {"ranges": st[0], "last_terminal": st[1], "matches": st[2] or 0, "mismatches": st[3] or 0,
                             "chain_head": (self.ix.state.get("chain_heads") or {}).get(c["chain"]),
                             "cursor": json.loads((db.execute("SELECT value FROM cursor WHERE name=?",
                                                              ("chain:%s:%s" % (c["chain_id"], c["address"]),)).fetchone() or ["null"])[0])})
            return {"network": SETTLE_LABEL, "contract": dep.get("rangeVerifier"), "mock_verifier": dep.get("mockVerifier"),
                    "anchor": dep.get("anchor"), "anvil_head": self.ix.state.get("anvil_head"), "items": out, "contracts": cons,
                    "unsettled_ranges": [dict(r) for r in db.execute(
                        "SELECT prover_id, range_from, range_to, status, attempt FROM aggregate WHERE tx_hash IS NULL AND status<>'abandoned' "
                        "ORDER BY range_from DESC LIMIT 20")]}
        finally:
            db.close()

    def aggregates(self, qs):
        lim = max(1, min(500, int(qs.get("limit", 100))))
        db = self.db()
        try:
            pr = qs.get("prover")
            rows = [dict(r) for r in db.execute("SELECT * FROM aggregate WHERE (? IS NULL OR prover_id=?) ORDER BY range_from DESC LIMIT ?",
                                                (pr, pr, lim))]
            for r in rows:
                r.pop("proof_path", None)
                r["spans"] = [[x[0], x[1]] for x in db.execute(
                    """SELECT DISTINCT coalesce(proof_first, block_number), coalesce(proof_last, block_number) FROM proof
                    WHERE prover_id=? AND block_number BETWEEN ? AND ? ORDER BY 1""", (r["prover_id"], r["range_from"], r["range_to"]))]
                r["run"] = (db.execute("SELECT run FROM proof WHERE prover_id=? AND block_number=?",
                                       (r["prover_id"], r["range_from"])).fetchone() or [None])[0]
                r["public_chain"] = [dict(x) for x in db.execute(
                    """SELECT chain, tx_hash, explorer_url, gas_used, anvil_block FROM settlement WHERE chain_id<>31337
                    AND anchor_number=? AND terminal_number=?""", (r["range_from"] - 1, r["range_to"]))]
                r["durations"] = json.loads(r["durations"]) if r["durations"] else None
                r["stage_real"] = json.loads(r["stage_real"]) if r["stage_real"] else None
            return {"items": rows}
        finally:
            db.close()

    def incident_list(self, qs):
        db = self.db()
        try:
            return {"items": self.incidents(db, qs.get("status"), max(1, min(1000, int(qs.get("limit", 200)))),
                                            qs.get("prover"))}
        finally:
            db.close()

    def method(self, qs):
        """How each figure is made, written from the running config and the loop's status."""
        lp = self.ix.state.get("loop_status") or {}
        dep = self.ix.state.get("deployment") or {}
        chain = {11155111: "Sepolia, a public test network", 31337: "a local anvil test chain"}.get(dep.get("chainId"), "no chain yet")
        live = [x for x in self.cfg.get("sources", []) if x.get("prover") and not x.get("static")]
        names = ", ".join(dict.fromkeys((x.get("meta") or {}).get("name") or x["prover"] for x in live))
        src = ("the execution payload header of each canonical beacon block, read from the node's own beacon API"
               if self.ix.block_source == "beacon" else "the node's eth_getBlockByNumber")
        rs, depth, lag = lp.get("rangeSize"), lp.get("settleDepth"), lp.get("testMaxLag")
        return {"items": [
            ["What is proved", f"Execution of Gnosis chain {self.ix.chain_id} blocks, in ranges of {rs or 'N'} blocks, by two proof systems "
             f"(ZisK and Airbender) over one guest program. Each range proof commits to 256 bytes of public values: chain id, anchor (the "
             "parent of the first block) and terminal block numbers, hashes and state roots. Consensus, finality and which fork is canonical "
             "are not proved: the poster chooses the chain."],
            ["Mode", ("Test mode: gaps allowed. On a failed range, a reorg or a proven lag over %s blocks the range prover skips to the head and "
                      "deploys a new settlement contract anchored %s blocks below the head; the anchor block is the operator's choice and "
                      "is not proved. Each contract proves execution from its own anchor." % (lag or "N", depth if depth is not None else "N"))
             if lp.get("mode") == "test" else "Strict mode: no gaps; a failure halts settlement."],
            ["Settled", "A range counts as settled when the EEZ registry on Sepolia has accepted it 2 of 2 as a root update of Gnosis Chain "
             f"(rollup id {(self.cfg.get('eez_gnosis') or {}).get('rollup_id')}); the registry transaction is the range's transaction. Before that it "
             "is confirming. The standalone range verifier's transaction stays a secondary fact."] if membership.SETTLEMENT != "settlement" else
            ["Settled", f"Ranges settle on {chain}. A range counts as settled only when the tracker has read its RangeVerified log from "
             f"the contract, scanned every {self.cfg.get('settle_poll_s', 60)} s up to 2 blocks below that chain's head. A transaction the "
             f"range prover reports before that is 'confirming'; if no log appears {ranges.CONFIRM_S // 60} min later and the scan has passed its "
             "block, the range is failed and an incident settle_dropped opens. Settle depth on Gnosis: the range prover proves blocks "
             f"{depth if depth is not None else 'N'} below the node head, not finalized blocks."],
            ["2 of 2", "Both proofs verified the same public values in one transaction. This covers a soundness bug in one zkVM, its "
             "prover or its verifier. It does not cover the guest program (one code base: EVM, Gnosis rules, witness checks) or "
             "canonicality: both proofs prove the same execution."],
            ["Provers", f"Live feeds: {names or 'none'}. Each proof row names its prover, GPU and tool from that prover's own events; "
             "earlier bounded runs stay in the history and are not counted as live."],
            ["Block data", f"Number, hash, parent hash, state root, timestamp and gas used come from {src}, independent of every prover. "
             "A stored block whose child names another parent was replaced by a reorg: both are read again and every proof, range "
             "and settlement touching them is checked again."],
            ["Public values check", "Each proof's public values are decoded and compared with the block data: schema, chain id, anchor and "
             "terminal numbers, hashes and state roots. All equal: 'public values match'. A difference opens publics_mismatch; one that a "
             "fresh read of the chain clears closes as reorged. A proof of a block that a reorg replaced shows 'superseded'."],
            ["Verification", "The tracker runs no host verifier: no proof is verified by the tracker itself. The settlement contract "
             "verifies the range proof on chain, and the tracker derives each proof's status from that: 'verified on L1' for a range "
             "proof whose RangeVerified log it read (same range, the transaction the range prover posted, terminal matching the chain), naming "
             "chain, contract and transaction; 'verified through the range proof' for a block proof of the same prover inside such a "
             "range, with public values that match the chain; 'not verified by the tracker' otherwise, with the reason. A prover's own "
             "verify result is shown as self-reported; mock proofs are not verified."],
            ["Keys", "The contract in use is read on chain (legs, keys, threshold, poster) and compared with the keys pinned for the "
             "running guest program; the Proofs page shows both."],
            ["Coverage and jumps", "Blocks settled = chain blocks in a settled range over chain blocks in the window, counted once a block "
             f"is {ranges.GRACE_S} s old. A jump is one span of blocks the range prover skipped to return to the head; those blocks are never proved. "
             "A failed range is a range whose proof or settlement failed."],
            ["Times", "Chain time: first to last block of a range by timestamp. Work: GPU and IO time per stage, summed. Wait: time a stage "
             "spent waiting for the range's blocks. Last block to settlement: from the last block's timestamp to the L1 block that holds "
             "the RangeVerified log."],
            ["Incidents", "Each failure carries a class: reorg, guest program, prover, settlement, public values, lag or restart, from its "
             "error text."],
            ["Not available", "A field without data shows a dash. Nothing is estimated."]]}

    def series(self, qs):
        lim = max(1, min(20000, int(qs.get("limit", 20000))))
        db = self.db()
        try:
            out = {}
            for r in db.execute("""SELECT p.prover_id, p.block_number, p.is_mock, p.proving_ms, p.exec_ms, p.steps,
                    coalesce(p.proof_first, p.block_number), coalesce(p.proof_last, p.block_number), p.proof_prove_ms,
                    p.proven_at, b.timestamp, p.publics_check, b.gas_used FROM proof p
                    JOIN block b ON b.number=p.block_number AND b.hash=p.claimed_hash
                    WHERE (? IS NULL OR p.prover_id=?) ORDER BY p.block_number DESC LIMIT ?""",
                                (qs.get("prover"), qs.get("prover"), lim)):
                out.setdefault(r[0], []).append([r[1], int(bool(r[2]))] + list(r[3:]))
            for v in out.values():
                v.reverse()
            return {"columns": SERIES_COLS, "provers": out,
                    "basis": "one row per canonical block proof; proving_ms is real proving time (a per-block share for a multi-block proof), "
                             "exec_ms is emulator execution time, not proving time"}
        finally:
            db.close()

    def eez(self, qs):
        path = None if inflight.eez_off(self.cfg) else self.cfg.get("eez_shadow")
        rows, err = [], None
        try:
            with open(path) as f:
                for ln in f:
                    if ln.strip():
                        rows.append(json.loads(ln))
        except (OSError, TypeError, ValueError) as e:
            err = "no B1 shadow file" if path is None else f"cannot read B1 shadow file: {type(e).__name__}"
        if path is None:
            err = None
        st = {}
        for r in rows:
            if isinstance(r, dict):
                st[r.get("status")] = st.get(r.get("status"), 0) + 1
        db = self.db()
        try:
            out = eez.model(db, self.cfg, self.rec.state if self.rec else {}, limit=max(1, min(500, int(qs.get("limit", 100)))),
                            window=qs.get("run"))
        finally:
            db.close()
        out["shadow"] = {"error": err, "total": sum(st.values()), "counts": st}
        return out

    def eez_gnosis(self, qs):
        db = self.db()
        try:
            return eez_gnosis.model(db, self.cfg, self.gz.state if getattr(self, "gz", None) else {}, from_block=self.start(),
                                    limit=int(qs.get("limit", 100)), node_head=self.ix.state.get("erigon_head"),
                                    fetch=lambda n: eez.rpc(self.cfg["erigon_rpc"], "eth_getBlockByNumber", [hex(n), False]) if self.cfg.get("erigon_rpc") else None)
        finally:
            db.close()

    def sources(self, qs):
        db = self.db()
        try:
            cur = self.contracts(db)[0]
        finally:
            db.close()
        return sources.build(self.cfg, self.deployed, cur, self.ix.state.get("loop_status") or {})

    def status(self, qs):
        st = dict(self.ix.state)
        st["sources"] = {k: {x: y for x, y in v.items() if x != "events"} for k, v in (st.get("sources") or {}).items()}
        return {"indexer": st}


def host_of(h):
    h = (h or "").strip().lower()
    if h.startswith("["):
        return h[:h.find("]") + 1]
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def make_handler(cfg, api):
    routes = [(re.compile(r"^/api/summary$"), lambda m, q: api.summary(q)),
              (re.compile(r"^/api/blocks$"), lambda m, q: api.blocks(q)),
              (re.compile(r"^/api/membership$"), lambda m, q: api.membership(q)),
              (re.compile(r"^/api/blocks/(\d+)$"), lambda m, q: api.block(int(m.group(1)))),
              (re.compile(r"^/api/ranges$"), lambda m, q: api.ranges(q)),
              (re.compile(r"^/api/ranges/(\d{1,12})-(\d{1,12})$"), lambda m, q: api.range(int(m.group(1)), int(m.group(2)))),
              (re.compile(r"^/api/ranges/block/(\d{1,12})$"), lambda m, q: api.range_of(int(m.group(1)))),
              (re.compile(r"^/api/provers$"), lambda m, q: api.prover_list(q)),
              (re.compile(r"^/api/provers/([A-Za-z0-9._-]+)$"), lambda m, q: api.prover(m.group(1))),
              (re.compile(r"^/api/aggregates$"), lambda m, q: api.aggregates(q)),
              (re.compile(r"^/api/settlements$"), lambda m, q: api.settlements(q)),
              (re.compile(r"^/api/contracts$"), lambda m, q: api.contract_page(q)),
              (re.compile(r"^/api/incidents$"), lambda m, q: api.incident_list(q)),
              (re.compile(r"^/api/eez$"), lambda m, q: api.eez(q)),
              (re.compile(r"^/api/eez_gnosis$"), lambda m, q: api.eez_gnosis(q)),
              (re.compile(r"^/api/method$"), lambda m, q: api.method(q)),
              (re.compile(r"^/api/series$"), lambda m, q: api.series(q)),
              (re.compile(r"^/api/sources$"), lambda m, q: api.sources(q)),
              (re.compile(r"^/api/status$"), lambda m, q: api.status(q)),
              (re.compile(r"^/api/inflight$"), lambda m, q: api.flight.get())]

    class Handler(BaseHTTPRequestHandler):
        server_version = "gnoproofs"
        sys_version = ""
        timeout = 30

        def deny(self, code, allow=None):
            self.send_response(code)
            if allow:
                self.send_header("Allow", allow)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def send(self, body, ctype):
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", CSP)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if host_of(self.headers.get("Host")) not in cfg["allowed_hosts"]:
                return self.deny(403)
            u = urlparse(self.path)
            qs = {k: v[0] for k, v in parse_qs(u.query).items()}
            if u.path.startswith("/api/"):
                for rx, fn in routes:
                    m = rx.match(u.path)
                    if m:
                        try:
                            res = fn(m, qs)
                        except ValueError:
                            return self.deny(400)
                        if res is None:
                            return self.deny(404)
                        return self.send(json.dumps(scrub(res)).encode(), "application/json")
                return self.deny(404)
            if PAGES.match(u.path):
                host = host_of(self.headers.get("Host"))
                m = re.match(r"^/block/(\d+)$", u.path)
                to = "/eez" if u.path == "/eez" else f"/proofs?block={m.group(1)}" if m else "/proofs"
                self.send_response(302)
                self.send_header("Location", f"http://{host}:{cfg.get('dashboard_port', 8590)}{to}")
                self.send_header("Content-Length", "0")
                return self.end_headers()
            return self.deny(404)

        def other(self):
            self.deny(405, "GET")

        def __getattr__(self, name):  # 405 for every method but GET
            if name.startswith("do_"):
                return self.other
            raise AttributeError(name)

        def log_message(self, *a):
            pass

    return Handler


def refuse_unspecified(b):
    try:
        infos = socket.getaddrinfo(b, None, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        sys.exit(f"cannot resolve bind address {b!r}: {e}")
    if not infos or any(ipaddress.ip_address(i[4][0].split("%")[0]).is_unspecified for i in infos):
        sys.exit(f"refusing wildcard bind address {b!r}")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", required=True, help="JSON config: run_dir, block_source (erigon or beacon), erigon_rpc or beacon_api, chain_id, sources[]")
    ap.add_argument("--bind", action="append", default=[], help="address to listen on (repeatable; never a wildcard)")
    ap.add_argument("--port", type=int, default=8592)
    ap.add_argument("--allowed-host", action="append", default=[])
    a = ap.parse_args()
    binds = a.bind or ["127.0.0.1"]
    for b in binds:
        refuse_unspecified(b)
    cfg = json.load(open(a.config))
    os.makedirs(cfg["run_dir"], exist_ok=True)
    cfg.setdefault("db", os.path.join(cfg["run_dir"], "gnoproofs.sqlite"))
    cfg["allowed_hosts"] = {host_of(h) for h in ["127.0.0.1", "localhost"] + binds + a.allowed_host}
    ix = indexer.Indexer(cfg)
    ix.start()
    rec = eez.Recorder(cfg, connect)
    rec.start()
    api = Api(cfg, ix, rec)
    if cfg.get("eez_gnosis"):
        api.gz = eez_gnosis.Feed(cfg, connect)
        api.gz.start()
        if cfg.get("settlement_source") == "eez":
            membership.SETTLEMENT = "eez_gnosis_settlement"
    api.flight = inflight.InFlight(cfg, connect, eez.rpc)
    servers = []
    for b in dict.fromkeys(binds):
        try:
            servers.append(ThreadingHTTPServer((b, a.port), make_handler(cfg, api)))
        except OSError as e:
            sys.exit(f"cannot bind {b}:{a.port}: {e.strerror}")
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    print("gnoproofs: " + " ".join(f"http://{b}:{a.port}/" for b in dict.fromkeys(binds)), flush=True)
    servers[0].serve_forever()


if __name__ == "__main__":
    main()
