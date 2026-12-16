"""gno-proofs indexer: prover event logs, proof store, canonical blocks (Erigon or a beacon API), anvil settlements into SQLite."""
import datetime
import json
import os
import re
import shutil
import sqlite3
import sys
import threading
import time
import traceback
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools", "beacon"))
from beacon_blocks import Beacon  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ranges  # noqa: E402
from keccak import keccak256, selector  # noqa: E402
from loops import forever  # noqa: E402

GRACE_S = 120
SCAN_MARGIN = 64  # L1 blocks: a retired contract is scanned this far past its retirement; also the settlement recheck depth
BEHIND_JOIN_S = 300  # a "behind:" warning and the status flag of one lag episode
# keccak256("RangeVerified(uint64,uint64,bytes32,bytes32,bytes32,bool,bytes32)"), read from a settle receipt
RANGE_VERIFIED_TOPIC = "0x6820bddede4971a1d7e83db8f6e5e06e47fdfc2b3c414a07b36f42156091e544"
# GnosisRangeVerifierMulti: RangeVerified(uint64,uint64,bytes32,bytes32,bytes32,uint256 verifiedLegs,uint256 aggregateLegs)
RANGE_VERIFIED_MULTI_TOPIC = "0x60be8f266e0335c62521b62dec8d655fe4add5d6e6053f090d89043305897116"
RANGE_TOPICS = [[RANGE_VERIFIED_TOPIC, RANGE_VERIFIED_MULTI_TOPIC]]


def settle_note(e):
    if e.get("status") == "done":
        if e.get("chainId") in (None, 31337):
            return None
        chain = "Sepolia" if e.get("chainId") == 11155111 else e.get("chain")
        return "2 of 2 on %s" % chain if e.get("threshold") == 2 else "on %s" % chain
    if e.get("status") == "queued":
        return "queued for %s" % (e.get("chain") or "settlement")
    if e.get("status") == "failed":
        return "failed: %s" % (e.get("error") or "")[:200]
    return (e.get("reason") or e.get("message") or "skipped")[:200]


def range_log_fields(lg):
    """(data words, is_aggregate, proof system) of a single-leg or 2 of 2 RangeVerified log."""
    d = lg["data"][2:]
    w = [d[i:i + 64] for i in range(0, len(d), 64)]
    if lg["topics"][0].lower() == RANGE_VERIFIED_MULTI_TOPIC:
        legs = bin(int(w[3], 16)).count("1") if len(w) > 3 else 0
        return w, int(int(w[4], 16) != 0) if len(w) > 4 else 0, "%dof2" % legs
    return w, int(w[3], 16), bytes.fromhex(w[4]).rstrip(b"\0").decode("ascii", "replace") if len(w) > 4 else None
SCHEMA_MAGIC = 0x474E5631
REPLACED_RE = re.compile(r"block (\d+) was replaced \((0x[0-9a-fA-F]{64}) -> (0x[0-9a-fA-F]{64})\)")
TERMINAL_KEYS = {"terminalHash (block hash)", "terminalStateRoot (state root)"}
SETTLE_MS = ("waitMs", "preSendMs", "submitMs", "confirmMs", "postConfirmMs", "signerMs", "prepMs")
RANGE_STAGES = ("witness", "block", "fold", "wrap", "calldata", "settle", "range")

SCHEMA = """
CREATE TABLE IF NOT EXISTS block(number INTEGER PRIMARY KEY, hash TEXT, parent_hash TEXT, state_root TEXT,
  timestamp INTEGER, gas_used INTEGER, tx_count INTEGER, fetched_at REAL);
CREATE TABLE IF NOT EXISTS prover(id TEXT PRIMARY KEY, name TEXT, team TEXT, zkvm TEXT, execution_client TEXT,
  proving_mode TEXT, hardware TEXT, elf_sha256 TEXT, events_path TEXT, aggregates INTEGER, self_reported TEXT);
CREATE TABLE IF NOT EXISTS proof(id INTEGER PRIMARY KEY, prover_id TEXT, block_number INTEGER, claimed_hash TEXT,
  attempt INTEGER, backend TEXT, is_mock INTEGER, mock_basis TEXT, gpu TEXT, tx_count INTEGER, gas_used INTEGER,
  steps INTEGER, exec_ms INTEGER, wall_ms INTEGER, witness_ms INTEGER, proving_ms INTEGER, started_at REAL, proven_at REAL, public_values TEXT,
  program_vk TEXT, proof_size_bytes INTEGER, proof_path TEXT, publics_check TEXT DEFAULT 'pending',
  publics_detail TEXT, verification_status TEXT DEFAULT 'pending', verification_detail TEXT,
  superseded INTEGER DEFAULT 0, UNIQUE(prover_id, block_number, claimed_hash));
CREATE INDEX IF NOT EXISTS proof_block ON proof(block_number);
CREATE TABLE IF NOT EXISTS aggregate(id INTEGER PRIMARY KEY, prover_id TEXT, range_from INTEGER, range_to INTEGER,
  attempt INTEGER, backend TEXT, is_mock INTEGER, stage_real TEXT, wrapper TEXT, folds INTEGER, durations TEXT,
  total_ms INTEGER, gas_used INTEGER, tx_count INTEGER, steps_total INTEGER, calldata_bytes INTEGER,
  witness_bytes INTEGER, status TEXT, proven_at REAL, tx_hash TEXT, settle_gas INTEGER, terminal_hash TEXT,
  public_values TEXT, proof_path TEXT, publics_check TEXT DEFAULT 'pending', publics_detail TEXT,
  verification_status TEXT DEFAULT 'pending', verification_detail TEXT, UNIQUE(prover_id, range_from, range_to));
CREATE TABLE IF NOT EXISTS settlement(tx_hash TEXT PRIMARY KEY, contract TEXT, anvil_block INTEGER, log_index INTEGER,
  anvil_time INTEGER, anchor_number INTEGER, terminal_number INTEGER, anchor_hash TEXT, terminal_hash TEXT,
  terminal_state_root TEXT, is_aggregate INTEGER, proof_system TEXT, gas_used INTEGER, status TEXT,
  terminal_check TEXT DEFAULT 'pending');
CREATE TABLE IF NOT EXISTS incident(id INTEGER PRIMARY KEY, key TEXT UNIQUE, type TEXT, prover_id TEXT,
  block_from INTEGER, block_to INTEGER, status TEXT, opened_at REAL, resolved_at REAL, detail TEXT);
CREATE TABLE IF NOT EXISTS job_time(prover_id TEXT, block_number INTEGER, block_hash TEXT, witness_ms INTEGER,
  block_ms INTEGER, PRIMARY KEY(prover_id, block_number, block_hash));
CREATE TABLE IF NOT EXISTS cursor(name TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS segment(prover_id TEXT, run TEXT, first_block INTEGER, last_block INTEGER, PRIMARY KEY(prover_id, run));
CREATE TABLE IF NOT EXISTS block_skip(prover_id TEXT, block_number INTEGER, at REAL, reason TEXT,
  PRIMARY KEY(prover_id, block_number));
CREATE TABLE IF NOT EXISTS skipped_span(prover_id TEXT, run TEXT, first_block INTEGER, last_block INTEGER, at REAL, reason TEXT,
  PRIMARY KEY(prover_id, first_block));
CREATE TABLE IF NOT EXISTS replaced_block(number INTEGER, old_hash TEXT, new_hash TEXT, source TEXT, at REAL,
  PRIMARY KEY(number, old_hash));
CREATE TABLE IF NOT EXISTS contract(chain_id INTEGER, address TEXT, chain TEXT, anchor INTEGER, anchor_hash TEXT, reason TEXT,
  deploy_tx TEXT, deploy_block INTEGER, deploy_gas INTEGER, deployed_at REAL, retired_at REAL, retired_inferred INTEGER DEFAULT 0,
  verifier TEXT, threshold INTEGER, legs TEXT, explorer_address TEXT, explorer_tx TEXT, source TEXT, retire_block INTEGER,
  scan_done INTEGER DEFAULT 0, PRIMARY KEY(chain_id, address));
CREATE TABLE IF NOT EXISTS span_publics(prover_id TEXT, run TEXT, first_block INTEGER, last_block INTEGER, public_values TEXT,
  PRIMARY KEY(prover_id, run, first_block, last_block));
"""


def ts(s):
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


DEPLOY_COLS = ("address", "chain_id", "chain", "anchor", "anchor_hash", "reason", "deploy_tx", "deploy_block", "deploy_gas",
               "deployed_at", "retired_at", "verifier", "threshold", "legs", "explorer_address", "explorer_tx", "source")


def deploy_record(d, source):
    """A deployments.jsonl line or a deployment.json file in one shape; None when it names no contract."""
    a = d.get("address") or d.get("rangeVerifier")
    a = a.get("address") if isinstance(a, dict) else a
    if not isinstance(a, str) or not a.startswith("0x"):
        return None
    anc = d.get("anchor")
    when = lambda k: ts(d[k]) if isinstance(d.get(k), str) else d.get(k)  # noqa: E731
    return {"address": a.lower(), "chain_id": d.get("chainId", d.get("chain_id")), "chain": d.get("chain") or d.get("settleChain"),
            "anchor": anc.get("number") if isinstance(anc, dict) else anc, "anchor_hash": anc.get("hash") if isinstance(anc, dict) else None,
            "reason": d.get("reason"), "deploy_tx": d.get("tx") or d.get("deployTx"), "deploy_block": d.get("deployBlock") or d.get("block"),
            "deploy_gas": d.get("gas") or d.get("deployGas"), "deployed_at": when("deployedAt"), "retired_at": when("retiredAt"),
            "verifier": d["verifier"].lower() if isinstance(d.get("verifier"), str) else None, "threshold": d.get("threshold"),
            "legs": json.dumps(d["legs"]) if isinstance(d.get("legs"), list) else None,
            "explorer_address": d.get("explorerAddress"), "explorer_tx": d.get("explorerTx"), "source": source}


def merge_deployments(recs):
    """One record per contract: its newest deployment, filled from every line about it, retire lines applied."""
    by = {}
    for r in recs:
        by.setdefault(r["address"], []).append(r)
    out = []
    for rs in by.values():
        deps = [r for r in rs if r["deployed_at"] is not None]
        top = max((r["deployed_at"] for r in deps), default=None)
        same = [r for r in deps if r["deployed_at"] >= top - 5] if deps else rs
        m = {}
        for r in same + [r for r in rs if r["deployed_at"] is None and (top is None or (r["retired_at"] or 0) >= top - 5)]:
            for k, v in r.items():
                if m.get(k) is None and v is not None:
                    m[k] = v
        if m.get("source") and len({r["source"] for r in same}) > 1:
            m["source"] = "deployments.jsonl and files"
        out.append({k: m.get(k) for k in DEPLOY_COLS})
    return out


def why_of(reason):
    r = (reason or "").lower()
    return ("continuity" if "continuity" in r else "reorg" if "reorg" in r else "failed range" if "failed" in r
            else "lag jump" if "lag" in r else "start or restart" if r in ("", "start", "restart") or "start" in r else "other")


def contract_list(db, chain_ids=None, since=None, before=None, limit=None, anchor_from=None):
    """Recorded settlement contracts, newest first, each with the ranges the tracker read from it."""
    q, args = "SELECT * FROM contract WHERE deployed_at IS NOT NULL", []
    if chain_ids is not None:
        q += " AND chain_id IN (%s)" % ",".join("?" * len(chain_ids)) if chain_ids else " AND 0"
        args += list(chain_ids)
    if since is not None:
        q, args = q + " AND deployed_at>=?", args + [since]
    if before is not None:
        q, args = q + " AND deployed_at<?", args + [before]
    if anchor_from is not None:
        q, args = q + " AND anchor>=?", args + [anchor_from]
    q += " ORDER BY deployed_at DESC" + (" LIMIT %d" % int(limit) if limit else "")
    out = []
    for r in db.execute(q, args).fetchall():
        st = db.execute("""SELECT count(*), min(anchor_number) + 1, max(terminal_number), sum(gas_used) FROM settlement
            WHERE contract=? AND chain_id=? AND status='confirmed'""", (r["address"], r["chain_id"])).fetchone()
        cur = db.execute("SELECT value FROM cursor WHERE name=?", ("chain:%s:%s" % (r["chain_id"], r["address"]),)).fetchone()
        out.append({"address": r["address"], "chain": r["chain"], "chain_id": r["chain_id"], "deployed_at": r["deployed_at"],
                    "retired_at": r["retired_at"], "retired_inferred": bool(r["retired_inferred"]), "anchor": r["anchor"],
                    "reason": r["reason"] or "start", "why": why_of(r["reason"]), "deploy_gas": r["deploy_gas"], "deploy_tx": r["deploy_tx"],
                    "deploy_block": r["deploy_block"], "url": r["explorer_address"], "tx_url": r["explorer_tx"], "threshold": r["threshold"],
                    "legs": json.loads(r["legs"]) if r["legs"] else None, "verifier": r["verifier"], "source": r["source"],
                    "ranges": st[0], "first_block": st[1], "last_block": st[2], "settle_gas": st[3],
                    "scan": {"done": bool(r["scan_done"]), "cursor": json.loads(cur[0]) if cur else None, "retire_block": r["retire_block"]}})
    return out


def hexint(v):
    return int(v, 16) if isinstance(v, str) else v


def rpc(url, method, params, timeout=10):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, body, {"content-type": "application/json", "user-agent": "gnoproofs"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        d = json.load(r)
    if "error" in d:
        raise RuntimeError(f"{method}: {d['error']}")
    return d["result"]


def rpc_batch(url, calls, timeout=20):
    out = []
    for i in range(0, len(calls), 100):  # Erigon's default batch limit
        part = calls[i:i + 100]
        body = json.dumps([{"jsonrpc": "2.0", "id": j, "method": m, "params": p} for j, (m, p) in enumerate(part)]).encode()
        req = urllib.request.Request(url, body, {"content-type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            d = json.load(r)
        if not isinstance(d, list) or len(d) != len(part):
            raise RuntimeError(f"batch: {str(d)[:200]}")
        out += [x.get("result") for x in sorted(d, key=lambda x: x["id"])]
    return out


def decode_publics(h):
    b = bytes.fromhex(h[2:] if h.startswith("0x") else h)
    if len(b) != 256:
        raise ValueError(f"public values are {len(b)} bytes, expected 256")
    u64 = lambda o: int.from_bytes(b[o:o + 8], "little")
    h32 = lambda o: "0x" + b[o:o + 32].hex()
    return {"schemaOk": int.from_bytes(b[0:4], "little") == SCHEMA_MAGIC, "chainId": u64(4),
            "anchorNumber": u64(12), "anchorHash": h32(20), "anchorStateRoot": h32(52),
            "terminalNumber": u64(84), "terminalHash": h32(92), "terminalStateRoot": h32(124),
            "paddingZero": not any(b[156:])}


def mock_of(e):
    """Mock or real per event: a mock or fake tool, else the `real` flag, else the backend; unknown counts as mock."""
    if e.get("tool") in ("mock", "fake"):
        return 1, f"event tool {e['tool']!r}"
    if e.get("real") is not None:
        return (0 if e["real"] else 1), "event real flag"
    b = e.get("backend")
    return (1 if b in (None, "mock") else 0), "event backend"


NO_HOST_VERIFIER = "not verified by the tracker: it runs no host verifier"
NOT_ON_L1 = {"block": "not inside a range proof verified on L1", "final": "no RangeVerified log for this range read yet"}
VERIFICATION_LABELS = {"verified_l1": "verified on L1", "verified_via_range": "verified through the range proof",
                       "unverified": "not verified by the tracker", "prover_verified": "prover's own verifier passed (self-reported)",
                       "prover_verify_failed": "prover's own verifier FAILED (self-reported)", "mock": "mock proof",
                       "failed": "public values mismatch", "pending": "checking"}


def verify_proof(kind, is_mock, backend, public_values, proof_path, prover_verified=None):
    """Status before on-chain evidence; verify_onchain upgrades it from RangeVerified logs. Plug a host verifier in here."""
    if is_mock:
        return "mock", "mock proof: no cryptographic verification is performed"
    if prover_verified is not None:
        return ("prover_verified" if prover_verified else "prover_verify_failed",
                ("passed" if prover_verified else "FAILED") + " the prover's own verifier on its machine "
                f"(self-reported in its event); {NO_HOST_VERIFIER}; {NOT_ON_L1[kind]}")
    return "unverified", f"real proof ({backend}); {NO_HOST_VERIFIER}; {NOT_ON_L1[kind]}"


def normalize(e):
    """Map a per-block prover event (event: proof|skipped, e.g. Airbender) onto the loop's block event shape."""
    kind = e.get("event")
    if e.get("stage") or kind not in ("proof", "skipped") or e.get("block") is None:
        return e
    tm = e.get("timings") or {}
    out = dict(e, stage="block", status="proven" if kind == "proof" else "skipped", steps=e.get("cycles"),
               durationMs=tm.get("totalMs"), proveMs=tm.get("proveMs"))
    if kind == "proof" and not e.get("hash"):
        out["status"] = "skipped"
    return out


def connect(path):
    db = sqlite3.connect(path, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA busy_timeout=30000")
    return db


def hardware():
    model, cores, mem = None, 0, None
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name") and not model:
                model = line.split(":", 1)[1].strip()
            if line.startswith("processor"):
                cores += 1
        for line in open("/proc/meminfo"):
            if line.startswith("MemTotal"):
                mem = round(int(line.split()[1]) / 1024 / 1024)
    except OSError:
        pass
    return {"cpu": model, "threads": cores or None, "memory_gb": mem}


class Indexer:
    def __init__(self, cfg):
        self.cfg = cfg
        self.chain_id = cfg.get("chain_id", 100)
        self.erigon = cfg.get("erigon_rpc", "http://127.0.0.1:28545")
        self.block_source = cfg.get("block_source", "erigon")
        if self.block_source not in ("erigon", "beacon"):
            raise ValueError("block_source must be erigon or beacon")
        self.beacon = Beacon(cfg["beacon_api"]) if self.block_source == "beacon" else None
        self.ref = "the beacon API" if self.beacon else "Erigon"
        self.sources = [s for s in cfg["sources"] if s.get("prover")]
        self.settle_src = next((s for s in self.sources if s.get("live_dir")), None)
        self.anvil = None
        if self.settle_src:
            try:
                lc = json.load(open(os.path.join(os.path.dirname(self.settle_src["live_dir"]), "config.gnosis.json")))
                self.anvil = lc.get("anvil_rpc")
            except (OSError, ValueError):
                pass
        self.proofs_dir = os.path.join(cfg["run_dir"], "proofs")
        self.run_elf, self.run_meta = {}, {}
        self.provers = list(dict.fromkeys(s["prover"] for s in self.sources))
        self.running = {}
        self.state = {"erigon_head": None, "erigon_head_ts": None, "anvil_head": None, "loop_status": None, "block_source": self.block_source,
                      "deployment": None, "last_tick": None, "tick_ms": None, "errors": {}, "started": time.time(),
                      "sources": {}}
        self.lock = threading.Lock()
        db = connect(cfg["db"])
        jt = {r[1] for r in db.execute("PRAGMA table_info(job_time)")}
        if "leaf_ms" in jt and "block_ms" not in jt:
            db.execute("ALTER TABLE job_time RENAME COLUMN leaf_ms TO block_ms")
        fresh_skip = not db.execute("SELECT 1 FROM sqlite_master WHERE name='block_skip'").fetchone()
        fresh_replaced = not db.execute("SELECT 1 FROM sqlite_master WHERE name='replaced_block'").fetchone()
        db.executescript(SCHEMA)
        if fresh_skip:
            self.backfill_skips(db)
        have = {r[1] for r in db.execute("PRAGMA table_info(proof)")}
        if fresh_replaced and "proof_last" in have:
            self.backfill_replaced(db)
        have = {r[1] for r in db.execute("PRAGMA table_info(proof)")}
        for col, typ in (("tool", "TEXT"), ("hardware_id", "TEXT"), ("engine", "TEXT"), ("prover_verified", "INTEGER"),
                         ("timings", "TEXT"), ("run", "TEXT DEFAULT ''"), ("proof_first", "INTEGER"), ("proof_last", "INTEGER"),
                         ("proof_blocks", "INTEGER"), ("proof_prove_ms", "INTEGER"), ("elf_sha256", "TEXT")):
            if col not in have:
                db.execute(f"ALTER TABLE proof ADD COLUMN {col} {typ}")
        db.execute("UPDATE proof SET proof_prove_ms=proving_ms WHERE proof_prove_ms IS NULL AND proving_ms IS NOT NULL")
        have = {r[1] for r in db.execute("PRAGMA table_info(aggregate)")}
        if "settle_note" not in have:
            db.execute("ALTER TABLE aggregate ADD COLUMN settle_note TEXT")
        if "work" not in have:
            db.execute("ALTER TABLE aggregate ADD COLUMN work TEXT")
        for col, typ in (("settle_block", "INTEGER"), ("settle_contract", "TEXT")):
            if col not in have:
                db.execute(f"ALTER TABLE aggregate ADD COLUMN {col} {typ}")
        have = {r[1] for r in db.execute("PRAGMA table_info(settlement)")}
        for col, typ in (("chain", "TEXT DEFAULT 'local'"), ("chain_id", "INTEGER DEFAULT 31337"), ("explorer_url", "TEXT"),
                         ("block_hash", "TEXT"), ("block_number_l1", "INTEGER")):
            if col not in have:
                db.execute(f"ALTER TABLE settlement ADD COLUMN {col} {typ}")
        for table, kind in (("proof", "block"), ("aggregate", "final")):
            for was in ("no verifier is wired into gno-proofs yet", "gno-proofs has no verifier wired yet"):
                db.execute(f"UPDATE {table} SET verification_detail=replace(verification_detail, ?, ?) WHERE verification_detail LIKE ?",
                           (was, f"{NO_HOST_VERIFIER}; {NOT_ON_L1[kind]}", f"%{was}%"))
        for pr in self.provers:
            ss = [x for x in self.sources if x["prover"] == pr]
            m = next((x["meta"] for x in ss if x.get("meta")), {})
            db.execute("INSERT OR REPLACE INTO prover VALUES(?,?,?,?,?,?,?,?,?,?,?)", (
                pr, m.get("name", pr), m.get("team"), m.get("zkvm"), m.get("execution_client"),
                m.get("proving_mode"), json.dumps(m["hardware"] if "hardware" in m else hardware()), m.get("elf_sha256"),
                ", ".join(x["events"] for x in ss if x.get("events")), int(any(x.get("aggregates") for x in ss)),
                json.dumps(["team", "zkvm", "execution_client", "proving_mode", "hardware"])))
        db.commit()
        db.close()

    def backfill_skips(self, db):
        """Per-block skipped events read before block_skip existed."""
        for src in self.sources:
            try:
                with open(src.get("events") or "", "rb") as f:
                    for line in f:
                        if b'"skipped"' not in line:
                            continue
                        try:
                            e = json.loads(line)
                        except ValueError:
                            continue
                        if e.get("event") == "skipped" and e.get("block") is not None and e.get("ts"):
                            db.execute("INSERT OR REPLACE INTO block_skip VALUES(?,?,?,?)",
                                       (src["prover"], e["block"], ts(e["ts"]), e.get("reason")))
            except OSError:
                pass

    def backfill_replaced(self, db):
        """Replaced blocks the loop reported before replaced_block existed: its events, then incident details."""
        for src in self.sources:
            try:
                with open(src.get("events") or "", "rb") as f:
                    for line in f:
                        if b"was replaced (" in line or b'"reorged"' in line:
                            try:
                                self.note_replaced(db, json.loads(line))
                            except ValueError:
                                continue
            except OSError:
                pass
        for r in db.execute("SELECT type, detail, opened_at FROM incident WHERE detail LIKE '%was replaced (%'").fetchall():
            for m in REPLACED_RE.finditer(r[1]):
                self.replaced(db, int(m.group(1)), m.group(2), m.group(3), f"the range prover's {r[0]} incident", r[2])

    def note_replaced(self, db, e):
        """Every block a loop event says was replaced: `reorged` block events and reorg_detected errors."""
        t = ts(e["ts"]) if e.get("ts") else None
        what = " ".join(str(e.get(k)) for k in ("stage", "status") if e.get(k))
        if e.get("status") == "reorged" and e.get("block") is not None and e.get("oldHash"):
            self.replaced(db, e["block"], e["oldHash"], e.get("hash"), f"the range prover's {what} event", t)
        for k in ("error", "reason", "message"):
            if isinstance(e.get(k), str):
                for m in REPLACED_RE.finditer(e[k]):
                    self.replaced(db, int(m.group(1)), m.group(2), m.group(3), f"the range prover's {what} event", t)

    def replaced(self, db, n, old, new, source, at):
        c = db.execute("INSERT OR IGNORE INTO replaced_block VALUES(?,?,?,?,?)",
                       (n, old.lower(), (new or "").lower() or None, source, at))
        if c.rowcount:
            db.execute("""UPDATE proof SET publics_check='pending' WHERE superseded=0 AND publics_check='mismatch'
                AND coalesce(proof_last, block_number)=?""", (n,))

    def cur_get(self, db, name, default=None):
        r = db.execute("SELECT value FROM cursor WHERE name=?", (name,)).fetchone()
        return json.loads(r[0]) if r else default

    def cur_set(self, db, name, value):
        db.execute("INSERT OR REPLACE INTO cursor VALUES(?,?)", (name, json.dumps(value)))

    def incident(self, db, key, typ, prover, bfrom, bto, detail, at, status="open"):
        db.execute("""INSERT INTO incident(key,type,prover_id,block_from,block_to,status,opened_at,resolved_at,detail)
                      VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(key) DO UPDATE SET block_to=excluded.block_to,
                      detail=CASE WHEN incident.status='resolved' AND incident.type<>'publics_mismatch' THEN incident.detail
                      ELSE excluded.detail END, resolved_at=CASE WHEN incident.status='resolved' AND excluded.status='open'
                      AND incident.type='publics_mismatch' THEN NULL ELSE incident.resolved_at END,
                      status=CASE WHEN incident.status='resolved' AND excluded.status='open'
                      AND incident.type='publics_mismatch' THEN 'open' ELSE incident.status END""",
                   (key, typ, prover, bfrom, bto, status, at, at if status == "resolved" else None, detail))

    def resolve(self, db, where, args, at):
        db.execute(f"UPDATE incident SET status='resolved', resolved_at=? WHERE status='open' AND {where}", (at, *args))

    # event logs, one cursor (inode, offset) per prover
    def read_events(self, db, src):
        path, prover, run = src.get("events"), src["prover"], src.get("run", "")
        try:
            st = os.stat(path) if path else None
        except OSError:
            st = None
        self.state["sources"].setdefault(prover, {"present": False, "size": 0, "runs": 0})
        ss = self.state["sources"][prover]
        if run:
            ss["runs"] = len({s.get("run") for s in self.sources if s["prover"] == prover and s.get("run")})
        ss["present"] = ss["present"] or bool(st)
        if not st:
            return
        name = "events:" + prover + (":" + run if run else "")
        c = self.cur_get(db, name, {"ino": None, "off": 0})
        off = c["off"] if c["ino"] == st.st_ino and st.st_size >= c["off"] else 0
        if off == st.st_size:
            return
        with open(path, "rb") as f:
            f.seek(off)
            data = f.read(64 << 20)
        end = data.rfind(b"\n") + 1
        for line in data[:end].splitlines():
            try:
                e = json.loads(line)
                self.on_event(db, prover, e, run)
            except Exception:
                traceback.print_exc()
        self.cur_set(db, name, {"ino": st.st_ino, "off": off + end})

    def tail(self, db, name, path, fn):
        try:
            st = os.stat(path) if path else None
        except OSError:
            st = None
        if not st:
            return False
        c = self.cur_get(db, name, {"ino": None, "off": 0})
        off = c["off"] if c["ino"] == st.st_ino and st.st_size >= c["off"] else 0
        if off == st.st_size:
            return True
        with open(path, "rb") as f:
            f.seek(off)
            data = f.read(64 << 20)
        end = data.rfind(b"\n") + 1
        for line in data[:end].splitlines():
            try:
                fn(json.loads(line))
            except Exception:
                traceback.print_exc()
        self.cur_set(db, name, {"ino": st.st_ino, "off": off + end})
        return True

    # driver job log: per-block witness and emulator (block) times
    def read_driver(self, db, src):
        pr = src["prover"]

        def fn(e):
            if e.get("event") != "job" or e.get("result") != "done" or e.get("kind") not in ("witness", "block"):
                return
            if e.get("from") != e.get("to") or not e.get("blockHash"):
                return
            col = "witness_ms" if e["kind"] == "witness" else "block_ms"
            db.execute(f"""INSERT INTO job_time(prover_id,block_number,block_hash,{col}) VALUES(?,?,?,?)
                ON CONFLICT(prover_id,block_number,block_hash) DO UPDATE SET {col}=excluded.{col}""",
                       (pr, e["from"], e["blockHash"].lower(), e.get("durationMs")))
        if self.tail(db, "driver:" + pr, src.get("driver_events"), fn):
            db.execute("""UPDATE proof SET exec_ms=(SELECT block_ms FROM job_time j WHERE j.prover_id=proof.prover_id
                AND j.block_number=proof.block_number AND j.block_hash=proof.claimed_hash),
                witness_ms=(SELECT witness_ms FROM job_time j WHERE j.prover_id=proof.prover_id
                AND j.block_number=proof.block_number AND j.block_hash=proof.claimed_hash)
                WHERE prover_id=? AND exec_ms IS NULL""", (pr,))

    def on_event(self, db, prover, e, run=""):
        if not e.get("stage") and e.get("event") in ("proof", "skipped") and e.get("block") is not None:
            e = normalize(e)
            if e["status"] == "skipped":  # retired single-block feed: no new skips
                return
        stage, status, t = e.get("stage"), e.get("status"), ts(e["ts"])
        self.note_replaced(db, e)
        backend = e.get("backend")
        mock, basis = mock_of(e)
        if stage == "loop" and e.get("elfSha256"):
            self.run_elf[(prover, run)] = e["elfSha256"]
        if stage == "block" and not (status == "done" and e.get("block") is None and e.get("from") is not None):  # a range's block stage
            n = e.get("block")
            if status == "running":
                self.running[(prover, n)] = t
            elif status == "skipped":
                sk = self.state.setdefault("skipped", {})
                sk[prover] = sk.get(prover, 0) + 1
                if n is not None:
                    db.execute("INSERT OR REPLACE INTO block_skip VALUES(?,?,?,?)", (prover, n, t, e.get("reason")))
            elif status == "proven":
                size = e.get("proofBytes")
                gpu = e.get("gpu")
                pf = e.get("proofFirst") if e.get("proofBlocks") else None
                pl = e.get("proofLast") if e.get("proofBlocks") else None
                pb = e.get("proofBlocks")
                rm = self.run_meta.get((prover, run), (None, None, None))
                ppm = e.get("proofProveMs")
                db.execute("""INSERT INTO proof(prover_id,block_number,claimed_hash,attempt,backend,is_mock,mock_basis,
                    gpu,tx_count,gas_used,steps,wall_ms,proving_ms,started_at,proven_at,proof_size_bytes,tool,hardware_id,engine,
                    prover_verified,timings,run,proof_first,proof_last,proof_blocks,proof_prove_ms,elf_sha256)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(prover_id,block_number,claimed_hash) DO UPDATE SET attempt=excluded.attempt,
                    backend=excluded.backend,is_mock=excluded.is_mock,mock_basis=excluded.mock_basis,gpu=excluded.gpu,
                    tx_count=excluded.tx_count,gas_used=excluded.gas_used,steps=excluded.steps,
                    wall_ms=excluded.wall_ms,proving_ms=excluded.proving_ms,
                    started_at=coalesce(excluded.started_at,started_at),proven_at=excluded.proven_at,
                    proof_size_bytes=coalesce(excluded.proof_size_bytes,proof_size_bytes),tool=excluded.tool,
                    hardware_id=excluded.hardware_id,engine=excluded.engine,prover_verified=excluded.prover_verified,
                    timings=excluded.timings,run=excluded.run,proof_first=excluded.proof_first,
                    proof_last=excluded.proof_last,proof_blocks=excluded.proof_blocks,
                    proof_prove_ms=excluded.proof_prove_ms,elf_sha256=excluded.elf_sha256,publics_check=CASE WHEN prover_verified IS NOT excluded.prover_verified
                    THEN 'pending' ELSE publics_check END""",
                           (prover, n, e["hash"].lower(), e.get("attempt"), backend, mock, basis,
                            None if gpu is None else str(gpu), e.get("txs"), e.get("gasUsed"), e.get("steps"),
                            e.get("durationMs"), e.get("proveMs"),
                            self.running.pop((prover, n), None) or (ts(e["startedAt"]) if e.get("startedAt") else None), t,
                            size, e.get("tool") or rm[0], e.get("hardwareId") or rm[1], e.get("prover") or rm[2],
                            None if e.get("verified") is None else int(bool(e["verified"])),
                            json.dumps(e["timings"]) if e.get("timings") else None, run, pf, pl, pb,
                            ppm if ppm is not None else e.get("proveMs"), self.run_elf.get((prover, run))))
                if pf is not None:
                    db.execute("""UPDATE proof SET public_values=(SELECT public_values FROM span_publics WHERE prover_id=? AND run=?
                        AND first_block=? AND last_block=?) WHERE prover_id=? AND block_number=? AND claimed_hash=?
                        AND public_values IS NULL""", (prover, run, pf, pl, prover, n, e["hash"].lower()))
                self.resolve(db, "type='block_failed' AND prover_id=? AND block_from=?", (prover, n), t)
            elif status == "failed":
                self.incident(db, f"block_failed:{prover}:{n}", "block_failed", prover, n, n,
                              f"attempt {e.get('attempt')}: {e.get('error')}", t)
            elif status == "reorged":
                self.incident(db, f"reorg:{prover}:{n}:{e.get('oldHash')}", "reorg", prover, n, n,
                              f"prover saw block {n} replaced: {e.get('oldHash')} -> {e.get('hash')}", t, "resolved")
                if e.get("oldHash"):
                    db.execute("UPDATE proof SET superseded=1 WHERE prover_id=? AND block_number=? AND claimed_hash=?",
                               (prover, n, e["oldHash"].lower()))
        elif stage == "batch":
            f, to, pv = e.get("from"), e.get("to"), e.get("publicValues")
            if status == "done" and f is not None and to is not None and pv:
                db.execute("INSERT OR REPLACE INTO span_publics VALUES(?,?,?,?,?)", (prover, run, f, to, pv))
                db.execute("""UPDATE proof SET public_values=? WHERE prover_id=? AND run=? AND proof_first=? AND proof_last=?
                    AND public_values IS NULL""", (pv, prover, run, f, to))
        elif stage in RANGE_STAGES:
            f, to = e.get("from"), e.get("to")
            if f is None or status == "prefeed":
                return
            db.execute("""INSERT INTO aggregate(prover_id,range_from,range_to,attempt,backend,is_mock,stage_real,status)
                VALUES(?,?,?,?,?,?,'{}','running') ON CONFLICT(prover_id,range_from,range_to) DO UPDATE SET
                attempt=max(coalesce(attempt,0),excluded.attempt)""",
                       (prover, f, to, e.get("attempt"), backend, mock))
            upd = {}
            if stage == "block" and status == "done" and not mock:
                self.run_meta[(prover, run)] = (e.get("tool"), e.get("hardwareId"), e.get("prover"))
                db.execute("""UPDATE proof SET tool=coalesce(tool,?), hardware_id=coalesce(hardware_id,?), engine=coalesce(engine,?)
                    WHERE prover_id=? AND block_number BETWEEN ? AND ?""",
                           (e.get("tool"), e.get("hardwareId"), e.get("prover"), prover, f, to))
            if status == "done":
                r = db.execute("SELECT stage_real FROM aggregate WHERE prover_id=? AND range_from=? AND range_to=?",
                               (prover, f, to)).fetchone()
                sr = json.loads(r[0] or "{}")
                sr[stage] = {"real": not mock, "basis": basis, "gpu": e.get("gpu"), "tool": e.get("tool"),
                             "hardwareId": e.get("hardwareId"), "proveMs": e.get("proveMs"),
                             "proofBytes": e.get("proofBytes"), "at": t,
                             "remoteStageMs": e.get("remoteStageMs") if isinstance(e.get("remoteStageMs"), dict) else None}
                if stage == "settle":
                    sr[stage]["breakdown"] = {k: e[k] for k in SETTLE_MS if e.get(k) is not None} or None
                upd["stage_real"] = json.dumps(sr)
                if stage == "witness":
                    upd["witness_bytes"] = e.get("witnessBytes")
                elif stage == "fold":
                    upd["folds"] = e.get("folds")
                elif stage == "wrap":
                    upd.update(wrapper=e.get("wrapper"), is_mock=mock)
                    if e.get("publicValues"):
                        upd["public_values"] = e["publicValues"]
                elif stage == "calldata":
                    upd["calldata_bytes"] = e.get("calldataBytes")
                elif stage == "settle":
                    upd.update(tx_hash=e.get("txHash"), settle_gas=e.get("settleGas"),
                               terminal_hash=(e.get("terminalHash") or "").lower() or None, settle_note=settle_note(e),
                               settle_block=e.get("blockNumber"), settle_contract=(e.get("contract") or "").lower() or None)
                elif stage == "range":
                    upd.update(status="done", durations=json.dumps(e.get("durations")), total_ms=e.get("totalMs"),
                               gas_used=e.get("gasUsed"), tx_count=e.get("txs"), steps_total=e.get("stepsTotal"),
                               proven_at=t, tx_hash=e.get("txHash"))
                    if isinstance(e.get("work"), dict):
                        upd["work"] = json.dumps(e["work"])
                    self.resolve(db, "type='range_failed' AND prover_id=? AND block_from=? AND block_to=?", (prover, f, to), t)
                    self.resolve(db, "type IN ('loop_warning','loop_retrying') AND prover_id=? AND opened_at<?", (prover, t), t)
                    if prover != (getattr(self, "settle_src", None) or {}).get("prover"):
                        self.resolve(db, "type='loop_behind' AND prover_id=? AND opened_at<?", (prover, t), t)
            elif stage == "settle" and status in ("queued", "skipped"):
                upd["settle_note"] = settle_note(e)
            if stage == "settle" and status == "failed" and e.get("chainId") not in (None, 31337):
                upd["settle_note"] = settle_note(e)
            if status == "failed":
                self.incident(db, f"range_failed:{prover}:{f}-{to}", "range_failed", prover, f, to,
                              f"{stage} failed, attempt {e.get('attempt')}: {e.get('error') or e.get('message') or ''}", t)
                if stage == "range":
                    upd["status"] = "failed"
            if upd:
                sets = ",".join(f"{k}=?" for k in upd)
                db.execute(f"UPDATE aggregate SET {sets} WHERE prover_id=? AND range_from=? AND range_to=?",
                           (*upd.values(), prover, f, to))
        elif stage == "loop" and status == "skipped":
            if e.get("from") is not None and e.get("to") is not None:
                db.execute("INSERT OR REPLACE INTO skipped_span VALUES(?,?,?,?,?,?)",
                           (prover, run, e["from"], e["to"], t, e.get("reason")))
            db.execute("UPDATE aggregate SET status='abandoned' WHERE prover_id=? AND status='running' AND tx_hash IS NULL", (prover,))
        elif stage == "loop" and status == "stopped" and run:
            db.execute("UPDATE aggregate SET status='abandoned' WHERE prover_id=? AND status='running' AND tx_hash IS NULL", (prover,))
        elif stage == "loop" and status == "warning" and (e.get("message") or "").startswith("behind:"):
            self.behind_warning(db, prover, e, t, run)
        elif stage == "loop" and status in ("warning", "retrying", "stopped"):
            self.incident(db, f"loop_{status}:{prover}:{e['ts']}", f"loop_{status}", prover, None, None,
                          e.get("message") or e.get("error") or "", t, "resolved" if status == "stopped" or run else "open")

    def behind_warning(self, db, prover, e, t, run):
        """A "behind:" warning annotates its lag episode's loop_behind incident; it opens one only if none is near."""
        note = f"; range prover warned at {e['ts']}: {e['message']}"
        r = db.execute("""SELECT id, detail FROM incident WHERE type='loop_behind' AND prover_id=? AND opened_at<=?
            AND (resolved_at IS NULL OR resolved_at>=?) ORDER BY opened_at DESC LIMIT 1""",
                       (prover, t + BEHIND_JOIN_S, t - BEHIND_JOIN_S)).fetchone()
        if r:
            if e["ts"] not in (r[1] or ""):
                db.execute("UPDATE incident SET detail=coalesce(detail, '') || ? WHERE id=?", (note, r[0]))
            return
        self.incident(db, f"loop_behind:{prover}:{t:.0f}", "loop_behind", prover, e.get("settledTerminal"), None,
                      e["message"][len("behind:"):].strip() + note, t, "resolved" if run else "open")

    # status.json and deployment.json of the settling loop
    def read_status(self, db, now):
        src = self.settle_src
        if not src:
            return
        try:
            st = json.load(open(os.path.join(src["live_dir"], "status.json")))
        except (OSError, ValueError):
            st = None
        try:
            dep = json.load(open(os.path.join(src["live_dir"], "deployment.json")))
        except (OSError, ValueError):
            dep = None
        with self.lock:
            self.state["loop_status"], self.state["deployment"] = st, dep
        if not st:
            return
        p = src["prover"]
        if st.get("settleHalted"):
            self.incident(db, f"settle_halted:{p}:{st.get('settledTerminal')}", "settle_halted", p,
                          st.get("settledTerminal"), None, st.get("settleHaltReason") or "", now)
        else:
            self.resolve(db, "type='settle_halted'", (), now)
        if st.get("behind"):
            if not db.execute("SELECT 1 FROM incident WHERE type='loop_behind' AND status='open'").fetchone():
                r = db.execute("""SELECT id FROM incident WHERE type='loop_behind' AND prover_id=? AND resolved_at>=?
                    ORDER BY opened_at DESC LIMIT 1""", (p, now - BEHIND_JOIN_S)).fetchone()
                if r:
                    db.execute("UPDATE incident SET status='open', resolved_at=NULL WHERE id=?", (r[0],))
                else:
                    self.incident(db, f"loop_behind:{p}:{now:.0f}", "loop_behind", p, st.get("provenHead"), None,
                                  st.get("behindReason") or "", now)
        else:
            self.resolve(db, "type='loop_behind'", (), now)

    # proof store: copy public values before the loop prunes them
    def scan_store(self, db, src):
        store, prover = src.get("store"), src["prover"]
        if not store:
            return
        pdir = os.path.join(self.proofs_dir, prover)
        for d in ("block", "final"):
            os.makedirs(os.path.join(pdir, d), exist_ok=True)
        bdir = os.path.join(store, "jobs", "block")
        try:
            names = os.listdir(bdir) if not src.get("spans") else []
        except OSError:
            names = []
        if src.get("spans"):
            self.scan_spans(db, src, pdir)
        for name in names:
            if not name.isdigit():
                continue
            try:
                blk = json.load(open(os.path.join(bdir, name, "block.json")))
            except (OSError, ValueError):
                continue
            h = (blk.get("terminal") or {}).get("hash", "").lower()
            dst = os.path.join(pdir, "block", f"{name}-{h}.json")
            if not h or os.path.exists(dst):
                continue
            anchor = (blk.get("anchor") or {}).get("number")
            for sub in ("mock", "zisk", "real"):
                try:
                    mj = json.load(open(os.path.join(store, sub, "block", f"{anchor}-{name}.json")))
                except (OSError, ValueError):
                    continue
                if mj.get("publics") == blk.get("publics"):
                    binsrc = os.path.join(store, sub, "block", mj.get("blob") or f"{anchor}-{name}.bin")
                    if os.path.exists(binsrc):
                        shutil.copyfile(binsrc, dst[:-5] + ".bin")
                    blk["programVk"] = mj.get("programVk")
                    break
            with open(dst + ".part", "w") as fo:
                json.dump(blk, fo, indent=1)
            os.replace(dst + ".part", dst)
        aggs = [(r[0], r[1]) for r in db.execute(
            "SELECT range_from, range_to FROM aggregate WHERE prover_id=? AND public_values IS NULL", (prover,))]
        for f, t in aggs:
            src_cd = os.path.join(store, "ranges", f"{f}-{t}", "calldata.json")
            dst = os.path.join(pdir, "final", f"{f}-{t}.json")
            if not os.path.exists(dst) and os.path.exists(src_cd):
                shutil.copyfile(src_cd, dst + ".part")
                os.replace(dst + ".part", dst)
            if os.path.exists(dst):
                cd = json.load(open(dst))
                db.execute("UPDATE aggregate SET public_values=?, proof_path=? WHERE prover_id=? AND range_from=? AND range_to=?",
                           (cd.get("publicValues"), dst, prover, f, t))
        for r in db.execute("SELECT id, block_number, claimed_hash FROM proof WHERE prover_id=? AND public_values IS NULL",
                            (prover,)).fetchall():
            p = os.path.join(pdir, "block", f"{r['block_number']}-{r['claimed_hash']}.json")
            if os.path.exists(p):
                blk = json.load(open(p))
                b = p[:-5] + ".bin"
                size = os.path.getsize(b) if os.path.exists(b) else None
                db.execute("UPDATE proof SET public_values=?, program_vk=?, proof_path=?, "
                           "proof_size_bytes=coalesce(proof_size_bytes, ?) WHERE id=?",
                           (blk.get("publics"), blk.get("programVk"), b if size else None, size, r["id"]))

    # public values per real proof (one store file per span)
    def scan_spans(self, db, src, pdir):
        store, prover, run = src["store"], src["prover"], src.get("run", "")
        os.makedirs(os.path.join(pdir, "span"), exist_ok=True)
        rows = db.execute("""SELECT DISTINCT coalesce(proof_first, block_number), coalesce(proof_last, block_number) FROM proof
            WHERE prover_id=? AND run=? AND public_values IS NULL""", (prover, run)).fetchall()
        for f, l in rows:
            dst = os.path.join(pdir, "span", f"{run}-{f}-{l}.json")
            if not os.path.exists(dst):
                for sub in ("zisk", "real"):
                    try:
                        j = json.load(open(os.path.join(store, sub, "block", f"{f - 1}-{l}.json")))
                    except (OSError, ValueError):
                        continue
                    with open(dst + ".part", "w") as fo:
                        json.dump({k: j.get(k) for k in ("publics", "programVk", "proofBytes", "proveMs", "gpu", "hardwareId",
                                                         "anchorNumber", "isAggregate")}, fo, indent=1)
                    os.replace(dst + ".part", dst)
                    break
            if os.path.exists(dst):
                j = json.load(open(dst))
                db.execute("""UPDATE proof SET public_values=?, program_vk=?, proof_size_bytes=coalesce(?, proof_size_bytes),
                    hardware_id=coalesce(hardware_id, ?), proof_path=? WHERE prover_id=? AND run=? AND block_number BETWEEN ? AND ?
                    AND public_values IS NULL""",
                           (j.get("publics"), j.get("programVk"), j.get("proofBytes"), j.get("hardwareId"), dst, prover, run, f, l))

    # canonical blocks from Erigon or the beacon API
    def fetch_blocks(self, db, now):
        bh = self.beacon.head() if self.beacon else None
        head = bh["number"] if bh else hexint(rpc(self.erigon, "eth_blockNumber", []))
        lo = db.execute("SELECT min(block_number) FROM proof").fetchone()[0]
        anchor = ((self.state.get("deployment") or {}).get("anchor") or {}).get("number")
        if anchor:
            lo = min(lo or 1 << 62, anchor)
        if lo is None:
            return
        lo -= 1
        nxt = max(min(self.cur_get(db, "erigon_next", lo), head + 1), lo)
        refetch = [r[0] for r in db.execute("SELECT number FROM block WHERE fetched_at IS NULL")]
        want = refetch + list(range(nxt, min(head, nxt + 499) + 1))
        if want and self.beacon:
            got = self.beacon.blocks(nxt, min(head, nxt + 499), txs=True, head=bh) if nxt <= head else {}
            for n in refetch:
                b = self.beacon.at_number(n, bh)
                if b:
                    b["txCount"] = self.beacon.tx_count(b["slot"])
                    got[n] = b
            res = [None if n not in got else {"hash": got[n]["hash"], "parentHash": got[n]["parentHash"],
                   "stateRoot": got[n]["stateRoot"], "timestamp": got[n]["timestamp"], "gasUsed": got[n]["gasUsed"],
                   "txCount": got[n]["txCount"]} for n in want]
        elif want:
            res = rpc_batch(self.erigon, [("eth_getBlockByNumber", [hex(n), False]) for n in want])
        if want:
            top = nxt - 1
            for n, b in zip(want, res):
                if not b:
                    # beacon node pruned it: never comes back
                    if self.beacon and n == top + 1 and n < head - 64:
                        top = n
                    continue
                self.store_block(db, n, b, now)
                if n == top + 1:
                    top = n
            self.cur_set(db, "erigon_next", top + 1)
        hb = db.execute("SELECT timestamp FROM block WHERE number=?", (head,)).fetchone()
        with self.lock:
            self.state["erigon_head"], self.state["erigon_head_ts"] = head, hb[0] if hb else None

    def store_block(self, db, n, b, now):
        old = db.execute("SELECT hash FROM block WHERE number=?", (n,)).fetchone()
        db.execute("INSERT OR REPLACE INTO block VALUES(?,?,?,?,?,?,?,?)", (
            n, b["hash"].lower(), b["parentHash"].lower(), b["stateRoot"].lower(), hexint(b["timestamp"]),
            hexint(b["gasUsed"]), b["txCount"] if "txCount" in b else len(b.get("transactions") or []), now))
        if old and old[0] != b["hash"].lower():
            self.recheck(db, n)

    def recheck(self, db, n):
        """Block n was read again with another hash: check every proof, range and settlement that touches it again."""
        db.execute("""UPDATE proof SET publics_check='pending' WHERE publics_check<>'pending' AND (block_number=? OR
            (? BETWEEN coalesce(proof_first, block_number) - 1 AND coalesce(proof_last, block_number)))""", (n, n))
        db.execute("UPDATE aggregate SET publics_check='pending' WHERE status='done' AND ? BETWEEN range_from - 1 AND range_to", (n,))
        db.execute("UPDATE settlement SET terminal_check='pending' WHERE terminal_number=?", (n,))

    # a stored block its child does not name as parent was replaced by a reorg
    def relink(self, db, now, window=20000):
        if now - self.state.get("relink_at", 0) < 20:
            return
        self.state["relink_at"] = now
        head = self.state.get("erigon_head") or 0
        bad = [r[0] for r in db.execute("""SELECT a.number FROM block a JOIN block b ON b.number=a.number+1 WHERE a.number>?
            AND a.hash<>b.parent_hash AND a.fetched_at IS NOT NULL AND b.fetched_at IS NOT NULL""", (head - window,))]
        for n in bad:
            db.execute("UPDATE block SET fetched_at=NULL WHERE number IN (?,?)", (n, n + 1))
        self.state["relinked"] = self.state.get("relinked", 0) + len(bad)

    # posted settlements whose RangeVerified log never appeared
    def unconfirmed(self, db, now):
        scanned = ranges.scans(db)
        rows = db.execute("""SELECT a.* FROM aggregate a WHERE a.tx_hash IS NOT NULL AND a.settle_note LIKE '%on %'
            AND a.proven_at>? AND NOT EXISTS (SELECT 1 FROM settlement s WHERE s.anchor_number=a.range_from-1
            AND s.terminal_number=a.range_to AND s.status='confirmed' AND coalesce(s.proof_system,'')<>'mock')""",
                          (now - 2 * 86400,)).fetchall()
        for a in rows:
            k = f"settle_dropped:{a['range_from']}-{a['range_to']}"
            if ranges.dropped(a["settle_block"], a["settle_contract"], a["proven_at"], now, scanned):
                self.incident(db, k, "settle_dropped", a["prover_id"], a["range_from"], a["range_to"],
                              f"transaction {a['tx_hash']} was reported mined" + (f" in L1 block {a['settle_block']}" if a["settle_block"] else "")
                              + ", but no RangeVerified log for this range is on chain: " + ranges.DROPPED, a["proven_at"])
        self.resolve(db, """type='settle_dropped' AND EXISTS (SELECT 1 FROM settlement s WHERE s.anchor_number=incident.block_from-1
            AND s.terminal_number=incident.block_to AND s.status='confirmed')""", (), now)

    # settlement logs on the local anvil
    def read_anvil(self, db):
        dep = self.state.get("deployment") or {}
        addr = (dep.get("rangeVerifier") or "").lower() if isinstance(dep.get("rangeVerifier"), str) else ""
        if not addr or not self.anvil or dep.get("chainId", 31337) != 31337:
            return
        latest = hexint(rpc(self.anvil, "eth_blockNumber", []))
        with self.lock:
            self.state["anvil_head"] = latest
        name = "anvil:" + addr
        last = self.cur_get(db, name, -1)
        if latest < last:
            last = -1
        if latest == last:
            return
        logs = rpc(self.anvil, "eth_getLogs", [{"fromBlock": hex(last + 1), "toBlock": hex(latest), "address": addr,
                                                 "topics": RANGE_TOPICS}])
        times, rows = {}, []
        for lg in logs:
            bn = hexint(lg["blockNumber"])
            if bn not in times:
                times[bn] = hexint(rpc(self.anvil, "eth_getBlockByNumber", [hex(bn), False])["timestamp"])
            rc = rpc(self.anvil, "eth_getTransactionReceipt", [lg["transactionHash"]])
            w, agg, ps = range_log_fields(lg)
            rows.append((
                lg["transactionHash"].lower(), addr, bn, hexint(lg["logIndex"]), times[bn],
                int(lg["topics"][1], 16), int(lg["topics"][2], 16), "0x" + w[0], "0x" + w[1], "0x" + w[2],
                agg, ps, hexint(rc["gasUsed"]) if rc else None,
                "confirmed" if rc and hexint(rc["status"]) == 1 else "failed"))
        db.executemany("""INSERT OR REPLACE INTO settlement(tx_hash,contract,anvil_block,log_index,anvil_time,
            anchor_number,terminal_number,anchor_hash,terminal_hash,terminal_state_root,is_aggregate,proof_system,
            gas_used,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", rows)
        self.cur_set(db, name, latest)

    # every contract the loop deployed: deployments.jsonl, else live/old/*.json and deployment.json
    def read_deployments(self, db, now, every_s=30):
        live = (self.settle_src or {}).get("live_dir")
        if not live or now - self.state.get("deploy_read_at", 0) < every_s:
            return
        self.state["deploy_read_at"] = now
        recs = []
        try:
            with open(os.path.join(live, "deployments.jsonl")) as f:
                for line in f:
                    try:
                        r = deploy_record(json.loads(line), "deployments.jsonl")
                    except (ValueError, AttributeError):
                        continue
                    if r:
                        recs.append(r)
        except OSError:
            pass
        paths = [os.path.join(live, "deployment.json")]
        try:
            paths += [os.path.join(live, "old", f) for f in os.listdir(os.path.join(live, "old")) if f.endswith(".json")]
        except OSError:
            pass
        for p in paths:
            try:
                r = deploy_record(json.load(open(p)), "deployment files")
            except (OSError, ValueError, AttributeError):
                continue
            if r:
                recs.append(r)
        cols = [c for c in DEPLOY_COLS]
        for m in merge_deployments(recs):
            if m["chain_id"] is None:
                continue
            db.execute(f"""INSERT INTO contract({",".join(cols)},retired_inferred) VALUES({",".join("?" * len(cols))},0)
                ON CONFLICT(chain_id,address) DO UPDATE SET {",".join(f"{c}=coalesce(excluded.{c},{c})" for c in cols if c != "retired_at")},
                retired_at=excluded.retired_at, retired_inferred=0,
                scan_done=CASE WHEN excluded.deployed_at IS NOT deployed_at THEN 0 ELSE scan_done END,
                retire_block=CASE WHEN excluded.deployed_at IS NOT deployed_at THEN NULL ELSE retire_block END""",
                       [m[c] for c in cols])
        # a replaced contract without retiredAt retired when the next one on its chain was deployed
        for (cid,) in db.execute("SELECT DISTINCT chain_id FROM contract").fetchall():
            rows = db.execute("""SELECT address, retired_at, deploy_block, deployed_at FROM contract WHERE chain_id=? AND deployed_at IS NOT NULL
                ORDER BY deployed_at""", (cid,)).fetchall()
            for a, b in zip(rows, rows[1:]):
                db.execute("""UPDATE contract SET retired_at=coalesce(retired_at, ?), retired_inferred=(retired_at IS NULL),
                    retire_block=coalesce(retire_block, ?) WHERE chain_id=? AND address=?""", (b["deployed_at"], b["deploy_block"], cid, a["address"]))

    # RangeVerified logs on public chains, cursor per contract
    def settle_contracts(self, db):
        out = []
        for ch in self.cfg.get("settlement_chains", []):
            for c in ch.get("contracts", []):
                dep = {}
                try:
                    dep = json.load(open(c["deployment"])) if c.get("deployment") else {}
                except (OSError, ValueError):
                    pass
                out.append(dict(c, chain=ch["name"], chain_id=ch["chain_id"], rpc=ch["rpc"], explorer_tx=ch.get("explorer_tx"),
                                explorer_address=ch.get("explorer_address"), address=c["address"].lower(),
                                verifier=(dep.get("ziskVerifier") or {}).get("address") or c.get("verifier"),
                                elf_sha256=dep.get("guestElfSha256") or c.get("elf_sha256"),
                                anchor=dep.get("anchor") or c.get("anchor"), deployed_tx=(dep.get("rangeVerifier") or {}).get("txHash"),
                                retired=False, static=True))
        return out + self.loop_contracts(db, {c["address"] for c in out})

    def loop_contracts(self, db, known):
        """Recorded public-chain contracts whose logs are not all read yet."""
        chains = {ch["chain_id"]: ch for ch in self.cfg.get("settlement_chains", [])}
        if not chains or db is None:
            return []
        out = []
        for r in db.execute(f"""SELECT * FROM contract WHERE scan_done=0 AND chain_id IN ({",".join("?" * len(chains))})
                ORDER BY deployed_at DESC""", list(chains)).fetchall():
            if r["address"] in known:
                continue
            ch = chains[r["chain_id"]]
            out.append(dict(chain=ch["name"], chain_id=ch["chain_id"], rpc=ch["rpc"], explorer_tx=ch.get("explorer_tx"),
                            explorer_address=ch.get("explorer_address"), address=r["address"], from_block=r["deploy_block"],
                            label="2 of 2 Multi (%s)" % (r["reason"] or "range prover"), verifier=r["verifier"],
                            anchor={"number": r["anchor"], "hash": r["anchor_hash"]}, deployed_tx=r["deploy_tx"],
                            retired=r["retired_at"] is not None, deployed_at=r["deployed_at"], retired_at=r["retired_at"],
                            retire_block=r["retire_block"]))
        return out

    def scan_finished(self, db, c, last, head, now):
        """A retired contract is scanned until SCAN_MARGIN blocks past its retirement and no posted range waits on a later block."""
        rb = c.get("retire_block")
        if rb is None:
            rb = head
            db.execute("UPDATE contract SET retire_block=? WHERE chain_id=? AND address=?", (rb, c["chain_id"], c["address"]))
        if last < rb + self.cfg.get("settle_recheck_depth", SCAN_MARGIN):
            return False
        waiting = db.execute("""SELECT 1 FROM aggregate a WHERE settle_contract=? AND tx_hash IS NOT NULL AND settle_block>?
            AND NOT EXISTS (SELECT 1 FROM settlement s WHERE s.tx_hash=lower(a.tx_hash))""", (c["address"], last)).fetchone()
        if waiting and now - (c.get("retired_at") or now) < self.cfg.get("retired_scan_s", 7200):
            return False
        db.execute("UPDATE contract SET scan_done=1 WHERE chain_id=? AND address=?", (c["chain_id"], c["address"]))
        return True

    # what the contract in use holds on chain: legs, threshold, poster
    def read_onchain(self, db):
        dep = self.state.get("deployment") or {}
        addr, ch = dep.get("rangeVerifier"), next((c for c in self.cfg.get("settlement_chains", [])
                                                   if c["chain_id"] == dep.get("chainId")), None)
        if not isinstance(addr, str) or not ch:
            return
        cur = self.state.get("onchain") or {}
        poll = self.cfg.get("onchain_poll_s", 600)
        if cur.get("address") == addr.lower() and not cur.get("pending") and time.time() - cur.get("checked_at", 0) < poll:
            return
        call = lambda data: rpc(ch["rpc"], "eth_call", [{"to": addr, "data": data}, "latest"])
        word = lambda h, i: h[2 + 64 * i:2 + 64 * (i + 1)]
        n = int(call("0x39462f5f"), 16)  # legCount()
        legs = []
        for i in range(min(n, 8)):
            h = call("0x2677d2f7" + "%064x" % i)  # leg(uint256)
            legs.append({"verifier": "0x" + word(h, 0)[24:], "programVK": "0x" + word(h, 1), "rootC": "0x" + word(h, 2),
                         "recurserVK": "0x" + word(h, 3)})
        exp = self.cfg.get("settlement_keys") or {}
        empty = []

        def code(a):
            c = rpc(ch["rpc"], "eth_getCode", [a, "latest"]) or "0x"
            if c == "0x":
                empty.append(a)
            return "0x" + keccak256(bytes.fromhex(c[2:])).hex()
        names = exp.get("legs") or []
        for i, leg in enumerate(legs):
            leg["verifier_code"] = code(leg["verifier"])
            getter = (exp.get(names[i]) or {}).get("inner") if i < len(names) else None
            if getter:
                leg["inner"] = "0x" + rpc(ch["rpc"], "eth_call", [{"to": leg["verifier"], "data": selector(getter)}, "latest"])[-40:]
                leg["inner_code"] = code(leg["inner"])
        got = {"address": addr.lower(), "legs": legs, "threshold": int(call("0x42cde4e8"), 16), "multi_code": code(addr),
               "poster": "0x" + call("0x80959721")[-40:], "chain_id": int(call("0x9a8a0592"), 16), "checked_at": time.time()}
        diffs = []
        for i, name in enumerate(names):
            want = exp.get(name) or {}
            have = legs[i] if i < len(legs) else {}
            diffs += ["%s %s" % (name, k) for k in ("programVK", "rootC", "recurserVK", "verifier_code", "inner_code")
                      if k in want and want[k].lower() != (have.get(k) or "").lower()]
        if exp.get("multi_code") and exp["multi_code"].lower() != got["multi_code"]:
            diffs.append("multi_code")
        for k in ("threshold", "chain_id"):
            if k in exp and exp[k] != got[k]:
                diffs.append(k)
        if exp.get("poster") and exp["poster"].lower() != got["poster"].lower():
            diffs.append("poster")
        got["match"], got["diffs"] = (not diffs) if exp else None, diffs
        # a lagging RPC node may not have a fresh deployment's code yet
        since = self.state.setdefault("onchain_empty_since", {})
        if not empty:
            since.pop(addr.lower(), None)
        elif got["checked_at"] - since.setdefault(addr.lower(), got["checked_at"]) < poll:
            got.update(match=None, diffs=[], pending=True)
        with self.lock:
            self.state["onchain"] = got

    def read_settle_chains(self, db):
        if time.time() - self.state.get("settle_polled", 0) < self.cfg.get("settle_poll_s", 60):
            return
        self.state["settle_polled"] = time.time()
        heads, errs = {}, self.state.setdefault("errors", {})
        for c in self.settle_contracts(db):
            key = "sepolia:" + c["address"]
            try:
                self.scan_contract(db, c, heads)
                errs.pop(key, None)
            except Exception as ex:  # one contract the RPC cannot serve does not stop the others
                db.rollback()
                errs[key] = f"{type(ex).__name__}: {ex}"
        for c in {c["chain_id"]: c for c in self.settle_contracts(db)}.values():
            if c["chain_id"] in heads:
                self.recheck_settlements(db, c, heads[c["chain_id"]], time.time())
                db.commit()

    def scan_contract(self, db, c, heads):
        """RangeVerified logs of one contract from its cursor to the head; a retired one stops once its logs are all read."""
        name, url = "chain:%s:%s" % (c["chain_id"], c["address"]), c["rpc"]
        if c["chain_id"] not in heads:
            heads[c["chain_id"]] = hexint(rpc(url, "eth_blockNumber", []))
            self.state.setdefault("chain_heads", {})[c["chain"]] = heads[c["chain_id"]]
        latest = heads[c["chain_id"]] - 2  # load-balanced RPC nodes lag the head
        if c.get("from_block") is None:
            rc = rpc(url, "eth_getTransactionReceipt", [c["deployed_tx"]]) if c.get("deployed_tx") else None
            if not rc:
                return
            c["from_block"] = hexint(rc["blockNumber"])
            db.execute("UPDATE contract SET deploy_block=? WHERE chain_id=? AND address=?", (c["from_block"], c["chain_id"], c["address"]))
            db.commit()
        last = self.cur_get(db, name, c["from_block"] - 1)
        if c.get("retired") and self.scan_finished(db, c, last, latest, time.time()):
            return
        step = 20000
        while last < latest:
            to = min(latest, last + step)
            logs = rpc(url, "eth_getLogs", [{"fromBlock": hex(last + 1), "toBlock": hex(to), "address": c["address"],
                                              "topics": RANGE_TOPICS}], timeout=30)
            rows = []  # RPC reads first, one write after: no lock held across the network
            for lg in logs:
                bn = hexint(lg["blockNumber"])
                tm = hexint(lg["blockTimestamp"]) if lg.get("blockTimestamp") else hexint(
                    rpc(url, "eth_getBlockByNumber", [hex(bn), False])["timestamp"])
                rc = rpc(url, "eth_getTransactionReceipt", [lg["transactionHash"]])
                w, agg, ps = range_log_fields(lg)
                tx = lg["transactionHash"].lower()
                rows.append((
                    tx, c["address"], bn, hexint(lg["logIndex"]), tm, int(lg["topics"][1], 16), int(lg["topics"][2], 16),
                    "0x" + w[0], "0x" + w[1], "0x" + w[2], agg, ps, hexint(rc["gasUsed"]) if rc else None,
                    "confirmed" if rc and hexint(rc["status"]) == 1 else "failed", c["chain"], c["chain_id"],
                    c["explorer_tx"].replace("<hash>", tx) if c.get("explorer_tx") else None, lg.get("blockHash"), tx))
            db.executemany("""INSERT OR REPLACE INTO settlement(tx_hash,contract,anvil_block,log_index,anvil_time,
                anchor_number,terminal_number,anchor_hash,terminal_hash,terminal_state_root,is_aggregate,proof_system,
                gas_used,status,chain,chain_id,explorer_url,block_hash,terminal_check) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,
                coalesce((SELECT terminal_check FROM settlement WHERE tx_hash=?), 'pending'))""", rows)
            last = to
            self.cur_set(db, name, last)
            db.commit()
        if c.get("retired"):
            self.scan_finished(db, c, last, latest, time.time())
            db.commit()

    def recheck_settlements(self, db, ch, head, now):
        """A RangeVerified log within settle_recheck_depth of the L1 head whose block was replaced is dropped and read again."""
        depth = self.cfg.get("settle_recheck_depth", SCAN_MARGIN)
        rows = db.execute("""SELECT DISTINCT anvil_block, block_hash FROM settlement WHERE chain_id=? AND block_hash IS NOT NULL
            AND anvil_block>=?""", (ch["chain_id"], head - depth)).fetchall()
        for bn, bh in rows:
            b = rpc(ch["rpc"], "eth_getBlockByNumber", [hex(bn), False])
            self.state["settle_rechecked"] = self.state.get("settle_rechecked", 0) + 1
            if not b or b["hash"].lower() == bh.lower():
                continue
            for s in db.execute("SELECT * FROM settlement WHERE chain_id=? AND anvil_block=? AND block_hash=?",
                                (ch["chain_id"], bn, bh)).fetchall():
                rc = rpc(ch["rpc"], "eth_getTransactionReceipt", [s["tx_hash"]])
                if rc and (rc.get("blockHash") or "").lower() == bh.lower():  # that node is behind, the log stands
                    continue
                db.execute("DELETE FROM settlement WHERE tx_hash=?", (s["tx_hash"],))
                name = "chain:%s:%s" % (ch["chain_id"], s["contract"])
                self.cur_set(db, name, min(self.cur_get(db, name, bn - 1), bn - 1))
                db.execute("UPDATE contract SET scan_done=0 WHERE chain_id=? AND address=?", (ch["chain_id"], s["contract"]))
                self.state["settle_reorged"] = self.state.get("settle_reorged", 0) + 1
                self.incident(db, f"settlement_reorged:{s['tx_hash']}:{bh}", "settlement_reorged", None, s["anchor_number"] + 1,
                              s["terminal_number"], f"L1 block {bn} {bh} that held the RangeVerified log of transaction {s['tx_hash']} "
                              f"was replaced by {b['hash'].lower()}; the range is confirming again until the log is read on the new chain",
                              now, "reorged")
                db.commit()

    def retired(self):
        return set((getattr(self, "cfg", None) or {}).get("retired_provers") or [])

    # proving segments: static feeds and retired provers end at their last proof
    def segments(self, db):
        gone = self.retired()
        for s in {(x["prover"], x.get("run", "")): x for x in self.sources}.values():
            pr, run = s["prover"], s.get("run", "")
            lo, hi = db.execute("SELECT min(block_number), max(block_number) FROM proof WHERE prover_id=? AND run=?",
                                (pr, run)).fetchone()
            if lo is not None:
                db.execute("INSERT OR REPLACE INTO segment VALUES(?,?,?,?)",
                           (pr, run, lo, hi if s.get("static") or pr in gone else None))

    # public values against the canonical block source
    def check(self, db, now):
        head = self.state.get("erigon_head") or 0
        blocks = lambda n: db.execute("SELECT * FROM block WHERE number=? AND fetched_at IS NOT NULL", (n,)).fetchone()
        rows = db.execute("SELECT * FROM proof WHERE publics_check='pending' OR (publics_check='unavailable' AND "
                          "public_values IS NOT NULL)").fetchall()
        for p in rows:
            n, pr = p["block_number"], p["prover_id"]
            b = blocks(n)
            if not b:
                continue
            child = db.execute("SELECT parent_hash FROM block WHERE number=? AND fetched_at IS NOT NULL", (n + 1,)).fetchone()
            if p["claimed_hash"] != b["hash"] and (db.execute(
                    "SELECT 1 FROM proof WHERE prover_id=? AND block_number=? AND claimed_hash=?", (pr, n, b["hash"])).fetchone()
                    or (child and child[0] == b["hash"] and head - n >= 8)):
                db.execute("UPDATE proof SET superseded=1, publics_check='superseded', publics_detail=?, verification_status=?, "
                           "verification_detail=? WHERE id=?", (f"proved block hash {p['claimed_hash']}, which {self.ref} replaced with "
                                                                f"{b['hash']}", *self.unchecked(p), p["id"]))
                continue
            fails, notes, parent = [], [], None
            first, last = p["proof_first"] or n, p["proof_last"] or n
            span = first != last
            lb = blocks(last) if span else b
            if not lb:
                continue
            if p["public_values"]:
                try:
                    pv = decode_publics(p["public_values"])
                except ValueError as ex:
                    pv, fails = None, [str(ex)]
                if pv:
                    parent, fb = blocks(first - 1), blocks(first)
                    if parent and fb and parent["hash"] != fb["parent_hash"]:
                        db.execute("UPDATE block SET fetched_at=NULL WHERE number=?", (first - 1,))
                        continue
                    exp = [("schema", pv["schemaOk"], True), ("chainId", pv["chainId"], self.chain_id),
                           ("terminalNumber", pv["terminalNumber"], last), ("anchorNumber", pv["anchorNumber"], first - 1),
                           ("terminalHash (block hash)", pv["terminalHash"], lb["hash"]),
                           ("terminalStateRoot (state root)", pv["terminalStateRoot"], lb["state_root"]),
                           ("padding", pv["paddingZero"], True)]
                    if span:
                        exp.append(("claimed hash of block %d" % n, p["claimed_hash"], b["hash"]))
                    if parent:
                        exp.append(("anchorHash (parent hash)", pv["anchorHash"], parent["hash"]))
                        exp.append(("anchorStateRoot (parent state root)", pv["anchorStateRoot"], parent["state_root"]))
                    elif not span:
                        exp.append(("anchorHash (parent hash)", pv["anchorHash"], b["parent_hash"]))
                        notes.append("parent state root not checked: parent block not indexed")
                    else:
                        notes.append("anchor not checked: block %d not indexed" % (first - 1))
                    fails = [f"{k}: proof {a} vs {self.ref} {x}" for k, a, x in exp if a != x]
                    bad = {k for k, a, x in exp if a != x}
                    seen = db.execute("SELECT source FROM replaced_block WHERE number=? AND old_hash=?",
                                      (last, pv["terminalHash"])).fetchone() if span and bad and bad <= TERMINAL_KEYS else None
                    if seen and "terminalHash (block hash)" in bad:
                        nxt = blocks(last + 1)
                        if not (nxt and nxt["parent_hash"] == lb["hash"] and head - last >= 8):
                            continue
                        why = (f"the proof's span ends at block {last} hash {pv['terminalHash']}, which {self.ref} replaced with "
                               f"{lb['hash']}; {seen[0]} reported the replacement")
                        db.execute("UPDATE proof SET superseded=1, publics_check='superseded', publics_detail=?, verification_status=?, "
                                   "verification_detail=? WHERE id=?", (why, *self.unchecked(p), p["id"]))
                        db.execute("UPDATE incident SET status='reorged', resolved_at=?, detail=detail || ? WHERE key=? AND status='open'",
                                   (now, f" ({why})", f"publics_mismatch:{pr}:{n}:{p['claimed_hash']}"))
                        continue
                status = "mismatch" if fails else "match"
                detail = "; ".join(fails) or ("chain id, anchor and terminal numbers, hashes and state roots of the span %d to %d" % (first, last)
                                              if span else "chain id, block number, block hash, parent hash, state root") + \
                    ("" if span else ", parent state root" if parent else "") + f" match {self.ref}"
            elif p["claimed_hash"] != b["hash"]:
                status = "mismatch"
                detail = f"claimed block hash {p['claimed_hash']} vs {self.ref} {b['hash']}"
            else:
                status = "unavailable"
                detail = f"public values not available (pruned from the prover's store before indexing, or the prover publishes none); the claimed block hash matches {self.ref}"
            if status == "mismatch" and head - last < 8:
                db.execute("UPDATE block SET fetched_at=NULL WHERE number IN (?,?)", (n, last))
                continue
            if notes:
                detail += "; " + "; ".join(notes)
            vs, vd = verify_proof("block", p["is_mock"], self.engine(p), p["public_values"], p["proof_path"],
                                  None if p["prover_verified"] is None else bool(p["prover_verified"]))
            if vs == "prover_verify_failed":
                self.incident(db, f"prover_verify_failed:{pr}:{n}:{p['claimed_hash']}", "prover_verify_failed", pr, n, n,
                              vd, now)
            if status == "mismatch":
                vs = "failed"
                self.incident(db, f"publics_mismatch:{pr}:{n}:{p['claimed_hash']}", "publics_mismatch", pr, n, n, detail, now)
            if status in ("match", "unavailable"):
                self.stale_closed(db, f"publics_mismatch:{pr}:{n}:{p['claimed_hash']}", n, now)
            db.execute("UPDATE proof SET publics_check=?, publics_detail=?, verification_status=?, verification_detail=? "
                       "WHERE id=?", (status, detail, vs, vd, p["id"]))
        for a in db.execute("SELECT * FROM aggregate WHERE publics_check='pending' AND status='done'").fetchall():
            f, t, pr = a["range_from"], a["range_to"], a["prover_id"]
            anc, term = blocks(f - 1), blocks(t)
            if not (anc and term):
                continue
            if a["public_values"]:
                pv = decode_publics(a["public_values"])
                exp = [("schema", pv["schemaOk"], True), ("chainId", pv["chainId"], self.chain_id),
                       ("anchorNumber", pv["anchorNumber"], f - 1), ("terminalNumber", pv["terminalNumber"], t),
                       ("anchorHash", pv["anchorHash"], anc["hash"]), ("anchorStateRoot", pv["anchorStateRoot"], anc["state_root"]),
                       ("terminalHash", pv["terminalHash"], term["hash"]),
                       ("terminalStateRoot", pv["terminalStateRoot"], term["state_root"])]
                fails = [f"{k}: proof {x} vs {self.ref} {y}" for k, x, y in exp if x != y]
                status = "mismatch" if fails else "match"
                detail = "; ".join(fails) or f"chain id, anchor and terminal numbers, hashes and state roots match {self.ref}"
            else:
                src = next((s for s in self.sources if s["prover"] == pr), {})
                if src.get("store") and os.path.exists(os.path.join(src["store"], "ranges", f"{f}-{t}", "calldata.json")):
                    continue
                fails = [] if a["terminal_hash"] in (None, term["hash"]) else [
                    f"settled terminal hash {a['terminal_hash']} vs {self.ref} {term['hash']}"]
                status = "mismatch" if fails else "unavailable"
                detail = fails[0] if fails else f"public values pruned before indexing; the settled terminal hash matches {self.ref}"
            if fails and head - t < 8:
                continue
            vs, vd = verify_proof("final", a["is_mock"], self.engine(a), a["public_values"], a["proof_path"])
            if fails:
                vs = "failed"
                self.incident(db, f"final_mismatch:{pr}:{f}-{t}", "publics_mismatch", pr, f, t, detail, now)
            if status == "match":
                self.stale_closed(db, f"final_mismatch:{pr}:{f}-{t}", t, now)
            db.execute("UPDATE aggregate SET publics_check=?, publics_detail=?, verification_status=?, verification_detail=? "
                       "WHERE id=?", (status, detail, vs, vd, a["id"]))
        for s in db.execute("SELECT * FROM settlement WHERE terminal_check='pending'").fetchall():
            b = blocks(s["terminal_number"])
            if not b:
                continue
            ok = b["hash"] == s["terminal_hash"] and b["state_root"] == s["terminal_state_root"]
            if not ok and head - s["terminal_number"] < 8:
                continue
            db.execute("UPDATE settlement SET terminal_check=? WHERE tx_hash=?", ("match" if ok else "mismatch", s["tx_hash"]))
            if not ok:
                self.incident(db, f"settlement_mismatch:{s['tx_hash']}", "settlement_mismatch", None,
                              s["anchor_number"] + 1, s["terminal_number"],
                              f"settled terminal hash or state root differs from {self.ref}", now)

    def engine(self, r):
        """The proof system of a row; the loop logs one backend for both legs."""
        roles = (getattr(self, "cfg", None) or {}).get("block_roles") or ranges.mb.ROLES
        return ranges.ids_of(roles, None).get(r["prover_id"], r["backend"])

    def unchecked(self, p):
        return verify_proof("block", p["is_mock"], self.engine(p), p["public_values"], p["proof_path"],
                            None if p["prover_verified"] is None else bool(p["prover_verified"]))

    def verify_onchain(self, db, now, every_s=30):
        """A range proof with its RangeVerified log is verified on L1; a block proof inside it is verified through it."""
        if now - self.state.get("verify_at", 0) < every_s:
            return
        self.state["verify_at"] = now
        ok = """s.anchor_number=a.range_from-1 AND s.terminal_number=a.range_to AND s.tx_hash=lower(a.tx_hash)
            AND s.status='confirmed' AND s.terminal_check='match' AND coalesce(s.proof_system,'')<>'mock'"""
        db.execute(f"""UPDATE aggregate SET publics_check='pending', verification_status='pending' WHERE verification_status='verified_l1' AND NOT EXISTS
            (SELECT 1 FROM settlement s, aggregate a WHERE a.id=aggregate.id AND {ok})""")
        db.execute(f"""UPDATE aggregate SET verification_status='verified_l1', verification_detail=(SELECT 'RangeVerified log on '
            || s.chain || ' (chain ' || s.chain_id || '), contract ' || s.contract || ', transaction ' || s.tx_hash
            || ': the settlement contract verified this range proof' FROM settlement s, aggregate a WHERE a.id=aggregate.id AND {ok})
            WHERE is_mock=0 AND status='done' AND publics_check IN ('match','unavailable')
            AND verification_status IN ('pending','unverified','prover_verified')
            AND EXISTS (SELECT 1 FROM settlement s, aggregate a WHERE a.id=aggregate.id AND {ok})""")
        w = db.execute("SELECT coalesce(max(range_to-range_from), 0) FROM aggregate").fetchone()[0]
        cover = f"""FROM aggregate a WHERE a.prover_id=proof.prover_id AND a.verification_status='verified_l1'
            AND a.range_from BETWEEN proof.block_number-{int(w)} AND proof.block_number AND a.range_to>=proof.block_number
            AND a.range_from<=coalesce(proof.proof_first, proof.block_number) AND a.range_to>=coalesce(proof.proof_last, proof.block_number)"""
        db.execute(f"""UPDATE proof SET publics_check='pending', verification_status='pending' WHERE verification_status='verified_via_range'
            AND NOT EXISTS (SELECT 1 {cover})""")
        db.execute(f"""UPDATE proof SET verification_status='verified_via_range', verification_detail=(SELECT 'inside range proof '
            || a.range_from || ' to ' || a.range_to || ', which is verified on L1: ' || a.verification_detail {cover} LIMIT 1)
            WHERE verification_status IN ('unverified','prover_verified') AND is_mock=0 AND superseded=0
            AND publics_check IN ('match','unavailable') AND EXISTS (SELECT 1 {cover})""")

    def stale_closed(self, db, key, n, now):
        """A mismatch that a fresh read of the chain clears came from a replaced block in the tracker's own record."""
        db.execute("UPDATE incident SET status='reorged', resolved_at=?, detail=detail || ? WHERE key=? AND status='open'",
                   (now, f" (false alarm: the tracker had stored a block from a replaced fork; block {n} read again, the proof matches)", key))

    # an incident on a block hash that is not canonical is closed as reorged
    def reorg_sweep(self, db, now):
        head = self.state.get("erigon_head") or 0
        for r in db.execute("SELECT id, key, detail FROM incident WHERE status='open' AND "
                            "type IN ('publics_mismatch','prover_verify_failed')").fetchall():
            m = re.match(r"^(?:publics_mismatch|prover_verify_failed):[^:]+:(\d+):(0x[0-9a-f]{64})$", r["key"])
            if not m:
                continue
            n, h = int(m.group(1)), m.group(2)
            b = db.execute("SELECT hash FROM block WHERE number=? AND fetched_at IS NOT NULL", (n,)).fetchone()
            nx = db.execute("SELECT parent_hash FROM block WHERE number=? AND fetched_at IS NOT NULL", (n + 1,)).fetchone()
            if not b or not nx or b["hash"] == h or nx["parent_hash"] != b["hash"] or head - n < 8:
                continue
            db.execute("UPDATE incident SET status='reorged', resolved_at=?, detail=? WHERE id=?",
                       (now, f"{r['detail']} (block hash {h} is not canonical: {self.ref} has {b['hash']})", r["id"]))

    # missed blocks per prover: no proof GRACE_S after the block timestamp
    def missed(self, db, now):
        keys, gone = set(), self.retired()
        if gone:
            db.execute(f"""UPDATE incident SET status='resolved', resolved_at=?, detail=detail || ? WHERE type='missed_blocks'
                AND status='open' AND prover_id IN ({",".join("?" * len(gone))})""",
                       (now, " (closed: the prover is retired, its blocks are not tracked)", *gone))
        for pr in self.provers:
            if pr in gone:
                continue
            if db.execute("SELECT count(*) FROM proof WHERE prover_id=?", (pr,)).fetchone()[0] == 0:
                continue
            rows = db.execute("""SELECT b.number FROM block b WHERE b.timestamp<? AND EXISTS (SELECT 1 FROM segment g
                WHERE g.prover_id=? AND b.number BETWEEN g.first_block AND coalesce(g.last_block, 1<<62)) AND NOT EXISTS
                (SELECT 1 FROM skipped_span s WHERE b.number BETWEEN s.first_block AND s.last_block) AND NOT EXISTS
                (SELECT 1 FROM block_skip k WHERE k.prover_id=? AND k.block_number=b.number) AND NOT EXISTS
                (SELECT 1 FROM proof p WHERE p.prover_id=? AND p.block_number=b.number AND p.claimed_hash=b.hash
                AND p.publics_check<>'mismatch' AND p.superseded=0) ORDER BY b.number""", (now - GRACE_S, pr, pr, pr)).fetchall()
            runs, cur = [], None
            for (n,) in rows:
                if cur and n == cur[1] + 1:
                    cur[1] = n
                else:
                    cur = [n, n]
                    runs.append(cur)
            for f, t in runs:
                k = f"missed:{pr}:{f}"
                keys.add(k)
                self.incident(db, k, "missed_blocks", pr, f, t,
                              f"{t - f + 1} block(s) without a proof {GRACE_S} s after their timestamp", now)
                db.execute("UPDATE incident SET status='open', resolved_at=NULL WHERE key=?", (k,))
        for r in db.execute("SELECT key FROM incident WHERE type='missed_blocks' AND status='open'").fetchall():
            if r[0] not in keys:
                self.resolve(db, "key=?", (r[0],), now)

    def retention(self, db, now):
        """Raw proof copies and per-block rows age out; aggregate, settlement and segment rows stay."""
        if now - self.state.get("retention_at", 0) < 3600:
            return
        self.state["retention_at"] = now
        files_s = self.cfg.get("retain_proof_files_days", 7) * 86400
        detail_s = self.cfg.get("retain_detail_days", 30) * 86400
        if files_s > 0:
            for root, _, names in os.walk(self.proofs_dir):
                for n in names:
                    f = os.path.join(root, n)
                    try:
                        if now - os.stat(f).st_mtime > files_s:
                            os.unlink(f)
                    except OSError:
                        pass
        if detail_s > 0:
            cut = now - detail_s
            db.execute("DELETE FROM proof WHERE proven_at < ?", (cut,))
            db.execute("DELETE FROM block WHERE fetched_at < ?", (cut,))
            db.execute("DELETE FROM block_skip WHERE at < ?", (cut,))
            db.execute("DELETE FROM job_time WHERE block_number < coalesce((SELECT min(number) FROM block), 0)")
            db.execute("DELETE FROM incident WHERE status!='open' AND resolved_at < ?", (cut,))

    def tick(self):
        t0 = time.time()
        db = connect(self.cfg["db"])
        steps = [("status", lambda: self.read_status(db, t0))]
        for s in self.sources:
            steps += [("events:" + s["prover"], lambda s=s: self.read_events(db, s)),
                      ("driver:" + s["prover"], lambda s=s: self.read_driver(db, s)),
                      ("store:" + s["prover"], lambda s=s: self.scan_store(db, s))]
        steps += [("deployments", lambda: self.read_deployments(db, t0)), ("blocks", lambda: self.fetch_blocks(db, t0)), ("anvil", lambda: self.read_anvil(db)),
                  ("sepolia", lambda: self.read_settle_chains(db)), ("unconfirmed", lambda: self.unconfirmed(db, t0)),
                  ("relink", lambda: self.relink(db, t0)), ("onchain", lambda: self.read_onchain(db)), ("segments", lambda: self.segments(db)),
                  ("check", lambda: self.check(db, t0)),
                  ("verify", lambda: self.verify_onchain(db, t0)), ("reorg", lambda: self.reorg_sweep(db, t0)), ("missed", lambda: self.missed(db, t0)),
                  ("retention", lambda: self.retention(db, t0))]
        try:
            for name, fn in steps:
                try:
                    fn()
                    db.commit()
                    self.state["errors"].pop(name, None)
                except Exception as ex:
                    db.rollback()
                    self.state["errors"][name] = f"{type(ex).__name__}: {ex}"
                    traceback.print_exc()
        finally:
            db.close()
        with self.lock:
            self.state["last_tick"], self.state["tick_ms"] = time.time(), int((time.time() - t0) * 1000)

    def run(self):
        forever("indexer", self.tick, self.cfg.get("interval_s", 2.0))

    def start(self):
        threading.Thread(target=self.run, daemon=True, name="indexer").start()
