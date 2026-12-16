"""Gnosis Chain batches in the EEZ registry on Sepolia: registry logs mapped onto the Gnosis ranges the tracker knows."""
import functools
import json
import re
import time
import threading
import traceback

from eez import rpc
from loops import forever
from keccak import keccak256

KEEP = 3000
STALE_S = 600
ROLLUPS = "0xef678d27"  # rollups(uint64)
EXEC_SIG, ROOT_SIG = "L2ExecutionPerformed(uint64,bytes32,uint256)", "RootUpdated(uint64,bytes32)"
SCHEMA = """
CREATE TABLE IF NOT EXISTS eez_gnosis_event(block INTEGER, log_index INTEGER, kind TEXT, tx TEXT, new_root TEXT, at INTEGER,
  gas_used INTEGER, sender TEXT, PRIMARY KEY(block, log_index));
CREATE TABLE IF NOT EXISTS eez_gnosis_kv(name TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS eez_gnosis_settlement(tx_hash TEXT PRIMARY KEY, contract TEXT, anvil_block INTEGER, log_index INTEGER,
  anvil_time INTEGER, anchor_number INTEGER, terminal_number INTEGER, anchor_hash TEXT, terminal_hash TEXT,
  terminal_state_root TEXT, is_aggregate INTEGER, proof_system TEXT, gas_used INTEGER, status TEXT, terminal_check TEXT,
  chain TEXT, chain_id INTEGER, explorer_url TEXT, block_hash TEXT, block_number_l1 INTEGER, rollup_id INTEGER);
"""
RECENT_S = 7200  # unmatched batches older than this are not retried


def call(url, method, params, tries=3):
    for i in range(tries):
        try:
            return rpc(url, method, params, timeout=10)
        except Exception:
            if i == tries - 1:
                raise


def topic(sig):
    return "0x" + keccak256(sig.encode()).hex()


@functools.lru_cache(maxsize=65536)
def root_of(number, block_hash, state_root):
    """The rollup root of a Gnosis block: keccak256(abi.encode(uint64, bytes32, bytes32))."""
    w = lambda h: bytes.fromhex(h[2:].rjust(64, "0"))
    return "0x" + keccak256(int(number).to_bytes(32, "big") + w(block_hash) + w(state_root)).hex()


class Feed:
    def __init__(self, cfg, connect):
        self.cfg, self.connect, self.db_path = cfg.get("eez_gnosis") or {}, connect, cfg["db"]
        self.state = {"l1_up": None, "l1_head": None, "l1_error": None}
        db = connect(self.db_path)
        db.executescript(SCHEMA)
        db.commit()
        db.close()

    def step(self, now=None):
        c = self.cfg
        if not c.get("l1_rpc") or not c.get("registry"):
            return
        db = self.connect(self.db_path)
        try:
            try:
                self.scan(db)
                db.commit()
            except Exception as e:
                db.rollback()
                self.state.update(l1_up=False, l1_error=type(e).__name__)
                traceback.print_exc()
            settle_rows(db, c, now or time.time())
            keep = int(c.get("keep", KEEP))
            db.execute("""DELETE FROM eez_gnosis_event WHERE (block, log_index) NOT IN
                (SELECT block, log_index FROM eez_gnosis_event ORDER BY block DESC, log_index DESC LIMIT ?)""", (keep,))
            db.execute("""DELETE FROM eez_gnosis_settlement WHERE tx_hash NOT IN
                (SELECT tx_hash FROM eez_gnosis_settlement ORDER BY terminal_number DESC LIMIT ?)""", (keep,))
            db.commit()
        finally:
            db.close()

    def scan(self, db):
        c, url = self.cfg, self.cfg["l1_rpc"]
        head = int(rpc(url, "eth_blockNumber", []), 16)
        reg = c["registry"]
        self.state.update(l1_up=True, l1_head=head, l1_error=None,
                          registry_root="0x" + rpc(url, "eth_call", [{"to": reg, "data": ROLLUPS + "%064x" % int(c["rollup_id"])}, "latest"])[66:130])
        r = db.execute("SELECT value FROM eez_gnosis_kv WHERE name='next'").fetchone()
        n = int(r[0]) if r else int(c.get("start_block") or 0)
        step = max(1, int(c.get("max_blocks_per_step") or 2000))
        if n > head:
            return
        to = min(head, n + step - 1)
        for retry in (True, False):
            flt = {"address": c["registry"], "fromBlock": hex(n), "toBlock": hex(to),
                   "topics": [[topic(EXEC_SIG), topic(ROOT_SIG)], "0x%064x" % int(c["rollup_id"])]}
            try:
                logs = rpc(url, "eth_getLogs", [flt], timeout=20)
                break
            except RuntimeError as e:
                m = re.search(r"head block: requested \d+, head (\d+)", str(e))
                if not (retry and m and n <= int(m.group(1)) < to):
                    raise
                to = int(m.group(1))  # lagging backend: ask up to its head
        stamps, rows, root0, failed = {}, [], None, None
        have = db.execute("SELECT 1 FROM eez_gnosis_kv WHERE name='root0'").fetchone() or db.execute("SELECT 1 FROM eez_gnosis_event").fetchone()
        for lg in sorted(logs, key=lambda x: (int(x["blockNumber"], 16), int(x["logIndex"], 16))):
            b = int(lg["blockNumber"], 16)
            try:
                if b not in stamps:
                    blk = call(url, "eth_getBlockByNumber", [hex(b), False])
                    stamps[b] = int(blk["timestamp"], 16) if blk else None
                if not have and root0 is None:
                    root0 = "0x" + call(url, "eth_call", [{"to": c["registry"], "data": ROLLUPS + "%064x" % int(c["rollup_id"])}, hex(b - 1)])[66:130]
                rc = call(url, "eth_getTransactionReceipt", [lg["transactionHash"]])
            except Exception as e:
                failed = (b, e)  # keep what was read; the cursor stops at this block
                break
            rows.append((b, int(lg["logIndex"], 16), "batch" if lg["topics"][0] == topic(EXEC_SIG) else "anchor", lg["transactionHash"].lower(),
                         "0x" + lg["data"][2:66], stamps[b], int(rc["gasUsed"], 16), (rc.get("from") or "").lower()))
        rows = [r for r in rows if not failed or r[0] < failed[0]]
        if root0 and (rows or not failed):
            db.execute("INSERT OR REPLACE INTO eez_gnosis_kv VALUES('root0', ?)", (root0,))
        db.executemany("INSERT OR REPLACE INTO eez_gnosis_event VALUES(?,?,?,?,?,?,?,?)", rows)
        if failed:
            if rows:
                db.execute("INSERT OR REPLACE INTO eez_gnosis_kv VALUES('next', ?)", (str(failed[0]),))
                db.commit()
            raise failed[1]
        db.execute("INSERT OR REPLACE INTO eez_gnosis_kv VALUES('next', ?)", (str(to + 1),))
        self.state["l1_block_read"] = to

    def start(self):
        threading.Thread(target=forever, args=("eez-gnosis", self.step, self.cfg.get("interval_s", 5.0)), daemon=True, name="eez-gnosis").start()


def known_roots(db, from_block=None):
    """root -> (block number, range first, range last or None for an anchor-only match) for the known Gnosis ranges."""
    out = {}
    q = """SELECT DISTINCT a.range_from, a.range_to, t.hash, t.state_root, n.hash, n.state_root FROM aggregate a
        JOIN block t ON t.number=a.range_to LEFT JOIN block n ON n.number=a.range_from-1
        WHERE a.is_mock=0 AND a.status<>'abandoned' AND a.range_from>=?"""
    for f, t, th, ts, ah, as_ in db.execute(q, (from_block or 0,)):
        if ah and as_:
            out.setdefault(root_of(f - 1, ah, as_), (f - 1, None, None))
        if th and ts:
            out[root_of(t, th, ts)] = (t, f, t)
    return out


def settle_rows(db, c, now):
    """Accepted batches as rows shaped like the standalone contract's settlement rows, keyed by the Gnosis range."""
    top = db.execute("SELECT coalesce(max(terminal_number), 0) FROM eez_gnosis_settlement").fetchone()[0]
    ev = db.execute("""SELECT * FROM eez_gnosis_event WHERE kind='batch' AND at>? AND tx NOT IN
        (SELECT tx_hash FROM eez_gnosis_settlement)""", (now - RECENT_S if top else 0,)).fetchall()
    if not ev:
        return
    roots = known_roots(db, top - 5000 if top else 0)
    tpl = c.get("explorer_tx") or ""
    for e in ev:
        hit = roots.get(e["new_root"])
        if not hit or hit[1] is None:
            continue
        first, last = hit[1], hit[2]
        a = db.execute("SELECT hash FROM block WHERE number=?", (first - 1,)).fetchone()
        t = db.execute("SELECT hash, state_root FROM block WHERE number=?", (last,)).fetchone()
        db.execute("INSERT OR REPLACE INTO eez_gnosis_settlement VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (e["tx"], c["registry"].lower(), e["block"], e["log_index"], e["at"], first - 1, last, a[0] if a else None,
                    t[0], t[1], 0, "2of2", e["gas_used"], "confirmed", "match", "Sepolia", 11155111,
                    tpl.replace("<hash>", e["tx"]).replace("{tx}", e["tx"]) or None, None, e["block"], int(c["rollup_id"])))


def node_root(db, n, fetch):
    """root of the node's own block n: the block table first, then the node RPC; None when it has neither."""
    r = db.execute("SELECT hash, state_root FROM block WHERE number=?", (n,)).fetchone()
    if r and r[0] and r[1]:
        return root_of(n, r[0], r[1])
    try:
        b = fetch(n) if fetch else None
        return root_of(n, b["hash"], b["stateRoot"]) if b else None
    except Exception:
        return None


def model(db, cfg, state, from_block=None, limit=100, node_head=None, fetch=None, now=None):
    c = cfg.get("eez_gnosis")
    if not c:
        return {"off": True}
    roots = known_roots(db, from_block)
    ev = db.execute("SELECT * FROM eez_gnosis_event ORDER BY block, log_index").fetchall()
    systems = [{"name": s.get("name"), "address": s.get("address"), "verified": True} for s in c.get("proof_systems") or []]
    r0 = db.execute("SELECT value FROM eez_gnosis_kv WHERE name='root0'").fetchone()
    rows, before = [], r0[0] if r0 else None
    for e in ev:
        hit = roots.get(e["new_root"])
        facts = {"rollup_id": c["rollup_id"], "registry": c["registry"], "tx": e["tx"], "l1_block": e["block"], "at": e["at"],
                 "gas_used": e["gas_used"], "from_address": e["sender"], "root_before": before, "root_after": e["new_root"]}
        if e["kind"] == "batch":
            first, last = (hit[1], hit[2]) if hit and hit[1] is not None else (None, None)
            rows.append(dict(facts, kind="batch", first=first, last=last, blocks=last - first + 1 if last else None,
                             proof_systems=systems, proofs=len(systems), accepted=True, proved=True))
        else:
            rows.append(dict(facts, kind="anchor", first=hit[0] + 1 if hit else None, last=None, blocks=None, anchor_block=hit[0] if hit else None,
                             proof_systems=[], proofs=0, accepted=True, proved=False))
        before = e["new_root"]
    if from_block:
        rows = [r for r in rows if r["first"] is None or r["first"] >= from_block]
    rows.reverse()
    rows, total, nbatch = rows[:max(1, min(500, limit))], len(rows), sum(r["kind"] == "batch" for r in rows)
    ok = bad = 0
    for r in rows:
        r["node_root"] = node_root(db, r["last"], fetch) if r["kind"] == "batch" and r["last"] else None
        r["node_match"] = r["root_after"] == r["node_root"] if r["node_root"] else None
        if r["kind"] == "batch" and r["last"] is None and r["at"] and (now or time.time()) - r["at"] > STALE_S:
            r["node_match"] = False  # no node block has this root, and the node had time to catch up
        ok, bad = ok + (r["node_match"] is True), bad + (r["node_match"] is False)
    checked = next((r["last"] for r in rows if r["node_match"] is not None), None)
    reg = state.get("registry_root")
    top = rows[0] if rows else None
    cur = bool(top and top["kind"] == "batch" and top["root_after"] == reg and top["node_match"] is not None)
    seen = next((i for i, r in enumerate(rows) if r["node_match"] is not None), None)
    verdict = top["node_match"] if cur else None if seen is None else not any(r["node_match"] is False for r in rows[:seen + 1])
    read, l1 = state.get("l1_block_read"), state.get("l1_head")
    follower = {"block_source": "Lighthouse, Engine API newPayload", "node_head": node_head, "registry_root": reg,
                "registry_root_matches_node": verdict, "registry_root_current": cur,
                "l1_block_read": read, "l1_head": l1, "behind_l1_blocks": l1 - read if l1 is not None and read is not None else None,
                "last_range_checked": checked, "matches": ok, "mismatches": bad, "checked": ok + bad}
    tpl = c.get("explorer_tx")
    return {"label": "Gnosis Chain as an EEZ rollup (GIP-153)", "registry_label": "EEZ registry on Sepolia", "rollup_id": c["rollup_id"],
            "registry": c["registry"], "manager": c.get("manager"), "proof_systems": c.get("proof_systems") or [], "threshold": 2,
            "explorer_tx": tpl, "l1": dict(state), "follower": follower, "rows": rows, "total": total, "batches": nbatch}
