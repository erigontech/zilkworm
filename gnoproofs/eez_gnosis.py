"""Gnosis Chain batches in the EEZ registry on Sepolia: registry logs mapped onto the Gnosis ranges the tracker knows."""
import json
import threading
import time
import traceback

from eez import rpc
from keccak import keccak256

KEEP = 3000
EXEC_SIG, ROOT_SIG = "L2ExecutionPerformed(uint64,bytes32,uint256)", "RootUpdated(uint64,bytes32)"
SCHEMA = """
CREATE TABLE IF NOT EXISTS eez_gnosis_event(block INTEGER, log_index INTEGER, kind TEXT, tx TEXT, new_root TEXT, at INTEGER,
  gas_used INTEGER, sender TEXT, PRIMARY KEY(block, log_index));
CREATE TABLE IF NOT EXISTS eez_gnosis_kv(name TEXT PRIMARY KEY, value TEXT);
"""


def topic(sig):
    return "0x" + keccak256(sig.encode()).hex()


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
            db.execute("""DELETE FROM eez_gnosis_event WHERE (block, log_index) NOT IN
                (SELECT block, log_index FROM eez_gnosis_event ORDER BY block DESC, log_index DESC LIMIT ?)""", (int(c.get("keep", KEEP)),))
            db.commit()
        finally:
            db.close()

    def scan(self, db):
        c, url = self.cfg, self.cfg["l1_rpc"]
        head = int(rpc(url, "eth_blockNumber", []), 16)
        self.state.update(l1_up=True, l1_head=head, l1_error=None)
        r = db.execute("SELECT value FROM eez_gnosis_kv WHERE name='next'").fetchone()
        n = int(r[0]) if r else int(c.get("start_block") or 0)
        step = max(1, int(c.get("max_blocks_per_step") or 2000))
        if n > head:
            return
        to = min(head, n + step - 1)
        flt = {"address": c["registry"], "fromBlock": hex(n), "toBlock": hex(to),
               "topics": [[topic(EXEC_SIG), topic(ROOT_SIG)], "0x%064x" % int(c["rollup_id"])]}
        logs = rpc(url, "eth_getLogs", [flt], timeout=20)
        stamps = {}
        for lg in sorted(logs, key=lambda x: (int(x["blockNumber"], 16), int(x["logIndex"], 16))):
            b = int(lg["blockNumber"], 16)
            if b not in stamps:
                blk = rpc(url, "eth_getBlockByNumber", [hex(b), False])
                stamps[b] = int(blk["timestamp"], 16) if blk else None
            rc = rpc(url, "eth_getTransactionReceipt", [lg["transactionHash"]])
            db.execute("INSERT OR REPLACE INTO eez_gnosis_event VALUES(?,?,?,?,?,?,?,?)",
                       (b, int(lg["logIndex"], 16), "batch" if lg["topics"][0] == topic(EXEC_SIG) else "anchor", lg["transactionHash"].lower(),
                        "0x" + lg["data"][2:66], stamps[b], int(rc["gasUsed"], 16), (rc.get("from") or "").lower()))
        db.execute("INSERT OR REPLACE INTO eez_gnosis_kv VALUES('next', ?)", (str(to + 1),))

    def start(self):
        def run():
            while True:
                self.step()
                time.sleep(self.cfg.get("interval_s", 5.0))
        threading.Thread(target=run, daemon=True, name="eez-gnosis").start()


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


def model(db, cfg, state, from_block=None, limit=100):
    c = cfg.get("eez_gnosis")
    if not c:
        return {"off": True}
    roots = known_roots(db, from_block)
    ev = db.execute("SELECT * FROM eez_gnosis_event ORDER BY block, log_index").fetchall()
    systems = [{"name": s.get("name"), "address": s.get("address"), "verified": True} for s in c.get("proof_systems") or []]
    rows, before = [], None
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
    tpl = c.get("explorer_tx")
    return {"label": "Gnosis Chain as an EEZ rollup (GIP-153)", "registry_label": "EEZ registry on Sepolia", "rollup_id": c["rollup_id"],
            "registry": c["registry"], "manager": c.get("manager"), "proof_systems": c.get("proof_systems") or [], "threshold": 2,
            "explorer_tx": tpl, "l1": dict(state), "rows": rows[:max(1, min(500, limit))], "total": len(rows)}
