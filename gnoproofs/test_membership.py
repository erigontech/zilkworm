#!/usr/bin/env python3
"""Unit tests for per-block proof membership: python3 -m unittest test_membership."""
import json
import os
import sqlite3
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import indexer  # noqa: E402
import membership as mb  # noqa: E402

NOW = 1_800_000_000.0
H = lambda n: "0x%064x" % n
Z, AB, ABB = "zilkworm-zisk", "zilkworm-airbender", "zilkworm-airbender-block"


def mkdb():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript(indexer.SCHEMA)
    for col in ("tool TEXT", "hardware_id TEXT", "engine TEXT", "prover_verified INTEGER", "timings TEXT", "run TEXT DEFAULT ''",
                "proof_first INTEGER", "proof_last INTEGER", "proof_blocks INTEGER", "proof_prove_ms INTEGER", "elf_sha256 TEXT"):
        db.execute("ALTER TABLE proof ADD COLUMN " + col)
    db.execute("ALTER TABLE aggregate ADD COLUMN settle_note TEXT")
    db.execute("ALTER TABLE aggregate ADD COLUMN work TEXT")
    for t, cols in (("settlement", ("chain TEXT", "chain_id INTEGER", "explorer_url TEXT")),):
        for c in cols:
            db.execute(f"ALTER TABLE {t} ADD COLUMN {c}")
    return db


def chain(db, lo, hi, ts=NOW - 100):
    for n in range(lo, hi + 1):
        db.execute("INSERT INTO block VALUES(?,?,?,?,?,?,?,?)", (n, H(n), H(n - 1), H(0), int(ts) + n - hi, 5_000_000, 3, 1.0))


def proof(db, pr, n, first, last, ms, run="TP"):
    db.execute("""INSERT INTO proof(prover_id,block_number,claimed_hash,is_mock,proving_ms,proof_prove_ms,proven_at,run,
        proof_first,proof_last,proof_size_bytes,publics_check,verification_status) VALUES(?,?,?,0,?,?,?,?,?,?,1000,'match','unverified')""",
               (pr, n, H(n), ms // (last - first + 1), ms, NOW - 50, run, first, last))


def agg(db, pr, f, t, status, ms=None, tx=None):
    db.execute("""INSERT INTO aggregate(prover_id,range_from,range_to,is_mock,status,total_ms,durations,stage_real,tx_hash,proven_at)
        VALUES(?,?,?,0,?,?,?,?,?,?)""", (pr, f, t, status, ms, json.dumps({"wrap": 100}) if ms else None,
                                        json.dumps({"wrap": {"proofBytes": 520000}}), tx, NOW - 40 if ms else None))


def settle(db, f, t, tx, ps="2of2", chain_id=31337, url=None):
    db.execute("""INSERT INTO settlement(tx_hash,anchor_number,terminal_number,proof_system,status,terminal_check,chain,chain_id,
        explorer_url,anvil_time,gas_used) VALUES(?,?,?,?,'confirmed','match',?,?,?,?,3700000)""",
               (tx, f - 1, t, ps, "Sepolia" if chain_id == 11155111 else "local", chain_id, url, NOW - 30))


def setup():
    db = mkdb()
    chain(db, 90, 125)
    db.execute("INSERT INTO segment VALUES(?,?,?,?)", (Z, "TP", 100, None))
    db.execute("INSERT INTO segment VALUES(?,?,?,?)", (AB, "AB2", 100, None))
    db.execute("INSERT INTO segment VALUES(?,?,?,?)", (ABB, "SL2", 105, None))
    for n in range(100, 110):
        proof(db, Z, n, 100 if n < 105 else 105, 104 if n < 105 else 109, 20000)
        proof(db, AB, n, 100 if n < 105 else 105, 104 if n < 105 else 109, 30000, "AB2")
    db.execute("INSERT INTO block_skip VALUES(?,?,?,?)", (ABB, 107, NOW - 60, "skipped: stale per-block job"))
    db.execute("INSERT INTO block_skip VALUES(?,?,?,?)", (ABB, 113, NOW - 60, "skipped: stale per-block job"))
    agg(db, Z, 100, 109, "done", 50000, "0xaa")
    agg(db, AB, 100, 109, "done", 36000, "0xaa")
    settle(db, 100, 109, "0xaa")
    settle(db, 100, 109, "0xbb", chain_id=11155111, url="https://e/tx/0xbb")
    agg(db, Z, 110, 119, "running")
    db.execute("INSERT INTO skipped_span VALUES(?,?,?,?,?,?)", (Z, "TP", 120, 122, NOW - 20, "proven lag 31 blocks exceeds 30"))
    agg(db, Z, 120, 129, "abandoned")
    return db


def rows(db, lo, hi):
    return db.execute("SELECT * FROM block WHERE number BETWEEN ? AND ? ORDER BY number DESC", (lo, hi)).fetchall()


class Membership(unittest.TestCase):
    def setUp(self):
        self.db = setup()
        res = mb.build(self.db, rows(self.db, 90, 125), NOW)
        self.by, self.ranges = {r["number"]: r for r in res["items"]}, res["ranges"]

    def test_proved_block_shows_every_proof_and_the_2_of_2_settlement(self):
        r = self.by[106]
        self.assertEqual((r["zisk_block"]["state"], r["zisk_block"]["first"], r["zisk_block"]["last"], r["zisk_block"]["ms"]), ("proved", 105, 109, 20000))
        self.assertEqual((r["airbender_block"]["state"], r["airbender_block"]["first"], r["airbender_block"]["last"]), ("proved", 105, 109))
        self.assertEqual((r["zisk_range"]["state"], r["airbender_range"]["state"], r["range"]), ("proved", "proved", "100-109"))
        s = r["settlement"]
        self.assertEqual((s["state"], s["chain"], s["legs"], s["threshold"], s["url"]), ("proved", "Sepolia", 2, 2, "https://e/tx/0xbb"))
        self.assertEqual(r["state"], "settled")
        rg = self.ranges["100-109"]
        self.assertEqual((rg["legs_proved"], len(rg["settlements"]), rg["zisk_range"]["steps"], rg["zisk_range"]["size"]), (2, 2, {"wrap": 100}, 520000))

    def test_airbender_block_skipped_and_not_running(self):
        self.assertEqual(self.by[113]["airbender_block"], {"state": "skipped", "reason": "stale per-block job"})
        self.assertEqual(self.by[95]["airbender_block"], {"state": "none", "reason": "prover not running"})

    def test_batch_proof_beats_an_old_skip(self):
        self.assertEqual((self.by[107]["airbender_block"]["state"], self.by[107]["airbender_block"]["first"],
                          self.by[107]["airbender_block"]["last"]), ("proved", 105, 109))

    def test_unproved_block_is_pending_and_its_range_is_running(self):
        r = self.by[112]
        self.assertEqual([r[k]["state"] for k in ("zisk_block", "airbender_block", "airbender_range", "settlement")], ["pending"] * 4)
        self.assertEqual((r["zisk_range"]["state"], r["range"], r["state"]), ("pending", "110-119", "pending"))

    def test_jump_says_none_with_the_reason(self):
        r = self.by[121]
        self.assertEqual(r["zisk_block"], {"state": "none", "reason": "skipped: proven lag 31 blocks exceeds 30"})
        self.assertEqual((r["zisk_range"]["state"], r["settlement"]["state"], r["state"], r["range"]), ("none", "none", "none", None))
        self.assertEqual(self.by[95]["zisk_block"]["reason"], "prover not running")

    def test_old_unproved_block_is_none(self):
        db = mkdb()
        chain(db, 1, 3, ts=NOW - 7200)
        db.execute("INSERT INTO segment VALUES(?,?,?,?)", (Z, "TP", 1, None))
        r = mb.build(db, rows(db, 1, 3), NOW)["items"][0]
        self.assertEqual(r["zisk_block"], {"state": "none", "reason": "no block proof"})

    def test_failed_block_proof(self):
        self.db.execute("INSERT INTO incident(key,type,prover_id,block_from,block_to,status,detail) VALUES('k','block_failed',?,113,113,'open','boom')", (Z,))
        r = mb.build(self.db, rows(self.db, 113, 113), NOW)["items"][0]
        self.assertEqual(r["zisk_block"], {"state": "failed", "reason": "boom"})

    def test_single_leg_settlement_is_1_of_1(self):
        db = setup()
        db.execute("DELETE FROM settlement")
        settle(db, 100, 109, "0xcc", ps="zisk-pilfflonk-blake3-v1.4.0")
        r = mb.build(db, rows(db, 105, 105), NOW)["items"][0]
        self.assertEqual((r["settlement"]["legs"], r["settlement"]["threshold"], r["settlement"]["state"]), (1, 1, "proved"))

    def test_one_leg_of_two_is_not_settled(self):
        db = setup()
        db.execute("DELETE FROM settlement")
        settle(db, 100, 109, "0xdd", ps="1of2")
        r = mb.build(db, rows(db, 105, 105), NOW)["items"][0]
        self.assertEqual((r["settlement"]["state"], r["state"]), ("pending", "proving"))


    def test_loop_reported_public_settlement_before_the_tracker_reads_it(self):
        db = setup()
        db.execute("DELETE FROM settlement")
        db.execute("UPDATE aggregate SET settle_note='2 of 2 on Sepolia', tx_hash='0xee' WHERE range_from=100")
        r = mb.build(db, rows(db, 105, 105), NOW, explorers={"Sepolia": "https://e/tx/<hash>"})["items"][0]
        s = r["settlement"]
        self.assertEqual((s["state"], s["chain"], s["legs"], s["threshold"], s["url"], r["state"]),
                         ("confirming", "Sepolia", 2, 2, "https://e/tx/0xee", "proving"))
        db.execute("UPDATE aggregate SET settle_note='queued for sepolia', tx_hash=NULL WHERE range_from=100")
        self.assertEqual(mb.build(db, rows(db, 105, 105), NOW)["items"][0]["settlement"], {"state": "pending", "reason": "queued for sepolia"})


class Window(unittest.TestCase):
    def test_paging_and_filters(self):
        db = setup()
        page = mb.window(db, 1 << 62, 10, "all", NOW)
        self.assertEqual([r["number"] for r in page["items"]], list(range(125, 115, -1)))
        self.assertEqual(page["next_before"], 116)
        nxt = mb.window(db, page["next_before"], 10, "all", NOW)
        self.assertEqual(nxt["items"][0]["number"], 115)
        pend = mb.window(db, 1 << 62, 100, "pending", NOW)
        self.assertTrue(pend["items"] and all(r["state"] == "pending" for r in pend["items"]))
        self.assertNotIn(106, [r["number"] for r in mb.window(db, 1 << 62, 100, "open", NOW)["items"]])
        self.assertIn("100-109", mb.window(db, 110, 5, "all", NOW)["ranges"])


class Ix(indexer.Indexer):
    def __init__(self, head=1000):
        self.state, self.running, self.run_meta, self.run_elf, self.cfg = {"erigon_head": head}, {}, {}, {}, {}
        self.proofs_dir, self.chain_id, self.ref, self.sources = "/nonexistent", 100, "Erigon", []


def pubs(anchor, term, hashes=None, roots=None, chain_id=100):
    hashes, roots = hashes or {}, roots or {}
    h = lambda d, n: bytes.fromhex((d.get(n) or H(n))[2:])
    r = lambda n: bytes.fromhex((roots.get(n) or H(n + 5000))[2:])
    b = indexer.SCHEMA_MAGIC.to_bytes(4, "little") + chain_id.to_bytes(8, "little") + anchor.to_bytes(8, "little")
    b += h(hashes, anchor) + r(anchor) + term.to_bytes(8, "little") + h(hashes, term) + r(term)
    return "0x" + b.ljust(256, b"\0").hex()


def chain_roots(db, lo, hi):
    for n in range(lo, hi + 1):
        db.execute("UPDATE block SET state_root=? WHERE number=?", (H(n + 5000), n))


def batch_db(pv, with_pv=True):
    db, ix = mkdb(), Ix()
    chain(db, 99, 110)
    chain_roots(db, 99, 110)
    ix.on_event(db, AB, {"stage": "batch", "status": "done", "real": True, "from": 100, "to": 104, "ts": "2027-01-15T08:00:00Z",
                         **({"publicValues": pv} if with_pv else {})}, "AB3")
    for n in range(100, 105):
        ix.on_event(db, AB, {"stage": "block", "status": "proven", "real": True, "block": n, "hash": H(n), "proofFirst": 100, "proofLast": 104,
                             "proofBlocks": 5, "proveMs": 900, "proofProveMs": 4500, "ts": "2027-01-15T08:00:01Z"}, "AB3")
    ix.check(db, NOW)
    return db


class Batches(unittest.TestCase):
    def membership(self, db, n=102):
        return mb.build(db, rows(db, n, n), NOW)["items"][0]["airbender_block"]

    def test_batch_is_indexed_with_its_span_and_shown(self):
        db = batch_db(pubs(99, 104))
        self.assertEqual([tuple(r) for r in db.execute("SELECT DISTINCT proof_first, proof_last, proof_blocks FROM proof")], [(100, 104, 5)])
        a = self.membership(db)
        self.assertEqual((a["state"], a["first"], a["last"], a["ms"], a["check"]), ("proved", 100, 104, 4500, "match"))
        self.assertEqual(db.execute("SELECT count(*) FROM span_publics").fetchone()[0], 1)

    def test_batch_publics_arriving_after_the_blocks_are_applied(self):
        db, ix = mkdb(), Ix()
        chain(db, 99, 110)
        chain_roots(db, 99, 110)
        ix.on_event(db, AB, {"stage": "block", "status": "proven", "real": True, "block": 100, "hash": H(100), "proofFirst": 100, "proofLast": 104,
                             "proofBlocks": 5, "ts": "2027-01-15T08:00:01Z"}, "AB3")
        ix.on_event(db, AB, {"stage": "batch", "status": "done", "from": 100, "to": 104, "publicValues": pubs(99, 104),
                             "ts": "2027-01-15T08:00:02Z"}, "AB3")
        ix.check(db, NOW)
        self.assertEqual(self.membership(db, 100)["check"], "match")

    def test_wrong_terminal_hash_or_state_root_is_a_mismatch(self):
        for kw in ({"hashes": {104: H(777)}}, {"roots": {104: H(778)}}):
            a = self.membership(batch_db(pubs(99, 104, **kw)))
            self.assertEqual(a["check"], "mismatch", kw)

    def test_old_event_without_publics_stays_unavailable(self):
        self.assertEqual(self.membership(batch_db(None, with_pv=False))["check"], "unavailable")

    def test_wrap_publics_check_the_range(self):
        for pv, want in ((pubs(99, 108), "match"), (pubs(99, 108, hashes={108: H(9)}), "mismatch"), (None, "unavailable")):
            db, ix = mkdb(), Ix()
            chain(db, 99, 110)
            chain_roots(db, 99, 110)
            ev = {"stage": "wrap", "status": "done", "real": True, "from": 100, "to": 108, "wrapper": "airbender-l1", "ts": "2027-01-15T08:00:00Z"}
            ix.on_event(db, AB, dict(ev, **({"publicValues": pv} if pv else {})), "AB3")
            ix.on_event(db, AB, {"stage": "range", "status": "done", "from": 100, "to": 108, "ts": "2027-01-15T08:00:03Z"}, "AB3")
            ix.check(db, NOW)
            self.assertEqual(db.execute("SELECT publics_check FROM aggregate").fetchone()[0], want,
                             db.execute("SELECT publics_detail FROM aggregate").fetchone()[0])

    def test_range_work_and_remote_stage_times_are_kept_beside_the_spans(self):
        db, ix = mkdb(), Ix()
        base = {"from": 100, "to": 108, "ts": "2027-01-15T08:00:00Z"}
        ix.on_event(db, AB, dict(base, stage="wrap", status="done", real=True, proveMs=24109, remoteStageMs={"aggregation": 890, "l1Wrap": 12705}), "AB3")
        ix.on_event(db, Z, dict(base, stage="block", status="done", proveMs=36592, durationMs=40463, backend="zisk", real=True,
                                remoteStageMs={"prove": 36785, "queue": 32789}), "TP")
        self.assertEqual(json.loads(db.execute("SELECT stage_real FROM aggregate WHERE prover_id=?", (Z,)).fetchone()[0])["block"]["proveMs"], 36592)
        ix.on_event(db, AB, dict(base, stage="range", status="done", durations={"upload": 106, "proof": 24868}, totalMs=24974,
                                 work={"v": 1, "chainMs": 45000, "uploadMs": 106}), "AB3")
        a = db.execute("SELECT * FROM aggregate").fetchone()
        self.assertEqual(json.loads(a["work"]), {"v": 1, "chainMs": 45000, "uploadMs": 106})
        self.assertEqual(json.loads(a["durations"]), {"upload": 106, "proof": 24868})
        self.assertEqual(json.loads(a["stage_real"])["wrap"]["remoteStageMs"], {"aggregation": 890, "l1Wrap": 12705})
        ix.on_event(db, AB, dict(base, stage="range", status="done", durations={"upload": 1}, totalMs=1, ts="2027-01-15T08:00:05Z"), "AB3")
        self.assertEqual(db.execute("SELECT work FROM aggregate").fetchone()[0], a["work"])  # an old-shape event leaves it

    def test_batch_does_not_create_a_range(self):
        self.assertEqual(batch_db(pubs(99, 104)).execute("SELECT count(*) FROM aggregate").fetchone()[0], 0)


class Skips(unittest.TestCase):
    def test_skipped_event_of_the_retired_feed_is_not_stored(self):
        db, ix = mkdb(), Ix()
        ix.on_event(db, ABB, {"event": "skipped", "block": 7, "ts": "2027-01-15T08:00:00Z", "reason": "skipped: stale"}, "SL2")
        ix.on_event(db, ABB, {"event": "proof", "block": 8, "ts": "2027-01-15T08:00:00Z"}, "SL2")
        self.assertEqual(db.execute("SELECT count(*) FROM block_skip").fetchone()[0], 0)

    def test_existing_skip_ages_out(self):
        db, ix = mkdb(), Ix()
        db.execute("INSERT INTO block_skip VALUES(?,?,?,?)", (ABB, 7, indexer.ts("2027-01-15T08:00:00Z"), "skipped: stale"))
        ix.retention(db, indexer.ts("2027-03-01T00:00:00Z"))
        self.assertEqual(db.execute("SELECT count(*) FROM block_skip").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
