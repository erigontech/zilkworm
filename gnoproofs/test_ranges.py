#!/usr/bin/env python3
"""Unit tests for the range lines of the Proofs page: python3 -m unittest test_ranges."""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import indexer  # noqa: E402
import ranges  # noqa: E402
import server  # noqa: E402

NOW = 1_800_000_000.0
H = lambda n: "0x%064x" % n
Z, AB, ABB = "zilkworm-zisk", "zilkworm-airbender", "zilkworm-airbender-block"
SEPOLIA = 11155111


def mkdb(path=":memory:"):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.executescript(indexer.SCHEMA)
    for col in ("tool TEXT", "run TEXT DEFAULT ''", "proof_first INTEGER", "proof_last INTEGER", "proof_prove_ms INTEGER"):
        db.execute("ALTER TABLE proof ADD COLUMN " + col)
    db.execute("ALTER TABLE aggregate ADD COLUMN settle_note TEXT")
    db.execute("ALTER TABLE aggregate ADD COLUMN work TEXT")
    db.execute("ALTER TABLE aggregate ADD COLUMN settle_block INTEGER")
    db.execute("ALTER TABLE aggregate ADD COLUMN settle_contract TEXT")
    for c in ("chain TEXT", "chain_id INTEGER", "explorer_url TEXT"):
        db.execute("ALTER TABLE settlement ADD COLUMN " + c)
    return db


def chain(db, lo, hi, step=5):
    """Blocks lo..hi, hi produced 60 s before NOW."""
    for n in range(lo, hi + 1):
        db.execute("INSERT INTO block VALUES(?,?,?,?,?,?,?,?)", (n, H(n), H(n - 1), H(0), int(NOW) - 60 - step * (hi - n), 6_000_000, 30, 1.0))


def proof(db, pr, first, last, ms, run="TP", size=412800, steps=1000, check="match"):
    for n in range(first, last + 1):
        db.execute("""INSERT INTO proof(prover_id,block_number,claimed_hash,is_mock,proving_ms,proof_prove_ms,proven_at,run,proof_first,
            proof_last,proof_size_bytes,publics_check,verification_status,gpu,steps) VALUES(?,?,?,0,?,?,?,?,?,?,?,?,'unverified','0',?)""",
                   (pr, n, H(n), ms // (last - first + 1), ms, NOW - 50, run, first, last, size, check, steps))


def agg(db, pr, f, t, status, ms=None, tx=None, note=None, at=None, stages=None, work=None):
    db.execute("""INSERT INTO aggregate(prover_id,range_from,range_to,is_mock,status,total_ms,durations,stage_real,tx_hash,proven_at,
        settle_note,attempt,steps_total,work) VALUES(?,?,?,0,?,?,?,?,?,?,?,1,?,?)""",
               (pr, f, t, status, ms, json.dumps({"witness": 9000, "wrap": 100}) if ms else None,
                json.dumps(stages or {"wrap": {"proofBytes": 520000, "gpu": 0}}), tx, at, note, 5000 if ms else None,
                json.dumps(work) if work else None))


def settle(db, f, t, tx, at, ps="2of2", chain_id=SEPOLIA, status="confirmed"):
    db.execute("""INSERT INTO settlement(tx_hash,anchor_number,terminal_number,proof_system,status,terminal_check,chain,chain_id,
        explorer_url,anvil_time,gas_used,anvil_block,contract) VALUES(?,?,?,?,?,'match',?,?,?,?,4625304,77,'0xc')""",
               (tx, f - 1, t, ps, status, "Sepolia" if chain_id == SEPOLIA else "local", chain_id, "https://e/tx/" + tx, at))


def last_ts(db, n):
    return db.execute("SELECT timestamp FROM block WHERE number=?", (n,)).fetchone()[0]


def today():
    """Blocks 81..125: 91-100 and 101-110 settled 2 of 2, 111-120 proving, 121-125 at the head; one-pass Airbender plus single-block proofs."""
    db = mkdb()
    chain(db, 81, 125)
    for f in (91, 101):
        t = last_ts(db, f + 9)
        proof(db, Z, f, f + 4, 16000)
        proof(db, Z, f + 5, f + 9, 17000)
        proof(db, AB, f, f + 9, 29000, "AB2", size=None, check="unavailable")
        agg(db, Z, f, f + 9, "done", 52000, "0x%d" % f, "2 of 2 on Sepolia", t + 34)
        agg(db, AB, f, f + 9, "done", 31000, "0x%d" % f, "2 of 2 on Sepolia", t + 30)
        settle(db, f, f + 9, "0x%d" % f, t + 49)
    proof(db, ABB, 106, 106, 3700, "SL2", size=644000, check="unavailable")
    db.execute("INSERT INTO block_skip VALUES(?,?,?,?)", (ABB, 107, NOW - 60, "skipped: stale per-block job"))
    agg(db, Z, 111, 120, "running")
    proof(db, Z, 111, 115, 16000)
    return db


class Lines(unittest.TestCase):
    def test_head_then_in_progress_then_settled(self):
        r = ranges.lines(today(), now=NOW, head=125)
        kinds = [(i.get("kind") or i["state"], i["first"], i["last"]) for i in r["items"]]
        self.assertEqual(kinds, [("head", 121, 125), ("proving", 111, 120), ("settled", 101, 110), ("settled", 91, 100)])
        live = r["items"][1]
        self.assertEqual((live["zisk"]["state"], live["airbender"]["state"], live["progress"]), ("pending", "pending", {"zisk": 5, "airbender": 0}))
        self.assertIsNone(r["next_before"])

    def test_settled_line_has_both_legs_the_2_of_2_and_the_delays(self):
        ln = ranges.lines(today(), now=NOW, head=125)["items"][2]
        st = ln["settlement"]
        self.assertEqual((ln["zisk"]["ms"], ln["airbender"]["ms"], st["legs"], st["threshold"], st["chain"], st["gas"], st["url"]),
                         (52000, 31000, 2, 2, "Sepolia", 4625304, "https://e/tx/0x101"))
        self.assertEqual((ln["proved_s"], ln["settle_s"]), (34.0, 49.0))

    def test_settle_breakdown_passes_through(self):
        db = today()
        bd = {"waitMs": 1839, "preSendMs": 0, "submitMs": 1854, "confirmMs": 5901, "postConfirmMs": 630, "signerMs": 16625, "prepMs": 8121}
        db.execute("UPDATE aggregate SET stage_real=? WHERE prover_id=? AND range_from=101", (json.dumps({"settle": {"breakdown": bd}}), Z))
        self.assertEqual(ranges.detail(db, 101, 110, now=NOW)["settlement"]["breakdown"], bd)
        ln = ranges.lines(db, now=NOW, head=125)["items"]
        self.assertEqual((ln[2]["settlement"]["breakdown"], "breakdown" in ln[3]["settlement"]), (bd, False))

    def test_ready_ms_per_leg_from_the_last_block(self):
        db = today()
        ln = ranges.lines(db, now=NOW, head=125)["items"]
        self.assertEqual((ln[2]["zisk"]["ready_ms"], ln[2]["airbender"]["ready_ms"]), (34000, 30000))
        self.assertEqual((ln[1]["zisk"]["ready_ms"], ln[1]["airbender"]["ready_ms"]), (None, None))
        d = ranges.detail(db, 101, 110, now=NOW)
        self.assertEqual((d["zisk"]["ready_ms"], d["airbender"]["ready_ms"]), (34000, 30000))

    def test_ready_ms_from_each_legs_own_wrap_done(self):
        db = today()
        t = last_ts(db, 110)
        db.execute("UPDATE aggregate SET proven_at=? WHERE range_from=101", (t + 40,))
        db.execute("UPDATE aggregate SET stage_real=? WHERE prover_id=? AND range_from=101", (json.dumps({"wrap": {"at": t + 25.5}}), Z))
        db.execute("UPDATE aggregate SET stage_real=? WHERE prover_id=? AND range_from=101", (json.dumps({"wrap": {"at": t + 27.2}}), AB))
        d = ranges.detail(db, 101, 110, now=NOW)
        self.assertEqual((d["zisk"]["ready_ms"], d["airbender"]["ready_ms"]), (25500, 27200))

    def test_reported_settlement_is_confirming_not_settled(self):
        db = today()
        db.execute("DELETE FROM settlement WHERE terminal_number=110")
        ln = ranges.lines(db, now=NOW, head=125, explorers={"Sepolia": "https://e/tx/<hash>"})["items"][2]
        self.assertEqual((ln["state"], ln["settlement"]["state"], ln["settlement"]["status"], ln["settlement"]["url"], ln["settle_s"]),
                         ("settling", "confirming", "reported", "https://e/tx/0x101", None))
        self.assertEqual(ranges.series(db, "1h", now=NOW)["totals"]["two"], 1)

    def test_posted_then_dropped_transaction_fails_once_the_scan_has_passed_its_block(self):
        db = today()
        db.execute("DELETE FROM settlement WHERE terminal_number=110")
        db.execute("UPDATE aggregate SET settle_block=500, settle_contract='0xc' WHERE range_to=110")
        cur = lambda b: db.execute("INSERT OR REPLACE INTO cursor VALUES('chain:11155111:0xc', ?)", (json.dumps(b),))
        later = NOW + ranges.CONFIRM_S + 60
        cur(505)  # the scan has not passed the block yet
        self.assertEqual(ranges.lines(db, now=later, head=125)["items"][2]["state"], "settling")
        cur(520)
        ln = ranges.lines(db, now=later, head=125)["items"][2]
        self.assertEqual((ln["state"], ln["settlement"]["state"]), ("failed", "failed"))
        self.assertIn("no RangeVerified log", ln["settlement"]["reason"])
        self.assertEqual(ranges.lines(db, now=NOW, head=125)["items"][2]["state"], "settling")  # too young to call

    def test_gap_between_ranges_is_one_line_with_the_jump_reason(self):
        db = today()
        chain(db, 126, 150)
        agg(db, Z, 121, 130, "abandoned")
        db.execute("INSERT INTO skipped_span VALUES(?,?,?,?,?,?)", (Z, "TP", 121, 128, NOW - 20, "proven lag 31 blocks exceeds 30"))
        agg(db, Z, 131, 140, "running")
        r = ranges.lines(db, now=NOW, head=141)["items"]
        self.assertEqual([(i.get("kind") or i["state"], i["first"], i["last"]) for i in r[:4]],
                         [("head", 141, 141), ("proving", 131, 140), ("gap", 121, 130), ("proving", 111, 120)])
        self.assertEqual((r[2]["blocks"], r[2]["reason"]), (10, "proven lag 31 blocks exceeds 30"))

    def test_proved_range_below_a_settled_one_is_not_settled_and_says_why(self):
        db = today()
        db.execute("DELETE FROM settlement WHERE terminal_number=100")
        db.execute("UPDATE aggregate SET tx_hash=NULL, settle_note='skipped: gas price 0.3 gwei > cap 0.05 gwei' WHERE range_to=100")
        ln = ranges.lines(db, now=NOW, head=125)["items"][3]
        self.assertEqual((ln["state"], ln["zisk"]["state"], ln["settlement"]["state"], ln["note"]),
                         ("unsettled", "proved", "pending", "not posted: gas price 0.3 gwei > cap 0.05 gwei"))

    def test_failed_leg_carries_its_error_and_a_stale_range_is_not_live(self):
        db = today()
        db.execute("UPDATE aggregate SET status='failed' WHERE prover_id=? AND range_to=120", (Z,))
        db.execute("INSERT INTO incident(key,type,prover_id,block_from,block_to,status,opened_at,detail) VALUES(?,?,?,?,?,?,?,?)",
                   ("range_failed:%s:111-120" % Z, "range_failed", Z, 111, 120, "open", NOW - 30, "wrap failed, attempt 1: out of memory"))
        ln = ranges.lines(db, now=NOW, head=125)["items"][1]
        self.assertEqual((ln["state"], ln["zisk"]["state"], ln["zisk"]["reason"]), ("failed", "failed", "wrap failed, attempt 1: out of memory"))
        db.execute("UPDATE aggregate SET status='running' WHERE range_to=120")
        gone = ranges.lines(db, now=NOW + 3600, head=125)["items"][1]  # never finished: a gap, not a live line
        self.assertEqual((gone["kind"], gone["first"], gone["last"]), ("gap", 111, 120))

    def test_pages(self):
        db = today()
        a = ranges.lines(db, limit=2, now=NOW, head=125)
        self.assertEqual(([i["first"] for i in a["items"] if not i.get("kind")], a["next_before"]), ([111, 101], 101))
        b = ranges.lines(db, before=a["next_before"], limit=2, now=NOW, head=125)
        self.assertEqual(([i["first"] for i in b["items"]], b["next_before"]), ([91], None))

    def test_mock_ranges_are_left_out(self):
        db = today()
        db.execute("INSERT INTO aggregate(prover_id,range_from,range_to,is_mock,status) VALUES('zilkworm',200,203,1,'done')")
        self.assertNotIn(200, [i["first"] for i in ranges.lines(db, now=NOW, head=125)["items"]])


class Detail(unittest.TestCase):
    def test_todays_shape_each_block_shows_the_proofs_that_cover_it(self):
        d = ranges.detail(today(), 101, 110, now=NOW)
        pr, by = d["proofs"], {b["number"]: b for b in d["block_rows"]}
        self.assertEqual([b["number"] for b in d["block_rows"]], list(range(110, 100, -1)))
        z, a = pr[by[103]["zisk"]], pr[by[103]["airbender"]]
        self.assertEqual((z["system"], z["first"], z["last"], z["ms"], z["size"], z["steps"], z["check"], z["whole"]),
                         ("zisk", 101, 105, 16000, 412800, 5000, "match", False))
        self.assertEqual((a["system"], a["first"], a["last"], a["ms"], a["whole"]), ("airbender", 101, 110, 29000, True))
        self.assertEqual(pr[by[108]["zisk"]]["first"], 106)
        self.assertEqual((pr[by[106]["single"]]["prover"], pr[by[106]["single"]]["ms"]), (ABB, 3700))
        self.assertNotIn("single", by[107])  # the optional proof that was not made is simply absent
        self.assertFalse(any("flag" in b for b in d["block_rows"]))
        self.assertNotIn("skipped", json.dumps(d))

    def test_range_facts_and_settlements(self):
        d = ranges.detail(today(), 101, 110, now=NOW)
        self.assertEqual((d["state"], d["zisk"]["stages"], d["zisk"]["size"], d["zisk"]["gpu"], d["zisk"]["steps"], d["zisk"]["prover"]),
                         ("settled", {"witness": 9000, "wrap": 100}, 520000, 0, 5000, Z))
        self.assertEqual([(s["chain"], s["legs"], s["threshold"], s["l1_block"], s["tx"]) for s in d["settlements"]], [("Sepolia", 2, 2, 77, "0x101")])
        self.assertIsNone(ranges.detail(today(), 300, 309, now=NOW))

    def test_batch_shape_two_airbender_proofs_of_five_blocks_and_no_single_column(self):
        db = today()
        db.execute("DELETE FROM proof WHERE prover_id IN (?,?)", (AB, ABB))
        proof(db, AB, 101, 105, 9000, "AB3")
        proof(db, AB, 106, 110, 9500, "AB3")
        d = ranges.detail(db, 101, 110, now=NOW)
        pr, by = d["proofs"], {b["number"]: b for b in d["block_rows"]}
        self.assertEqual([(pr[by[n]["airbender"]]["first"], pr[by[n]["airbender"]]["last"]) for n in (101, 105, 106, 110)],
                         [(101, 105), (101, 105), (106, 110), (106, 110)])
        self.assertFalse(any("single" in b for b in d["block_rows"]))

    def test_only_an_uncovered_or_failed_block_is_flagged(self):
        db = today()
        live = {b["number"]: b for b in ranges.detail(db, 111, 120, now=NOW)["block_rows"]}
        self.assertNotIn("flag", live[118])  # young and pending: not a warning
        db.execute("INSERT INTO incident(key,type,prover_id,block_from,block_to,status,opened_at,detail) VALUES('k','block_failed',?,117,117,'open',?,?)",
                   (Z, NOW, "attempt 2: executor exit 1"))
        old = {b["number"]: b for b in ranges.detail(db, 111, 120, now=NOW + 3600)["block_rows"]}
        self.assertEqual((old[118]["flag"], old[117]["flag"], "flag" in old[113]), ("no proof", "failed: attempt 2: executor exit 1", False))

    def test_range_from_the_new_loop_carries_work_and_the_wait_apart_from_the_spans(self):
        db = today()
        db.execute("UPDATE aggregate SET work=? WHERE prover_id=? AND range_from=101", (json.dumps(
            {"v": 1, "chainMs": 45000, "witnessMs": 200, "uploadMs": 540, "blockMs": 36600, "foldMs": 180, "wrapMs": 3770}), Z))
        d = ranges.detail(db, 101, 110, now=NOW)
        self.assertEqual(d["zisk"]["work"], {"chainMs": 45000, "witnessMs": 200, "uploadMs": 540, "blockMs": 36600, "foldMs": 180, "wrapMs": 3770})
        self.assertEqual((d["chain_ms"], d["zisk"]["stages"]["witness"]), (45000, 9000))

    def test_range_from_the_old_loop_has_what_its_events_carried_and_the_wait_from_block_times(self):
        db = today()
        db.execute("UPDATE aggregate SET stage_real=? WHERE prover_id=? AND range_from=101", (json.dumps({
            "block": {"proveMs": 36592}, "fold": {"proveMs": 179, "remoteStageMs": {"aggregate": 182, "queue": 4}},
            "wrap": {"proveMs": 3854, "remoteStageMs": {"wrap": 3770, "export": 186}, "proofBytes": 520000}}), Z))
        db.execute("UPDATE aggregate SET stage_real=?, durations=? WHERE prover_id=? AND range_from=101", (json.dumps({
            "wrap": {"proveMs": 24109, "remoteStageMs": {"aggregation": 890, "recursion": 1815, "compression": 1479, "l1Wrap": 12705}}}),
            json.dumps({"upload": 106, "proof": 24868}), AB))
        d = ranges.detail(db, 101, 110, now=NOW)
        self.assertEqual(d["zisk"]["work"], {"blockMs": 36592, "foldMs": 182, "wrapMs": 3770})
        self.assertEqual(d["airbender"]["work"], {"uploadMs": 106, "joinMs": 890, "wrapMs": 15999})
        self.assertEqual(d["chain_ms"], 45000)
        old = ranges.detail(today(), 91, 100, now=NOW)
        self.assertEqual((old["zisk"]["work"], old["airbender"]["work"]), ({}, {}))
        db.execute("UPDATE aggregate SET stage_real=? WHERE prover_id=? AND range_from=91", (json.dumps({"wrap": {"proveMs": 24000}}), AB))
        self.assertEqual(ranges.detail(db, 91, 100, now=NOW)["airbender"]["work"], {"proveMs": 24000})

    def test_find_the_range_of_a_block(self):
        db = today()
        agg(db, Z, 101, 104, "abandoned")
        self.assertEqual((ranges.find(db, 103), ranges.find(db, 119), ranges.find(db, 500)), ((101, 110), (111, 120), None))


class Series(unittest.TestCase):
    def test_points_totals_and_coverage(self):
        db = today()
        s = ranges.series(db, "1h", now=NOW)
        t = s["totals"]
        self.assertEqual((s["bucket_s"], {k: t[k] for k in ("ranges", "two", "failed", "confirming", "gas_p50", "blocks", "settled_blocks", "jumps", "skipped_blocks")}),
                         (300, {"ranges": 2, "two": 2, "failed": 0, "confirming": 0, "gas_p50": 4625304, "blocks": 21, "settled_blocks": 11, "jumps": 0, "skipped_blocks": 0}))
        self.assertEqual(s["points"][-1], [101, 110, last_ts(db, 110), 52000, 31000, 34.0, 49.0, 2, 2, 4625304, None, None, 34.0, 30.0, None])
        made, settled = sum(c[1] for c in s["coverage"]), sum(c[2] for c in s["coverage"])
        self.assertEqual((made, settled), (21, 11))  # blocks 81..101 are past the grace period, 91..101 in a settled range
        s = ranges.series(db, "1h", now=NOW + 600)
        self.assertEqual((s["totals"]["ranges"], s["totals"]["two"], sum(c[1] for c in s["coverage"]), sum(c[2] for c in s["coverage"])), (3, 2, 45, 20))

    def test_gpu_work_per_leg_on_one_definition_and_ready_time_on_one_clock(self):
        db = today()
        db.execute("UPDATE aggregate SET gas_used=56000000 WHERE range_from=101")
        db.execute("UPDATE aggregate SET work=? WHERE prover_id=? AND range_from=101", (json.dumps({"blockMs": 36600, "foldMs": 180, "wrapMs": 3770, "witnessMs": 900}), Z))
        db.execute("UPDATE aggregate SET work=? WHERE prover_id=? AND range_from=101", (json.dumps({"uploadMs": 100, "joinMs": 890, "wrapMs": 15000}), AB))
        db.execute("DELETE FROM proof WHERE prover_id IN (?,?)", (AB, ABB))
        proof(db, AB, 101, 105, 7000, "AB3")
        proof(db, AB, 106, 110, 8000, "AB3")
        p = ranges.series(db, "1h", now=NOW)["points"]
        self.assertEqual((p[-1][10], p[-1][11], p[-1][12], p[-1][13], p[-1][14]), (40550, 30890, 34.0, 30.0, 56000000))
        self.assertEqual((p[0][10], p[0][11]), (None, None))  # no stage data
        self.assertIsNone(ranges.gpu_work_ms("zisk", {"wrapMs": 3770}))  # a stage is missing
        self.assertIsNone(ranges.gpu_work_ms("airbender", {"wrapMs": 15000, "joinMs": 890}, [7000]))
        g = ranges.series(db, "1h", now=NOW)["totals"]["gpu"]
        self.assertEqual((g["zisk"]["n"], g["zisk"]["range_s"], round(g["zisk"]["per_mgas"], 3), g["airbender"]["range_s"]), (1, 40.55, 0.724, 30.89))
        self.assertEqual(g["airbender"]["n"], 1)

    def test_latency_percentiles_of_the_window(self):
        t = ranges.series(today(), "1h", now=NOW)["totals"]["latency"]
        self.assertEqual(t["settled"], {"n": 2, "p50": 49.0, "p90": 49.0, "p99": 49.0, "max": 49.0})
        self.assertEqual((ranges.pctl([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], .9), ranges.pctl([], .5)), (9, None))
        db = today()
        db.execute("UPDATE settlement SET gas_used=4000000 WHERE terminal_number=100")
        self.assertEqual(ranges.series(db, "1h", now=NOW)["totals"]["gas_p50"], 4000000)  # nearest rank of an even count

    def test_cost_needs_a_configured_price_for_money(self):
        tot = {"gas_p50": 4_600_000, "blocks_per_range": 10, "ranges_per_day": 1700}
        c = ranges.cost(tot)
        self.assertEqual((c["gas_per_block"], c["gas_per_day"], "eth_per_range" in c, c["gas_price_gwei"]), (460000, 4_600_000 * 1700, False, None))
        c = ranges.cost(tot, 2.0, 3000)
        self.assertEqual((round(c["eth_per_range"], 5), round(c["usd_per_range"], 2), round(c["usd_per_day"])), (0.0092, 27.6, 46920))
        self.assertIsNone(ranges.cost({})["gas_per_block"])

    def test_sizes_on_l1_per_leg(self):
        db = today()
        db.execute("UPDATE aggregate SET calldata_bytes=29791, stage_real=? WHERE prover_id=? AND range_from=101", (json.dumps({"wrap": {"proofBytes": 520858}}), Z))
        db.execute("UPDATE aggregate SET stage_real=? WHERE prover_id=? AND range_from=101", (json.dumps({"wrap": {"proofBytes": 64726}}), AB))
        d = ranges.detail(db, 101, 110, now=NOW)
        self.assertEqual((d["zisk"]["l1_bytes"], d["zisk"]["file_bytes"], d["airbender"]["l1_bytes"], d["airbender"]["file_bytes"]), (6752, 520858, 64726, None))
        old = ranges.detail(db, 91, 100, now=NOW)
        self.assertIsNone(old["zisk"]["l1_bytes"])  # not recorded

    def test_local_only_settlement_and_unknown_window(self):
        db = today()
        db.execute("UPDATE settlement SET chain_id=31337, chain='local', proof_system='zisk-pilfflonk' WHERE terminal_number=100")
        db.execute("UPDATE aggregate SET settle_note=NULL WHERE range_to=100")
        s = ranges.series(db, "bogus", now=NOW)
        self.assertEqual((s["window"], s["totals"]["ranges"], s["totals"]["two"]), ("bogus", 2, 1))


class EezSettlement(unittest.TestCase):
    """settlement_source eez: only a range the EEZ registry accepted is settled; the standalone transaction stays a secondary fact."""

    def setUp(self):
        import eez_gnosis
        import membership
        self.db = today()
        self.db.executescript(eez_gnosis.SCHEMA)
        self.db.execute("""INSERT INTO eez_gnosis_settlement(tx_hash,contract,anvil_block,anvil_time,anchor_number,terminal_number,proof_system,
            gas_used,status,terminal_check,chain,chain_id,explorer_url,rollup_id) VALUES('0xreg','0xr',90,?,100,110,'2of2',4727704,'confirmed',
            'match','Sepolia',11155111,'https://e/tx/0xreg',2)""", (last_ts(self.db, 110) + 80,))
        patch = mock.patch.object(membership, "SETTLEMENT", "eez_gnosis_settlement")
        patch.start()
        self.addCleanup(patch.stop)

    def test_registry_acceptance_is_the_settlement(self):
        items = {i["first"]: i for i in ranges.lines(self.db, now=NOW, head=125)["items"]}
        acc, old = items[101], items[91]
        st = acc["settlement"]
        self.assertEqual((acc["state"], st["tx"], st["via"], st["rollup_id"], st["label"], st["gas"], acc["settle_s"]),
                         ("settled", "0xreg", "eez", 2, "accepted by the EEZ registry on Sepolia", 4727704, 80.0))
        self.assertEqual((st["standalone"]["tx"], st["standalone"]["gas"]), ("0x101", 4625304))
        self.assertEqual((old["state"], old["settlement"]["state"], old["settlement"]["tx"], old["settlement"]["standalone"]["tx"]),
                         ("unsettled", "confirming", None, "0x91"))  # stale, never settled

    def test_detail_lists_both_transactions(self):
        d = ranges.detail(self.db, 101, 110, now=NOW)
        self.assertEqual([(s["tx"], bool(s.get("standalone"))) for s in d["settlements"]], [("0xreg", False), ("0x101", True)])
        self.assertEqual((d["state"], d["settlement"]["standalone"]["tx"]), ("settled", "0x101"))

    def test_counts_follow_the_registry(self):
        t = ranges.series(self.db, "1h", now=NOW)["totals"]
        self.assertEqual((t["two"], t["gas_p50"]), (1, 4727704))


class Incidents(unittest.TestCase):
    def test_last_day_only_failures_and_jumps_older_ones_counted(self):
        db = today()
        ins = "INSERT INTO incident(key,type,prover_id,block_from,block_to,status,opened_at,detail) VALUES(?,?,?,?,?,?,?,?)"
        db.execute(ins, ("a", "range_failed", Z, 111, 120, "resolved", NOW - 600, "wrap failed"))
        db.execute(ins, ("b", "missed_blocks", ABB, 107, 107, "open", NOW - 500, "1 block(s) without a proof"))
        db.execute(ins, ("c", "range_failed", Z, 1, 10, "open", NOW - 3 * 86400, "old"))
        db.execute(ins, ("d", "loop_behind", Z, 100, None, "resolved", NOW - 400, "lag"))
        db.execute("INSERT INTO skipped_span VALUES(?,?,?,?,?,?)", (Z, "TP", 121, 128, NOW - 200, "restart"))
        i = ranges.incidents(db, NOW)
        self.assertEqual([(x["type"], x["first"], x["last"], x["detail"]) for x in i["items"]], [("jump", 121, 128, "restart"), ("range_failed", 111, 120, "wrap failed")])
        self.assertEqual((i["failures"], i["jumps"], i["behind"], i["older_open"]), (1, 1, 1, 1))
        self.assertEqual([x["class"] for x in i["items"]], ["restart", "prover"])

    def test_open_ranges_counts_each_failed_range_once(self):
        db = today()
        ins = "INSERT INTO incident(key,type,prover_id,block_from,block_to,status,opened_at,detail) VALUES(?,?,?,?,?,?,?,?)"
        for k, typ, pr, f, t, st in (("a", "range_failed", Z, 111, 120, "open"), ("b", "range_failed", AB, 111, 120, "open"),
                                     ("c", "publics_mismatch", Z, 105, 105, "open"), ("d", "publics_mismatch", Z, 106, None, "open"),
                                     ("e", "settle_halted", None, None, None, "open"), ("f", "settle_halted", None, None, None, "open"),
                                     ("g", "range_failed", Z, 91, 100, "resolved"), ("h", "missed_blocks", Z, 1, 1, "open")):
            db.execute(ins, (k, typ, pr, f, t, st, NOW - 100, "x"))
        i = ranges.incidents(db, NOW)
        self.assertEqual((i["open_ranges"], i["failures"]), (5, 7))

    def test_failure_classes(self):
        c = ranges.failure_class
        self.assertEqual([c("range_failed", "block failed, attempt 1: server range failed: blocks 1..5 failed: guest executor exit_nonzero"),
                          c("range_failed", "reorg_detected: block 5 is now 0xab"), c("settle_dropped", "the L1 block that held the transaction was replaced"),
                          c("jump", "proven lag 31 blocks exceeds 30"), c("jump", "restart"), c("range_failed", "wrap failed: timeout"),
                          c("jump", "test mode: range 1-10 failed: reorg_detected: block 5 was replaced")],
                         ["guest program", "reorg", "settlement", "lag", "restart", "prover", "reorg"])


class Api(unittest.TestCase):
    def test_no_local_path_leaves_the_api(self):
        self.assertEqual(server.scrub({"a": "/home/u/x/events.jsonl, /root/y/airbender_events.jsonl", "b": ["/api/x", "https://e/tx"], "c": 1}),
                         {"a": "events.jsonl, airbender_events.jsonl", "b": ["/api/x", "https://e/tx"], "c": 1})
        self.assertEqual(server.scrub({"hw": {"hostname": "box", "gpus": 2}, "id": "host:box/gpu:X/cuda:12"}), {"hw": {"gpus": 2}, "id": "gpu:X/cuda:12"})

    def test_ranges_endpoint(self):
        class Ix:
            state = {"erigon_head": 125, "erigon_head_ts": NOW - 60, "loop_status": {"state": "proving", "provenHead": 115, "settledTerminal": 110,
                     "publicSettle": {"chain": "sepolia", "state": "idle", "posted": 2, "nonce": 7, "balanceWei": 1}}}
            chain_id, block_source = 100, "beacon"

        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "t.sqlite")
            src = today()
            for a, cid, at, ret, why in (("0xc", SEPOLIA, NOW - 600, None, "continuity: x"), ("0xb", SEPOLIA, NOW - 9000, NOW - 600, "proven lag 31"),
                                         ("0xd", 31337, NOW - 300, None, None), ("0xa", SEPOLIA, NOW - 1e7, NOW - 9000, "restart")):
                src.execute("INSERT INTO contract(chain_id,address,anchor,reason,deployed_at,retired_at) VALUES(?,?,90,?,?,?)", (cid, a, why, at, ret))
            src.commit()
            dst = sqlite3.connect(path)
            src.backup(dst)
            dst.close()
            Ix.state["loop_status"]["hardware"] = {"hostname": "h1", "cpuModel": "CPU", "cpuCores": 128, "memGiB": 246.9, "local": {"hostname": "h2"},
                                                   "gpus": [{"model": "GPU", "memMiB": 48935}, {"model": "GPU", "memMiB": 48935}]}
            api = server.Api({"db": path, "settlement_chains": [{"name": "Sepolia", "chain_id": SEPOLIA, "explorer_tx": "https://e/tx/<hash>"}], "proof_systems": [{"name": "ZisK", "rows": [["a", "b"]]}],  # config text is no longer served
                              "gas_price_gwei": 2, "eth_usd": 3000}, Ix())
            d = api.ranges({"window": "1h"})
            self.assertEqual((d["proof_systems"]["columns"], d["hardware"]["gpu_count"], d["hardware"]["cpu_cores"], "h1" in json.dumps(d), (d["cost"]["gas_price_gwei"], d["cost"]["eth_usd"])),
                             (["ZisK", "Airbender"], 2, 128, False, (2, 3000)))
            self.assertEqual((d["head"], d["proved_through"], d["settled_through"], d["last_settlement"]["last"], d["last_settlement"]["legs"]), (125, 115, 110, 110, 2))
            self.assertEqual((d["contract"]["address"], d["contract"]["ranges"], d["contracts_24h"]["count"], d["contracts_24h"]["by_reason"]),
                             ("0xc", 2, 2, {"continuity": 1, "lag jump": 1}))
            self.assertEqual(set(d["incidents"]) >= {"failed_ranges", "jumps", "skipped_blocks"}, True)
            cs = api.contract_page({"limit": "2"})
            self.assertEqual(([c["address"] for c in cs["items"]], cs["count"], cs["retired"], cs["items"][0]["ranges"], cs["next_before"]),
                             (["0xc", "0xb"], 3, 2, 2, NOW - 9000))
            self.assertEqual([c["address"] for c in api.contract_page({"before": str(cs["next_before"])})["items"]], ["0xa"])
            self.assertEqual(api.contract_page({"local": "1"})["count"], 4)
            Ix.state["loop_status"]["settledTerminal"] = 120  # the loop's word never moves settled through
            self.assertEqual(api.ranges({})["settled_through"], 110)
            self.assertEqual((d["loop"]["posting"], d["series"]["window"], d["incidents"]["failures"]), ({"chain": "sepolia", "chainId": None, "contract": None,
                             "contractUrl": None, "state": "idle", "reason": None, "queued": None, "posted": 2, "skipped": None, "failed": None}, "1h", 0))
            m = api.method({})["items"]
            self.assertEqual(m[0][0], "What is proved")
            self.assertTrue(any("does not cover the guest program" in x[1] for x in m))
            older = api.ranges({"before": str(d["items"][1]["first"]), "limit": "5"})
            self.assertEqual(([i["first"] for i in older["items"]], "loop" in older, "series" in older), ([101, 91], False, False))
            self.assertRaises(ValueError, api.ranges, {"window": "7d"})
            self.assertEqual((api.range(101, 110)["first"], api.range_of(118)["first"], api.range_of(999)), (101, 111, None))


class DisplayStart(unittest.TestCase):
    """display.from_block: nothing before it reaches the pages; the database keeps it."""

    def setUp(self):
        clock = mock.patch("time.time", return_value=NOW)
        clock.start()
        self.addCleanup(clock.stop)
        self.td = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.td.name, "t.sqlite")
        src = today()
        ins = "INSERT INTO incident(key,type,prover_id,block_from,block_to,status,opened_at,detail) VALUES(?,?,?,?,?,?,?,?)"
        src.execute(ins, ("old", "range_failed", Z, 81, 90, "open", last_ts(src, 95), "x"))
        src.execute(ins, ("new", "range_failed", Z, 111, 120, "open", NOW - 30, "y"))
        src.execute("INSERT INTO skipped_span VALUES(?,?,?,?,?,?)", (Z, "TP", 85, 90, last_ts(src, 96), "restart"))
        settle(src, 81, 90, "0xold", last_ts(src, 92), chain_id=31337)
        for a, anchor, at in (("0xc", 100, NOW - 600), ("0xb", 80, NOW - 9000)):
            src.execute("INSERT INTO contract(chain_id,address,anchor,reason,deployed_at,retired_at) VALUES(?,?,?,?,?,NULL)", (SEPOLIA, a, anchor, "x", at))
        src.commit()
        dst = sqlite3.connect(self.path)
        src.backup(dst)
        dst.close()
        src.close()

        class Ix:
            state = {"erigon_head": 125, "erigon_head_ts": NOW - 60, "loop_status": {"state": "proving", "provenHead": 115}}
            chain_id, block_source = 100, "beacon"
        self.cfg = {"db": self.path, "settlement_chains": [{"name": "Sepolia", "chain_id": SEPOLIA}]}
        self.Ix = Ix

    def tearDown(self):
        self.td.cleanup()

    def api(self, fb=None):
        return server.Api(dict(self.cfg, display={"from_block": fb} if fb else {}), self.Ix())

    def test_every_page_endpoint_starts_at_the_block_and_counts_from_there(self):
        full, cut = self.api(), self.api(101)
        a, b = full.ranges({"window": "24h"}), cut.ranges({"window": "24h"})
        firsts = lambda d: [i["first"] for i in d["items"] if not i.get("kind")]  # noqa: E731
        self.assertEqual((firsts(a), firsts(b)), ([111, 101, 91], [111, 101]))
        self.assertIsNone(b["next_before"])
        self.assertEqual(([i["first"] for i in a["incidents"]["items"]], [i["first"] for i in b["incidents"]["items"]]), ([111, 85, 81], [111]))
        self.assertEqual((a["incidents"]["older_open"], b["incidents"]["jumps"]), (0, 0))
        self.assertEqual((a["series"]["totals"]["ranges"], b["series"]["totals"]["ranges"], b["series"]["totals"]["two"]), (3, 1, 1))
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(b["series"]["since"], last_ts(db, 101))
            self.assertEqual(db.execute("SELECT count(*) FROM aggregate WHERE range_from=91").fetchone()[0], 2)
        self.assertTrue(all(p[0] >= 101 for p in b["series"]["points"]))
        self.assertLess(b["series"]["totals"]["blocks"], a["series"]["totals"]["blocks"])
        self.assertEqual(b["series"]["totals"]["jumps"], 0)
        self.assertEqual(b["last_settlement"]["first"], 101)
        self.assertEqual(([c["address"] for c in a["contracts_24h"]["items"]], [c["address"] for c in b["contracts_24h"]["items"]]), (["0xc", "0xb"], ["0xc"]))
        self.assertEqual((full.contract_page({})["count"], cut.contract_page({})["count"]), (2, 1))
        self.assertEqual((full.range(91, 100)["first"], cut.range(91, 100), cut.range_of(95), cut.range_of(105)["first"]), (91, None, None, 101))
        self.assertEqual(cut.ranges({"before": "101"})["items"], [])


if __name__ == "__main__":
    unittest.main()
