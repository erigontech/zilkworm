#!/usr/bin/env python3
"""Unit tests for reorged incidents and the operator resolve CLI: python3 -m unittest test_incidents."""
import os
import sqlite3
import tempfile
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import indexer  # noqa: E402
import resolve  # noqa: E402

H = lambda c: "0x" + c * 64
NOW = 1_800_000_000.0


class Fake(indexer.Indexer):
    def __init__(self):
        self.state, self.ref = {"erigon_head": 1000}, "Erigon"


def mkdb():
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    db.executescript(indexer.SCHEMA)
    return db


def mkdb_chains():
    db = mkdb()
    for c in ("chain TEXT", "chain_id INTEGER", "explorer_url TEXT", "block_hash TEXT", "block_number_l1 INTEGER"):
        db.execute("ALTER TABLE settlement ADD COLUMN " + c)
    for c in ("settle_block INTEGER", "settle_contract TEXT", "settle_note TEXT"):
        db.execute("ALTER TABLE aggregate ADD COLUMN " + c)
    return db


def block(db, n, h, parent, fetched=1.0):
    db.execute("INSERT INTO block VALUES(?,?,?,?,?,?,?,?)", (n, h, parent, H("0"), 0, 0, 0, fetched))


def status(db, key):
    return db.execute("SELECT status FROM incident WHERE key=?", (key,)).fetchone()[0]


class Retention(unittest.TestCase):
    def test_old_rows_and_files_go_summaries_stay(self):
        db, ix = mkdb(), Fake()
        old, new = NOW - 40 * 86400, NOW - 86400
        block(db, 1, H("a"), H("0"), old)
        block(db, 2, H("b"), H("a"), new)
        for n, t in ((1, old), (2, new)):
            db.execute("INSERT INTO proof(prover_id,block_number,proven_at) VALUES('p',?,?)", (n, t))
            db.execute("INSERT INTO job_time VALUES('p',?,?,0,0)", (n, H("a")))
        db.execute("INSERT INTO aggregate(prover_id,range_from,range_to,proven_at) VALUES('p',1,10,?)", (old,))
        db.execute("INSERT INTO incident(key,type,status,opened_at,resolved_at) VALUES('k','t','resolved',?,?)", (old, old))
        with tempfile.TemporaryDirectory() as d:
            ix.proofs_dir, ix.cfg = d, {}
            fo, fn = os.path.join(d, "old.json"), os.path.join(d, "new.json")
            for f, t in ((fo, old), (fn, new)):
                open(f, "w").close()
                os.utime(f, (t, t))
            ix.retention(db, NOW)
            self.assertFalse(os.path.exists(fo))
            self.assertTrue(os.path.exists(fn))
        q = lambda t: db.execute("SELECT count(*) FROM " + t).fetchone()[0]
        self.assertEqual([q("block"), q("proof"), q("job_time"), q("incident"), q("aggregate")], [1, 1, 1, 0, 1])


class ReorgSweep(unittest.TestCase):
    def setUp(self):
        self.db, self.ix = mkdb(), Fake()
        block(self.db, 10, H("b"), H("a"))
        block(self.db, 11, H("c"), H("b"))
        self.k = f"publics_mismatch:zilkworm:10:{H('d')}"
        self.ix.incident(self.db, self.k, "publics_mismatch", "zilkworm", 10, 10, "x", NOW)

    def test_non_canonical_hash_closes_as_reorged(self):
        self.ix.reorg_sweep(self.db, NOW)
        self.assertEqual(status(self.db, self.k), "reorged")
        self.assertIn(H("b"), self.db.execute("SELECT detail FROM incident").fetchone()[0])

    def test_canonical_hash_stays_open(self):
        k = f"publics_mismatch:zilkworm:10:{H('b')}"
        self.ix.incident(self.db, k, "publics_mismatch", "zilkworm", 10, 10, "x", NOW)
        self.ix.reorg_sweep(self.db, NOW)
        self.assertEqual(status(self.db, k), "open")

    def test_unlinked_successor_means_stale_row_stays_open(self):
        self.db.execute("UPDATE block SET parent_hash=? WHERE number=11", (H("e"),))
        self.ix.reorg_sweep(self.db, NOW)
        self.assertEqual(status(self.db, self.k), "open")

    def test_near_head_stays_open(self):
        self.ix.state["erigon_head"] = 12
        self.ix.reorg_sweep(self.db, NOW)
        self.assertEqual(status(self.db, self.k), "open")

    def test_reorged_is_not_reopened_by_same_failure(self):
        self.ix.reorg_sweep(self.db, NOW)
        self.ix.incident(self.db, self.k, "publics_mismatch", "zilkworm", 10, 10, "x", NOW + 1)
        self.assertEqual(status(self.db, self.k), "reorged")


class StaleBlockRow(unittest.TestCase):
    """The tracker stored block 10 from a fork that lost; the proof of the canonical block 10 must not stay a mismatch."""

    def setUp(self):
        self.db, self.ix = mkdb(), Fake()
        self.ix.chain_id = 100
        for col in ("proof_first INTEGER", "proof_last INTEGER", "prover_verified INTEGER"):
            self.db.execute("ALTER TABLE proof ADD COLUMN " + col)
        block(self.db, 9, H("a"), H("9"))
        block(self.db, 10, H("e"), H("a"))  # stale: the fork block
        block(self.db, 11, H("c"), H("b"))  # its child names the canonical H("b")
        self.db.execute("""INSERT INTO proof(prover_id,block_number,claimed_hash,is_mock,publics_check,verification_status)
            VALUES('z',10,?,0,'mismatch','failed')""", (H("b"),))
        self.k = f"publics_mismatch:z:10:{H('b')}"
        self.ix.incident(self.db, self.k, "publics_mismatch", "z", 10, 10, "claimed block hash differs", NOW)

    def test_relink_marks_the_stale_pair_for_a_fresh_read(self):
        self.ix.relink(self.db, NOW)
        got = [r[0] for r in self.db.execute("SELECT number FROM block WHERE fetched_at IS NULL ORDER BY number")]
        self.assertEqual(got, [10, 11])

    def test_fresh_read_rechecks_the_proof_and_closes_the_false_alarm(self):
        self.ix.store_block(self.db, 10, {"hash": H("b"), "parentHash": H("a"), "stateRoot": H("0"), "timestamp": 0, "gasUsed": 0,
                                          "txCount": 0}, NOW)
        self.assertEqual(self.db.execute("SELECT publics_check FROM proof").fetchone()[0], "pending")
        self.ix.sources, self.ix.state["erigon_head"] = [], 1000
        self.ix.check(self.db, NOW)
        self.assertEqual(self.db.execute("SELECT publics_check FROM proof").fetchone()[0], "unavailable")  # claimed hash now matches
        self.assertEqual(status(self.db, self.k), "reorged")
        self.assertIn("false alarm", self.db.execute("SELECT detail FROM incident").fetchone()[0])

    def test_proof_of_the_replaced_block_is_superseded_not_a_mismatch(self):
        self.db.execute("UPDATE block SET hash=? WHERE number=10", (H("b"),))
        self.db.execute("UPDATE proof SET claimed_hash=?, publics_check='pending'", (H("e"),))
        self.ix.sources = []
        self.ix.check(self.db, NOW)
        self.assertEqual(self.db.execute("SELECT publics_check FROM proof").fetchone()[0], "superseded")


    def span_setup(self, anchor_hash=None):
        import struct
        pv = struct.pack("<IQ", 0x474E5631, 100) + struct.pack("<Q", 9) + bytes.fromhex((anchor_hash or H("a"))[2:]) + bytes(32) \
            + struct.pack("<Q", 11) + bytes.fromhex(H("f")[2:]) + bytes(32)
        pv = "0x" + (pv + bytes(256 - len(pv))).hex()
        self.db.execute("UPDATE block SET hash=? WHERE number=10", (H("b"),))
        block(self.db, 12, H("d"), H("c"))
        self.db.execute("DELETE FROM proof")
        self.db.execute("DELETE FROM incident")
        self.db.execute("""INSERT INTO proof(prover_id,block_number,claimed_hash,is_mock,publics_check,public_values,proof_first,proof_last)
            VALUES('z',10,?,0,'pending',?,10,11)""", (H("b"), pv))
        self.db.execute("""INSERT INTO proof(prover_id,block_number,claimed_hash,is_mock,publics_check,public_values,proof_first,proof_last)
            VALUES('z',11,?,0,'superseded',?,10,11)""", (H("f"), pv))
        self.ix.sources = []
        self.k = f"publics_mismatch:z:10:{H('b')}"

    def row10(self):
        return tuple(self.db.execute("SELECT publics_check, publics_detail FROM proof WHERE block_number=10").fetchone())

    def range_failed(self):
        self.ix.on_event(self.db, "z", {"ts": "2026-12-10T01:54:28.026Z", "stage": "range", "status": "failed", "from": 10, "to": 19,
                                        "attempt": 1, "error": f"reorg_detected: block 11 was replaced ({H('f')} -> {H('c')}) while proving"})

    def test_span_proof_ending_on_a_replaced_block_is_superseded_on_every_block(self):
        self.span_setup()
        self.range_failed()
        self.ix.check(self.db, NOW)
        got = self.row10()
        self.assertEqual(got[0], "superseded")
        self.assertIn("ends at block 11", got[1])
        self.assertIn("range failed event", got[1])

    def test_terminal_mismatch_without_evidence_stays_a_mismatch(self):
        self.span_setup()
        self.ix.check(self.db, NOW)
        self.assertEqual(self.row10()[0], "mismatch")
        self.assertEqual(status(self.db, self.k), "open")

    def test_evidence_after_the_mismatch_closes_it_as_reorged(self):
        self.span_setup()
        self.ix.check(self.db, NOW)
        self.range_failed()
        self.assertEqual(self.row10()[0], "pending")
        self.ix.check(self.db, NOW + 10)
        self.assertEqual(self.row10()[0], "superseded")
        self.assertEqual(self.db.execute("SELECT verification_status FROM proof WHERE block_number=10").fetchone()[0], "unverified")
        self.assertEqual(status(self.db, self.k), "reorged")
        self.assertIn("reported the replacement", self.db.execute("SELECT detail FROM incident WHERE key=?", (self.k,)).fetchone()[0])

    def test_reorged_block_event_is_evidence_too(self):
        self.span_setup()
        self.ix.on_event(self.db, "z", {"ts": "2026-12-10T01:54:28.026Z", "stage": "block", "status": "reorged", "block": 11,
                                        "oldHash": H("f"), "hash": H("c")})
        self.ix.check(self.db, NOW)
        self.assertEqual(self.row10()[0], "superseded")

    def test_other_differences_keep_it_a_mismatch(self):
        self.span_setup(anchor_hash=H("9"))
        self.range_failed()
        self.ix.check(self.db, NOW)
        self.assertEqual(self.row10()[0], "mismatch")

    def test_terminal_near_head_waits_instead_of_recording_a_mismatch(self):
        self.span_setup()
        self.ix.state["erigon_head"] = 15  # 5 past block 10, 4 past the terminal
        self.ix.check(self.db, NOW)
        self.assertEqual(self.row10()[0], "pending")
        self.assertEqual(self.db.execute("SELECT count(*) FROM incident").fetchone()[0], 0)

    def test_backfill_reads_old_events_and_incidents(self):
        import json
        self.span_setup()
        self.ix.check(self.db, NOW)
        self.ix.incident(self.db, "range_failed:z:30-39", "range_failed", "z", 30, 39,
                         f"range failed, attempt 1: reorg_detected: block 35 was replaced ({H('1')} -> {H('2')})", NOW)
        with tempfile.TemporaryDirectory() as d:
            ev = os.path.join(d, "events.jsonl")
            with open(ev, "w") as f:
                f.write(json.dumps({"ts": "2026-12-10T01:54:28Z", "stage": "range", "status": "failed",
                                    "error": f"reorg_detected: block 11 was replaced ({H('f')} -> {H('c')})"}) + "\n")
            self.ix.sources = [{"prover": "z", "events": ev}]
            self.ix.backfill_replaced(self.db)
        self.assertEqual([r[0] for r in self.db.execute("SELECT number FROM replaced_block ORDER BY number")], [11, 35])
        self.assertEqual(self.row10()[0], "pending")

    def test_superseded_member_still_counts_as_missed(self):
        self.span_setup()
        self.range_failed()
        self.ix.check(self.db, NOW)
        self.db.execute("UPDATE block SET timestamp=0")
        self.db.execute("INSERT INTO segment VALUES('z','',10,11)")
        self.ix.provers = ["z"]
        self.ix.missed(self.db, NOW)
        self.assertEqual(tuple(self.db.execute("SELECT block_from, block_to FROM incident WHERE type='missed_blocks'").fetchone()), (10, 11))


class Dropped(unittest.TestCase):
    def test_posted_range_without_a_log_opens_settle_dropped_and_closes_when_it_appears(self):
        db, ix = mkdb(), Fake()
        for col in ("settle_note TEXT", "settle_block INTEGER", "settle_contract TEXT"):
            db.execute("ALTER TABLE aggregate ADD COLUMN " + col)
        db.execute("""INSERT INTO aggregate(prover_id,range_from,range_to,status,tx_hash,settle_note,settle_block,settle_contract,proven_at)
            VALUES('z',11,20,'done','0xab','2 of 2 on Sepolia',500,'0xc',?)""", (NOW - 700,))
        db.execute("INSERT INTO cursor VALUES('chain:11155111:0xc', '530')")
        ix.unconfirmed(db, NOW)
        k = "settle_dropped:11-20"
        self.assertEqual(status(db, k), "open")
        self.assertIn("0xab", db.execute("SELECT detail FROM incident").fetchone()[0])
        db.execute("UPDATE incident SET status='resolved', detail=detail || ' [operator: cause known]'")
        ix.unconfirmed(db, NOW + 30)
        self.assertEqual(status(db, k), "resolved")
        self.assertIn("[operator: cause known]", db.execute("SELECT detail FROM incident").fetchone()[0])
        db.execute("UPDATE incident SET status='open'")
        db.execute("""INSERT INTO settlement(tx_hash,anchor_number,terminal_number,proof_system,status) VALUES('0xcd',10,20,'2of2','confirmed')""")
        ix.unconfirmed(db, NOW + 60)
        self.assertEqual(status(db, k), "resolved")


class Contracts(unittest.TestCase):
    def test_deployment_record_with_reasons_and_on_chain_keys(self):
        import json
        from unittest import mock
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "old"))
            dep = {"rangeVerifier": "0xC", "chainId": 11155111, "deployedAt": "2026-12-09T21:05:03Z", "anchor": {"number": 20},
                   "reason": "continuity: contract terminal 10, range anchor 20"}
            json.dump(dep, open(os.path.join(td, "deployment.json"), "w"))
            json.dump(dict(dep, rangeVerifier="0xB", deployedAt="2026-12-09T20:32:27Z", retiredAt="2026-12-09T21:05:03Z",
                           reason="proven lag 31 blocks exceeds 30"), open(os.path.join(td, "old", "a.json"), "w"))
            ix = Fake()
            ix.settle_src = {"live_dir": td}
            db = mkdb_chains()
            ix.read_deployments(db, NOW)
            got = indexer.contract_list(db)
            self.assertEqual([(d["address"], d["why"], d["anchor"], d["retired_at"] is None) for d in got],
                             [("0xc", "continuity", 20, True), ("0xb", "lag jump", 20, False)])
            ix.state["deployment"] = dep
            ix.cfg = {"settlement_chains": [{"chain_id": 11155111, "rpc": "x"}],
                      "settlement_keys": {"legs": ["zisk"], "zisk": {"programVK": "0x" + "1" * 64}, "threshold": 2}}
            ix.lock = __import__("threading").Lock()
            word = lambda v: "%064x" % v
            answers = {"0x39462f5f": "0x" + word(1), "0x42cde4e8": "0x" + word(2), "0x80959721": "0x" + word(0xab), "0x9a8a0592": "0x" + word(100),
                       "0x2677d2f7" + word(0): "0x" + word(0xfe) + "1" * 64 + "2" * 64 + "0" * 64}
            codes = {"0xC": b"\x60\x80", "0x" + "%040x" % 0xfe: b"\x01", "0x" + "%040x" % 0xef: b"\x02"}
            answers[indexer.selector("zisk()")] = "0x" + word(0xef)
            fake = lambda url, m, p, timeout=10: "0x" + codes[p[0]].hex() if m == "eth_getCode" else answers[p[0]["data"]]  # noqa: E731
            h = lambda b: "0x" + indexer.keccak256(b).hex()  # noqa: E731
            with mock.patch.object(indexer, "rpc", fake):
                ix.read_onchain(None)
            on = ix.state["onchain"]
            self.assertEqual((on["threshold"], on["chain_id"], on["legs"][0]["programVK"], on["match"]), (2, 100, "0x" + "1" * 64, True))
            self.assertEqual((on["multi_code"], on["legs"][0]["verifier_code"], on["legs"][0].get("inner")), (h(b"\x60\x80"), h(b"\x01"), None))
            ix.cfg["settlement_keys"]["zisk"].update(inner="zisk()", verifier_code=h(b"\x01"), inner_code=h(b"\x03"))
            ix.cfg["settlement_keys"]["multi_code"] = h(b"\x60\x80")
            ix.state["onchain"] = None
            with mock.patch.object(indexer, "rpc", fake):
                ix.read_onchain(None)
            on = ix.state["onchain"]
            self.assertEqual((on["legs"][0]["inner"], on["legs"][0]["inner_code"], on["match"], on["diffs"]),
                             ("0x" + "%040x" % 0xef, h(b"\x02"), False, ["zisk inner_code"]))

    def test_fresh_multi_without_code_yet_is_pending_not_a_mismatch(self):
        from unittest import mock
        ix, word = Fake(), lambda v: "%064x" % v
        ix.lock = __import__("threading").Lock()
        h = lambda b: "0x" + indexer.keccak256(b).hex()  # noqa: E731
        ix.state["deployment"] = {"rangeVerifier": "0xC", "chainId": 11155111}
        ix.cfg = {"settlement_chains": [{"chain_id": 11155111, "rpc": "x"}], "onchain_poll_s": 600,
                  "settlement_keys": {"legs": ["zisk"], "zisk": {"verifier_code": h(b"\x01")}, "multi_code": h(b"\x60\x80")}}
        answers = {"0x39462f5f": "0x" + word(1), "0x42cde4e8": "0x" + word(2), "0x80959721": "0x" + word(0xab),
                   "0x9a8a0592": "0x" + word(100), "0x2677d2f7" + word(0): "0x" + word(0xfe) + "1" * 64 + "2" * 64 + "0" * 64}
        codes = {"0xC": "0x", "0x" + "%040x" % 0xfe: "0x01"}
        fake = lambda url, m, p, timeout=10: codes[p[0]] if m == "eth_getCode" else answers[p[0]["data"]]  # noqa: E731
        t = [NOW]
        with mock.patch.object(indexer, "rpc", fake), mock.patch.object(indexer.time, "time", lambda: t[0]):
            ix.read_onchain(None)
            on = ix.state["onchain"]
            self.assertEqual((on["match"], on["diffs"], on.get("pending")), (None, [], True))
            codes["0xC"], t[0] = "0x6080", NOW + 5
            ix.read_onchain(None)
            on = ix.state["onchain"]
            self.assertEqual((on["match"], on["multi_code"], on.get("pending")), (True, h(b"\x60\x80"), None))
            codes["0xC"], t[0] = "0x6081", NOW + 700
            ix.read_onchain(None)
            self.assertEqual((ix.state["onchain"]["match"], ix.state["onchain"]["diffs"]), (False, ["multi_code"]))
            codes["0xC"] = "0x"
            for t[0] in (NOW + 1400, NOW + 2100):
                ix.read_onchain(None)
            self.assertEqual((ix.state["onchain"]["match"], ix.state["onchain"]["diffs"]), (False, ["multi_code"]))

    def test_jsonl_files_merge_and_replaced_contracts_count_as_retired(self):
        import json
        with tempfile.TemporaryDirectory() as td:
            os.makedirs(os.path.join(td, "old"))
            a, b, c, l = ("0x" + x * 40 for x in "abcd")
            json.dump({"rangeVerifier": c, "chainId": 11155111, "deployedAt": "2026-12-09T12:00:00Z", "deployTx": "0x1", "deployBlock": 300},
                      open(os.path.join(td, "deployment.json"), "w"))
            json.dump({"rangeVerifier": a, "chainId": 11155111, "deployedAt": "2026-12-09T10:00:00Z", "deployBlock": 100, "reason": "restart"},
                      open(os.path.join(td, "old", "1.json"), "w"))
            json.dump({"rangeVerifier": l, "chainId": 31337, "deployedAt": "2026-12-09T11:30:00Z"}, open(os.path.join(td, "old", "2.json"), "w"))
            with open(os.path.join(td, "deployments.jsonl"), "w") as f:
                for x in ({"address": b, "chain": "sepolia", "chainId": 11155111, "anchor": 50, "reason": "lag jump", "tx": "0x2", "gas": 6397980,
                           "deployedAt": "2026-12-09T11:00:00Z"}, {"address": b, "retiredAt": "2026-12-09T12:00:00Z"},
                          {"address": c, "chainId": 11155111, "reason": "failed range", "gas": 7, "deployedAt": "2026-12-09T12:00:00Z"}):
                    f.write(json.dumps(x) + "\n")
                f.write("not json\n")
            ix, db = Fake(), mkdb_chains()
            ix.settle_src = {"live_dir": td}
            ix.read_deployments(db, NOW)
            rows = {d["address"]: d for d in indexer.contract_list(db, [11155111])}
            self.assertEqual([d["address"] for d in indexer.contract_list(db, [11155111])], [c, b, a])
            self.assertEqual((rows[a]["retired_at"], rows[a]["retired_inferred"], rows[a]["scan"]["retire_block"]),
                             (indexer.ts("2026-12-09T11:00:00Z"), True, None))
            self.assertEqual((rows[b]["retired_inferred"], rows[b]["scan"]["retire_block"], rows[b]["deploy_gas"], rows[b]["anchor"]), (False, 300, 6397980, 50))
            self.assertEqual((rows[c]["retired_at"], rows[c]["reason"], rows[c]["deploy_gas"], rows[c]["deploy_block"], rows[c]["source"]),
                             (None, "failed range", 7, 300, "deployments.jsonl and files"))
            self.assertEqual(len(indexer.contract_list(db)), 4)

    def test_retired_contract_scanned_past_retirement_then_rebuilt_from_record(self):
        import json
        from unittest import mock
        with tempfile.TemporaryDirectory() as td:
            old, cur = "0x" + "aa" * 20, "0x" + "bb" * 20
            with open(os.path.join(td, "deployments.jsonl"), "w") as f:
                f.write(json.dumps({"address": old, "chainId": 11155111, "tx": "0x01", "deployedAt": "2026-12-09T10:00:00Z", "deployBlock": 100}) + "\n")
                f.write(json.dumps({"address": cur, "chainId": 11155111, "tx": "0x02", "deployedAt": "2026-12-09T11:00:00Z", "deployBlock": 200}) + "\n")
            log = {"topics": [indexer.RANGE_VERIFIED_MULTI_TOPIC, "0x%064x" % 9, "0x%064x" % 19], "blockNumber": hex(150), "logIndex": "0x0",
                   "blockTimestamp": "0x10", "blockHash": H("e"), "transactionHash": H("1"),
                   "data": "0x" + "11" * 32 + "22" * 32 + "33" * 32 + "%064x" % 3 + "%064x" % 0}
            head = {"n": 230}

            def rpc(url, method, params, timeout=10):
                if method == "eth_getLogs":
                    q = params[0]
                    return [log] if q["address"] == old and int(q["fromBlock"], 16) <= 150 <= int(q["toBlock"], 16) else []
                return {"eth_blockNumber": hex(head["n"]), "eth_getTransactionReceipt": {"gasUsed": "0x1", "status": "0x1", "blockNumber": "0x64"}}[method]
            for rebuild in (False, True):
                ix, db = Fake(), mkdb_chains()
                ix.settle_src = {"live_dir": td}
                ix.cfg = {"settlement_chains": [{"name": "Sepolia", "chain_id": 11155111, "rpc": "https://x", "contracts": []}]}
                ix.read_deployments(db, NOW)
                head["n"] = 230
                with mock.patch.object(indexer, "rpc", rpc):
                    ix.read_settle_chains(db)
                    done = lambda: db.execute("SELECT scan_done FROM contract WHERE address=?", (old,)).fetchone()[0]
                    self.assertEqual((done(), [c["address"] for c in ix.settle_contracts(db)]), (0, [cur, old]))
                    head["n"], ix.state["settle_polled"] = 300, 0
                    ix.read_settle_chains(db)
                self.assertEqual((done(), [c["address"] for c in ix.settle_contracts(db)]), (1, [cur]))
                got = indexer.contract_list(db, [11155111])
                self.assertEqual([(d["address"], d["ranges"], d["first_block"], d["last_block"]) for d in got], [(cur, 0, None, None), (old, 1, 10, 19)])


class SettlementReorg(unittest.TestCase):
    """A Sepolia reorg after the RangeVerified log was read sends the range back to confirming, then to the dropped path."""

    def setUp(self):
        from unittest import mock
        self.db, self.ix = mkdb_chains(), Fake()
        self.ix.settle_src = None
        self.addr = "0x" + "aa" * 20
        self.ix.cfg = {"settlement_chains": [{"name": "Sepolia", "chain_id": 11155111, "rpc": "https://x",
                                              "contracts": [{"address": self.addr, "from_block": 100}]}]}
        self.chain = {"head": 182, "blocks": {150: H("e")}, "logs": {150: H("e")}, "receipt": H("e")}
        self.calls = []
        p = mock.patch.object(indexer, "rpc", self.rpc)
        p.start()
        self.addCleanup(p.stop)
        self.db.execute("""INSERT INTO aggregate(prover_id,range_from,range_to,status,tx_hash,proven_at,settle_note,settle_block,settle_contract)
            VALUES('z',10,19,'done',?, ?, '2 of 2 on Sepolia', 150, ?)""", (H("1"), NOW - 3600, self.addr))

    def rpc(self, url, method, params, timeout=10):
        self.calls.append(method)
        c = self.chain
        if method == "eth_blockNumber":
            return hex(c["head"])
        if method == "eth_getBlockByNumber":
            return {"hash": c["blocks"].get(int(params[0], 16), H("0")), "timestamp": "0x10"}
        if method == "eth_getTransactionReceipt":
            return {"gasUsed": "0x1", "status": "0x1", "blockHash": c["receipt"]} if c["receipt"] else None
        lo, hi = int(params[0]["fromBlock"], 16), int(params[0]["toBlock"], 16)
        return [{"topics": [indexer.RANGE_VERIFIED_MULTI_TOPIC, "0x%064x" % 9, "0x%064x" % 19], "blockNumber": hex(bn), "logIndex": "0x0",
                 "blockHash": bh, "transactionHash": H("1"), "data": "0x" + "11" * 32 + "22" * 32 + "33" * 32 + "%064x" % 3 + "%064x" % 0}
                for bn, bh in c["logs"].items() if lo <= bn <= hi]

    def poll(self):
        self.ix.state["settle_polled"] = 0
        self.ix.read_settle_chains(self.db)

    def row(self):
        r = self.db.execute("SELECT anvil_block, block_hash, status FROM settlement").fetchone()
        return tuple(r) if r else None

    def test_replaced_block_rereads_the_log_on_the_new_chain(self):
        self.poll()
        self.assertEqual(self.row(), (150, H("e"), "confirmed"))
        self.chain.update(blocks={150: H("f"), 152: H("9")}, logs={152: H("9")}, receipt=H("9"))
        self.poll()
        self.assertIsNone(self.row())
        self.assertEqual(status(self.db, f"settlement_reorged:{H('1')}:{H('e')}"), "reorged")
        self.assertEqual(self.db.execute("SELECT value FROM cursor WHERE name=?", ("chain:11155111:" + self.addr,)).fetchone()[0], "149")
        self.poll()
        self.assertEqual(self.row(), (152, H("9"), "confirmed"))
        self.assertEqual(self.ix.state["settle_reorged"], 1)

    def test_log_gone_for_good_fails_as_dropped(self):
        self.poll()
        self.chain.update(blocks={150: H("f")}, logs={}, receipt=None)
        self.poll()
        self.poll()
        self.assertIsNone(self.row())
        self.ix.unconfirmed(self.db, NOW)
        self.assertEqual(status(self.db, "settle_dropped:10-19"), "open")

    def test_a_contract_the_rpc_refuses_does_not_stop_the_others(self):
        bad = "0x" + "bb" * 20
        self.ix.cfg["settlement_chains"][0]["contracts"].insert(0, {"address": bad, "from_block": 1})
        rpc = self.rpc

        def pruned(url, method, params, timeout=10):
            if method == "eth_getLogs" and params[0]["address"] == bad:
                raise RuntimeError("eth_getLogs: pruned history unavailable")
            return rpc(url, method, params, timeout)
        from unittest import mock
        with mock.patch.object(indexer, "rpc", pruned):
            self.poll()
        self.assertEqual(self.row(), (150, H("e"), "confirmed"))
        self.assertIn("pruned", self.ix.state["errors"]["sepolia:" + bad])

    def test_lagging_node_and_deep_logs_are_left_alone(self):
        self.poll()
        self.chain["blocks"] = {150: H("f")}
        self.poll()
        self.assertEqual(self.row(), (150, H("e"), "confirmed"))
        self.chain["head"] = 150 + 64 + 1
        self.calls.clear()
        self.poll()
        self.assertNotIn("eth_getBlockByNumber", self.calls)


class Resolve(unittest.TestCase):
    def setUp(self):
        self.db, self.ix = mkdb(), Fake()

    def test_missed_blocks_records_skipped_span(self):
        self.ix.incident(self.db, "missed:p:5", "missed_blocks", "p", 5, 9, "d", NOW)
        i = self.db.execute("SELECT id FROM incident").fetchone()[0]
        resolve.resolve(self.db, i, "prover paused", NOW)
        self.assertEqual(status(self.db, "missed:p:5"), "resolved")
        self.assertEqual(tuple(self.db.execute("SELECT prover_id, first_block, last_block FROM skipped_span").fetchone()), ("p", 5, 9))

    def test_recheck_requeues_proof_and_publics_mismatch_can_reopen(self):
        k = f"publics_mismatch:p:7:{H('d')}"
        self.db.execute("INSERT INTO proof(prover_id, block_number, claimed_hash, publics_check) VALUES('p',7,?,'mismatch')", (H("d"),))
        block(self.db, 6, H("a"), H("0"))
        self.ix.incident(self.db, k, "publics_mismatch", "p", 7, 7, "d", NOW)
        i = self.db.execute("SELECT id FROM incident").fetchone()[0]
        resolve.resolve(self.db, i, "stale parent", NOW, recheck=True)
        self.assertEqual(self.db.execute("SELECT publics_check FROM proof").fetchone()[0], "pending")
        self.assertIsNone(self.db.execute("SELECT fetched_at FROM block").fetchone()[0])
        self.assertEqual(status(self.db, k), "resolved")
        self.ix.incident(self.db, k, "publics_mismatch", "p", 7, 7, "d", NOW + 1)
        self.assertEqual(status(self.db, k), "open")

    def test_unknown_or_closed_incident_and_empty_reason_refused(self):
        with self.assertRaises(SystemExit):
            resolve.resolve(self.db, 99, "x", NOW)
        self.ix.incident(self.db, "missed:p:5", "missed_blocks", "p", 5, 9, "d", NOW)
        with self.assertRaises(SystemExit):
            resolve.resolve(self.db, 1, " ", NOW)


class MissedRetiredAndStatic(unittest.TestCase):
    def setUp(self):
        self.db, self.ix = mkdb(), Fake()
        self.db.execute("ALTER TABLE proof ADD COLUMN run TEXT DEFAULT ''")
        for n in range(1, 21):
            block(self.db, n, H("%x" % (n % 16)), H("0"))
        for n in (1, 2, 4, 5):
            self.db.execute("INSERT INTO proof(prover_id,block_number,claimed_hash,run,publics_check) VALUES(?,?,?,?,'match')",
                            ("old", n, H("%x" % n), "R"))

    def run_pass(self, cfg, static=False):
        self.ix.cfg = cfg
        self.ix.sources = [{"prover": "old", "run": "R", "static": static}]
        self.ix.provers = ["old"]
        self.ix.segments(self.db)
        self.ix.missed(self.db, NOW)
        return [tuple(r) for r in self.db.execute("SELECT block_from, block_to, status FROM incident ORDER BY id")]

    def test_live_prover_gap_grows_to_the_head(self):
        self.assertEqual(self.run_pass({}), [(3, 3, "open"), (6, 20, "open")])

    def test_retired_prover_gets_none_and_open_ones_close_with_a_note(self):
        self.run_pass({})
        self.assertEqual(self.run_pass({"retired_provers": ["old"]}), [(3, 3, "resolved"), (6, 20, "resolved")])
        self.assertIn("retired", self.db.execute("SELECT detail FROM incident").fetchone()[0])
        self.assertEqual(self.db.execute("SELECT last_block FROM segment").fetchone()[0], 5)
        self.run_pass({"retired_provers": ["old"]})
        self.assertEqual(self.db.execute("SELECT count(*) FROM incident WHERE status='open'").fetchone()[0], 0)

    def test_static_source_ends_at_its_last_proof(self):
        self.assertEqual(self.run_pass({}, static=True), [(3, 3, "open")])


class LagEpisode(unittest.TestCase):
    """One lag episode is one loop_behind incident; the loop's "behind:" warning annotates it."""

    def setUp(self):
        import json
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db, self.ix = mkdb(), Fake()
        self.ix.settle_src = {"prover": "z", "live_dir": self.tmp.name}
        self.ix.lock = __import__("threading").Lock()
        self.json = json

    def status(self, behind, at):
        self.json.dump({"behind": behind, "behindReason": "proven lag growing" if behind else "", "provenHead": 50},
                       open(os.path.join(self.tmp.name, "status.json"), "w"))
        self.ix.read_status(self.db, at)

    def warn(self, at, run="TP", msg="behind: proven lag growing: minimum 3 blocks"):
        iso = indexer.datetime.datetime.fromtimestamp(at, indexer.datetime.timezone.utc).isoformat().replace("+00:00", "Z")
        self.ix.on_event(self.db, "z", {"ts": iso, "stage": "loop", "status": "warning", "message": msg, "settledTerminal": 40}, run)

    def rows(self):
        return [tuple(r) for r in self.db.execute("SELECT type, status FROM incident ORDER BY id")]

    def test_status_first_then_warning(self):
        self.status(True, NOW)
        self.warn(NOW - 1)
        self.assertEqual(self.rows(), [("loop_behind", "open")])
        self.assertIn("range prover warned at", self.db.execute("SELECT detail FROM incident").fetchone()[0])
        self.status(False, NOW + 100)
        self.assertEqual(self.rows(), [("loop_behind", "resolved")])

    def test_warning_first_then_status_reopens_the_same_incident(self):
        self.warn(NOW)
        self.status(True, NOW + 4)
        self.assertEqual(self.rows(), [("loop_behind", "open")])
        self.warn(NOW + 300)
        self.assertEqual(self.rows(), [("loop_behind", "open")])
        self.assertEqual(self.db.execute("SELECT detail FROM incident").fetchone()[0].count("range prover warned at"), 2)

    def test_lone_warning_without_status_opens_loop_behind_closed_by_a_done_range(self):
        self.ix.settle_src = {"prover": "other"}
        self.warn(NOW, run="")
        self.assertEqual(self.rows(), [("loop_behind", "open")])
        self.ix.on_event(self.db, "z", {"ts": "2027-01-15T08:01:00Z", "stage": "range", "status": "done", "from": 1, "to": 10})
        self.assertEqual(self.rows(), [("loop_behind", "resolved")])

    def test_other_warnings_stay_loop_warning(self):
        self.warn(NOW, msg="settling 2 of 2 on sepolia")
        self.assertEqual(self.rows(), [("loop_warning", "resolved")])


class VerificationStatus(unittest.TestCase):
    """No host verifier: a range proof is verified on L1 by its RangeVerified log, its block proofs through it."""

    def setUp(self):
        self.db, self.ix = mkdb(), Fake()
        for col in ("proof_first INTEGER", "proof_last INTEGER", "prover_verified INTEGER"):
            self.db.execute("ALTER TABLE proof ADD COLUMN " + col)
        for col in ("chain TEXT", "chain_id INTEGER"):
            self.db.execute("ALTER TABLE settlement ADD COLUMN " + col)
        self.db.execute("""INSERT INTO aggregate(prover_id,range_from,range_to,is_mock,status,tx_hash,publics_check,verification_status)
            VALUES('z',11,20,0,'done','0xAB','match','unverified')""")
        for f, l in ((11, 15), (16, 20), (19, 23)):
            for n in range(f, l + 1):
                self.db.execute("""INSERT INTO proof(prover_id,block_number,claimed_hash,is_mock,publics_check,verification_status,
                    proof_first,proof_last,superseded) VALUES('z',?,?,0,'match','unverified',?,?,0)""", (n, H("%x" % (n % 16)) + str(f), f, l))
        self.db.execute("""INSERT INTO proof(prover_id,block_number,claimed_hash,is_mock,publics_check,verification_status,superseded)
            VALUES('other',12,'x',0,'match','unverified',0)""")
        self.db.execute("""INSERT INTO proof(prover_id,block_number,claimed_hash,is_mock,publics_check,verification_status,superseded)
            VALUES('z',13,'m',1,'match','mock',0)""")

    def settle(self, check="match", tx="0xab"):
        self.db.execute("""INSERT INTO settlement(tx_hash,contract,anchor_number,terminal_number,proof_system,status,terminal_check,chain,chain_id)
            VALUES(?,'0xc',10,20,'2of2','confirmed',?,'Sepolia',11155111)""", (tx, check))

    def got(self):
        a = self.db.execute("SELECT verification_status, verification_detail FROM aggregate").fetchone()
        ps = {}
        for r in self.db.execute("SELECT verification_status, count(*) FROM proof GROUP BY 1"):
            ps[r[0]] = r[1]
        return a[0], ps, a[1]

    def test_no_log_nothing_verified(self):
        self.ix.verify_onchain(self.db, NOW)
        self.assertEqual(self.got()[:2], ("unverified", {"unverified": 16, "mock": 1}))

    def test_log_verifies_the_range_and_the_block_proofs_inside_it(self):
        self.settle()
        self.ix.verify_onchain(self.db, NOW)
        st, ps, detail = self.got()
        self.assertEqual((st, ps), ("verified_l1", {"verified_via_range": 10, "unverified": 6, "mock": 1}))
        self.assertIn("Sepolia", detail)
        self.assertIn("0xab", detail)
        d = self.db.execute("SELECT verification_detail FROM proof WHERE verification_status='verified_via_range'").fetchone()[0]
        self.assertIn("inside range proof 11 to 20", d)

    def test_another_transaction_or_a_terminal_mismatch_is_no_evidence(self):
        self.settle(tx="0xcd")
        self.settle(check="mismatch", tx="0xab")
        self.db.execute("UPDATE settlement SET tx_hash='0xab2' WHERE tx_hash='0xcd'")
        self.ix.verify_onchain(self.db, NOW)
        self.assertEqual(self.got()[0], "unverified")

    def test_evidence_gone_requeues_the_check(self):
        self.settle()
        self.ix.verify_onchain(self.db, NOW)
        self.db.execute("UPDATE settlement SET terminal_check='mismatch'")
        self.ix.verify_onchain(self.db, NOW + 60)
        self.assertEqual(self.db.execute("SELECT publics_check FROM aggregate").fetchone()[0], "pending")
        self.assertEqual(self.db.execute("SELECT count(*) FROM proof WHERE publics_check='pending'").fetchone()[0], 10)

    def test_each_leg_names_its_own_prover(self):
        db, ix = mkdb(), Fake()
        ix.sources = []
        for n in (10, 20):
            block(db, n, H("%x" % n), H("0"))
        for pr in ("zilkworm-zisk", "zilkworm-airbender"):
            db.execute("""INSERT INTO aggregate(prover_id,range_from,range_to,backend,is_mock,status,publics_check)
                VALUES(?,11,20,'zisk',0,'done','pending')""", (pr,))
        ix.check(db, NOW)
        got = dict(db.execute("SELECT prover_id, verification_detail FROM aggregate").fetchall())
        self.assertTrue(got["zilkworm-zisk"].startswith("real proof (zisk);"), got)
        self.assertTrue(got["zilkworm-airbender"].startswith("real proof (airbender);"), got)
        p = {"prover_id": "zilkworm-airbender-block", "backend": "zisk", "is_mock": 0, "public_values": None, "proof_path": None, "prover_verified": None}
        self.assertIn("(airbender)", ix.unchecked(p)[1])
        self.assertIn("(zisk)", ix.unchecked(dict(p, prover_id="unknown"))[1])

    def test_default_status_says_why(self):
        st, d = indexer.verify_proof("block", 0, "zisk", None, None)
        self.assertEqual(st, "unverified")
        self.assertIn("no host verifier", d)


if __name__ == "__main__":
    unittest.main()


class TwoOfTwoSettlement(unittest.TestCase):
    """GnosisRangeVerifierMulti logs land in the settlement table as 2of2."""

    def test_multi_log_is_read_next_to_the_single_leg_log(self):
        db, ix = mkdb(), Fake()
        ix.anvil, ix.lock = "http://127.0.0.1:1", __import__("threading").Lock()
        ix.state["deployment"] = {"rangeVerifier": "0x" + "dd" * 20}
        multi = {"topics": [indexer.RANGE_VERIFIED_MULTI_TOPIC, "0x%064x" % 4, "0x%064x" % 14], "blockNumber": "0x5",
                 "logIndex": "0x0", "transactionHash": H("e"),
                 "data": "0x" + "11" * 32 + "22" * 32 + "33" * 32 + "%064x" % 3 + "%064x" % 1}
        seen = []

        def rpc(url, method, params, timeout=10):
            seen.append((method, params))
            return {"eth_blockNumber": "0x5", "eth_getLogs": [multi], "eth_getBlockByNumber": {"timestamp": "0x10"},
                    "eth_getTransactionReceipt": {"gasUsed": "0x3900000", "status": "0x1"}}[method]
        orig, indexer.rpc = indexer.rpc, rpc
        try:
            ix.read_anvil(db)
        finally:
            indexer.rpc = orig
        logs = [p for m, p in seen if m == "eth_getLogs"][0][0]
        self.assertEqual(logs["topics"], [[indexer.RANGE_VERIFIED_TOPIC, indexer.RANGE_VERIFIED_MULTI_TOPIC]])
        r = db.execute("SELECT anchor_number, terminal_number, terminal_hash, is_aggregate, proof_system, status FROM settlement").fetchone()
        self.assertEqual(tuple(r), (4, 14, "0x" + "22" * 32, 1, "2of2", "confirmed"))
        single = {"topics": [indexer.RANGE_VERIFIED_TOPIC], "data": "0x" + "00" * 96 + "%064x" % 1 + b"zisk".hex() + "00" * 28}
        self.assertEqual(indexer.range_log_fields(single)[1:], (1, "zisk"))


class PublicLoopSettlement(unittest.TestCase):
    """Test mode on a public chain: the tracker follows every Multi the loop deploys."""

    def setUp(self):
        import json
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        live = os.path.join(self.tmp.name, "live")
        os.makedirs(os.path.join(live, "old"))

        def rec(a, b, reason, **kw):
            return dict(chainId=11155111, rangeVerifier=a, deployTx="0x" + b * 32, deployBlock=100, reason=reason,
                        anchor={"number": 5}, **kw)
        json.dump(rec("0x" + "aa" * 20, "a1", "jump", deployedAt="2026-12-08T10:00:00Z"), open(os.path.join(live, "deployment.json"), "w"))
        json.dump(rec("0x" + "bb" * 20, "b1", "start", deployedAt="2026-12-08T09:00:00Z", retiredAt="2026-12-08T10:00:00Z"),
                  open(os.path.join(live, "old", "deployment.1.json"), "w"))
        json.dump(rec("0x" + "cc" * 20, "c1", "start", deployedAt="2019-12-31T00:00:00Z", retiredAt="2020-01-01T00:00:00Z"),
                  open(os.path.join(live, "old", "deployment.0.json"), "w"))
        json.dump(dict(chainId=31337, rangeVerifier="0x" + "dd" * 20, anchor={"number": 1}),
                  open(os.path.join(live, "old", "deployment.2.json"), "w"))
        self.ix = Fake()
        self.ix.settle_src = {"live_dir": live}
        self.ix.cfg = {"settlement_chains": [{"name": "Sepolia", "chain_id": 11155111, "rpc": "https://x",
                                              "explorer_tx": "https://e/tx/<hash>", "contracts": []}]}

    def test_current_and_unfinished_retired_contracts_are_scanned(self):
        db = mkdb_chains()
        self.ix.read_deployments(db, NOW)
        db.execute("UPDATE contract SET scan_done=1 WHERE address=?", ("0x" + "cc" * 20,))
        cs = self.ix.settle_contracts(db)
        self.assertEqual([(c["address"][:4], c["label"], c["retired"]) for c in cs],
                         [("0xaa", "2 of 2 Multi (jump)", False), ("0xbb", "2 of 2 Multi (start)", True)])
        self.assertEqual((cs[0]["from_block"], cs[0]["deployed_tx"], cs[0]["chain"]), (100, "0x" + "a1" * 32, "Sepolia"))

    def test_settle_notes(self):
        self.assertEqual(indexer.settle_note({"status": "skipped", "reason": "skipped: gas price 0.06 gwei > cap 0.05 gwei"}),
                         "skipped: gas price 0.06 gwei > cap 0.05 gwei")
        self.assertEqual(indexer.settle_note({"status": "queued", "chain": "sepolia"}), "queued for sepolia")
        self.assertEqual(indexer.settle_note({"status": "done", "chainId": 11155111, "chain": "sepolia", "threshold": 2}),
                         "2 of 2 on Sepolia")
        self.assertIsNone(indexer.settle_note({"status": "done", "chainId": 31337}))

    def test_anvil_reader_ignores_a_public_deployment(self):
        self.ix.anvil = "http://127.0.0.1:9"
        self.ix.state["deployment"] = {"chainId": 11155111, "rangeVerifier": "0x" + "aa" * 20}
        self.assertIsNone(self.ix.read_anvil(None))
