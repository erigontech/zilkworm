#!/usr/bin/env python3
"""Unit tests for reorged incidents and the operator resolve CLI: python3 -m unittest test_incidents."""
import os
import sqlite3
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


def block(db, n, h, parent, fetched=1.0):
    db.execute("INSERT INTO block VALUES(?,?,?,?,?,?,?,?)", (n, h, parent, H("0"), 0, 0, 0, fetched))


def status(db, key):
    return db.execute("SELECT status FROM incident WHERE key=?", (key,)).fetchone()[0]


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
