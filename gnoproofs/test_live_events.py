#!/usr/bin/env python3
"""A recorded slice of live loop and Airbender events through the indexer: python3 -m unittest test_live_events.
A field the tracker reads (docs/rollup/events.md) that the loop renames fails here."""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import eez  # noqa: E402
import indexer  # noqa: E402
import ranges  # noqa: E402
import server  # noqa: E402

FIX = os.path.join(HERE, "fixtures")
Z, AB = "zilkworm-zisk", "zilkworm-airbender"


def lines(name):
    return [json.loads(x) for x in open(os.path.join(FIX, name))]


class LiveSlice(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.srcs = [{"prover": Z, "run": "TP", "events": os.path.join(FIX, "live_events.jsonl"), "spans": True, "aggregates": True},
                    {"prover": AB, "run": "AB2", "events": os.path.join(FIX, "live_airbender_events.jsonl"), "spans": True, "aggregates": True}]
        cfg = {"db": os.path.join(cls.tmp.name, "t.sqlite"), "run_dir": cls.tmp.name, "sources": cls.srcs}
        cls.ix = indexer.Indexer(cfg)
        cls.db = indexer.connect(cfg["db"])
        for s in cls.srcs:
            cls.ix.read_events(cls.db, s)
        cls.db.commit()
        cls.ev, cls.ab = lines("live_events.jsonl"), lines("live_airbender_events.jsonl")

    @classmethod
    def tearDownClass(cls):
        cls.db.close()
        cls.tmp.cleanup()

    def q(self, sql, *a):
        return self.db.execute(sql, a).fetchall()

    def test_every_line_parses_and_no_local_path_or_host(self):
        raw = open(os.path.join(FIX, "live_events.jsonl")).read() + open(os.path.join(FIX, "live_airbender_events.jsonl")).read()
        self.assertEqual((len(self.ev), len(self.ab)), (300, 150))
        for bad in ("/home/", "/root/", "/tmp/", "127.0.0.1", "localhost"):
            self.assertNotIn(bad, raw)

    def test_zisk_ranges_have_settlement_and_work(self):
        done = {(e["from"], e["to"]) for e in self.ev if e.get("stage") == "range" and e.get("status") == "done"}
        rows = self.q("""SELECT * FROM aggregate WHERE prover_id=? AND status='done'""", Z)
        self.assertEqual({(r["range_from"], r["range_to"]) for r in rows}, done)
        settled = {(e["from"], e["to"]) for e in self.ev if e.get("stage") == "settle" and e.get("status") == "done"}
        read = {(e["from"], e["to"]) for e in self.ev if e.get("stage") == "witness" and e.get("status") == "done"}
        for r in rows:
            sr = json.loads(r["stage_real"])
            self.assertTrue(r["total_ms"] and r["durations"] and r["gas_used"] and r["tx_count"], dict(r))
            self.assertTrue({"fold", "wrap", "calldata", "settle"} <= set(sr), sr)
            self.assertTrue(r["folds"] is not None and r["wrapper"] and r["calldata_bytes"], dict(r))
            self.assertTrue(r["witness_bytes"] or (r["range_from"], r["range_to"]) not in read, dict(r))
            if (r["range_from"], r["range_to"]) in settled:
                self.assertEqual((r["settle_note"], r["settle_contract"][:6]), ("2 of 2 on Sepolia", "0x7ac9"))
                self.assertTrue(r["tx_hash"] and r["settle_gas"] and r["settle_block"] and r["terminal_hash"], dict(r))
                self.assertEqual(set(sr["settle"]["breakdown"]), {"submitMs", "confirmMs"})

    def test_block_proofs_carry_span_time_and_hardware(self):
        n = sum(1 for e in self.ev if e.get("stage") == "block" and e.get("status") == "proven")
        rows = self.q("SELECT * FROM proof WHERE prover_id=?", Z)
        self.assertEqual(len(rows), n)
        for r in rows:
            self.assertTrue(r["proof_first"] and r["proof_last"] and r["proof_blocks"] and r["proof_prove_ms"] and r["steps"], dict(r))
            self.assertTrue(r["is_mock"] == 0 and r["gpu"] is not None and r["tool"] and r["hardware_id"], dict(r))
        self.assertNotIn("host:", json.dumps(server.scrub([dict(r) for r in rows])))

    def test_airbender_ranges_with_batches_publics_and_work(self):
        rows = self.q("SELECT * FROM aggregate WHERE prover_id=? AND status='done'", AB)
        self.assertEqual(len(rows), sum(1 for e in self.ab if e.get("stage") == "range" and e.get("status") == "done"))
        for r in rows:
            w = json.loads(r["work"])
            sr = json.loads(r["stage_real"])
            self.assertTrue(w.get("chainMs") and len(w.get("batchMs") or []) >= 2 and w.get("wrapMs"), w)
            self.assertTrue(ranges.gpu_work_ms("airbender", w), w)
            self.assertTrue(r["public_values"] and indexer.decode_publics(r["public_values"])["schemaOk"], dict(r))
            self.assertTrue((sr["wrap"]["remoteStageMs"] or {}).get("l1Wrap") and sr["wrap"]["proofBytes"], sr)
            self.assertTrue(sr["wrap"]["at"] < r["proven_at"], sr)
        spans = self.q("SELECT count(*) FROM span_publics WHERE prover_id=?", AB)[0][0]
        self.assertEqual(spans, sum(1 for e in self.ab if e.get("stage") == "batch" and e.get("status") == "done"))
        blocks = self.q("SELECT count(*), sum(public_values IS NOT NULL) FROM proof WHERE prover_id=?", AB)[0]
        self.assertEqual(blocks[0], sum(1 for e in self.ab if e.get("stage") == "block" and e.get("status") == "proven"))
        self.assertGreater(blocks[1], 0)

    def test_no_incident_from_a_healthy_slice(self):
        self.assertEqual(self.q("SELECT type, detail FROM incident WHERE status='open'"), [])


class Percentile(unittest.TestCase):
    def test_one_nearest_rank_definition(self):
        for f in (ranges.pctl, server.pct, eez.pct):
            self.assertEqual((f([1, 2, 3, 4], .5), f([4, 1, 3, 2], .9), f([5], .99), f([], .5), f([None, 7, 3], .5)), (2, 4, 5, None, 3))


if __name__ == "__main__":
    unittest.main()
