#!/usr/bin/env python3
"""Fixture test for pool_warm_report.py: a tiny synthetic log, stdlib only."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pool_warm_report as pwr  # noqa: E402

NOISE = 'stdout: {"stub_fault":"unresolved","owner":"0x00"}\n'
TXPOOL = "txpool pending=1 blobs=0 accepted=1 rejected=0 included=0\n"

DUMP_100 = ('stdout: {"pool_warm_dump":{"head":100,"n":10,"senders":3,"gas":1000000,"e":['
            '["aaaa00000001",10,900,100000,0],["aaaa00000001",11,800,100000,0],'
            '["aaaa00000001",12,700,100000,1],["aaaa00000001",13,600,100000,1],'
            '["aaaa00000001",14,500,100000,2],["bbbb00000002",20,400,100000,3],'
            '["bbbb00000002",21,300,100000,3],["bbbb00000002",22,200,100000,5],'
            '["cccc00000003",30,100,100000,9],["cccc00000003",31,50,100000,17]]}}\n')
VALID_101 = 'stdout: {"newPayload":"VALID","block":101,"arrival_lag_ms":10,"exec_ms":5,"gas":50000}\n'
LANDED_100 = ('stdout: {"pool_warm_landed":{"head":101,"dump_head":100,"n":10,"gone":4,'
              '"idx":[0,1,5,9]}}\n')
DUMP_102 = ('stdout: {"pool_warm_dump":{"head":102,"n":1,"senders":1,"gas":21000,'
            '"e":[["dddd00000004",40,10,21000,0]]}}\n')
VALID_103 = 'stdout: {"newPayload":"VALID","block":103,"arrival_lag_ms":10,"exec_ms":5,"gas":21000}\n'
LANDED_102 = ('stdout: {"pool_warm_landed":{"head":103,"dump_head":102,"n":1,"gone":0,'
              '"idx":[]}}\n')
DUMP_104 = ('stdout: {"pool_warm_dump":{"head":104,"n":1,"senders":1,"gas":21000,'
            '"e":[["eeee00000005",50,10,21000,0]]}}\n')
DUMP_250 = ('stdout: {"pool_warm_dump":{"head":250,"n":2,"senders":1,"gas":42000,"e":['
            '["aaaa00000001",60,10,21000,0],["aaaa00000001",61,10,21000,1]]}}\n')
VALID_251 = 'stdout: {"newPayload":"VALID","block":251,"arrival_lag_ms":1,"exec_ms":1,"gas":42000}\n'
LANDED_250 = 'stdout: {"pool_warm_landed":{"head":251,"dump_head":250,"n":2,"gone":1,"idx":[0]}}\n'


def write_log(lines):
    fd, path = tempfile.mkstemp(suffix=".log")
    with os.fdopen(fd, "w") as f:
        f.write("".join(lines))
    return path


class PoolWarmReportTest(unittest.TestCase):
    def setUp(self):
        self.path = write_log([NOISE, TXPOOL, DUMP_100, VALID_101, LANDED_100,
                               DUMP_102, VALID_103, LANDED_102, DUMP_104, TXPOOL])
        with open(self.path, "rb") as f:
            self.pairs, pending, unpaired, dups, _ = pwr.collect(f, 0)
        self.meta_pending = pending
        self.agg = pwr.aggregate(self.pairs)

    def tearDown(self):
        os.unlink(self.path)

    def test_extract_json_skips_prefix(self):
        obj = pwr.extract_json(DUMP_100)
        self.assertEqual(obj["pool_warm_dump"]["head"], 100)
        self.assertIsNone(pwr.extract_json(TXPOOL))

    def test_pairs(self):
        self.assertEqual(len(self.pairs), 2)
        self.assertEqual(self.meta_pending, [104])  # dumped after the last landed line
        self.assertEqual(self.agg["total_entries"], 11)
        self.assertEqual(self.agg["total_landed"], 4)

    def test_rank_deciles(self):
        # pair 1 (n=10): one entry per decile, landed ranks 0,1,5,9; pair 2 (n=1): decile 9
        self.assertEqual(self.agg["decile_landed"], [1, 1, 0, 0, 0, 1, 0, 0, 0, 1])
        self.assertEqual(self.agg["decile_entries"], [1, 1, 1, 1, 1, 1, 1, 1, 1, 2])

    def test_senders(self):
        top = dict(self.agg["top_senders"])
        self.assertEqual(top["aaaa00000001"], 5)
        self.assertEqual(self.agg["sender_landed"]["aaaa00000001"], 2)
        self.assertEqual(self.agg["sender_landed"]["bbbb00000002"], 1)
        hist = self.agg["sender_hist"]
        self.assertEqual(hist["1"], (1, 1, 0))    # dddd, never landed
        self.assertEqual(hist["2-4"], (2, 5, 2))  # bbbb(3) + cccc(2)
        self.assertEqual(hist["5-16"], (1, 5, 2))
        self.assertNotIn("17+", hist)

    def test_age_buckets(self):
        # pair 1: ages 0,0,1,1,2,3,3,5,9,17; pair 2: age 0, not landed
        self.assertEqual(self.agg["age_entries"]["0"], 3)
        self.assertEqual(self.agg["age_landed"]["0"], 2)
        self.assertEqual(self.agg["age_entries"]["1-4"], 5)
        self.assertEqual(self.agg["age_landed"]["1-4"], 1)
        self.assertEqual(self.agg["age_landed"]["17+"], 1)

    def test_tip_quantiles(self):
        self.assertEqual(self.agg["tips_landed"], [50, 400, 800, 900])
        self.assertEqual(self.agg["tips_not"], [10, 100, 200, 300, 500, 600, 700])
        self.assertEqual(pwr.quantile(self.agg["tips_landed"], 0.5), 600.0)

    def test_gas_vs_block(self):
        self.assertEqual(self.agg["gas_pairs"], 2)
        self.assertEqual(self.agg["sum_dump_gas"], 1021000)
        self.assertEqual(self.agg["sum_block_gas"], 71000)
        self.assertAlmostEqual(sum(self.agg["gas_ratios"]) / 2, 10.5)

    def test_since_block_stream(self):
        with open(self.path, "rb") as f:
            pairs, pending, _, _, _ = pwr.collect(f, 102)
        self.assertEqual([p["head"] for p in pairs], [102])
        self.assertEqual(pending, [104])

    def test_text_and_json_output(self):
        meta = {"log": self.path, "since_block": 0, "pairs": len(self.pairs),
                "pending_dumps": len(self.meta_pending), "landed_unpaired": 0,
                "duplicate_dumps": 0}
        text = pwr.text_report(self.agg, meta)
        self.assertIn("landed 4", text)
        self.assertIn("not available", text)
        j = json.loads(json.dumps(pwr.json_report(self.agg, meta)))
        self.assertAlmostEqual(j["landed_fraction"], 4 / 11)
        self.assertEqual(len(j["by_rank_decile"]), 10)
        self.assertEqual(j["block_tx_match"].startswith("not available"), True)

    def test_landed_without_dump(self):
        path = write_log([LANDED_100])
        try:
            with open(path, "rb") as f:
                pairs, _, unpaired, _, _ = pwr.collect(f, 0)
            self.assertEqual(pairs, [])
            self.assertEqual(unpaired, 1)
        finally:
            os.unlink(path)

    def test_main_runs(self):
        rc = pwr.main([self.path, "--json"])
        self.assertEqual(rc, 0)

    def test_since_block_binary_search(self):
        # > 4096 B so find_start_offset's binary search loop runs
        lines = []
        for b in range(1, 401):
            lines.append(f'stdout: {{"newPayload":"VALID","block":{b},"arrival_lag_ms":1,"exec_ms":1,"gas":100}}\n')
            if b == 250:
                lines += [DUMP_250, VALID_251, LANDED_250]
        path = write_log(lines)
        try:
            self.assertGreater(os.path.getsize(path), 4096)
            with open(path, "rb") as f:
                self.assertLess(pwr.find_start_offset(f, 250), os.path.getsize(path) // 2)
            with open(path, "rb") as f:
                pairs, pending, _, _, _ = pwr.collect(f, 250)
            self.assertEqual([p["head"] for p in pairs], [250])
            self.assertEqual(pairs[0]["block_gas"], 42000)
            self.assertEqual(pending, [])
        finally:
            os.unlink(path)

    def test_entry_cap_1024(self):
        n = 1200
        e = ",".join(f'["aaaa00000001",{i},{i},21000,0]' for i in range(n))
        dump = (f'stdout: {{"pool_warm_dump":{{"head":500,"n":{n},"senders":1,'
                f'"gas":{21000 * n},"e":[{e}]}}}}\n')
        valid = 'stdout: {"newPayload":"VALID","block":501,"arrival_lag_ms":1,"exec_ms":1,"gas":0}\n'
        landed = (f'stdout: {{"pool_warm_landed":{{"head":501,"dump_head":500,"n":{n},'
                  f'"gone":3,"idx":[0,1023,1024]}}}}\n')
        path = write_log([dump, valid, landed])
        try:
            with open(path, "rb") as f:
                pairs, _, _, _, _ = pwr.collect(f, 0)
            agg = pwr.aggregate(pairs)
            self.assertEqual(agg["total_entries"], 1200)
            self.assertEqual(agg["total_landed"], 3)
            self.assertEqual(sum(agg["decile_entries"]), 1024)  # entries past the cap are not scored
            self.assertEqual(agg["decile_landed"], [1, 0, 0, 0, 0, 0, 0, 0, 0, 1])  # idx 1024 dropped
            self.assertEqual(agg["tips_landed"], [0, 1023])
            self.assertEqual(len(agg["tips_not"]), 1022)
            self.assertEqual(agg["gas_pairs"], 1)  # 0-gas (empty) next block counts
            self.assertEqual(agg["sum_block_gas"], 0)
            self.assertEqual(agg["gas_ratios"], [])
            meta = {"log": path, "since_block": 0, "pairs": 1, "pending_dumps": 0,
                    "landed_unpaired": 0, "duplicate_dumps": 0}
            self.assertIn("ratio -", pwr.text_report(agg, meta))
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()