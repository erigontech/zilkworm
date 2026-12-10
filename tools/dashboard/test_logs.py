#!/usr/bin/env python3
"""Logs tab: every line carries a UTC HH:MM:SS time."""
import json, os, re, sys, tempfile, time, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import node_dashboard as nd  # noqa: E402

HMS = re.compile(r"^\d\d:\d\d:\d\d$")
T0 = 1796918260000  # 2026-12-10 ... UTC


def utc(ms):
    return time.strftime("%H:%M:%S", time.gmtime(ms / 1000))


def node_block(n, extra=()):
    return [
        'stdout: {"flat_cache":{"block":%d,"acc":{"hit":1,"miss":0}}}' % n,
        'stdout: {"newPayload":"VALID","block":%d,"arrival_lag_ms":237,"gas":1000000,"txs":3,"us":{"payload":900}}' % n,
        *extra,
        "txpool pending=3854 blobs=0 accepted=1",
        "head %d  valid=83899 invalid=0 syncing=0" % n,
        "diff-saver written=70 skipped=1 failed=0",
        "stubs: written=7145032 full=0 probed=0",
        "stdout: New Root: 62e35694ee95b12b9c650df42e5666e6b46bfc5229dc0503f52be0f1672809e0",
    ]


NODE = (["node starting", "stderr: something before any block"]
        + node_block(100)
        + node_block(101, ["cl-catchup: at 101, waiting: 2"])
        + node_block(102)  # 102 is not in the block times
        + node_block(103))
TIMES = {100: T0, 101: T0 + 5000, 103: T0 + 15000}
LIGHTHOUSE = ["Dec 10 17:38:37.500 INFO  Synced  slot: 1", "Dec 10 17:38:42.500 WARN  Slow peer", "Dec 10 17:38:47.500 ERRO  Bad thing"]
TXFEED = ["2026-12-10T15:55:21.547Z received=1 requested=2 posted=1 accepted=1 dropped=0",
          "2026-12-10T15:55:51.547Z received=3 requested=4 posted=3 accepted=3 dropped=0"]
EVENTS = [
    {"v": 1, "ts": "2026-12-10T16:00:22.896Z", "stage": "range", "status": "done", "range": "49719081-49719090", "from": 49719081, "to": 49719090,
     "blocks": 10, "txs": 824, "gasUsed": 87754575, "stepsTotal": 187487773},
    {"v": 1, "ts": "2026-12-10T16:01:15.426Z", "stage": "block", "status": "proven", "block": 49719100, "txs": 50, "gasUsed": 10998783,
     "steps": 16193219, "gpu": 0, "proveMs": 3230},
    {"v": 1, "ts": "2026-12-10T16:00:39.289Z", "stage": "settle", "status": "done", "from": 49719081, "to": 49719090, "chain": "sepolia",
     "settleGas": 4625304, "legs": ["zisk", "airbender"], "threshold": 2, "txHash": "0xa6484e4eade238e8231bfbaf08d316d1d1ffcb03312eccab9e184f32ee9e0000"},
    {"v": 1, "ts": "2026-12-09T15:08:19.213Z", "stage": "airbender", "status": "failed", "from": 49701531, "to": 49701540,
     "error": "input job failed", "gpu": None, "prover": "airbender"},
    {"v": 1, "ts": "2026-12-09T15:09:19.213Z", "stage": "settle", "status": "retry", "from": 49701531, "to": 49701540},
]


class Logs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR"))
        d = cls.tmp.name

        def w(name, lines):
            p = os.path.join(d, name)
            with open(p, "w") as f:
                f.write("\n".join(lines) + "\n")
            return p
        cls.times = w("index.jsonl", [json.dumps({"block": b, "hash": "0x00", "bytes": 1, "unix_ms": ms}) for b, ms in TIMES.items()])
        cls.cfg = dict(node_log=w("node.log", NODE), block_times=cls.times,
                       logs={"lighthouse": w("lh.log", LIGHTHOUSE), "txfeed": w("txfeed.log", TXFEED),
                             "proving": w("events.jsonl", [json.dumps(e) for e in EVENTS])})

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_every_tab_every_line_timed(self):
        for src in ("node", "lighthouse", "txfeed", "proving"):
            for level in ("all", "info"):
                for text in ("", "e"):
                    rows = nd.log_tail(self.cfg, src, 300, level, text)
                    self.assertTrue(rows, (src, level, text))
                    for r in rows:
                        self.assertRegex(r["t"], HMS, (src, level, text, r))
                        self.assertEqual(set(r), {"t", "lvl", "msg", "full"})

    def node_times(self, level="all", text=""):
        return [(r["t"], r["msg"]) for r in nd.log_tail(self.cfg, "node", 300, level, text)]

    def test_node_carry_rules(self):
        rows = self.node_times()
        self.assertEqual(len(rows), len(NODE))
        by = dict(zip(NODE, (t for t, _ in rows)))
        # before the first timed line: the next time
        self.assertEqual(by["node starting"], utc(T0))
        self.assertEqual(rows[0][0], utc(T0))
        for i, l in enumerate(NODE):
            m = re.search(r'"block":(\d+)|head (\d+)', l)
            if m:
                b = int(m.group(1) or m.group(2))
                self.assertEqual(rows[i][0], utc(TIMES.get(b, TIMES[101])), l)
        # no reference: the time of the line above
        i = NODE.index("diff-saver written=70 skipped=1 failed=0")
        self.assertEqual(rows[i][0], utc(T0))
        self.assertEqual(rows[NODE.index("cl-catchup: at 101, waiting: 2")][0], utc(T0 + 5000))
        last = len(NODE) - 1
        self.assertEqual(rows[last][0], utc(T0 + 15000))

    def test_filtered_lines_still_carry(self):
        # flat_cache (debug) is the only timed line of block 100 before head
        full = nd.log_tail(self.cfg, "node", 300, "all", "")
        info = self.node_times("info")
        self.assertLess(len(info), len(full))
        self.assertEqual(info, [(r["t"], r["msg"]) for r in full if r["lvl"] != "debug"])
        for t, m in self.node_times("info", "txpool"):
            self.assertRegex(t, HMS)
        self.assertEqual([t for t, _ in self.node_times("all", "txpool")], [utc(T0), utc(T0 + 5000), utc(T0 + 5000), utc(T0 + 15000)])

    def test_node_utc_independent_of_tz(self):
        old = os.environ.get("TZ")
        try:
            got = []
            for tz in ("UTC", "Asia/Kolkata", "America/Los_Angeles"):
                os.environ["TZ"] = tz
                time.tzset()
                got.append(self.node_times())
            self.assertEqual(got[0], got[1])
            self.assertEqual(got[0], got[2])
            self.assertEqual(got[0][2][0], time.strftime("%H:%M:%S", time.gmtime(T0 / 1000)))
        finally:
            if old is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old
            time.tzset()

    def test_txfeed_stamp_moved(self):
        rows = nd.log_tail(self.cfg, "txfeed", 300, "all", "")
        self.assertEqual([r["t"] for r in rows], ["15:55:21", "15:55:51"])
        for r in rows:
            self.assertTrue(r["msg"].startswith("received="), r)
            self.assertNotIn("2026-12-10", r["msg"])

    def test_proving_events(self):
        rows = nd.log_tail(self.cfg, "proving", 300, "all", "")
        self.assertEqual(len(rows), len(EVENTS))
        for r, e in zip(rows, EVENTS):
            self.assertNotIn("{", r["msg"])
            self.assertEqual(json.loads(r["full"]), e)
            self.assertEqual(r["t"], e["ts"][11:19])
        self.assertEqual(rows[0]["msg"], "range done · 49719081–49719090 · 10 blocks · 824 txs · 87.8 Mgas · 187.5M steps")
        self.assertEqual(rows[1]["msg"], "block proof proven · block 49719100 · 50 txs · 11.0 Mgas · 16.2M steps · 3.2 s · GPU 0")
        self.assertIn("settlement done · 49719081–49719090", rows[2]["msg"])
        self.assertIn("legs 2 of 2", rows[2]["msg"])
        self.assertIn("0xa648…0000", rows[2]["msg"])
        self.assertIn("sepolia", rows[2]["msg"])
        self.assertTrue(rows[3]["msg"].startswith("Airbender failed · 49701531–49701540"))
        self.assertIn("input job failed", rows[3]["msg"])
        self.assertEqual([r["lvl"] for r in rows], ["info", "info", "info", "error", "warn"])
        self.assertEqual([r["msg"] for r in nd.log_tail(self.cfg, "proving", 300, "warn", "")][0][:15], "Airbender faile")

    def test_lighthouse_kept(self):
        rows = nd.log_tail(self.cfg, "lighthouse", 300, "all", "")
        self.assertEqual([r["t"] for r in rows], [nd._utc(12, 10, h) for h in ("17:38:37", "17:38:42", "17:38:47")])
        self.assertEqual([r["lvl"] for r in rows], ["info", "warn", "error"])

    def test_missing_block_times(self):
        for bt in (os.path.join(self.tmp.name, "nope.jsonl"), None):
            cfg = dict(self.cfg, block_times=bt)
            rows = nd.log_tail(cfg, "node", 300, "all", "")
            self.assertEqual(len(rows), len(NODE))
            self.assertEqual({r["t"] for r in rows}, {""})

    def test_block_times_grows(self):
        p = os.path.join(self.tmp.name, "grow.jsonl")
        with open(p, "w") as f:
            f.write(json.dumps({"block": 1, "unix_ms": T0}) + "\n")
        self.assertEqual(nd.block_times(p), {1: utc(T0)})
        with open(p, "a") as f:
            f.write(json.dumps({"block": 2, "unix_ms": T0 + 5000}) + "\n" + '{"block": 3, "unix')
        self.assertEqual(nd.block_times(p), {1: utc(T0), 2: utc(T0 + 5000)})
        with open(p, "a") as f:
            f.write('_ms": %d}\n' % (T0 + 10000))
        self.assertEqual(nd.block_times(p), {1: utc(T0), 2: utc(T0 + 5000), 3: utc(T0 + 10000)})


if __name__ == "__main__":
    unittest.main()
