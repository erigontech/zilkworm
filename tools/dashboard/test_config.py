#!/usr/bin/env python3
"""Config keys and flags of node_dashboard.py: python3 -m unittest test_config."""
import json, os, sys, tempfile, threading, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import node_dashboard as nd  # noqa: E402
import proving_view as pv  # noqa: E402


def cfg_of(argv, conf=None):
    with tempfile.TemporaryDirectory() as td:
        if conf is not None:
            path = os.path.join(td, "c.json")
            with open(path, "w") as f:
                json.dump(conf, f)
            argv = argv + ["--config", path]
        return nd.load_config(nd.parser().parse_args(["--node-log", "n.log"] + argv))


class ProverAndLoopStatus(unittest.TestCase):
    def test_config_keys_and_flags(self):
        c = cfg_of([])
        self.assertEqual((c["prover_url"], c["loop_status_file"]), (None, None))
        c = cfg_of([], dict(prover_url="http://p:1", loop_status_file="~/s.json"))
        self.assertEqual((c["prover_url"], c["loop_status_file"]), ("http://p:1", os.path.expanduser("~/s.json")))
        c = cfg_of(["--prover-url", "http://q:2", "--loop-status-file", "/x/status.json"], dict(prover_url="http://p:1"))
        self.assertEqual((c["prover_url"], c["loop_status_file"]), ("http://q:2", "/x/status.json"))

    def test_documented(self):
        with open(os.path.join(HERE, "config.example.json")) as f:
            ex = json.load(f)
        with open(os.path.join(HERE, "README.md")) as f:
            readme = f.read()
        for k, flag in (("prover_url", "--prover-url"), ("loop_status_file", "--loop-status-file")):
            self.assertIn(k, ex)
            self.assertIn("`%s`" % k, readme)
            self.assertIn("`%s`" % flag, readme)


class GpuLine(unittest.TestCase):
    def test_proofs_api_carries_the_gpu_list_when_configured(self):
        health = {"gpus": [{"index": 0, "model": "M", "memMiB": 49152, "memUsedMiB": 12288, "temperatureC": 61, "powerW": 210,
                            "utilizationPct": 90, "extra": 1}]}
        g = pv.Gpus("http://p", fetch=lambda url: health, start=False)
        g.poll()
        self.assertEqual(g.items, [{k: v for k, v in health["gpus"][0].items() if k != "extra"}])

        class Feed:
            lock, rows, version = threading.Lock(), {}, "v"
        tracker = pv.Tracker("http://t", lambda b, p, timeout=20: {"items": []}, start=False)
        body, _ = pv.View(dict(network="gnosis"), Feed(), tracker, g).get("/api/proofs", {})
        self.assertEqual(json.loads(body)["gpus"][0]["temperatureC"], 61)
        body, _ = pv.View(dict(network="gnosis"), Feed(), tracker).get("/api/proofs", {})
        self.assertNotIn("gpus", json.loads(body))

        def down(url):
            raise OSError("refused")
        g.fetch = down
        g.poll()
        self.assertEqual(g.items, [])

    def test_page_shows_one_row_in_the_cost_panel(self):
        with open(os.path.join(HERE, "proofs_view.html")) as f:
            page = f.read()
        self.assertIn('[["Prover host", hwl], gpuNow(D.gpus),', page)
        self.assertIn('"GPUs now"', page)


if __name__ == "__main__":
    unittest.main()
