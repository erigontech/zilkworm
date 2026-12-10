#!/usr/bin/env python3
"""Unit tests for the Overview and Logs pages: python3 -m unittest test_overview."""
import json, os, socket, sys, tempfile, threading, time, unittest, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import node_dashboard as nd  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Served(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        logs = {}
        for name in ("lighthouse", "txfeed", "loop"):
            logs[name] = os.path.join(cls.tmp.name, name + ".log")
            open(logs[name], "w").close()
        cls.port = free_port()
        cfg = dict(network="gnosis", bind="127.0.0.1", port=cls.port, node_log=os.path.join(HERE, "no-such.log"), node_container=None,
                   logs=logs, containers=[], units=[], allowed_hosts={"127.0.0.1"}, disks={}, build_tag_file=None, views=[], view_opts={})
        feed, status = nd.Feed(cfg["node_log"]), nd.Status(cfg, usage=False)
        threading.Thread(target=nd.web, args=(cfg, feed, status, 60), daemon=True).start()
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=.2).close()
                break
            except OSError:
                time.sleep(.1)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def get(self, path):
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with op.open(f"http://127.0.0.1:{self.port}{path}", timeout=5) as r:
            return r.read().decode()

    def test_band_is_one_sentence_with_proofs_link(self):
        page = self.get("/")
        self.assertIn("Gnosis execution proved in 10-block ranges by ZisK and Airbender and settled 2 of 2 on Sepolia, a test network; demo, not production.", page)
        self.assertIn('<a href="/proofs">Proofs</a></p>', page)
        self.assertNotIn('id="bandMode"', page)
        self.assertNotIn("—", page)

    def test_no_footnote_under_sync_strip(self):
        page = self.get("/")
        self.assertNotIn('class="caps"', page)
        self.assertNotIn("Valid: blocks the node reported", page)
        for label in ("Errors", "Valid", "Invalid", "Uptime"):
            self.assertRegex(page, rf'<div [^>]*title="[^"]+"><dt>{label}</dt>')

    def test_uptime_hides_and_one_sync_state(self):
        page = self.get("/")
        self.assertIn('id="hUpItem"', page)
        self.assertIn('classList.toggle("hidden", upV == null)', page)
        self.assertNotIn("syncBadge", page)

    def test_failure_range_is_the_link(self):
        page = self.get("/")
        self.assertIn('h("a", {href:`/proofs?block=${f.first}`}, `${int(f.first)}–${int(f.last)}`)', page)
        self.assertNotIn('"open")]', page)

    def test_block_numbers_use_separators(self):
        page = self.get("/")
        self.assertIn('toLocaleString("en-US")', page)
        for s in ('$("headV").textContent = int(L.block)', "t.textContent = int(data[i].block)", 'h("td", {class:"mono"}, int(r.block))'):
            self.assertIn(s, page)

    def test_log_tabs_capitalised_ids_kept(self):
        src = json.loads(self.get("/api?n=20"))["sources"]
        self.assertEqual([(x["id"], x["label"]) for x in src],
                         [("node", "Node"), ("lighthouse", "Lighthouse"), ("txfeed", "Txfeed"), ("loop", "Loop")])


if __name__ == "__main__":
    unittest.main()
