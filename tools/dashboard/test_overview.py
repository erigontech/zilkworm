#!/usr/bin/env python3
"""Unit tests for the Overview and Logs pages: python3 -m unittest test_overview."""
import json, os, re, shutil, socket, subprocess, sys, tempfile, threading, time, unittest, urllib.request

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
        for name in ("lighthouse", "txfeed", "proving"):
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

    def test_shared_style_and_script_served_same_origin(self):
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for path, ctype, want in (("/ui.css", "text/css", "--plane"), ("/ui.js", "text/javascript", "window.UI")):
            with op.open(f"http://127.0.0.1:{self.port}{path}", timeout=5) as r:
                self.assertTrue(r.headers["Content-Type"].startswith(ctype), path)
                self.assertIn("style-src 'self'", r.headers["Content-Security-Policy"])
                self.assertIn(want, r.read().decode())
        for name in ("ui.css", "ui.js"):
            with open(os.path.join(HERE, name)) as f:
                self.assertNotRegex(f.read(), r"https?://(?!www\.w3\.org/2000/svg)", name)

    def test_page_uses_shared_layer(self):
        page = self.get("/")
        self.assertIn('<link rel="stylesheet" href="/ui.css">', page)
        self.assertIn('<header class="top" id="top" data-page="overview"></header><script src="/ui.js"></script>', page)
        self.assertNotIn("--plane:", page)
        self.assertNotIn("function applyTheme", page)
        self.assertNotIn('<nav aria-label="Sections">', page)
        self.assertIn('UI.current(view)', page)
        self.assertIn('location.hash === "#logs"', page)
        self.assertIn('(view === "logs" ? "Logs · " : "") + "zilkworm-node"', page)

    def test_overview_starts_with_live_state_no_band_no_failure(self):
        page = self.get("/")
        for gone in ("What this is", "bandWhat", 'id="band"', "Last failure", "/proofs?block=", "Errors in the log", "errcard"):
            self.assertNotIn(gone, page)
        self.assertNotIn("—", page)
        head = page[page.index('<div class="head">'):page.index('id="kpis"')]
        for gone in ("hErr", "hInv", "Errors", "Invalid"):
            self.assertNotIn(gone, head)
        self.assertIn('id="status" class="pill"', head)

    def test_kpi_strip_holds_proving_and_node_figures(self):
        page = self.get("/")
        strip = page[page.index('id="kpis"'):page.index('class="ovgrid"')]
        for want in ("Proved through", "Settled through", "Throughput", "Block time, ms", "Last block processed", "Gas per block, mean", "Txs per block, mean",
                     'id="kProved"', 'id="kSettled"', 'id="heroV"', 'id="btP99"', 'id="headV"', 'id="miniGas"', 'id="miniTxs"', "node execution, not proving"):
            self.assertIn(want, strip)
        self.assertIn("behind the head", page)
        self.assertIn("api/proofs?limit=1", page)

    def test_side_column_order_and_neutral_counts(self):
        page = self.get("/")
        grid = page[page.index('<div class="ovgrid">'):page.index('id="v-logs"')]
        order = [grid.index(x) for x in ("<h2>Recent blocks</h2>", "<h2>System</h2>", "<h2>Processing stages</h2>", "<h2>Txfeed</h2>", "Recent errors")]
        self.assertEqual(order, sorted(order))
        counts = grid[grid.index('class="hkv"'):]
        for label in ("Valid", "Invalid", "Errors", "Uptime"):
            self.assertRegex(counts, rf'<div [^>]*title="[^"]+"><dt>{label}</dt>')
        self.assertNotIn('classList.toggle("bad"', page)
        self.assertNotIn("note_post", page)

    def test_uptime_hides_and_one_sync_state(self):
        page = self.get("/")
        self.assertIn('id="hUpItem"', page)
        self.assertIn('classList.toggle("hidden", upV == null)', page)
        self.assertNotIn("syncBadge", page)

    def test_log_levels_quiet_info_no_wash(self):
        page = self.get("/")
        self.assertIn(".lr .lv{font-weight:600;color:var(--ink3)}", page)
        self.assertIn(".lr.warn .lv{color:var(--warn)}", page)
        self.assertIn(".lr.error .lv{color:var(--bad)}", page)
        self.assertNotRegex(page, r"\.lr\.(warn|error)\{[^}]*background")
        self.assertIn(".logbar{position:sticky;top:var(--bar-h)", page)
        self.assertIn("font:12.5px/1.5 var(--mono-f)", page)

    def test_block_numbers_use_separators(self):
        page = self.get("/")
        self.assertIn('toLocaleString("en-US")', page)
        for s in ('$("headV").textContent = int(L.block)', "t.textContent = int(data[i].block)", 'h("td", {class:"mono"}, int(r.block))'):
            self.assertIn(s, page)

    def test_processing_chart_caps_on_bulk(self):
        page = self.get("/")
        self.assertIn("max: bulkMax(pays, pmax)", page)
        self.assertIn("endLabels(svg, ends, L+pw+6, T, T+ph)", page)
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        fns = "".join(re.search(rf"^function {f}\(.*$", page, re.M).group(0) + "\n" for f in ("q", "bulkMax"))
        calm = [10 + i % 30 for i in range(300)]
        spiky = calm[:297] + [420, 610, 900]
        js = fns + f"console.log(JSON.stringify([bulkMax({calm}, 39), bulkMax({spiky}, 900)]))"
        out = json.loads(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout)
        self.assertAlmostEqual(out[0], 39 * 1.08)
        self.assertLess(out[1], 120)
        self.assertGreater(out[1], 2 * 37)

    def test_no_explainer_beside_the_status_pill(self):
        page = self.get("/")
        self.assertNotIn("Executing each Gnosis block", page)
        self.assertNotIn("hWhy", page)

    def test_txfeed_and_errors_form_a_row_under_both_columns(self):
        page = self.get("/")
        grid = page[page.index('<div class="ovgrid">'):page.index('<div class="pair">')]
        for s in ('class="card a-blocks"', "a-sys", "a-stages"):
            self.assertIn(s, grid)
        self.assertNotIn("a-txf", grid)
        pair = page[page.index('<div class="pair">'):page.index('id="v-logs"')]
        self.assertIn("a-txf", pair)
        self.assertIn('id="errCard"', pair)

    def test_log_times_are_utc(self):
        self.assertIn("Times are UTC", self.get("/"))
        old = os.environ.get("TZ")
        os.environ["TZ"] = "Etc/GMT-4"  # UTC+4
        time.tzset()
        try:
            now = time.mktime((2026, 12, 10, 17, 38, 40, 0, 0, -1))
            self.assertEqual(nd._utc(12, 10, "17:38:37", now), "13:38:37")
            self.assertEqual(nd._other_line("Dec 10 17:38:37.500 INFO  Synced")[:2], (nd._utc(12, 10, "17:38:37"), "info"))
            self.assertEqual(nd._other_line("[INFO] [11-30|20:14:14.728] msg")[2], "msg")
            self.assertEqual(nd._utc(12, 31, "23:00:00", now), "19:00:00")
        finally:
            if old is None:
                os.environ.pop("TZ", None)
            else:
                os.environ["TZ"] = old
            time.tzset()

    def test_log_tabs_have_proper_names_and_captions(self):
        src = json.loads(self.get("/api?n=20"))["sources"]
        self.assertEqual([(x["id"], x["label"]) for x in src],
                         [("node", "Node"), ("lighthouse", "Lighthouse"), ("txfeed", "Txfeed"), ("proving", "Proving and settlement")])
        notes = {x["id"]: x["note"] for x in src}
        self.assertEqual(notes["proving"], "Events of the range prover: ranges cut, proofs requested and returned by ZisK and Airbender, settlement transactions on Sepolia.")
        self.assertTrue(all(n.endswith(".") and n.count(".") == 1 for n in notes.values()))
        page = self.get("/")
        self.assertIn('id="lnote"', page)
        self.assertIn("title:x.note", page)

    def test_old_loop_log_key_still_reads(self):
        self.assertEqual(nd.LOG_ALIASES, {"loop": "proving"})
        self.assertEqual(json.loads(self.get("/api/logs?src=loop")), json.loads(self.get("/api/logs?src=proving")))

    def test_pages_do_not_say_loop(self):
        for name in ("index.html", "proofs_view.html", "eez_view.html"):
            with open(os.path.join(HERE, name)) as f:
                text = f.read()
            for m in re.finditer(r'"[^"\n]*\b[Ll]oop\b[^"\n]*"|`[^`\n]*\b[Ll]oop\b[^`\n]*`', text):
                self.assertRegex(m.group(0), r"d\.loop|\.loop|loop:|\"loop\"", f"{name}: {m.group(0)}")


if __name__ == "__main__":
    unittest.main()
