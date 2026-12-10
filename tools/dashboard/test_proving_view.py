#!/usr/bin/env python3
"""Unit tests for the Proofs and EEZ views and the dashboard's view hook: python3 -m unittest test_proving_view."""
import json, os, re, shutil, socket, subprocess, sys, threading, time, unittest, urllib.error, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import eez_view as ev  # noqa: E402
import node_dashboard as nd  # noqa: E402
import proving_view as pv  # noqa: E402

NOW = 1_800_000_000.0


def row(block, mock=0, share=None, first=None, last=None, total=None, at=NOW - 100, check="match", exec_ms=None):
    first, last = first or block, last or block
    return [block, mock, share, exec_ms, 1000, first, last, total if total is not None else share, at, int(at) - 10, check, 5_000_000]


def data():
    zisk = [row(101, share=8000), row(102, share=4000, first=102, last=103, total=8000), row(103, share=4000, first=102, last=103, total=8000),
            row(110, share=9000, at=NOW - 40 * 86400)]
    air = [row(200, share=3000), row(201, share=3500)]
    mock = [row(300, mock=1, exec_ms=1500), row(301, mock=1, exec_ms=1400)]
    return dict(
        series=dict(columns=pv.COLS, provers={"zilkworm-zisk": zisk, "zilkworm-airbender": air, "zilkworm": mock}),
        provers=dict(items=[
            dict(prover=dict(id="zilkworm-zisk", name="Zilkworm on ZisK", aggregates=True, hardware=dict(gpu="2 x NVIDIA RTX PRO 5000 Blackwell (48 GB)")), tools=[]),
            dict(prover=dict(id="zilkworm-airbender", name="Zilkworm on Airbender", aggregates=False, hardware=dict(gpu="card index 1")), tools=[dict(gpu="1")]),
            dict(prover=dict(id="zilkworm", name="Zilkworm (mock emulator)", aggregates=True), tools=[])]),
        summary=dict(erigon_head=999, provers=[dict(id="zilkworm-zisk", coverage_all=dict(covered=4, window=4))],
                     headline=dict(_settlements=dict(sepolia=1, sepolia_match=1, local=5)),
                     open_incidents=[dict(type="missed_blocks", prover_id="zilkworm", block_from=300, block_to=300, detail="x")]),
        aggregates=dict(items=[
            dict(prover_id="zilkworm-zisk", range_from=101, range_to=103, is_mock=0, status="done", proven_at=NOW - 50,
                 spans=[[101, 101], [102, 103]], public_chain=[dict(chain="Sepolia", explorer_url="https://e/tx/0x1", tx_hash="0x1")], tx_hash="0xa"),
            dict(prover_id="zilkworm", range_from=300, range_to=301, is_mock=1, status="done", proven_at=NOW - 50, spans=[[300, 300], [301, 301]], tx_hash="0xb"),
            dict(prover_id="zilkworm-zisk", range_from=110, range_to=110, is_mock=0, status="done", proven_at=NOW - 40 * 86400, spans=[[110, 110]])]),
        settlements=dict(items=[dict(chain="Sepolia", chain_id=11155111, anchor_number=100, terminal_number=103, anvil_time=NOW - 30,
                                     explorer_url="https://e/tx/0x1", tx_hash="0x1", terminal_check="match", contract="0xc"),
                                dict(chain="anvil", chain_id=31337, anchor_number=299, terminal_number=301, anvil_time=NOW - 5)],
                         contracts=[dict(address="0xc", label="multi-block guest")]))


LINE = dict(first=101, last=110, state="settled", zisk=dict(state="proved", ms=52000, at=NOW - 60), airbender=dict(state="proved", ms=31000, at=NOW - 60))


def ranges(**kw):
    """A tracker /api/ranges first page."""
    d = dict(items=[LINE], next_before=None, now=NOW, head=125, proved_through=115, settled_through=110,
             loop=dict(state="proving", behind=False, settleHalted=False, posting=dict(chain="sepolia", state="idle")),
             last_settlement=dict(chain="Sepolia", legs=2, threshold=2, at=NOW - 40, first=101, last=110))
    d.update(kw)
    return d


class Health(unittest.TestCase):
    def test_two_provers_running(self):
        self.assertEqual(pv.health(ranges(), 125, NOW), dict(kind="good", label="2 provers running", why="", running=2))

    def test_one_prover_running_then_stopped_stays_neutral(self):
        one = dict(LINE, airbender=dict(state="failed", at=NOW - 30))
        self.assertEqual(pv.health(ranges(items=[one]), 125, NOW)["label"], "1 prover running")
        old = dict(LINE, zisk=dict(state="proved", at=NOW - 400), airbender=dict(state="proved", at=NOW - 400))
        self.assertEqual(pv.health(ranges(items=[old]), 125, NOW), dict(kind="idle", label="Provers stopped", why="", running=0))
        self.assertEqual(pv.health(ranges(loop={}), 125, NOW)["label"], "Provers stopped")
        self.assertEqual(pv.health(ranges(loop={}, last_settlement=None), 125, NOW)["kind"], "idle")
        self.assertNotIn("Proving and settling", open(pv.__file__).read())

    def test_lag_reasons_go_to_the_context_line(self):
        d = ranges()
        d["loop"]["behind"], d["loop"]["behindReason"] = True, "proven lag growing"
        self.assertEqual(pv.health(d, 125, NOW), dict(kind="good", label="2 provers running", why="Falling behind: proven lag growing", running=2))
        self.assertEqual(pv.health(ranges(), 125, NOW + 400)["why"], "Falling behind: last settlement 440 s ago")
        self.assertEqual(pv.health(ranges(), 125, NOW + 3600), dict(kind="idle", label="Provers stopped", why="Not settling: last settlement 60 min ago", running=0))
        self.assertEqual(pv.health(ranges(), 125, NOW + 250)["why"], "")
        d = ranges()
        d["loop"]["posting"] = dict(state="gas_price", reason="gas price 0.3 gwei > cap 0.05 gwei")
        self.assertEqual(pv.health(d, 125, NOW)["why"], "Posting skipped: gas price 0.3 gwei > cap 0.05 gwei")
        d["loop"]["posting"] = dict(state="low_balance", reason="balance below the floor")
        self.assertEqual(pv.health(d, 125, NOW)["why"], "Posting stopped: balance below the floor")
        d = ranges()
        d["loop"].update(settleHalted=True, settleHaltReason="anchor replaced")
        self.assertEqual(pv.health(d, 125, NOW)["why"], "Settlement halted: anchor replaced")
        for k in ("warning", "critical"):
            self.assertNotIn('kind="%s"' % k, open(pv.__file__).read())

    def test_past_failures_jumps_and_open_incidents_leave_the_pill_on_now(self):
        good = dict(kind="good", label="2 provers running", why="", running=2)
        d = ranges()
        d["incidents"] = {"items": [{"kind": "jump", "at": NOW - 600, "first": 1, "last": 9}], "open_ranges": 1}
        self.assertEqual(pv.health(d, 125, NOW), good)
        d["incidents"]["items"] = [{"kind": "failure", "at": NOW - 9000, "open": True, "first": 1, "last": 10},
                                   {"kind": "failure", "at": NOW - 60, "open": True, "first": 11, "last": 20},
                                   {"kind": "jump", "at": NOW - 60, "first": 21, "last": 30}]
        self.assertEqual(pv.health(d, 125, NOW), good)
        self.assertNotIn("incident", pv.RULE.split(".")[1] + pv.RULE.split(".")[2])


class Metrics(unittest.TestCase):
    def test_prover_tops_skip_mock_and_honour_the_window(self):
        t = pv.prover_tops(data(), NOW - 86400)
        self.assertEqual(sorted(t), ["zilkworm-airbender", "zilkworm-zisk"])
        self.assertEqual((t["zilkworm-zisk"], t["zilkworm-airbender"]), ((NOW - 100, 103), (NOW - 100, 201)))
        self.assertEqual(pv.prover_tops(data(), NOW)["zilkworm-zisk"], (NOW - 100, None))


class Proxy(unittest.TestCase):
    def view(self, answers):
        asked = []

        def fetch(base, path, timeout=20):
            asked.append(path)
            got = answers.get(path.split("?")[0])
            if isinstance(got, Exception):
                raise got
            return json.loads(json.dumps(got))

        class Feed:
            lock, rows, version = threading.Lock(), {1: dict(block=126)}, "v1"
        return pv.View(dict(network="gnosis"), Feed(), pv.Tracker("http://t", fetch, start=False)), asked

    def get(self, v, path, **qs):
        body, ctype = v.get(path, qs)
        self.assertEqual(ctype, "application/json")
        return json.loads(body)

    def test_proofs_api_passes_the_query_and_adds_health_and_the_node_head(self):
        v, asked = self.view({"/api/ranges": ranges()})
        d = self.get(v, "/api/proofs", window="6h", limit="900", before="x", junk="1")
        self.assertEqual(asked, ["/api/ranges?limit=200&before=1&window=6h", "/api/ranges?limit=6"])
        self.assertEqual((d["source"], d["node_head"], d["network"], d["version"], d["health"]["kind"], d["items"][0]["first"]),
                         (dict(ok=True, error=None), 126, "gnosis", "v1", "good", 101))
        self.get(v, "/api/proofs", window="7d")
        self.assertEqual(asked[-1], "/api/ranges?limit=40")
        d = self.get(v, "/api/proofs", limit="1")  # health from the newest six, whatever the page size
        self.assertEqual((asked[-1], d["health"]["label"]), ("/api/ranges?limit=1", "2 provers running"))  # the six are cached

    def test_viewers_share_one_tracker_answer(self):
        v, asked = self.view({"/api/ranges": ranges()})
        self.get(v, "/api/proofs")
        self.get(v, "/api/proofs")
        self.assertEqual(len(asked), 1)

    def test_tracker_down_says_so(self):
        v, _ = self.view({"/api/ranges": OSError("refused")})
        d = self.get(v, "/api/proofs")
        self.assertEqual((d["source"], d["node_head"], "health" in d), (dict(ok=False, error="OSError"), 126, False))

    def test_range_and_block_lookups(self):
        v, asked = self.view({"/api/ranges/101-110": dict(LINE, block_rows=[]), "/api/ranges/block/105": dict(LINE, block_rows=[]),
                              "/api/ranges/block/9": urllib.error.HTTPError("u", 404, "nf", {}, None)})
        self.assertEqual(self.get(v, "/api/proofs/range/101-110")["first"], 101)
        self.assertEqual(self.get(v, "/api/proofs/block/105")["last"], 110)
        self.assertEqual(self.get(v, "/api/proofs/block/9"), dict(missing=True, error="http 404", network="gnosis", version="v1"))
        self.assertEqual(asked, ["/api/ranges/101-110", "/api/ranges/block/105", "/api/ranges/block/9"])
        self.assertIsNone(v.get("/api/proofs/range/1-x", {}))
        self.assertIsNone(v.get("/api/proving", {}))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Routes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = free_port()
        here = os.path.dirname(os.path.abspath(__file__))
        cfg = dict(network="gnosis", bind="127.0.0.1", port=cls.port, node_log=os.path.join(here, "no-such.log"), node_container=None,
                   logs={}, containers=[], units=[], allowed_hosts={"127.0.0.1", "dash-host"}, disks={}, build_tag_file=None,
                   views=[os.path.join(here, "proving_view.py"), os.path.join(here, "eez_view.py")], view_opts={"tracker": "http://127.0.0.1:1"})
        cls.cfg = cfg
        feed, status = nd.Feed(cfg["node_log"]), nd.Status(cfg, usage=False)
        threading.Thread(target=nd.web, args=(cfg, feed, status, 60), daemon=True).start()
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=.2).close()
                break
            except OSError:
                time.sleep(.1)

    def get(self, path, host=None):
        class NoFollow(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a):
                return None
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoFollow)
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", headers={"Host": host} if host else {})
        try:
            with op.open(req, timeout=5) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, (e.headers.get("Location") or "").encode()

    def test_pages(self):
        for p in ("/", "/proofs", "/proofs/", "/eez"):
            code, body = self.get(p)
            self.assertEqual(code, 200, p)
            self.assertIn(b"<!doctype html>", body)
        self.assertEqual(self.get("/proofs", "dash-host")[0], 200)
        self.assertEqual(self.get("/proofs", "elsewhere")[0], 403)
        self.assertEqual(self.get("/proofsx")[0], 404)

    def test_old_pages_redirect_to_proofs(self):
        for p in ("/proving", "/proving/", "/proving/proofs", "/blocks", "/settlement"):
            self.assertEqual(self.get(p), (302, b"/proofs"), p)
        self.assertEqual(self.get("/proving/block/123"), (302, b"/proofs?block=123"))
        self.assertEqual(self.get("/proving/block/abc")[0], 404)
        self.assertEqual(self.get("/settlement", "elsewhere")[0], 403)

    def test_nav_and_api(self):
        code, body = self.get("/api?n=20")
        self.assertEqual([(n["href"], n["label"]) for n in json.loads(body)["nav"]], [("/proofs", "Proofs"), ("/eez", "EEZ")])
        code, body = self.get("/api/proofs?window=1h")
        d = json.loads(body)
        self.assertEqual((code, d["source"]["ok"], d["network"]), (200, False, "gnosis"))  # tracker down: says so, no crash
        self.assertEqual(self.get("/api/proofs/nope")[0], 404)
        self.assertEqual(self.get("/api/proving")[0], 404)
        code, body = self.get("/api/eez")
        self.assertEqual((code, json.loads(body)["source"]["ok"]), (200, False))


class Pages(unittest.TestCase):
    """What the pages must and must not say."""

    def read(self, name):
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), name)) as f:
            return f.read()

    def test_one_nav_on_every_page(self):
        want = ["Node", "Logs", "Proofs", "EEZ"]
        ui = self.read("ui.js")
        nav = re.search(r"const PAGES = (\[.*\]);", ui).group(1)
        self.assertEqual(re.findall(r'"(/[^"]*)", "([A-Za-z]+)"', nav), list(zip(["/", "/#logs", "/proofs", "/eez"], want)))
        for name, pg in (("proofs_view.html", "proofs"), ("eez_view.html", "eez")):
            page = self.read(name)
            self.assertNotIn("<nav", page, name)
            self.assertIn('<header id="mast"></header>', page, name)
            self.assertIn(f'UI.shell("{pg}");', page, name)
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), "proving_view.html")))

    def test_no_external_assets_and_the_agreed_terms(self):
        for name in ("proofs_view.html", "eez_view.html"):
            page = self.read(name)
            urls = set(re.findall(r"https?://[^\s\"'<>)]+", page))
            self.assertLessEqual(urls, {"http://www.w3.org/2000/svg"}, name)
            self.assertNotRegex(page, r"(?i)\bleaf\b", name)
            self.assertNotRegex(page, r'(?i)<link(?! rel="stylesheet" href="/ui\.css">)|@import|src="(?!/zilkworm-logo|/ui\.js")', name)
            self.assertTrue('data-theme="dark"' in page or 'href="/ui.css"' in page, name)

    def test_proofs_page_has_no_skipped_state(self):
        page = self.read("proofs_view.html")
        self.assertNotRegex(page, r"(?i)skipped")
        self.assertNotIn('<span class="cap">Last settlement</span>', page)  # the chart and the Settled panel say it
        for want in ("Proved through", "Settled through", "Gas per settlement", "Last block to settlement", "GPU work per range", "Last block to proof ready",
                     "Blocks settled", "Single-block proof", "block proof", "range proof"):
            self.assertIn(want, page)

    def test_overview_stages_leave_out_note_post(self):
        feed = nd.Feed("unused")
        us = {"payload": 9000, "exec": 2600, "note_post_us": 9600, "note_pool_us": 500, "note": 300}
        feed._line(b'{"newPayload":"VALID","block":1,"gas":1,"txs":1,"us":' + json.dumps(us).encode() + b"}", live=False)
        self.assertNotIn("note_post_us", feed.rows[1]["ph"])
        self.assertEqual(set(feed.rows[1]["ph"]), {"exec", "note_pool_us", "note"})

    def test_proofs_page_shows_work_and_the_wait_apart_and_not_the_span_stages(self):
        page = self.read("proofs_view.html")
        for want in ("Chain time, ", "d.chain_ms", "workParts", "witness read and upload", "block proofs", "batch ${i + 1}, ${bsp(mine[i])}",
                     '"join"', "w.joinMs", "w.wrapMs", "w.batchMs"):
            self.assertIn(want, page)
        self.assertNotIn("l.stages", page)
        self.assertNotIn("const STAGE", page)
        self.assertNotRegex(page, r"(?i)waiting for blocks")

    def test_proofs_page_order_header_and_words(self):
        page = self.read("proofs_view.html")
        body = page[page.index("<main"):page.index("</main>")]
        order = ['id="pill"', 'id="ranges"', "About this deployment", 'id="what"', 'id="notes"', 'id="tHead"', 'class="charts"']  # The last hour last (owner)
        self.assertEqual([body.index(x) for x in order], sorted(body.index(x) for x in order))
        self.assertNotIn("c.reason}", page)
        self.assertIn("title:c.reason", page)
        self.assertNotIn('id="twoNote"', page)
        for want in ('["2 of 2", "Both range proofs', '"The guest program: both proof systems prove the same code"', "`Consensus and finality: blocks are taken ${",
                     '"The starting block, or anchor, which the operator chooses"', "chosen by the operator; no proof covers it", '"failed range"', "function gapNote",
                     'h("th", null, "Proved"), h("th", null, "Not proved")'):
            self.assertIn(want, page)
        self.assertNotIn('["Last block"', page)
        self.assertNotIn("the total is below the work", page)
        self.assertNotRegex(page, r"\d+ failures?\b|\"failure\"\)")
        self.assertNotRegex(page, "—")

    def test_ranges_table_is_like_for_like(self):
        page = self.read("proofs_view.html")
        ui = self.read("ui.js")
        heads = re.search(r"const heads = (\[.*?\]);\n", ui, re.S).group(1)
        names = re.findall(r'\["([^"]+)"', heads)
        self.assertEqual(names, ["Proofs", "Proofs ready", "Settled", "Settled in", "Transaction"])
        self.assertTrue(heads.startswith('[[cfg.head || noun, null, cfg.headNote], [[h("span", {class:"lg"}, "Time (UTC)")'))
        self.assertIn('noun:"Range"', page)
        self.assertIn("microbar(r.proved_s, scale)", ui)
        cell = ui[ui.index("function proofsOf"):ui.index("function settleOf")]
        self.assertNotIn("l.ms", cell)
        self.assertIn('"proved"', cell)

    def test_the_chart_toggle_says_what_it_shows(self):
        page = self.read("proofs_view.html")
        for v in ("work", "ready"):
            self.assertRegex(page, r'data-v="%s" title="[^"]+"' % v)
        self.assertIn('title="Time from a range\'s last block until each range proof was ready.">Ready</button>', page)
        self.assertNotRegex(page, r"\bleg's\b")  # the page says prover or proof system, not leg
        self.assertRegex(self.read("ui.css"), r"table\.ledger>tbody>tr>td\{[^}]*white-space:nowrap")
        self.assertIn("const whyLine", page)

    def test_settled_chart_marks_open_and_empty_buckets(self):
        page = self.read("proofs_view.html")
        self.assertIn('`${int(c.ranges)} range${c.ranges === 1 ? "" : "s"} settled on the current contract`', page)
        ui = self.read("ui.js")
        cols = ui[ui.index("function columns"):ui.index("function spark")]
        self.assertNotIn("--warning", cols)  # a gap is a plain empty bucket
        self.assertNotIn("none settled", cols)
        self.assertIn("UI.columns($(\"cCover\")", page)
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        js = re.search(r"^const COVER_GRACE_S = .*$", ui, re.M).group(0) + "\n" + re.search(r"^function bucketState\(.*$", ui, re.M).group(0) + "\n"
        now = 10_000
        cases = [[9_000, 60, 60], [9_000, 60, 0], [9_000, 0, 0], [9_600, 30, 12], [9_900, 0, 0]]
        js += "console.log(JSON.stringify(%s.map(c => bucketState(c, 300, %d))))" % (json.dumps(cases), now)
        out = json.loads(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout)
        self.assertEqual(out, ["bar", "zero", "none", "open", "pending"])

    def test_verification_label_and_current_contract(self):
        page = self.read("proofs_view.html")
        self.assertIn('"Current contract "', page)
        self.assertIn('p.verification_label || VERIFIED[p.verified] || "not verified by the tracker"', page)
        self.assertIn('verified_l1:"verified on L1", verified_via_range:"verified through the range proof"', page)
        self.assertNotIn("loop_warning", page)

    def test_eez_page_explains_before_it_lists(self):
        page = self.read("eez_view.html")
        self.assertLess(page.index('class="figs"'), page.index('id="batches"'))
        self.assertLess(page.index('id="batches"'), page.index('id="notes"'))
        self.assertLess(page.index('id="notes"'), page.index("How a range reaches the registry"))
        self.assertLess(page.index("How a range reaches the registry"), page.index("Exactly what the registry checks"))
        for want in ("Ethereum Economic Zone (EEZ)", "guest program", "threshold", "postAndVerifyBatch", "Connecting Gnosis", "one 10-block proof", "two 5-block proofs"):
            self.assertIn(want, page)
        self.assertNotIn("card 0", page)
        self.assertNotIn("In progress", page)

class OverviewPage(unittest.TestCase):
    def test_overview_shows_proving_figures_and_captions_the_node_labels(self):
        with open(os.path.join(pv.HERE, "index.html")) as f:
            page = f.read()
        for want in ("api/proofs?limit=1", "Proved through", "Settled through",
                     "node execution, not proving", "Age of the node process", "since the feed process started"):
            self.assertIn(want, page)
        for gone in ("What this is", "Last failure"):
            self.assertNotIn(gone, page)


class EezModel(unittest.TestCase):
    def test_page_model_joins_the_tracker_and_the_earlier_phases(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            sh, oc = os.path.join(td, "s.jsonl"), os.path.join(td, "o.jsonl")
            with open(sh, "w") as f:
                f.write(json.dumps(dict(status="match")) + "\n" + json.dumps(dict(status="out_of_scope")) + "\n")
            with open(oc, "w") as f:
                f.write(json.dumps(dict(settled=True, zilkworm_proof=True)) + "\n")
            v = ev.View(dict(network="gnosis", view_opts=dict(eez_shadow=sh, eez_onchain=oc, tracker="http://127.0.0.1:1")), None, None)
            d = v.page_model()
            self.assertEqual((d["source"]["ok"], d["earlier"]["shadow"]["total"], d["earlier"]["shadow"]["match"], d["earlier"]["single"]["real"]), (False, 2, 1, 1))
            v.cache[None] = (time.time(), dict(run=dict(batches=14), batches=[dict(l1_block=45)]), None)
            d = v.page_model()
            self.assertEqual((d["source"]["ok"], d["run"]["batches"], d["batches"][0]["l1_block"], d["network"]), (True, 14, 45, "gnosis"))
        self.assertEqual(ev.View(dict(view_opts={}), None, None).page_model()["source"], dict(ok=False, error="not configured"))


class Redirect(unittest.TestCase):
    def test_redirect(self):
        import redirect
        from http.server import ThreadingHTTPServer
        srv = ThreadingHTTPServer(("127.0.0.1", 0), redirect.handler({"127.0.0.1", "dash-host"}, 8590, "/proving"))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        port = srv.server_address[1]

        class NoFollow(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a):
                return None
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoFollow)
        for host, code, loc in (("dash-host", 302, "http://dash-host:8590/proving"), ("evil", 403, None)):
            try:
                op.open(urllib.request.Request(f"http://127.0.0.1:{port}/x", headers={"Host": host}), timeout=5)
                got = (200, None)
            except urllib.error.HTTPError as e:
                got = (e.code, e.headers.get("Location"))
            self.assertEqual(got, (code, loc))
        srv.shutdown()


class BoxDisk(unittest.TestCase):
    def test_health_disk_in_gib(self):
        g = 1 << 30
        b = nd.box_disk({"disk": {"jobStoreBytes": 3 * g, "jobsFs": {"usedBytes": 50 * g, "freeBytes": 50 * g, "totalBytes": 100 * g},
                                  "usageFs": {"usedBytes": 80 * g, "freeBytes": 20 * g, "totalBytes": 100 * g}, "usagePath": "/root"}})
        self.assertEqual(b["job_store_gib"], 3.0)
        self.assertEqual((b["jobs"]["pct"], b["root"]["free_gib"]), (50, 20.0))
        self.assertIsNone(nd.box_disk({}))
        self.assertIsNone(nd.fetch_box("http://127.0.0.1:1/v1/health"))


if __name__ == "__main__":
    unittest.main()
