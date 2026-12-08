#!/usr/bin/env python3
"""Unit tests for the proving view and the dashboard's view hook: python3 -m unittest test_proving_view."""
import json, os, socket, sys, threading, time, unittest, urllib.error, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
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


class Model(unittest.TestCase):
    def test_per_block_feed_shares_its_range_provers_slot(self):
        d = data()
        d["series"]["provers"]["zilkworm-airbender-block"] = [row(205, share=3900), row(207, share=4000)]
        d["provers"]["items"][1]["prover"]["aggregates"] = True
        d["provers"]["items"].append(dict(prover=dict(id="zilkworm-airbender-block", name="Zilkworm on Airbender, block proofs",
                                                      aggregates=False), tools=[dict(gpu="1")]))
        m = pv.model(d, 230, NOW, "7d")
        slots = {p["id"]: p["slot"] for p in m["provers"]}
        self.assertEqual(slots["zilkworm-airbender-block"], slots["zilkworm-airbender"])
        self.assertNotEqual(slots["zilkworm-zisk"], slots["zilkworm-airbender"])
        b = next(p for p in m["provers"] if p["id"] == "zilkworm-airbender-block")
        self.assertEqual((b["name"], b["proofs"], b["aggregates"]), ("Airbender, block proofs", 2, False))
        self.assertEqual(m["latest"]["block"], 207)

    def test_hero_and_state(self):
        m = pv.model(data(), 1103, NOW, "7d")
        self.assertEqual(m["latest"]["block"], 201)  # highest block any real prover proved
        self.assertEqual(m["lag"], 1103 - 201)
        self.assertEqual(m["state"]["label"], "Falling behind")
        self.assertEqual(pv.model(data(), 230, NOW)["state"]["label"], "Keeping up")
        self.assertEqual(pv.model(data(), 230, NOW + 3600)["state"]["label"], "Idle")

    def test_multi_block_and_window(self):
        m = pv.model(data(), 230, NOW, "7d")
        z = next(p for p in m["provers"] if p["id"] == "zilkworm-zisk")
        self.assertEqual(z["name"], "ZisK")
        self.assertEqual(z["card"], "2 × RTX PRO 5000 Blackwell")
        self.assertEqual((z["proofs"], z["blocks"], z["multi"], z["max_span"]), (2, 3, 1, 2))
        self.assertIn([102, 103, 4000, 8000, NOW - 100, "match"], z["spans"])
        self.assertEqual(m["provers"][0]["id"], "zilkworm-zisk")  # aggregating provers first: colour follows the entity
        self.assertEqual(pv.model(data(), 230, NOW, "all")["totals"]["proofs"], 5)

    def test_mock_kept_apart(self):
        m = pv.model(data(), 230, NOW)
        self.assertNotIn("zilkworm", [p["id"] for p in m["provers"]])
        self.assertEqual(m["mock_loops"][0]["blocks"], 2)
        self.assertEqual(m["totals"]["mock_blocks"], 2)
        self.assertTrue(m["incidents"][0]["mock"])

    def test_ranges_and_settlement(self):
        m = pv.model(data(), 230, NOW, "7d")
        real = [r for r in m["ranges"] if not r["mock"]]
        self.assertEqual(len(real), 1)  # the 40-day-old range is outside the window
        self.assertEqual((real[0]["proofs"], real[0]["multi"], real[0]["prove_ms"]), (2, 1, 16000))
        self.assertEqual(real[0]["public"][0]["chain"], "Sepolia")
        mock = next(r for r in m["ranges"] if r["mock"])
        self.assertIsNone(mock["prove_ms"])
        self.assertEqual((m["settled"]["first"], m["settled"]["last"], m["settled"]["contract"]), (101, 103, "multi-block guest"))

    def test_two_legs_of_one_range_are_one_row(self):
        d = data()
        d["series"]["provers"]["zilkworm-airbender"] += [row(n, share=3000, first=120, last=121, total=6000) for n in (120, 121)]
        d["series"]["provers"]["zilkworm-zisk"] += [row(n, share=4000, first=120, last=121, total=8000) for n in (120, 121)]
        for pid, ms in (("zilkworm-airbender", 31700), ("zilkworm-zisk", 52000)):
            d["aggregates"]["items"].insert(0, dict(prover_id=pid, range_from=120, range_to=121, is_mock=0, status="done",
                                                    proven_at=NOW - 20, spans=[[120, 121]], tx_hash="0x2of2", total_ms=ms))
        d["settlements"]["items"].append(dict(chain="anvil", chain_id=31337, anchor_number=119, terminal_number=121, anvil_time=NOW - 19,
                                              tx_hash="0x2of2", proof_system="2of2"))
        rs = [r for r in pv.model(d, 230, NOW, "7d")["ranges"] if r["first"] == 120]
        self.assertEqual(len(rs), 1)
        self.assertEqual((rs[0]["prover"], rs[0]["threshold"], rs[0]["prove_ms"]), ("zilkworm-zisk", 2, 8000))
        self.assertEqual([(x["prover"], x["total_ms"]) for x in rs[0]["legs"]],
                         [("zilkworm-zisk", 52000), ("zilkworm-airbender", 31700)])
        one = next(r for r in pv.model(data(), 230, NOW, "7d")["ranges"] if r["first"] == 101)
        self.assertEqual((len(one["legs"]), one["threshold"]), (1, None))

    def test_public_settle_strip_and_skipped_ranges(self):
        d = data()
        self.assertIsNone(pv.model(d, 230, NOW)["public_settle"])
        d["summary"]["loop"] = dict(mode="test", publicSettle=dict(
            chain="sepolia", chainId=11155111, contract="0x" + "ab" * 20, contractUrl="https://e/address/0xab",
            deployReason="proven lag 31 blocks exceeds 30", deploys=3, posted=7, skipped=1, state="gas_price",
            reason="gas price 0.06 gwei > cap 0.05 gwei", gasPriceWei=6 * 10 ** 7, maxFeeWei=5 * 10 ** 7,
            balanceWei=9 * 10 ** 18, minBalanceWei=2 * 10 ** 18))
        d["aggregates"]["items"].insert(0, dict(prover_id="zilkworm-zisk", range_from=130, range_to=139, is_mock=0, status="done",
                                                proven_at=NOW - 10, spans=[[130, 139]], settle_note="skipped: gas price 0.06 gwei > cap 0.05 gwei"))
        m = pv.model(d, 230, NOW, "7d")
        ps = m["public_settle"]
        self.assertEqual((ps["chain"], ps["state"], ps["gas_price_gwei"], ps["cap_gwei"], ps["balance_eth"], ps["floor_eth"]),
                         ("Sepolia", "gas_price", 0.06, 0.05, 9.0, 2.0))
        self.assertEqual((ps["deploys"], ps["deploy_reason"], ps["contract_url"]), (3, "proven lag 31 blocks exceeds 30", "https://e/address/0xab"))
        r = next(r for r in m["ranges"] if r["first"] == 130)
        self.assertEqual(r["settle_note"], "skipped: gas price 0.06 gwei > cap 0.05 gwei")

    def test_lists(self):
        b = pv.block_rows(data(), 102, 103)
        self.assertEqual([(x["block"], x["first"], x["last"]) for x in b], [(102, 102, 103), (103, 102, 103)])
        p = pv.proof_list(data(), "zilkworm-zisk")
        self.assertEqual(p["total"], 3)
        self.assertEqual(pv.proof_list(data(), None, 0, 2)["total"], 7)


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
                   views=[os.path.join(here, "proving_view.py")], view_opts={"tracker": "http://127.0.0.1:1"})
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
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", headers={"Host": host} if host else {})
        try:
            with pv.NO_PROXY.open(req, timeout=5) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, b""

    def test_pages(self):
        for p in ("/", "/proving", "/proving/", "/proving/proofs", "/proving/block/123", "/blocks", "/settlement"):
            code, body = self.get(p)
            self.assertEqual(code, 200, p)
            self.assertIn(b"<!doctype html>", body)
        self.assertEqual(self.get("/proving", "dash-host")[0], 200)
        self.assertEqual(self.get("/proving", "elsewhere")[0], 403)
        self.assertEqual(self.get("/proving/block/abc")[0], 404)
        self.assertEqual(self.get("/provingx")[0], 404)

    def test_nav_and_api(self):
        code, body = self.get("/api?n=20")
        self.assertEqual([n["href"] for n in json.loads(body)["nav"]], ["/blocks", "/proving", "/settlement"])
        code, body = self.get("/api/proving/membership?filter=bogus")
        self.assertEqual((code, json.loads(body)["items"], json.loads(body)["error"] is not None), (200, [], True))
        code, body = self.get("/api/proving")
        d = json.loads(body)
        self.assertEqual((code, d["source"]["ok"], d["network"]), (200, False, "gnosis"))  # tracker down: says so, no crash
        self.assertEqual(self.get("/api/proving/nope")[0], 404)


class Blocks(unittest.TestCase):
    def test_node_blocks_above_the_tracker_are_pending(self):
        raw = dict(items=[dict(number=100, state="settled"), dict(number=99, state="settled")], ranges={"90-99": {}}, head=101, next_before=99)
        m = pv.membership(raw, 104)
        self.assertEqual([(r["number"], r["state"], r.get("unindexed")) for r in m["items"][:3]], [(104, "pending", True), (103, "pending", True), (102, "pending", True)])
        self.assertEqual((len(m["items"]), m["next_before"]), (5, 99))
        self.assertEqual(len(pv.membership(raw, 104, before=100)["items"]), 2)  # older pages: tracker rows only
        self.assertEqual(len(pv.membership(raw, 100)["items"]), 2)
        self.assertEqual(pv.membership(raw, 10 ** 6)["items"][0]["number"], 10 ** 6)
        self.assertEqual(len(pv.membership(raw, 10 ** 6)["items"]), pv.HEAD_ROWS + 2)

    def test_settlement_rows_carry_both_range_proofs(self):
        d = dict(settlements=dict(items=[
            dict(chain="local", chain_id=31337, anchor_number=99, terminal_number=109, proof_system="2of2", status="confirmed", anvil_time=NOW - 5, tx_hash="0xa"),
            dict(chain="Sepolia", chain_id=11155111, anchor_number=89, terminal_number=99, proof_system="1of2", status="confirmed", anvil_time=NOW - 50,
                 tx_hash="0xb", explorer_url="https://e/tx/0xb"),
            dict(chain="anvil", chain_id=31337, anchor_number=1, terminal_number=4, proof_system="mock", anvil_time=NOW)],
            contracts=[dict(chain="Sepolia", address="0xc", explorer_address="https://e/address/<addr>", ranges=3)]),
            aggregates=dict(items=[dict(prover_id="zilkworm-zisk", tx_hash="0xa", total_ms=50000, status="done"),
                                   dict(prover_id="zilkworm-airbender", tx_hash="0xa", total_ms=36000, status="done")]),
            summary=dict(loop=dict(settledTerminal=109, settledLag=4, chainTip=113)))
        m = pv.settlement_rows(d, NOW)
        a, b = m["items"]
        self.assertEqual((a["first"], a["last"], a["legs"], a["threshold"], [p["prover"] for p in a["provers"]]),
                         (100, 109, 2, 2, ["zilkworm-zisk", "zilkworm-airbender"]))
        self.assertEqual((b["chain"], b["legs"], b["threshold"], b["url"]), ("Sepolia", 1, 2, "https://e/tx/0xb"))
        self.assertEqual((m["contracts"][0]["url"], m["settled_lag"]), ("https://e/address/0xc", 4))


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
