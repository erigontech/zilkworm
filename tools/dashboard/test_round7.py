#!/usr/bin/env python3
"""In-flight panel and the EEZ display switch: python3 -m unittest test_round7."""
import json, os, re, shutil, subprocess, sys, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import node_dashboard as nd  # noqa: E402
from test_public import fetch, free_port, wait  # noqa: E402


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


class OffTracker(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps({"off": True} if self.path.startswith("/api/eez") else {}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class EezOff(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = ThreadingHTTPServer(("127.0.0.1", 0), OffTracker)
        threading.Thread(target=t.serve_forever, daemon=True).start()
        cls.trk, cls.bases = t, []
        for public in (False, True):
            log = os.path.join(cls.tmp.name, "node%d.log" % public)
            open(log, "w").close()
            port = free_port()
            cfg = dict(network="gnosis", bind="127.0.0.1", port=port, node_log=log, node_container="node-ct", logs={}, containers=[], units=[],
                       allowed_hosts={"127.0.0.1"}, disks={}, build_tag_file=None, public=public, public_rate=6000, public_burst=400,
                       views=[os.path.join(HERE, "proving_view.py"), os.path.join(HERE, "eez_view.py")],
                       view_opts={"tracker": "http://127.0.0.1:%d" % t.server_address[1]})
            feed, status = nd.Feed(cfg["node_log"]), nd.Status(cfg, usage=False)
            threading.Thread(target=nd.web, args=(cfg, feed, status, .1), daemon=True).start()
            wait(port)
            cls.bases.append("http://127.0.0.1:%d" % port)

    @classmethod
    def tearDownClass(cls):
        cls.trk.shutdown()
        cls.tmp.cleanup()

    def test_no_eez_tab_page_or_data_private_and_public(self):
        for base in self.bases:
            for p in ("/", "/proofs", "/eez"):
                code, _, body = fetch(base, p)
                self.assertEqual(code, 200, (base, p))
                self.assertIn(b'<meta name="eez" content="off">', body, (base, p))
                self.assertNotRegex(body.decode(), r"(?i)rollup 1|6290|L2 block", (base, p))
            body = fetch(base, "/eez")[2].decode()
            self.assertIn("EEZ is coming back as Gnosis in EEZ.", body)
            self.assertNotIn("batches", body)
            self.assertEqual(json.loads(fetch(base, "/api/eez")[2]), {"off": True})
            nav = json.loads(fetch(base, "/api?n=20")[2]).get("nav") or []
            self.assertEqual([n["href"] for n in nav if n["href"] == "/eez"], [])
        ui = read("ui.js")
        self.assertIn('PAGES.filter(p => p[0] !== "eez" || !document.querySelector(\'meta[name="eez"][content="off"]\'))', ui)
        self.assertIn('h("nav", {class:"island", "aria-label":"Pages"}, shown().map(', ui)

    def test_switch_is_display_only(self):
        sys.path.insert(0, os.path.join(HERE, "..", "..", "gnoproofs"))
        import inflight
        self.assertTrue(inflight.eez_off({"display": {"eez": "off"}}))
        self.assertFalse(inflight.eez_off({"display": {}}))
        self.assertIsNone(inflight.InFlight({"display": {"eez": "off"}, "sources": []}, lambda p: None, lambda *a: None).eez)
        self.assertTrue(os.path.exists(os.path.join(HERE, "eez_view.html")))  # the page code stays


class FlightPanel(unittest.TestCase):
    def test_two_ranges_in_flight_render_two_steppers(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        ui = read("ui.js")
        src = ui[ui.index("const tick1 = "):ui.index("\n}", ui.index("function flights(")) + 2]
        now = time.time()
        steps = lambda zs: [{"name": "Blocks", "state": "done", "note": "10 of 10"},  # noqa: E731
                            {"name": "ZisK", "state": zs, "start": now - 12, "subs": [{"name": "10-block proof", "state": zs, "start": now - 12, "ms": 24000 if zs == "done" else None}]},
                            {"name": "Airbender", "state": "wait", "subs": [{"name": "batch 1", "state": "wait", "start": now - 3}]},
                            {"name": "Posted", "state": "done", "tx": "0x" + "ab" * 32, "url": "https://sepolia.etherscan.io/tx/0x1"} if zs == "done" else {"name": "Posted", "state": "todo"},
                            {"name": "Settled 2 of 2", "state": "now" if zs == "done" else "todo", "start": now - 2, "note": "confirming"}]
        items = [{"key": "1-10", "first": 1, "last": 10, "state": "settling", "steps": steps("done")},
                 {"key": "11-20", "first": 11, "last": 20, "state": "proving", "steps": steps("now")}]
        js = r"""
const mk = (tag, a, ...k) => ({tag, a: a || {}, k: k.flat(9).filter(x => x != null && x !== false), append(...x){ this.k.push(...x.flat(9).filter(y => y != null)); }, set textContent(v){ this.k = [String(v)]; }, get dataset(){ return {since: this.a["data-since"], pre: this.a["data-pre"]}; }});
const h = mk, clear = e => { e.k = []; return e; }, ext = (u, t) => mk("a", {href: u}, t), short = x => x.slice(0, 6), secs = ms => (ms / 1000).toFixed(1) + " s", dur = s => Math.round(s) + " s";
const document = {querySelectorAll: () => []}; const setInterval = () => 0;
""" + src + r"""
const el = mk("div"), items = JSON.parse(process.argv[1]);
flights(el, items, {skew: 0, colors: {ZisK: "z", Airbender: "a"}, title: i => "Range " + i.first + "-" + i.last, state: i => i.state});
const fl = el.k.filter(x => x.a && /\bfl\b/.test(x.a.class || ""));
const lis = fl.map(f => f.k.find(x => x.tag === "ol").k);
const text = n => typeof n === "string" ? n : (n.k || []).map(text).join("");
console.log(JSON.stringify({n: fl.length, steps: lis.map(l => l.length), cls: lis.map(l => l.map(li => li.a.class)),
  since: lis.map(l => l.map(li => JSON.stringify(li).includes("data-since"))), text: lis.map(l => l.map(text))}));
"""
        r = subprocess.run([node, "-e", js, json.dumps(items)], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-500:])
        out = json.loads(r.stdout)
        self.assertEqual((out["n"], out["steps"]), (2, [5, 5]))
        self.assertEqual(out["cls"][1][:3], ["done", "now z", "wait a"])
        self.assertEqual(out["since"][1][1], True)  # a running step carries its own clock
        self.assertIn("24.0 s", out["text"][0][1])   # a finished step shows its duration
        self.assertIn("queued", out["text"][1][2])
        self.assertIn("0xabab", out["text"][0][3])   # the transaction as soon as it exists
        self.assertNotRegex(" ".join(sum(out["text"], [])), r"\+\d")  # no bare +N s

    def test_page_polls_the_endpoint_on_its_own_and_rows_follow_it(self):
        p = read("proofs_view.html")
        self.assertIn('await fetch("/api/inflight", {cache:"no-store"})', p)
        self.assertIn("setTimeout(pollFlight, wait * 1000);", p)
        self.assertIn("fold(d); mergeFlight(d.items); heroFlight(d); D = d;", p)
        self.assertIn("if (D && heroFlight(D)) tiles();", p)
        self.assertIn("if (D && mergeFlight(D.items)) paint();", p)
        self.assertIn('stale:age > 6 ? `data ${dur(age)} old` : null', p)
        v = read("proving_view.py")
        self.assertIn('self.cfg.get("public_inflight_poll_s", 3) if self.cfg.get("public") else self.cfg.get("inflight_poll_s", 1)', v)
        self.assertIn('FAST = "/api/inflight"', read("node_dashboard.py"))


if __name__ == "__main__":
    unittest.main()
