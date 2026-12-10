#!/usr/bin/env python3
"""Public mode: pages, read only, rate limit, and a scan of every answer for private details: python3 -m unittest test_public.

DASH_PUBLIC_URL=http://127.0.0.1:8600 runs the same scan against a live public instance."""
import json, os, re, socket, sys, tempfile, threading, time, unittest, urllib.error, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import node_dashboard as nd  # noqa: E402
import public_mode as pm  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
OP = urllib.request.build_opener(urllib.request.ProxyHandler({}))
# planted in the fixtures; none may reach a public answer
LEAK = "failed at /home/alice/run/x.json via 100.101.102.103:18961, 192.168.1.7, 10.1.2.3, enode://ab12@172.20.0.2:30303 and http://localhost:8545"
# one log line per kind of private string; block and transaction facts must survive
LOG_LINES = [
    'Post "http://100.70.1.2:28572": context deadline exceeded',
    "Dec 10 16:48:25.123 WARN Peer dropped peer_id: 16Uiu2HAmQ9xYz1234567890abcdefghijk, addr: /ip4/203.0.113.5/tcp/9000, service: libp2p",
    "Dec 10 16:48:26.001 INFO Listening on [::1]:8545 and fe80::1, fd12:3456::9, 2001:db8::7 at node.lan:30303 pid=4242",
    "Dec 10 16:48:27.000 ERROR open /root/run/secret.json: no such file, see ~/x/y and ./run/z",
    "Dec 10 16:48:28.000 INFO enr:-IS4QHCYrYZbAKWCBRlAy5zzaDZXJBGkcnh4MHcBFZntXNFrdvJjX04jRzjzCBOonrkTfj499SZuOh8R33Ls8RRcy5wBgmlkgnY0 tunnel https://words-here.trycloudflare.com box at x.tail1234.ts.net",
    "Dec 10 16:48:29.000 INFO settled 49,719,741-750 block 0xabc123def tx 0x2fffe94caaedfd864847bbd9db2fc07add10737b https://sepolia.etherscan.io/tx/0x1",
    'Dec 10 16:48:29.500 INFO flat cache: {"block":49719810,"acc":{"hit":12,"miss":3}} from lighthouse::sync::manager at 12:48:25 :: done',
    "Dec 10 16:48:30.000 ERROR x /home/ y",  # still private after redaction: dropped
]
TABS = ("node", "lighthouse", "txfeed", "proving")
# a range prover event naming the prover's host
EVENT = ('{"v":1,"ts":"2026-12-10T16:48:31.000Z","stage":"block","status":"done","backend":"zisk","mode":"test","range":"101-110",'
         '"hardwareId":"host:gpubox-7/gpu:NVIDIA RTX PRO 5000 Blackwellx2/cuda:unknown","prover":"zisk","proveMs":26218}')


def private_patterns():
    """What no public answer may contain; host names and search domains read here, never stored."""
    pats = [r"\b(?:10|127)(?:\.\d{1,3}){3}\b", r"\b192\.168(?:\.\d{1,3}){2}\b", r"\b172\.(?:1[6-9]|2\d|3[01])(?:\.\d{1,3}){2}\b",
            r"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])(?:\.\d{1,3}){2}\b", r"\bfe80:[0-9a-f:]*", r"\bf[cd][0-9a-f]{2}:[0-9a-f:]+",
            r"/home/", r"/root/", r"/mnt/", r"enode://", r"enr:", r"\.ts\.net", r"localhost:", r"\bhost:\w", r'"mode"']
    pats += [r"(?<![A-Za-z0-9-])" + re.escape(n) + r"(?![A-Za-z0-9-])" for n in pm.local_names()]
    return re.compile("|".join("(?:%s)" % p for p in pats), re.I)


def fetch(base, path, method="GET", headers=None):
    req = urllib.request.Request(base + path, method=method, headers=headers or {})
    try:
        with OP.open(req, timeout=10) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def crawl(base):
    """Every page, asset and API answer the public pages reach: {path: (status, body)}."""
    out, todo = {}, ["/", "/proofs", "/eez", "/robots.txt", "/api", "/api/proofs", "/api/proofs?limit=16&window=24h",
                     "/api/proofs/sources", "/api/proofs/contracts", "/api/eez", "/api/inflight"] + ["/api/logs?src=%s&n=1000&level=all" % t for t in TABS]
    while todo:
        p = todo.pop(0)
        if p in out:
            continue
        code, _, body = fetch(base, p)
        out[p] = (code, body)
        text = body.decode(errors="replace")
        if code != 200:
            continue
        for ref in re.findall(r'(?:src|href)="(/[^"#?]*)"', text) + re.findall(r'url\((/fonts/[^)]+)\)', text):
            todo.append(ref)
        if p == "/api/proofs":
            items = [i for i in json.loads(body).get("items") or [] if i.get("first")]
            if items:
                todo += ["/api/proofs/block/%d" % items[0]["first"], "/api/proofs/range/%d-%d" % (items[0]["first"], items[0]["last"])]
    return out


def tracker_answer(path):
    if path.startswith("/api/ranges/"):
        return dict(first=101, last=110, state="settled", note=LEAK, block_rows=[], proofs=[])
    if path.startswith("/api/ranges"):
        legs = dict(state="proved", at=time.time() - 30, ms=50000, reason=LEAK)
        return dict(items=[dict(first=101, last=110, blocks=10, last_ts=time.time() - 60, zisk=legs, airbender=legs, note=LEAK, state="settled",
                                settlement=dict(state="confirmed", url="https://sepolia.etherscan.io/tx/0x1", tx="0x1"))],
                    next_before=None, now=time.time(), loop=dict(state="proving", lastError=LEAK, posting=dict(state="idle", reason=LEAK)),
                    last_settlement=dict(chain="Sepolia", legs=2, threshold=2, at=time.time() - 40), hardware=dict(cpu_model="CPU", cpu_cores=8))
    if path.startswith("/api/sources"):
        return dict(repo=dict(name="zilkworm", link="https://github.com/erigontech/zilkworm"), guest=dict(text=LEAK))
    if path.startswith("/api/contracts"):
        return dict(items=[dict(address="0xc", reason=LEAK)], next_before=None)
    if path.startswith("/api/inflight"):
        st = dict(name="Posted", state="fail", start=time.time() - 9, note=LEAK, subs=[dict(name="wrap", state="now", start=time.time() - 3, ms=None)])
        return dict(now=time.time(), ranges=dict(items=[dict(key="111-120", first=111, last=120, state="failed", error=LEAK, steps=[st],
                                                             settlement=dict(tx=None, url=None))], status_at=time.time()), eez=dict(items=[]))
    if path.startswith("/api/eez"):
        return dict(now=time.time(), configured=True, service=dict(up=True, listen="127.0.0.1:18960", pid=4242, last_error=dict(error=LEAK)),
                    devnet=dict(configured=True, up=True, label="Sepolia", l1_chain_id=11155111, l2_rpc="http://127.0.0.1:18656"),
                    run=dict(batches=1), all=dict(batches=1, runs=1), batches=[], items=[], notes=[LEAK])
    return {}


class Tracker(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps(tracker_answer(self.path)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait(port):
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=.2).close()
            return
        except OSError:
            time.sleep(.05)


class Public(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = ThreadingHTTPServer(("127.0.0.1", 0), Tracker)
        threading.Thread(target=t.serve_forever, daemon=True).start()
        cls.trk = t
        cls.log = os.path.join(cls.tmp.name, "node.log")
        open(cls.log, "w").close()
        logs = {}
        for tab in TABS[1:]:
            logs[tab] = os.path.join(cls.tmp.name, tab + ".log")
            with open(logs[tab], "w") as f:
                f.write("".join(l + "\n" for l in LOG_LINES) + (EVENT + "\n" if tab == "proving" else ""))
        cls.port = free_port()
        cfg = dict(network="gnosis", bind="127.0.0.1", port=cls.port, node_log=cls.log, node_container="node-ct", logs=logs,
                   containers=["node-ct"], units=["node.service"], allowed_hosts={"127.0.0.1"}, disks={"Node": cls.tmp.name}, build_tag_file=None,
                   views=[os.path.join(HERE, "proving_view.py"), os.path.join(HERE, "eez_view.py")],
                   view_opts={"tracker": "http://127.0.0.1:%d" % t.server_address[1]}, public=True, public_rate=6000, public_burst=400)
        feed, status = nd.Feed(cfg["node_log"]), nd.Status(cfg, usage=False)
        threading.Thread(target=nd.web, args=(cfg, feed, status, .1), daemon=True).start()
        wait(cls.port)
        with open(cls.log, "a") as f:
            f.write('{"newPayload":"INVALID"} ' + LEAK + "\n" + "".join(l + "\n" for l in LOG_LINES))
        time.sleep(.5)
        cls.base = "http://127.0.0.1:%d" % cls.port
        cls.pages = crawl(cls.base)

    @classmethod
    def tearDownClass(cls):
        cls.trk.shutdown()
        cls.tmp.cleanup()

    def test_scan_finds_no_private_detail(self):
        rx = private_patterns()
        self.assertGreaterEqual(len(self.pages), 15)
        for p, (code, body) in self.pages.items():
            self.assertEqual(code, 200, p)
            hit = rx.search(body.decode(errors="replace"))
            self.assertIsNone(hit, "%s leaks %r" % (p, hit and hit.group(0)))
        for p in ("/api/proofs", "/api/proofs/block/101", "/api/eez", "/api/inflight"):
            self.assertIn("\\u2026", self.pages[p][1].decode(), p)

    def test_logs_redacted_and_no_services_or_devices(self):
        d = json.loads(self.pages["/api"][1])
        self.assertEqual((d["bad_n"], [s["id"] for s in d["sources"]], d["public"]), (1, list(TABS), True))
        self.assertIn("[redacted]", d["bad"][0][1])
        self.assertNotIn("node_container", d)
        self.assertEqual((d["status"]["containers"], d["status"]["units"]), ({}, {}))
        self.assertTrue(all("dev" not in v and "mount" not in v for v in d["status"]["disk"].values()))
        for p in ("/", "/proofs", "/eez"):
            self.assertIn('<html lang="en" data-public>', self.pages[p][1].decode(), p)
        self.assertIn('["logs", "/#logs", "Logs"]', self.pages["/ui.js"][1].decode())
        for t in TABS[1:]:
            got = json.loads(self.pages["/api/logs?src=%s&n=1000&level=all" % t][1])
            text = " ".join(i["msg"] for i in got)
            self.assertEqual(len(got), len(LOG_LINES) - 1 + (t == "proving"), t)  # the line still private after redaction is dropped
            for keep in ("49,719,741-750", "0xabc123def", "0x2fffe94caaedfd864847bbd9db2fc07add10737b", "https://sepolia.etherscan.io/tx/0x1",
                         "context deadline exceeded", "Peer dropped", '{"block":49719810,"acc":{"hit":12,"miss":3}}', "lighthouse::sync::manager at 12:48:25 :: done"):
                self.assertIn(keep, text, t)
            self.assertTrue(any(i["t"].endswith(":48:25") for i in got), t)  # times stay
            self.assertGreaterEqual(text.count("[redacted]"), 12, t)
        self.assertEqual(json.loads(fetch(self.base, "/api/logs?src=txfeed&level=all&q=100.70")[2]), [])  # the filter sees redacted text only
        self.assertEqual(len(json.loads(fetch(self.base, "/api/logs?src=txfeed&level=all&q=redacted")[2])), 5)
        for p in ("/metrics", "/design", "/design/a/proofs", "/logs", "/no-such"):
            self.assertEqual(fetch(self.base, p)[0], 404, p)

    def test_read_only_and_headers(self):
        for m in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
            code, h, _ = fetch(self.base, "/api", m)
            self.assertEqual((code, h.get("Allow")), (405, "GET, HEAD"), m)
        code, h, body = fetch(self.base, "/api", "HEAD")
        self.assertEqual((code, body), (200, b""))
        code, h, _ = fetch(self.base, "/api/proofs", headers={"Host": "words.trycloudflare.com"})
        self.assertEqual(code, 200)
        self.assertEqual((h["X-Robots-Tag"], h["Cache-Control"], h["X-Content-Type-Options"], h["X-Frame-Options"]),
                         ("noindex, nofollow", "public, max-age=3", "nosniff", "DENY"))
        self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"])
        self.assertEqual(h["Server"].split()[0], "dashboard")
        self.assertEqual(self.pages["/robots.txt"][1], b"User-agent: *\nDisallow: /\n")
        code, h, body = fetch(self.base, "/api/inflight")
        self.assertEqual((code, h["Cache-Control"], json.loads(body)["poll_s"]), (200, "public, max-age=1", 3))
        self.assertEqual(fetch(self.base, "/overview")[0], 200)  # redirect to /

    def test_rate_limit_per_client_and_cloudflare_header_only_from_loopback(self):
        lim = pm.Limiter(rate=60, burst=3)
        self.assertEqual([lim.ok("a", 0) for _ in range(4)], [True, True, True, False])
        self.assertTrue(lim.ok("b", 0))
        self.assertTrue(lim.ok("a", 1.5))
        self.assertEqual(pm.client("127.0.0.1", {"CF-Connecting-IP": "203.0.113.9"}), "203.0.113.9")
        self.assertEqual(pm.client("198.51.100.1", {"CF-Connecting-IP": "203.0.113.9"}), "198.51.100.1")
        self.assertEqual(pm.client("127.0.0.1", {"CF-Connecting-IP": "junk"}), "127.0.0.1")
        port = free_port()
        cfg = dict(network="gnosis", bind="127.0.0.1", port=port, node_log=self.log, node_container=None, logs={}, containers=[], units=[],
                   allowed_hosts={"127.0.0.1"}, disks={}, build_tag_file=None, views=[], view_opts={}, public=True, public_rate=60, public_burst=5)
        feed, status = nd.Feed(cfg["node_log"]), nd.Status(cfg, usage=False)
        threading.Thread(target=nd.web, args=(cfg, feed, status, 60), daemon=True).start()
        wait(port)
        base = "http://127.0.0.1:%d" % port
        codes = [fetch(base, "/robots.txt", headers={"CF-Connecting-IP": "203.0.113.9"})[0] for _ in range(7)]
        self.assertEqual(codes, [200] * 5 + [429] * 2)
        self.assertEqual(fetch(base, "/robots.txt", headers={"CF-Connecting-IP": "203.0.113.10"})[0], 200)

    def test_prover_host_and_mode_left_out(self):
        got = json.loads(self.pages["/api/logs?src=proving&n=1000&level=all"][1])
        ev = [json.loads(i["full"]) for i in got if i.get("full")]
        self.assertEqual([(e["hardwareId"], "mode" in e, e["proveMs"]) for e in ev], [("gpu:NVIDIA RTX PRO 5000 Blackwellx2/cuda:unknown", False, 26218)])
        self.assertEqual(pm.scrubber(set())({"hardwareId": "host:gpubox-7/gpu:0", "mode": "test", "loop": {"mode": "test", "state": "proving"}}),
                         {"hardwareId": "gpu:0", "loop": {"state": "proving"}})
        self.assertEqual(pm.event('{"a":1,"mode":"test","b":"host:x/gpu:0'), '{"a":1,"b":"host:x/gpu:0')
        self.assertRegex("host:gpubox-7/gpu:0", "|".join(pm.PRIVATE))
        self.assertNotRegex('"host": {"cpu_pct": 5}', "|".join(pm.PRIVATE))

    def test_scrubber_names_and_paths(self):
        s = pm.scrubber({"box-one", "tail1234.ts.net"})
        self.assertEqual(s("box-one at box-one.tail1234.ts.net, /home/u/x and /mnt/d"), "… at …, … and …")
        self.assertEqual(s("https://github.com/erigontech/zilkworm/tree/main/tools/dashboard"), "https://github.com/erigontech/zilkworm/tree/main/tools/dashboard")
        self.assertEqual(s({"pid": 1, "listen": "x", "ok": "fe80::1 and fd12:3456::9"}), {"ok": "… and …"})


@unittest.skipUnless(os.environ.get("DASH_PUBLIC_URL"), "set DASH_PUBLIC_URL to scan a live public instance")
class Live(unittest.TestCase):
    def test_live_scan(self):
        base = os.environ["DASH_PUBLIC_URL"].rstrip("/")
        pages, rx = crawl(base), private_patterns()
        for p, (code, body) in sorted(pages.items()):
            hit = rx.search(body.decode(errors="replace"))
            print("%s %d %d B %s" % (p, code, len(body), "LEAK " + hit.group(0) if hit else "clean"), file=sys.stderr)
            self.assertEqual(code, 200, p)
            self.assertIsNone(hit, p)
        for p in ("/metrics", "/design"):
            self.assertEqual(fetch(base, p)[0], 404, p)
        self.assertEqual(fetch(base, "/api", "POST")[0], 405)


if __name__ == "__main__":
    unittest.main()
