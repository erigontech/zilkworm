#!/usr/bin/env python3
"""Fonts and design previews: python3 -m unittest test_static_assets."""
import os, socket, sys, tempfile, threading, time, unittest, urllib.error, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import node_dashboard as nd  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))


class Assets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        cfg = dict(network="gnosis", bind="127.0.0.1", port=cls.port, node_log=os.path.join(HERE, "no-such.log"), node_container=None,
                   logs={}, containers=[], units=[], allowed_hosts={"127.0.0.1"}, disks={}, build_tag_file=None, views=[], view_opts={})
        feed, status = nd.Feed(cfg["node_log"]), nd.Status(cfg, usage=False)
        threading.Thread(target=nd.web, args=(cfg, feed, status, 60), daemon=True).start()
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=.2).close()
                break
            except OSError:
                time.sleep(.1)
        cls.op = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def fetch(self, path):
        try:
            with self.op.open(f"http://127.0.0.1:{self.port}{path}", timeout=5) as r:
                return r.status, r.headers, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, b""

    def test_font_type_cache_and_csp(self):
        st, h, body = self.fetch("/fonts/sora.woff2")
        self.assertEqual(st, 200)
        self.assertEqual(h["Content-Type"], "font/woff2")
        self.assertEqual(h["Cache-Control"], "public, max-age=86400")
        self.assertEqual(body[:4], b"wOF2")
        self.assertIn("font-src 'self'", h["Content-Security-Policy"])

    def test_font_misses_are_404(self):
        for p in ("/fonts/../ui.css", "/fonts/x.woff2", "/fonts/%2e%2e/ui.css", "/fonts/sora.woff2/..", "/fonts/Sora.woff2", "/fonts/"):
            self.assertEqual(self.fetch(p)[0], 404, p)

    def test_design_page_served_fresh(self):
        st, h, body = self.fetch("/design/a/proofs")
        self.assertEqual(st, 200)
        self.assertTrue(h["Content-Type"].startswith("text/html"))
        self.assertEqual(h["Cache-Control"], "no-store")
        self.assertIn(b"Direction A", body)

    def test_design_misses_are_404(self):
        for p in ("/design/d/proofs", "/design/a/../x", "/design/a/nope", "/design/a/proofs.html", "/design/a/x.css", "/design/shared/x.js",
                  "/design/shared/../ui.css", "/design/a/..%2fui.css"):
            self.assertEqual(self.fetch(p)[0], 404, p)

    def test_design_css_js_and_shared(self):
        files = [os.path.join(HERE, "design", d, n) for d, n in (("a", "t-probe.css"), ("shared", "t-probe.js"))]
        try:
            for f in files:
                open(f, "w").write("x")
            st, h, _ = self.fetch("/design/a/t-probe.css")
            self.assertEqual((st, h["Content-Type"].split(";")[0]), (200, "text/css"))
            st, h, _ = self.fetch("/design/shared/t-probe.js")
            self.assertEqual((st, h["Content-Type"].split(";")[0]), (200, "text/javascript"))
        finally:
            for f in files:
                if os.path.exists(f):
                    os.remove(f)

    def test_design_index_lists_existing(self):
        st, _, body = self.fetch("/design/")
        self.assertEqual(st, 200)
        self.assertIn(b"/design/a/proofs", body)
        self.assertNotIn(b"/design/a/overview", body)
        self.assertEqual(self.fetch("/design")[0], 200)


if __name__ == "__main__":
    unittest.main()
