#!/usr/bin/env python3
"""Unit tests for the per-block Airbender feed: python3 -m unittest test_airbender_block_feed."""
import http.server
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import airbender_block_feed as feed  # noqa: E402

SHA = "ab" * 32


class FakeService(http.server.BaseHTTPRequestHandler):
    jobs = {}  # jobId -> dict(state, block, error)
    posted = []

    def log_message(self, *a):
        pass

    def reply(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        p = self.path
        if p == "/v1/health":
            return self.reply(200, {"provers": [{"name": "zisk"}, {"name": "airbender", "guestElfSha256": "0x" + SHA}]})
        if p.startswith("/v1/jobs/"):
            rest = p[len("/v1/jobs/"):]
            jid, _, tail = rest.partition("/")
            j = self.jobs.get(jid)
            if not j:
                return self.reply(404, {"error": "no such job"})
            if tail == "result":
                ev = {"prover": "zilkworm-airbender", "event": "proof", "block": j["block"], "hash": "0x%064x" % j["block"],
                      "timings": {"proveMs": 3900, "totalMs": 4100}, "gpu": "1", "verified": True, "real": True, "ts": "old"}
                return self.reply(200, {"jobId": jid, "airbenderEvent": ev})
            return self.reply(200, {"jobId": jid, "state": j["state"], "error": j.get("error"), "gpu": 1})
        self.reply(404, {"error": "no route"})

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n)
        q = dict(x.split("=", 1) for x in self.path.split("?", 1)[1].split("&"))
        if q.get("elfSha256") != "0x" + SHA or q.get("prover") != "airbender":
            return self.reply(400, {"error": "bad elfSha256"})
        jid = "j%s" % q["block"]
        self.jobs[jid] = {"state": "queued", "block": int(q["block"])}
        self.posted.append((int(q["block"]), body))
        self.reply(202, {"jobId": jid, "state": "queued"})


class Feed(unittest.TestCase):
    def setUp(self):
        FakeService.jobs, FakeService.posted = {}, []
        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeService)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.dir = tempfile.mkdtemp(prefix="ab_feed_")
        self.dump, self.out = os.path.join(self.dir, "dump"), os.path.join(self.dir, "out")
        os.makedirs(self.dump)
        self.url = "http://127.0.0.1:%d" % self.srv.server_address[1]

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def dumped(self, *blocks):
        with open(os.path.join(self.dump, "index.jsonl"), "a") as f:
            for n in blocks:
                with open(os.path.join(self.dump, "%d.mfbd" % n), "wb") as w:
                    w.write(b"MFBD" + n.to_bytes(12, "little"))
                f.write(json.dumps({"block": n, "hash": "0x%064x" % n}) + "\n")

    def events(self):
        with open(os.path.join(self.out, "airbender_events.jsonl")) as f:
            return [json.loads(x) for x in f]

    def test_new_blocks_are_submitted_and_reported(self):
        self.dumped(100, 101)
        f = feed.Feed(self.url, self.dump, self.out)
        f.step()
        self.assertEqual([b for b, _ in FakeService.posted], [101])  # starts at the head
        self.dumped(102, 103, 104)
        f.step()
        self.assertEqual([b for b, _ in FakeService.posted], [101, 102, 103, 104])
        self.assertEqual(FakeService.posted[1][1][:4], b"MFBD")
        FakeService.jobs["j101"].update(state="done")
        FakeService.jobs["j102"].update(state="failed", error="skipped: stale per-block job")
        FakeService.jobs["j103"].update(state="failed", error="airbender preflight failed")
        f.step()
        ev = {e["block"]: e for e in self.events()}
        self.assertEqual(ev[101]["event"], "proof")
        self.assertEqual(ev[101]["jobId"], "j101")
        self.assertEqual(ev[101]["timings"]["proveMs"], 3900)
        self.assertNotEqual(ev[101]["ts"], "old")
        self.assertEqual(ev[102]["event"], "skipped")
        self.assertTrue(ev[102]["reason"].startswith("skipped:"))
        self.assertEqual(ev[103]["event"], "failed")
        self.assertEqual(sorted(f.jobs), ["j104"])
        # A restart resumes polling the jobs still waiting.
        g = feed.Feed(self.url, self.dump, self.out)
        self.assertEqual(g.jobs, {"j104": 104})
        FakeService.jobs["j104"].update(state="done")
        g.step()
        self.assertEqual(self.events()[-1]["block"], 104)
        self.assertEqual(g.jobs, {})

    def test_stale_loop_status_holds_the_feed(self):
        status = os.path.join(self.dir, "status.json")
        with open(status, "w") as s:
            s.write("{}")
        os.utime(status, (time.time() - 120, time.time() - 120))
        self.dumped(200)
        f = feed.Feed(self.url, self.dump, self.out, status=status)
        f.step()
        self.assertEqual(FakeService.posted, [])
        os.utime(status, None)
        self.dumped(201)
        f.step()
        self.assertEqual([b for b, _ in FakeService.posted], [201])

    def test_a_full_queue_skips_in_the_feeder(self):
        self.dumped(300)
        f = feed.Feed(self.url, self.dump, self.out, max_outstanding=1)
        f.step()
        self.dumped(301)
        f.step()
        self.assertEqual([b for b, _ in FakeService.posted], [300])
        ev = self.events()
        self.assertEqual((ev[-1]["block"], ev[-1]["event"]), (301, "skipped"))

    def test_a_failed_health_read_does_not_lose_dumped_blocks(self):
        self.dumped(500)
        f = feed.Feed(self.url, self.dump, self.out)
        real = f.get
        f.get = lambda *a, **k: (_ for _ in ()).throw(OSError("down"))
        with self.assertRaises(OSError):
            f.step()
        f.get = real
        f.step()
        self.assertEqual([b for b, _ in FakeService.posted], [500])

    def test_a_given_guest_sha_must_match(self):
        self.dumped(400)
        f = feed.Feed(self.url, self.dump, self.out, elf_sha="cd" * 32)
        f.step()
        self.assertEqual(FakeService.posted, [])
        self.assertEqual(self.events()[-1]["event"], "failed")
        self.assertIn("HTTP 400", self.events()[-1]["error"])


if __name__ == "__main__":
    unittest.main()
