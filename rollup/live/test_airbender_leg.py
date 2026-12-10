#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Airbender leg tests against a local fake proving service: python3 -m unittest test_airbender_leg"""
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
import airbender_leg  # noqa: E402

VK = "0x" + "ab" * 32
ELF = "0x" + "cd" * 32
PV = ["0x" + "%02x" % i * 256 for i in (1, 2, 3)]  # range, batch 1, batch 2


def mfbd(payload=b"12345678"):
    return b"MFBD" + (1).to_bytes(4, "little") + (1).to_bytes(8, "little") + payload


class Fake:
    """The prove server's program, job and result endpoints."""
    def __init__(self):
        self.posts, self.jobs, self.lock = [], {}, threading.Lock()
        self.fail_after, self.range_vk = False, VK
        self.dependent, self.job_errors = None, {}
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                u = urlparse(self.path)
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                q = {k: v[0] for k, v in parse_qs(u.query).items()}
                with fake.lock:
                    jid = "job%d" % (len(fake.posts) + 1)
                    fake.posts.append({"path": u.path, "query": q, "body": body, "id": jid})
                    stage = q.get("stage", "range")
                    failed = fake.fail_after and "after" in q
                    fake.jobs[jid] = {"stage": stage, "state": "failed" if failed else "done", "error": (fake.dependent or "gpu fault") if failed else None}
                self.reply(200, {"jobId": jid, "state": "queued"})

            def do_GET(self):
                u = urlparse(self.path)
                parts = u.path.strip("/").split("/")
                job = fake.jobs.get(parts[2]) if len(parts) >= 3 else None
                if job is None:
                    return self.reply(404, {"error": "no job"})
                if len(parts) == 3:
                    return self.reply(200, {"state": job["state"], "error": fake.job_errors.get(parts[2], job["error"]), "gpu": 0, "stage": job["stage"]})
                if job["stage"] == "batch":
                    return self.reply(200, {"publicValues": PV[1], "publicValuesKeccak": "0x" + "11" * 32, "proveMs": 7,
                                            "cycles": 70, "programVk": VK})
                self.reply(200, {"publicValues": PV[0], "programVk": fake.range_vk, "proofBytes": "0xc0de", "proveMs": 9, "cycles": 90,
                                 "blocks": 10, "batchPublicValues": [PV[1], PV[2]], "batchPublicValuesKeccak": ["0x" + "11" * 32, "0x" + "22" * 32],
                                 "timings": {"batchMs": 5}, "tool": "fake", "real": True})
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = "http://127.0.0.1:%d" % self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class LegTest(unittest.TestCase):
    F, T, N = 11, 20, 4

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dump = Path(self.tmp.name)
        self.fake = Fake()
        self.events = []
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(self.fake.close)

    def leg(self, batch):
        return airbender_leg.AirbenderLeg(self.fake.url, str(self.dump), ELF, VK, lambda *a, **k: self.events.append((a, k)),
                                          lambda n: "0x%064x" % n, max_blocks=20, start=False, batch_blocks=batch)

    def put(self, lo, hi):
        for n in range(lo, hi + 1):
            (self.dump / ("%d.mfbd" % n)).write_bytes(mfbd(b"%08d" % n))

    def env(self, lo, hi):
        return airbender_leg.frame_envelope([mfbd(b"%08d" % n) for n in range(lo, hi + 1)])

    def event(self, status):
        return [k for a, k in self.events if a[:2] == ("airbender", status)]

    def test_batches_submit_early_and_aggregate(self):
        leg = self.leg(self.N)
        leg.want(self.F, self.T)
        self.put(self.F, self.F + self.N - 1)
        leg.step()
        self.assertEqual(len(self.fake.posts), 1)
        p = self.fake.posts[0]
        self.assertEqual((p["path"], p["query"]["stage"], p["query"]["prover"], p["query"]["elfSha256"]), ("/v1/program", "batch", "airbender", ELF))
        self.assertNotIn("after", p["query"])
        self.assertEqual(p["body"], self.env(self.F, self.F + self.N - 1))
        self.assertEqual(leg.get(self.F, self.T)["state"], "waiting")
        leg.step()
        self.assertEqual(len(self.fake.posts), 1)
        self.put(self.F + self.N, self.T)
        leg.step()
        self.assertEqual(len(self.fake.posts), 2)
        p2 = self.fake.posts[1]
        self.assertEqual(p2["query"]["after"], "job1")
        self.assertNotIn("stage", p2["query"])
        self.assertEqual(p2["body"], self.env(self.F + self.N, self.T))
        leg.step()
        r = leg.get(self.F, self.T)
        self.assertEqual((r["state"], r["publicValues"], r["proof"]), ("done", PV[0], "0xc0de"))
        done = self.event("done")[0]
        b = done["batches"]
        self.assertEqual([(x["from"], x["to"], x["jobId"], x["publicValues"]) for x in b],
                         [(self.F, self.F + self.N - 1, "job1", PV[1]), (self.F + self.N, self.T, "job2", PV[2])])
        self.assertEqual((done["publicValues"], done["jobId"]), (PV[0], "job2"))
        self.assertEqual(r["batchMs"], [x.get("proveMs") for x in b])

    def test_without_batching_one_job_covers_the_range(self):
        leg = self.leg(0)
        leg.want(self.F, self.T)
        self.put(self.F, self.T - 1)
        leg.step()
        self.assertEqual(self.fake.posts, [])
        self.put(self.T, self.T)
        leg.step()
        leg.step()
        self.assertEqual(len(self.fake.posts), 1)
        p = self.fake.posts[0]
        self.assertEqual((p["query"].get("stage"), p["query"].get("after")), (None, None))
        self.assertEqual(p["body"], self.env(self.F, self.T))
        self.assertEqual(leg.get(self.F, self.T)["state"], "done")
        self.assertIsNone(self.event("done")[0]["batches"])

    def test_failed_second_job_fails_the_range(self):
        self.fake.fail_after = True
        leg = self.leg(self.N)
        leg.want(self.F, self.T)
        self.put(self.F, self.T)
        leg.step()
        leg.step()
        r = leg.get(self.F, self.T)
        self.assertEqual((r["state"], r["error"]), ("failed", "gpu fault"))
        self.assertEqual(self.event("done"), [])
        self.assertEqual(self.event("failed")[0]["error"], "gpu fault")

    def test_dependent_job_failure_carries_the_input_jobs_error(self):
        self.fake.fail_after = True
        self.fake.dependent = "input job job1 failed"
        self.fake.job_errors = {"job1": "gpu fault: " + "x" * 400}
        leg = self.leg(self.N)
        leg.want(self.F, self.T)
        self.put(self.F, self.T)
        leg.step()
        leg.step()
        err = leg.get(self.F, self.T)["error"]
        self.assertTrue(err.startswith("input job job1 failed: gpu fault: x"))
        self.assertEqual(len(err), airbender_leg.ERROR_CHARS)
        self.assertEqual(self.event("failed")[0]["error"], err)

    def test_input_job_lookup_failure_keeps_the_server_text(self):
        self.fake.fail_after = True
        self.fake.dependent = "input job gone failed"
        leg = self.leg(self.N)
        leg.want(self.F, self.T)
        self.put(self.F, self.T)
        leg.step()
        leg.step()
        self.assertEqual(leg.get(self.F, self.T)["error"], "input job gone failed: lookup HTTP 404")

    def test_program_key_mismatch_fails(self):
        self.fake.range_vk = "0x" + "ee" * 32
        leg = self.leg(self.N)
        leg.want(self.F, self.T)
        self.put(self.F, self.T)
        leg.step()
        leg.step()
        r = leg.get(self.F, self.T)
        self.assertEqual(r["state"], "failed")
        self.assertIn("is not the pinned", r["error"])


if __name__ == "__main__":
    unittest.main()
