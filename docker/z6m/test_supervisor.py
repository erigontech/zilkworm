#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""The supervisor against fake processes: blocked start, crash restart, Airbender yield, clean stop."""
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FAKE = r'''#!/usr/bin/env python3
import http.server, json, os, signal, sys, time
a = sys.argv
port = None
for flag in ("--diff-port", "--listen"):
    if flag in a:
        port = int(a[a.index(flag) + 1].rsplit(":", 1)[-1])
t0 = time.time()
def term(*_):
    time.sleep(float(os.environ.get("FAKE_STOP_S", "0")))
    sys.exit(0)
signal.signal(signal.SIGTERM, term)
print("fake", os.path.basename(a[0]), flush=True)
if port is None:
    while True:
        time.sleep(1)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        b = json.dumps({"ok": True, "head": int(time.time() - t0), "block_hash": "0x00"}).encode()
        self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def log_message(self, *x): pass
http.server.HTTPServer(("127.0.0.1", port), H).serve_forever()
'''


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class SupervisorTest(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory(prefix="z6m-sup-")
        d = self.d = self.t.name
        for sub in ("bin", "opt/bin", "data/node", "secrets", "data/run/live/live"):
            os.makedirs(os.path.join(d, sub))
        for name in ("z6m_node", "z6m-prove-zisk", "z6m-prove-airbender", "z6m-airbender-feed"):
            self.script(name, FAKE)
        self.script("nvidia-smi", "#!/bin/sh\necho 'GPU 0: fake'\necho 'GPU 1: fake'\n")
        with open(os.path.join(d, "opt/bin/z6m-env.sh"), "w") as f:
            f.write("z6m_zisk_keys_ok() { true; }\n")
        with open(os.path.join(d, "secrets/jwt.hex"), "w") as f:
            f.write("00" * 32)
        self.state = os.path.join(d, "data/run/supervisor/state.json")
        self.env = dict(os.environ, PATH=os.path.join(d, "bin") + ":" + os.environ["PATH"], Z6M_OPT=os.path.join(d, "opt"),
                        Z6M_STATE=self.state, Z6M__data_dir=os.path.join(d, "data"), Z6M__log_dir=os.path.join(d, "data/logs"),
                        Z6M__node__db=os.path.join(d, "data/node/state.mdbx"), Z6M__node__jwt=os.path.join(d, "secrets/jwt.hex"),
                        Z6M__node__diff="127.0.0.1:%d" % free_port(),
                        Z6M__provers__zisk__listen="127.0.0.1:%d" % free_port(),
                        Z6M__provers__airbender__listen="127.0.0.1:%d" % free_port(),
                        Z6M__loop__run_dir=os.path.join(d, "data/run/live"), Z6M__provers__yield__resume_hold_s="2")
        self.sup = None

    def tearDown(self):
        if self.sup and self.sup.poll() is None:
            self.sup.kill()
            self.sup.wait()
        self.t.cleanup()

    def script(self, name, text):
        p = os.path.join(self.d, "bin", name)
        with open(p, "w") as f:
            f.write(text)
        os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)

    def start(self, role):
        self.sup = subprocess.Popen([sys.executable, "-I", os.path.join(HERE, "z6m_supervisor.py")], env=dict(self.env, Z6M_ROLE=role),
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def health(self):
        r = subprocess.run([sys.executable, "-I", os.path.join(HERE, "z6m_health.py")], env=self.env, capture_output=True, text=True)
        return r.returncode, json.loads(r.stdout)

    def wait_for(self, pred, timeout=30):
        end = time.time() + timeout
        while time.time() < end:
            try:
                with open(self.state) as f:
                    s = json.load(f)
                if pred(s):
                    return s
            except (OSError, ValueError):
                pass
            time.sleep(0.5)
        self.fail("condition not reached in %d s" % timeout)

    def stop(self):
        self.sup.send_signal(signal.SIGTERM)
        out, _ = self.sup.communicate(timeout=60)
        self.assertEqual(self.sup.returncode, 0, out)
        return out

    def test_empty_data_dir_is_a_clear_error(self):
        self.start("node")
        self.wait_for(lambda s: s["procs"]["node"]["state"] == "blocked")
        rc, h = self.health()
        self.assertEqual(rc, 1)
        self.assertIn("no state database", h["problems"][0])
        self.stop()

    def test_crash_restarts_one_process_only(self):
        open(self.env["Z6M__node__db"], "w").close()
        self.start("node,prover")
        s = self.wait_for(lambda s: all(p["state"] == "running" for p in s["procs"].values()))
        node_pid = s["procs"]["node"]["pid"]
        os.kill(s["procs"]["prove-zisk"]["pid"], signal.SIGKILL)
        s = self.wait_for(lambda s: s["procs"]["prove-zisk"]["restarts"] == 1 and s["procs"]["prove-zisk"]["state"] == "running")
        self.assertEqual(s["procs"]["node"]["pid"], node_pid)
        self.assertEqual(s["procs"]["node"]["restarts"], 0)
        self.assertEqual(self.health()[0], 0)
        out = self.stop()
        self.assertLess(out.index("prove-zisk stopping"), out.index("node stopping"))

    def test_airbender_yields_to_zisk_and_resumes(self):
        status = os.path.join(self.d, "data/run/live/live/status.json")
        with open(status, "w") as f:
            json.dump({"provenLag": 3}, f)
        self.start("prover")
        self.wait_for(lambda s: s["procs"]["airbender-feed"]["state"] == "running")
        with open(status, "w") as f:
            json.dump({"provenLag": 500}, f)
        s = self.wait_for(lambda s: s["procs"]["prove-airbender"]["state"] == "yielded", 40)
        self.assertEqual(s["procs"]["airbender-feed"]["state"], "yielded")
        self.assertEqual(s["procs"]["prove-zisk"]["state"], "running")
        self.assertEqual(self.health()[0], 0)
        with open(status, "w") as f:
            json.dump({"provenLag": 1}, f)
        self.wait_for(lambda s: s["procs"]["airbender-feed"]["state"] == "running", 60)
        self.stop()


class ImageLayoutTest(unittest.TestCase):
    def test_live_loop_starts_from_the_image_source_layout(self):
        repo = os.path.dirname(os.path.dirname(HERE))
        prefix = "/opt/z6m/src/"
        with open(os.path.join(repo, "docker", "z6m.Dockerfile")) as f, tempfile.TemporaryDirectory(prefix="z6m-img-") as d:
            for line in f:
                words = line.split()
                if not words or words[0] != "COPY" or not words[-1].startswith(prefix):
                    continue
                srcs = [w for w in words[1:-1] if not w.startswith("--")]
                dst = os.path.join(d, words[-1][len(prefix):])
                for src in srcs:
                    src = os.path.join(repo, src)
                    if os.path.isdir(src):
                        shutil.copytree(src, dst, dirs_exist_ok=True)
                    else:
                        into_dir = words[-1].endswith("/") or len(srcs) > 1
                        os.makedirs(dst if into_dir else os.path.dirname(dst), exist_ok=True)
                        shutil.copy(src, dst)
            r = subprocess.run([sys.executable, "-I", os.path.join(d, "rollup", "live", "z6m_live.py"), "--help"],
                               capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-400:])


if __name__ == "__main__":
    unittest.main()
