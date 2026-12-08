# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Airbender leg of a 2 of 2 range: once every block of a range is in the witness dump, frames them into one MFBD
envelope, proves it as an Airbender range job (`POST /v1/program?prover=airbender`) on the proving service and
keeps the wrapped proof for the settlement. One worker thread; the loop reads `get()`."""
import json
import os
import threading
import time
import urllib.error
import urllib.request

POLL_WAIT_S = 10
RETRY_S = 5
KEEP_RANGES = 8
NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def frame_envelope(files):
    """K single-block MFBD files as one K-bundle envelope (rollup/driver/guest_input.cpp frame_mfbd_chain)."""
    if not files:
        raise ValueError("no block to frame")
    env = bytearray(b"MFBD" + (1).to_bytes(4, "little") + len(files).to_bytes(8, "little"))
    for i, f in enumerate(files):
        if len(f) <= 16 or f[:4] != b"MFBD":
            raise ValueError("block %d is not an MFBD file" % i)
        if int.from_bytes(f[4:8], "little") != 1 or int.from_bytes(f[8:16], "little") != 1:
            raise ValueError("block %d must be MFBD version 1 with one bundle" % i)
        env += f[16:]
        env += b"\0" * (-len(env) % 8)
    return bytes(env)


class AirbenderLeg:
    def __init__(self, url, dump_dir, elf_sha, program_vk, emit, hashes, max_blocks=20, start=True):
        self.url, self.dump_dir = url.rstrip("/"), dump_dir
        self.elf_sha = elf_sha.lower() if elf_sha.startswith("0x") else "0x" + elf_sha.lower()
        self.program_vk = program_vk.lower()
        self.emit, self.hashes, self.max_blocks = emit, hashes, max_blocks
        self.ranges = {}  # (f, t) -> state dict
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.stopped = False
        self.epoch = 0
        if start:
            threading.Thread(target=self.run, daemon=True, name="airbender-leg").start()

    # ---- loop side ----
    def want(self, f, t):
        with self.lock:
            if (f, t) not in self.ranges:
                self.ranges[(f, t)] = {"f": f, "t": t, "state": "waiting", "wantedAt": time.time()}
                for k in sorted(self.ranges)[:-KEEP_RANGES]:
                    if self.ranges[k]["state"] in ("done", "failed", "waiting"):
                        del self.ranges[k]
        self.wake.set()

    def get(self, f, t):
        with self.lock:
            r = self.ranges.get((f, t))
            return dict(r) if r else None

    def forget(self, f, t):
        with self.lock:
            self.ranges.pop((f, t), None)

    def clear(self):
        with self.lock:
            self.ranges.clear()
            self.epoch += 1

    def summary(self):
        with self.lock:
            rs = [dict(r) for _, r in sorted(self.ranges.items())]
        return [{k: r.get(k) for k in ("f", "t", "state", "jobId", "gpu", "error")} for r in rs[-4:]]

    def stop(self):
        self.stopped = True
        self.wake.set()

    # ---- worker ----
    def run(self):
        while not self.stopped:
            try:
                self.step()
            except Exception as ex:  # keeps the worker alive; the range records the error
                self.emit("airbender", "warning", message="airbender leg: %s" % ex)
            self.wake.wait(1.0)
            self.wake.clear()

    def step(self):
        with self.lock:
            todo = [(k, dict(r), self.epoch) for k, r in sorted(self.ranges.items()) if r["state"] not in ("done", "failed")]
        for (f, t), r, epoch in todo:
            if self.stopped:
                return
            if r["state"] == "waiting":
                self.submit(f, t, r, epoch)
            else:
                self.poll(f, t, r, epoch)

    def update(self, f, t, epoch, **kw):
        with self.lock:
            r = self.ranges.get((f, t))
            if r is None or epoch != self.epoch:
                return None
            r.update(kw)
            return dict(r)

    def submit(self, f, t, r, epoch):
        if t - f + 1 > self.max_blocks:
            return self.fail(f, t, epoch, "range of %d blocks is over the Airbender limit of %d" % (t - f + 1, self.max_blocks))
        files = []
        for n in range(f, t + 1):
            path = os.path.join(self.dump_dir, "%d.mfbd" % n)
            if not self.hashes(n) or not os.path.isfile(path):
                return
            with open(path, "rb") as fh:
                files.append(fh.read())
        ready = time.time()
        body = frame_envelope(files)
        req = urllib.request.Request("%s/v1/program?prover=airbender&elfSha256=%s" % (self.url, self.elf_sha), data=body,
                                     method="POST", headers={"Content-Type": "application/octet-stream"})
        try:
            with NO_PROXY.open(req, timeout=120) as resp:
                out = json.loads(resp.read())
        except urllib.error.HTTPError as ex:
            msg = ex.read().decode("utf-8", "replace")[:300]
            if ex.code == 400:
                return self.fail(f, t, epoch, "submit refused: %s" % msg)
            self.update(f, t, epoch, lastError="submit HTTP %d: %s" % (ex.code, msg))
            return
        except (OSError, ValueError) as ex:
            self.update(f, t, epoch, lastError="submit: %s" % ex)
            return
        now = time.time()
        s = self.update(f, t, epoch, state=out.get("state") or "queued", jobId=out["jobId"], readyAt=ready, submittedAt=now,
                        uploadMs=int((now - ready) * 1000), inputBytes=len(body))
        if s:
            self.emit("airbender", "submitted", range="%d-%d" % (f, t), **{"from": f, "to": t}, jobId=out["jobId"],
                      inputBytes=len(body), uploadMs=s["uploadMs"], prover="airbender")
            if s["state"] == "done":
                self.poll(f, t, s, epoch)

    def poll(self, f, t, r, epoch):
        try:
            with NO_PROXY.open("%s/v1/jobs/%s?wait=%d" % (self.url, r["jobId"], POLL_WAIT_S), timeout=POLL_WAIT_S + 30) as resp:
                j = json.loads(resp.read())
        except (OSError, ValueError) as ex:
            self.update(f, t, epoch, lastError="poll: %s" % ex)
            time.sleep(RETRY_S)
            return
        state = j.get("state")
        if state == "failed":
            return self.fail(f, t, epoch, j.get("error") or "job failed", job=j)
        if state != "done":
            prev = r.get("state")
            s = self.update(f, t, epoch, state=state, gpu=j.get("gpu"), stage=j.get("stage"))
            if s and state == "running" and prev != "running":
                self.emit("airbender", "running", range="%d-%d" % (f, t), **{"from": f, "to": t}, jobId=r["jobId"], gpu=j.get("gpu"),
                          prover="airbender")
            return
        try:
            with NO_PROXY.open("%s/v1/jobs/%s/result" % (self.url, r["jobId"]), timeout=60) as resp:
                res = json.loads(resp.read())
        except (OSError, ValueError) as ex:
            self.update(f, t, epoch, lastError="result: %s" % ex)
            return
        pv, vk = str(res.get("publicValues") or "").lower(), str(res.get("programVk") or "").lower()
        if vk != self.program_vk:
            return self.fail(f, t, epoch, "Airbender program key %s is not the pinned %s" % (vk, self.program_vk), job=j)
        if len(pv) != 2 + 512 or not str(res.get("proofBytes") or "").startswith("0x"):
            return self.fail(f, t, epoch, "Airbender result has no 256-byte public values or no proof", job=j)
        now = time.time()
        sm = j.get("stageMs") or {}
        s = self.update(f, t, epoch, state="done", doneAt=now, publicValues=pv, proof=res["proofBytes"], gpu=j.get("gpu"),
                        proveMs=res.get("proveMs"), stageMs=sm, cycles=res.get("cycles"), blocks=res.get("blocks"),
                        calldataBytes=res.get("calldataBytes"), tool=res.get("tool"), real=res.get("real"),
                        jobMs=int((now - r.get("submittedAt", now)) * 1000), readyToProofMs=int((now - r.get("readyAt", now)) * 1000))
        if s:
            self.emit("airbender", "done", range="%d-%d" % (f, t), **{"from": f, "to": t}, jobId=r["jobId"], gpu=j.get("gpu"),
                      proveMs=res.get("proveMs"), remoteStageMs=sm, cycles=res.get("cycles"), blocks=res.get("blocks"),
                      proofBytes=res.get("calldataBytes"), tool=res.get("tool"), real=res.get("real"), prover="airbender",
                      jobMs=s["jobMs"], readyToProofMs=s["readyToProofMs"], uploadMs=s.get("uploadMs"),
                      publicValuesKeccak=res.get("publicValuesKeccak"))

    def fail(self, f, t, epoch, error, job=None):
        s = self.update(f, t, epoch, state="failed", error=error, failedAt=time.time())
        if s:
            self.emit("airbender", "failed", range="%d-%d" % (f, t), **{"from": f, "to": t}, jobId=s.get("jobId"), error=error,
                      gpu=(job or {}).get("gpu"), prover="airbender")
