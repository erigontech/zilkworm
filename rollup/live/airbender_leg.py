# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Airbender leg of a 2 of 2 range: once every block of a range is in the witness dump, frames them into one MFBD
envelope, proves it as an Airbender range job (`POST /v1/program?prover=airbender`) on the proving service and
keeps the wrapped proof for the settlement. With `batch_blocks`, the range's first `batch_blocks` blocks are proved
as a batch job (`&stage=batch`) as soon as they are in the dump, and the rest as the range job (`&after=<batch job>`)
that aggregates both and wraps once. One worker thread; the loop reads `get()`."""
import json
import os
import re
import threading
import time
import urllib.error
import urllib.request

POLL_WAIT_S = 10
RETRY_S = 5
KEEP_RANGES = 8
INPUT_JOB = re.compile(r"^input job (\S+) (failed|missing)\b")
ERROR_CHARS = 300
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
    def __init__(self, url, dump_dir, elf_sha, program_vk, emit, hashes, max_blocks=20, start=True, batch_blocks=0):
        self.url, self.dump_dir = url.rstrip("/"), dump_dir
        self.elf_sha = elf_sha.lower() if elf_sha.startswith("0x") else "0x" + elf_sha.lower()
        self.program_vk = program_vk.lower()
        self.emit, self.hashes, self.max_blocks, self.batch_blocks = emit, hashes, max_blocks, batch_blocks
        self.ranges = {}  # (f, t) -> state dict
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.stopped = False
        self.epoch = 0
        self.gens = {}  # (f, t) -> times reset
        if start:
            threading.Thread(target=self.run, daemon=True, name="airbender-leg").start()

    # ---- loop side ----
    def want(self, f, t):
        with self.lock:
            if (f, t) not in self.ranges:
                self.ranges[(f, t)] = {"f": f, "t": t, "state": "waiting", "wantedAt": time.time(), "gen": self.gens.get((f, t), 0)}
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

    def reset(self, f, t):
        """Forgets the range and its batches; a reply still in flight for the old entry is dropped."""
        with self.lock:
            self.ranges.pop((f, t), None)
            self.gens[(f, t)] = self.gens.get((f, t), 0) + 1

    def clear(self):
        with self.lock:
            self.ranges.clear()
            self.gens.clear()
            self.epoch += 1

    def stamp(self, r):
        return (self.epoch, r["gen"]) if r.get("gen") else self.epoch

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
            todo = [(k, dict(r), self.stamp(r)) for k, r in sorted(self.ranges.items()) if r["state"] not in ("done", "failed")]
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
            if r is None or epoch != self.stamp(r):
                return None
            r.update(kw)
            return dict(r)

    def split(self, f, t):
        """(first batch's last block, None) when the range goes as two batches, else None."""
        if self.batch_blocks and t - f + 1 > self.batch_blocks:
            return f + self.batch_blocks - 1
        return None

    def body(self, f, t):
        """The MFBD envelope of blocks f..t, or None while one is not in the dump."""
        files = []
        for n in range(f, t + 1):
            path = os.path.join(self.dump_dir, "%d.mfbd" % n)
            if not self.hashes(n) or not os.path.isfile(path):
                return None
            with open(path, "rb") as fh:
                files.append(fh.read())
        return frame_envelope(files)

    def post(self, f, t, epoch, body, extra):
        """Submits a program job; its reply, or None after recording the error."""
        req = urllib.request.Request("%s/v1/program?prover=airbender&elfSha256=%s%s" % (self.url, self.elf_sha, extra), data=body,
                                     method="POST", headers={"Content-Type": "application/octet-stream"})
        try:
            with NO_PROXY.open(req, timeout=120) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as ex:
            msg = ex.read().decode("utf-8", "replace")[:300]
            if ex.code == 400:
                self.fail(f, t, epoch, "submit refused: %s" % msg)
            else:
                self.update(f, t, epoch, lastError="submit HTTP %d: %s" % (ex.code, msg))
        except (OSError, ValueError) as ex:
            self.update(f, t, epoch, lastError="submit: %s" % ex)
        return None

    def submit(self, f, t, r, epoch):
        if t - f + 1 > self.max_blocks:
            return self.fail(f, t, epoch, "range of %d blocks is over the Airbender limit of %d" % (t - f + 1, self.max_blocks))
        m = self.split(f, t)
        extra = ""
        if m is not None:
            if not r.get("batchJob"):
                ready = time.time()
                body = self.body(f, m)
                if body is None:
                    return
                out = self.post(f, t, epoch, body, "&stage=batch")
                if out is None:
                    return
                now = time.time()
                if self.update(f, t, epoch, batchJob=out["jobId"], batchReadyAt=ready, batchSubmittedAt=now):
                    self.emit("airbender", "submitted", range="%d-%d" % (f, t), **{"from": f, "to": t}, jobId=out["jobId"],
                              batch="%d-%d" % (f, m), inputBytes=len(body), uploadMs=int((now - ready) * 1000), prover="airbender")
                r = self.get(f, t) or r
            extra = "&after=%s" % r["batchJob"]
        ready = time.time()
        body = self.body(f if m is None else m + 1, t)
        if body is None:
            return
        out = self.post(f, t, epoch, body, extra)
        if out is None:
            return
        now = time.time()
        s = self.update(f, t, epoch, state=out.get("state") or "queued", jobId=out["jobId"], readyAt=ready, submittedAt=now,
                        uploadMs=int((now - ready) * 1000), inputBytes=len(body))
        if s:
            self.emit("airbender", "submitted", range="%d-%d" % (f, t), **{"from": f, "to": t}, jobId=out["jobId"],
                      inputBytes=len(body), uploadMs=s["uploadMs"], prover="airbender")
            if s["state"] == "done":
                self.poll(f, t, s, epoch)

    def batch_record(self, f, t, r):
        """The first batch's span, job and public values, for the block events; None for a single range job."""
        m = self.split(f, t)
        if m is None or not r.get("batchJob"):
            return None
        try:
            with NO_PROXY.open("%s/v1/jobs/%s/result" % (self.url, r["batchJob"]), timeout=60) as resp:
                res = json.loads(resp.read())
        except (OSError, ValueError):
            res = {}
        return {"from": f, "to": m, "jobId": r["batchJob"], "publicValues": res.get("publicValues"),
                "publicValuesKeccak": res.get("publicValuesKeccak"), "proveMs": res.get("proveMs"), "cycles": res.get("cycles")}

    def cause(self, error, depth=0):
        """A dependent job's bare "input job X failed" with the input job's own error from the prove server."""
        m = INPUT_JOB.match(error)
        if not m or error[m.end():].strip() or depth >= 3:
            return error
        why = ""
        try:
            with NO_PROXY.open("%s/v1/jobs/%s" % (self.url, m.group(1)), timeout=30) as resp:
                why = str(json.loads(resp.read()).get("error") or "")
        except urllib.error.HTTPError as ex:
            why = "lookup HTTP %d" % ex.code
        except (OSError, ValueError) as ex:
            why = "lookup: %s" % ex
        if why:
            why = self.cause(why, depth + 1)
        return ("%s: %s" % (error, why))[:ERROR_CHARS] if why else error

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
            return self.fail(f, t, epoch, self.cause(j.get("error") or "job failed"), job=j)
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
        batches = None
        first = self.batch_record(f, t, r)
        if first:
            m = first["to"]
            bpv = (res.get("batchPublicValues") or [None, None])
            first["publicValues"] = first["publicValues"] or bpv[0]
            batches = [first, {"from": m + 1, "to": t, "jobId": r["jobId"], "publicValues": bpv[1],
                               "publicValuesKeccak": (res.get("batchPublicValuesKeccak") or [None, None])[1],
                               "proveMs": (res.get("timings") or {}).get("batchMs"), "cycles": res.get("cycles")}]
        s = self.update(f, t, epoch, state="done", doneAt=now, publicValues=pv, proof=res["proofBytes"], gpu=j.get("gpu"),
                        proveMs=res.get("proveMs"), stageMs=sm, cycles=res.get("cycles"), blocks=res.get("blocks"),
                        calldataBytes=res.get("calldataBytes"), tool=res.get("tool"), real=res.get("real"),
                        batchMs=[b.get("proveMs") for b in batches] if batches else None,
                        jobMs=int((now - r.get("submittedAt", now)) * 1000), readyToProofMs=int((now - r.get("readyAt", now)) * 1000))
        if s:
            self.emit("airbender", "done", range="%d-%d" % (f, t), **{"from": f, "to": t}, jobId=r["jobId"], gpu=j.get("gpu"),
                      proveMs=res.get("proveMs"), remoteStageMs=sm, cycles=res.get("cycles"), blocks=res.get("blocks"),
                      proofBytes=res.get("calldataBytes"), tool=res.get("tool"), real=res.get("real"), prover="airbender",
                      jobMs=s["jobMs"], readyToProofMs=s["readyToProofMs"], uploadMs=s.get("uploadMs"),
                      publicValuesKeccak=res.get("publicValuesKeccak"), publicValues=pv, batches=batches)

    def fail(self, f, t, epoch, error, job=None):
        s = self.update(f, t, epoch, state="failed", error=error, failedAt=time.time())
        if s:
            self.emit("airbender", "failed", range="%d-%d" % (f, t), **{"from": f, "to": t}, jobId=s.get("jobId"), error=error,
                      gpu=(job or {}).get("gpu"), prover="airbender")
