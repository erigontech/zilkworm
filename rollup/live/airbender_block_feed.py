#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Per-block Airbender feed: submits each new block of the node's witness dump as an Airbender block job
(`POST /v1/block?prover=airbender`) and appends one event per job to airbender_events.jsonl (tracker source
zilkworm-airbender): `proof` with the resident prover's own event, `skipped` when the service dropped the job
as stale, `failed` otherwise. The service decides which blocks get proved."""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request

NO_PROXY = urllib.request.build_opener(urllib.request.ProxyHandler({}))
PROVER = "zilkworm-airbender"
STATUS_FRESH_S = 60


EVENTS_KEEP_BYTES = 20 << 20
JOBS_KEEP = 2000


def now_iso():
    t = time.time()
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)) + ".%06dZ" % int((t % 1) * 1e6)


def log(msg):
    print(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), msg, flush=True)


def index_lines(path, state):
    """New records of the node's witness index since the last call."""
    try:
        st = os.stat(path)
    except FileNotFoundError:
        return []
    if state.get("ino") != st.st_ino or st.st_size < state.get("pos", 0):
        state.update(ino=st.st_ino, pos=0)
    with open(path, "rb") as f:
        f.seek(state["pos"])
        chunk = f.read()
    end = chunk.rfind(b"\n") + 1
    state["pos"] += end
    out = []
    for line in chunk[:end].splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


class Feed:
    def __init__(self, url, dump, out, chain_id=100, elf_sha="", status="", node="", max_outstanding=16, opener=NO_PROXY):
        self.url, self.dump, self.out, self.chain_id = url.rstrip("/"), dump, out, chain_id
        self.elf_sha = elf_sha.lower().removeprefix("0x")
        self.status, self.node, self.max_outstanding, self.opener = status, node.rstrip("/"), max_outstanding, opener
        os.makedirs(out, exist_ok=True)
        self.events = os.path.join(out, "airbender_events.jsonl")
        self.state_file = os.path.join(out, "feed_state.json")
        st = self.load_state()
        self.jobs = {k: int(v) for k, v in st.get("jobs", {}).items()}  # jobId -> block
        self.index = st.get("index", {})
        self.started = False

    def load_state(self):
        try:
            with open(self.state_file) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def save_state(self):
        for j in sorted(self.jobs, key=self.jobs.get, reverse=True)[JOBS_KEEP:]:
            del self.jobs[j]
        tmp = self.state_file + ".tmp"
        with open(tmp, "w") as f:
            json.dump({"jobs": self.jobs, "index": self.index}, f)
        os.replace(tmp, self.state_file)

    def get(self, path, timeout=30):
        with self.opener.open(self.url + path, timeout=timeout) as r:
            return json.loads(r.read())

    def emit(self, ev):
        ev.setdefault("prover", PROVER)
        ev.setdefault("ts", now_iso())
        with open(self.events, "a") as f:
            f.write(json.dumps(ev, sort_keys=True) + "\n")
            big = f.tell() > 2 * EVENTS_KEEP_BYTES
        if big:
            with open(self.events, "rb") as f:
                f.seek(-EVENTS_KEEP_BYTES, 2)
                f.readline()
                tail = f.read()
            with open(self.events + ".trim", "wb") as f:
                f.write(tail)
            os.replace(self.events + ".trim", self.events)

    def gate_open(self):
        """Blocks are submitted only while the live loop's status.json is fresh."""
        return not self.status or (os.path.exists(self.status) and time.time() - os.path.getmtime(self.status) < STATUS_FRESH_S)

    def guest_sha(self):
        if not self.elf_sha:
            h = self.get("/v1/health")
            p = next((x for x in h.get("provers", []) if x.get("name") == "airbender"), None)
            if not p or not p.get("guestElfSha256"):
                raise RuntimeError("the proving service has no Airbender block guest (--airbender-guest)")
            self.elf_sha = p["guestElfSha256"].lower().removeprefix("0x")
        return self.elf_sha

    def witness(self, n):
        try:
            with open(os.path.join(self.dump, "%d.mfbd" % n), "rb") as f:
                return f.read()
        except OSError:
            if not self.node:
                raise
            with self.opener.open("%s/witness/%d" % (self.node, n), timeout=30) as r:
                return r.read()

    def submit(self, n):
        if len(self.jobs) >= self.max_outstanding:
            self.emit({"event": "skipped", "block": n, "hash": None, "timings": {}, "verified": False, "real": True,
                       "reason": "feeder: %d jobs already waiting" % len(self.jobs)})
            return
        try:
            body = self.witness(n)
        except OSError as ex:
            log("witness %d unavailable: %s" % (n, ex))
            return
        q = "/v1/block?chainId=%d&block=%d&elfSha256=0x%s&prover=airbender" % (self.chain_id, n, self.guest_sha())
        req = urllib.request.Request(self.url + q, data=body, method="POST", headers={"Content-Type": "application/octet-stream"})
        try:
            with self.opener.open(req, timeout=120) as r:
                out = json.loads(r.read())
        except urllib.error.HTTPError as ex:
            msg = ex.read().decode("utf-8", "replace")[:300]
            self.emit({"event": "failed", "block": n, "hash": None, "timings": {}, "verified": False, "real": True,
                       "error": "submit HTTP %d: %s" % (ex.code, msg)})
            return
        except (OSError, ValueError) as ex:
            log("submit %d: %s" % (n, ex))
            return
        self.jobs[out["jobId"]] = n

    def poll(self):
        for jid, n in list(self.jobs.items()):
            try:
                j = self.get("/v1/jobs/" + jid)
            except urllib.error.HTTPError as ex:
                if ex.code == 404:
                    self.jobs.pop(jid)
                continue
            except (OSError, ValueError):
                continue
            state = j.get("state")
            if state == "done":
                try:
                    res = self.get("/v1/jobs/%s/result" % jid)
                except (OSError, ValueError):
                    continue
                ev = dict(res.get("airbenderEvent") or {})
                if not ev:
                    ev = {"event": "proof", "block": n, "hash": res.get("blockHash"), "verified": bool(res.get("verified")),
                          "real": res.get("real"), "proofBytes": res.get("proofBytes"), "gpu": j.get("gpu"),
                          "timings": {k: v for k, v in (res.get("timing") or {}).items() if k.endswith("Ms")}}
                ev.pop("ts", None)
                self.emit(dict(ev, jobId=jid))
            elif state == "failed":
                err = j.get("error") or "failed"
                kind = "skipped" if err.startswith("skipped:") else "failed"
                ev = {"event": kind, "block": n, "hash": None, "timings": {}, "verified": False, "real": True, "jobId": jid,
                      "gpu": None if j.get("gpu") is None else str(j["gpu"])}
                ev["reason" if kind == "skipped" else "error"] = err
                self.emit(ev)
            else:
                continue
            self.jobs.pop(jid)

    def step(self):
        """One pass: submit blocks new in the dump index, then collect finished jobs."""
        self.guest_sha()
        recs = index_lines(os.path.join(self.dump, "index.jsonl"), self.index)
        if not self.started:
            # Start at the head: only blocks dumped from now on are fed.
            self.started = True
            recs = recs[-1:] if recs else []
        blocks = sorted({r["block"] for r in recs if not r.get("removed") and "block" in r})
        if blocks and self.gate_open():
            for n in blocks:
                self.submit(n)
        self.poll()
        self.save_state()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--prover-url", required=True, help="proving service, e.g. the tunnel's http://127.0.0.1:18961")
    ap.add_argument("--dump", required=True, help="node witness dump (<block>.mfbd, index.jsonl)")
    ap.add_argument("--out", required=True, help="directory for airbender_events.jsonl and feed_state.json")
    ap.add_argument("--chain-id", type=int, default=100)
    ap.add_argument("--elf-sha256", default="", help="the Airbender block guest's .bin sha256 (default: from /v1/health)")
    ap.add_argument("--status", default="", help="live loop status.json: feed only while it is fresh")
    ap.add_argument("--node", default="", help="witness HTTP fallback (<node>/witness/<block>)")
    ap.add_argument("--max-outstanding", type=int, default=16)
    ap.add_argument("--interval-s", type=float, default=1.0)
    a = ap.parse_args()
    feed = Feed(a.prover_url, a.dump, a.out, a.chain_id, a.elf_sha256, a.status, a.node, a.max_outstanding)
    log("feeding %s from %s into %s" % (a.prover_url, a.dump, feed.events))
    while True:
        try:
            feed.step()
        except Exception as ex:  # noqa: BLE001 keeps the feed alive across service restarts
            log("step: %s" % ex)
        time.sleep(a.interval_s)


if __name__ == "__main__":
    sys.exit(main())
