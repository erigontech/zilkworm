#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Offers every block of the node's witness dump to the Airbender proving service, newest first,
appends one event per finished block proof to <out>/events.jsonl, keeps the newest proofs in
<out>/proofs and removes each finished job from the server's job store (it keeps block jobs forever)."""
import argparse
import json
import os
import shutil
import signal
import sys
import time
import urllib.error
import urllib.request

STOP = False


def on_term(*_):
    global STOP
    STOP = True


def call(method, url, body=None, ctype=None, timeout=60):
    req = urllib.request.Request(url, data=body, method=method, headers={"Connection": "close"})
    if ctype:
        req.add_header("Content-Type", ctype)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode() or "null")
    except urllib.error.HTTPError as ex:
        try:
            return ex.code, json.loads(ex.read().decode() or "null")
        except ValueError:
            return ex.code, None


class Index:
    """index.jsonl of the node's witness dump; the last line per block wins."""

    def __init__(self, path):
        self.path, self.off, self.ino, self.part, self.blocks = path, 0, None, b"", {}

    def refresh(self):
        try:
            st = os.stat(self.path)
        except OSError:
            return
        if st.st_ino != self.ino or st.st_size < self.off:
            self.ino, self.off, self.part, self.blocks = st.st_ino, 0, b"", {}
        with open(self.path, "rb") as f:
            f.seek(self.off)
            data = f.read()
        self.off += len(data)
        lines = (self.part + data).split(b"\n")
        self.part = lines.pop()
        for line in lines:
            try:
                e = json.loads(line)
                n = int(e["block"])
            except (ValueError, KeyError, TypeError):
                continue
            if e.get("removed"):
                self.blocks.pop(n, None)
            else:
                self.blocks[n] = e.get("hash")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dump-dir", required=True)
    ap.add_argument("--server", required=True, help="http://127.0.0.1:PORT of the Airbender z6m_prove_server")
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-inflight", type=int, default=2)
    ap.add_argument("--max-backlog", type=int, default=256, help="blocks below the dump head that are still offered")
    ap.add_argument("--chain-id", type=int, default=100)
    ap.add_argument("--jobs-dir", default="", help="the server's --jobs-dir: finished jobs are removed from it")
    ap.add_argument("--keep-proofs", type=int, default=2048, help="newest block proofs kept in <out>/proofs")
    a = ap.parse_args()
    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)
    proofs = os.path.join(a.out, "proofs")
    os.makedirs(proofs, exist_ok=True)
    events = open(os.path.join(a.out, "events.jsonl"), "a", buffering=1)
    done = {}
    try:
        with open(os.path.join(a.out, "events.jsonl")) as f:
            for line in f:
                try:
                    e = json.loads(line)
                    if e.get("state") == "done":
                        done[int(e["block"])] = e.get("hash")
                except (ValueError, KeyError, TypeError):
                    pass
    except OSError:
        pass
    idx, inflight, elf_sha, last_err = Index(os.path.join(a.dump_dir, "index.jsonl")), {}, None, ""
    while not STOP:
        try:
            if elf_sha is None:
                _, h = call("GET", a.server + "/v1/health", timeout=10)
                p = [x for x in (h or {}).get("provers", []) if x.get("name") == "airbender"]
                elf_sha = p[0]["guestElfSha256"] if p and p[0].get("guestElfSha256") else None
                if elf_sha is None:
                    raise RuntimeError("server lists no airbender prover with guestElfSha256")
            for n, (jid, hsh, t0) in list(inflight.items()):
                code, j = call("GET", "%s/v1/jobs/%s?wait=1" % (a.server, jid), timeout=30)
                state = (j or {}).get("state")
                if state in ("done", "failed") or code == 404:
                    inflight.pop(n)
                    ev = {"ts": round(time.time(), 3), "block": n, "hash": hsh, "jobId": jid, "state": state or "lost",
                          "proveMs": (j or {}).get("proveMs"), "proofBytes": (j or {}).get("proofBytes"),
                          "error": (j or {}).get("error"), "wallMs": int((time.time() - t0) * 1000)}
                    if state == "done":
                        try:
                            req = urllib.request.Request("%s/v1/jobs/%s/proof" % (a.server, jid), headers={"Connection": "close"})
                            with urllib.request.urlopen(req, timeout=60) as r, open(os.path.join(proofs, "%d.proof" % n), "wb") as f:
                                shutil.copyfileobj(r, f)
                        except OSError as ex:
                            ev["proofCopyError"] = str(ex)
                    events.write(json.dumps(ev) + "\n")
                    if state == "done":
                        done[n] = hsh
                    if a.jobs_dir and len(jid) == 64 and all(c in "0123456789abcdef" for c in jid):
                        shutil.rmtree(os.path.join(a.jobs_dir, jid), ignore_errors=True)
                    kept = sorted((int(x.split(".")[0]) for x in os.listdir(proofs) if x.endswith(".proof")), reverse=True)
                    for old in kept[a.keep_proofs:]:
                        os.unlink(os.path.join(proofs, "%d.proof" % old))
            idx.refresh()
            if idx.blocks:
                top = max(idx.blocks)
                for n in [k for k in done if k < top - 4 * a.max_backlog]:
                    done.pop(n)
                for n in sorted(idx.blocks, reverse=True):
                    if len(inflight) >= a.max_inflight or n < top - a.max_backlog:
                        break
                    hsh = idx.blocks[n]
                    if n in inflight or done.get(n) == hsh:
                        continue
                    try:
                        with open(os.path.join(a.dump_dir, "%d.mfbd" % n), "rb") as f:
                            body = f.read()
                    except OSError:
                        continue
                    url = "%s/v1/block?prover=airbender&chainId=%d&block=%d&elfSha256=%s" % (a.server, a.chain_id, n, elf_sha)
                    code, j = call("POST", url, body, "application/octet-stream", timeout=120)
                    if code in (200, 202) and j and j.get("jobId"):
                        inflight[n] = (j["jobId"], hsh, time.time())
                    else:
                        raise RuntimeError("POST block %d: HTTP %s %s" % (n, code, j))
            last_err = ""
        except Exception as ex:
            if str(ex) != last_err:
                print("airbender_feed: %s" % ex, file=sys.stderr, flush=True)
            last_err, elf_sha = str(ex), None
            time.sleep(5)
        time.sleep(1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
