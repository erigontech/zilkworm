#!/usr/bin/env python3
"""Replays every witness z6m serves, the way the prover's guest would.

Follows the z6m log; for each VALID block it fetches GET /witness/<n> from the
diff port, runs the stateless state_transition replay on it, and checks the
replay's post-state root against the root z6m computed (logged on the
'New Root:' line just before the VALID line). One JSON line per block to
stdout. Off the critical path: started under nice/ionice idle, and a block's
replay (~0.1 s) finishes long before the next payload.

Self-contained: defaults are relative to this file's directory (the layout
run-z6m-node.sh uses: logs/, bin/), every path can be set from the environment,
and the scratch directory is created. Environment:
  Z6M_LOG        the node's log                      <dir>/logs/z6m-node-mainnet.log
  WITNESS_URL    GET /witness/<n> on the diff port   http://127.0.0.1:8571/witness/
  REPLAY_BIN     the stateless replay: a copy of z6m's state_transition, so that a
                 rebuild does not replace it under a running check
                                                     <dir>/bin/state_transition-selfcheck
  SELFCHECK_DIR  scratch for the MFBD fetched per block (~10 MB, written every
                 block and removed after its replay): off the database's disk,
                 where those writes stall the node's own reads
                                                     /dev/shm/z6m-selfcheck, else the temp dir
  FAIL_DIR       where a witness that fails its replay is kept, with the replay's
                 output, so the failure can be studied after the node has
                 dropped it (it serves only recent witnesses)
                                                     <dir>/logs/selfcheck-failures
"""
import json, os, re, subprocess, sys, tempfile, time, urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))


def default_scratch():
    shm = "/dev/shm"
    base = shm if os.path.isdir(shm) and os.access(shm, os.W_OK) else tempfile.gettempdir()
    return os.path.join(base, "z6m-selfcheck")


LOG = os.environ.get("Z6M_LOG", os.path.join(BASE, "logs", "z6m-node-mainnet.log"))
URL = os.environ.get("WITNESS_URL", "http://127.0.0.1:8571/witness/")
BIN = os.environ.get("REPLAY_BIN", os.path.join(BASE, "bin", "state_transition-selfcheck"))
TMP = os.environ.get("SELFCHECK_DIR", default_scratch())
FAIL_DIR = os.environ.get("FAIL_DIR", os.path.join(BASE, "logs", "selfcheck-failures"))
ROOT_RE = re.compile(r"New Root: ([0-9a-f]{64})")

def wait_for(path):
    """The log may not exist yet (a node that has not started): say so once and wait."""
    noted = False
    while not os.path.exists(path):
        if not noted:
            print(json.dumps({"note": f"waiting for {path}"}), flush=True)
            noted = True
        time.sleep(1)

def follow(path):
    f = open(path, "r", errors="replace")
    f.seek(0, os.SEEK_END)
    while True:
        line = f.readline()
        if line:
            yield line
            continue
        time.sleep(0.05)
        try:
            if os.stat(path).st_size < f.tell():  # truncated or replaced
                f.close()
                f = open(path, "r", errors="replace")
        except FileNotFoundError:
            time.sleep(1)

def keep(block, data, out):
    """A failing witness is kept (the node will not serve it for long), with the replay's output beside it."""
    try:
        os.makedirs(FAIL_DIR, exist_ok=True)
        with open(os.path.join(FAIL_DIR, f"{block}.mfbd"), "wb") as f:
            f.write(data)
        with open(os.path.join(FAIL_DIR, f"{block}.txt"), "w") as f:
            f.write(out)
    except OSError:
        pass  # keeping it is a courtesy: the check's verdict is reported either way


def check(block, z6m_root):
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(URL + str(block), timeout=10) as r:
            data = r.read()
    except Exception as e:
        return {"block": block, "ok": False, "error": f"fetch: {e}"}
    fetch_ms = round((time.monotonic() - t0) * 1000, 1)
    # One file per process, removed after the replay: two checkers sharing a
    # directory do not overwrite each other, and a RAM disk does not fill up.
    path = os.path.join(TMP, f"w.{os.getpid()}.mfbd")
    try:
        with open(path, "wb") as f:
            f.write(data)
        t1 = time.monotonic()
        try:
            p = subprocess.run([BIN, path], capture_output=True, text=True, timeout=120)
            out, code = p.stdout + p.stderr, p.returncode
        except subprocess.TimeoutExpired:
            keep(block, data, "replay timeout")
            return {"block": block, "ok": False, "error": "replay timeout", "fetch_ms": fetch_ms}
        m0 = ROOT_RE.search(out)
        if code != 0 or m0 is None or m0.group(1) != z6m_root:
            keep(block, data, out)
    except OSError as e:  # scratch not writable, or the replay binary gone: report, do not die
        return {"block": block, "ok": False, "error": f"replay: {e}", "fetch_ms": fetch_ms}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    replay_ms = round((time.monotonic() - t1) * 1000, 1)
    m = ROOT_RE.search(out)
    replay_root = m.group(1) if m else None
    root_match = replay_root is not None and replay_root == z6m_root
    rec = {"block": block, "ok": code == 0 and root_match, "exit": code, "root_match": root_match,
           "bytes": len(data), "fetch_ms": fetch_ms, "replay_ms": replay_ms}
    if not rec["ok"]:
        rec["tail"] = out.strip().splitlines()[-3:]
    return rec

def main():
    os.makedirs(TMP, exist_ok=True)
    if not os.access(BIN, os.X_OK):
        sys.exit(f"witness-selfcheck: no replay binary at {BIN} (copy z6m's state_transition there, or set REPLAY_BIN)")
    wait_for(LOG)
    last_root = None
    for line in follow(LOG):
        m = ROOT_RE.search(line)
        if m:
            last_root = m.group(1)
            continue
        if '"newPayload":"VALID"' not in line:
            continue
        try:
            rec = json.loads(line.split("stdout: ", 1)[1])
        except Exception:
            continue
        if "pipeline" not in rec.get("us", {}):
            continue  # an already-canonical answer: nothing was executed
        out = check(rec["block"], last_root)
        out["t"] = time.strftime("%H:%M:%S")
        print(json.dumps(out), flush=True)
        last_root = None

if __name__ == "__main__":
    main()
