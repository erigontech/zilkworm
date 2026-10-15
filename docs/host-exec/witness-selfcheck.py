#!/usr/bin/env python3
"""Replays every witness z6m serves, the way the prover's guest would.

Follows the z6m log; for each VALID block it fetches GET /witness/<n> from the
diff port, runs the stateless state_transition replay on it, and checks the
replay's post-state root against the root z6m computed (logged on the
'New Root:' line just before the VALID line). One JSON line per block to
stdout. Off the critical path: started under nice/ionice idle, and a block's
replay (~0.1 s) finishes long before the next payload.
"""
import json, os, re, subprocess, sys, time, urllib.request

LOG = os.environ.get("Z6M_LOG", "/home/somnath/Documents/code/ethnode/logs/z6m-node-mainnet.log")
URL = os.environ.get("WITNESS_URL", "http://127.0.0.1:8571/witness/")
BIN = os.environ.get("REPLAY_BIN", "/home/somnath/Documents/code/ethnode/bin/state_transition-selfcheck")
TMP = os.environ.get("SELFCHECK_DIR", "/home/somnath/Documents/code/ethnode/data/selfcheck")
ROOT_RE = re.compile(r"New Root: ([0-9a-f]{64})")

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

def check(block, z6m_root):
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(URL + str(block), timeout=10) as r:
            data = r.read()
    except Exception as e:
        return {"block": block, "ok": False, "error": f"fetch: {e}"}
    fetch_ms = round((time.monotonic() - t0) * 1000, 1)
    path = os.path.join(TMP, "w.mfbd")
    with open(path, "wb") as f:
        f.write(data)
    t1 = time.monotonic()
    try:
        p = subprocess.run([BIN, path], capture_output=True, text=True, timeout=120)
        out, code = p.stdout + p.stderr, p.returncode
    except subprocess.TimeoutExpired:
        return {"block": block, "ok": False, "error": "replay timeout", "fetch_ms": fetch_ms}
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
        if "pipeline" not in rec.get("ms", {}):
            continue  # an already-canonical answer: nothing was executed
        out = check(rec["block"], last_root)
        out["t"] = time.strftime("%H:%M:%S")
        print(json.dumps(out), flush=True)
        last_root = None

if __name__ == "__main__":
    main()
