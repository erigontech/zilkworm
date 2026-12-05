#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Exit 0 when every process the supervisor runs is healthy, 1 otherwise; prints the reasons as JSON."""
import json
import os
import sys
import time
import urllib.request

STATE = os.environ.get("Z6M_STATE", "/data/run/supervisor/state.json")


def get(url):
    with urllib.request.urlopen(url, timeout=5) as r:
        return json.loads(r.read().decode() or "null")


def main():
    quiet = "--quiet" in sys.argv[1:]
    bad, info = [], {}
    try:
        with open(STATE) as f:
            s = json.load(f)
    except (OSError, ValueError) as ex:
        print(json.dumps({"healthy": False, "problems": ["no supervisor state at %s: %s" % (STATE, ex)]}))
        return 1
    now = time.time()
    if now - s["ts"] > 30:
        bad.append("supervisor state is %d s old" % (now - s["ts"]))
    for name, p in s["procs"].items():
        info[name] = p["state"]
        if p["state"] not in ("running", "yielded"):
            bad.append("%s %s%s" % (name, p["state"], ": " + p["reason"] if p["reason"] else ""))
    n = s.get("node", {})
    if s["procs"].get("node", {}).get("state") == "running":
        try:
            info["nodeHead"] = int(get("http://%s/checkpoint" % n["diff"])["head"])
        except Exception as ex:
            bad.append("node diff API %s: %s" % (n["diff"], ex))
        if n.get("headTs") and now - n["headTs"] > n["headMaxAgeS"]:
            bad.append("node head %s unchanged for %d s" % (n.get("head"), now - n["headTs"]))
    for key in ("zisk", "airbender"):
        proc = "prove-" + key
        if key in s and s["procs"].get(proc, {}).get("state") == "running":
            try:
                h = get("http://%s/v1/health" % s[key]["listen"])
                info[proc] = {"gpuResident": h.get("gpuResident"), "queue": h.get("queue"), "warning": h.get("warning")}
            except Exception as ex:
                bad.append("%s API %s: %s" % (proc, s[key]["listen"], ex))
    if "live" in s["procs"]:
        try:
            with open(s["loopStatus"]) as f:
                ls = json.load(f)
            info["live"] = {k: ls.get(k) for k in ("state", "provenLag", "settledLag", "behind", "settledTerminal")}
            if ls.get("settleHalted") or ls.get("state") == "settle_halted":
                bad.append("settlement halted: %s" % ls.get("settleHaltReason"))
        except (OSError, ValueError):
            pass
    out = {"healthy": not bad, "problems": bad, "status": info}
    print(("healthy" if not bad else "unhealthy: " + "; ".join(bad)) if quiet else json.dumps(out, indent=1))
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
