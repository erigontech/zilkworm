# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Append-only record of every settlement contract the loop deploys: <live_dir>/deployments.jsonl."""
import json
import os
import time

FILE = "deployments.jsonl"


def utc_now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def line(rec):
    """The deployments.jsonl fields of a deployment.json record."""
    anchor = rec.get("anchor")
    cid = rec.get("settlementChainId", rec.get("chainId"))
    return {"address": rec.get("rangeVerifier"), "chain": rec.get("settleChain") or ("anvil" if cid == 31337 else rec.get("chain")),
            "chainId": cid,
            "anchor": anchor.get("number") if isinstance(anchor, dict) else anchor,
            "reason": rec.get("reason"), "tx": rec.get("deployTx"), "gas": rec.get("deployGas"),
            "deployedAt": rec.get("deployedAt")}


def append(live_dir, entry):
    """One JSON line; best effort so a full disk never stops the loop."""
    try:
        with open(os.path.join(str(live_dir), FILE), "a") as f:
            f.write(json.dumps(entry, separators=(",", ":")) + "\n")
    except OSError:
        pass


def deployed(live_dir, rec):
    append(live_dir, line(rec))


def retired(live_dir, rec, at):
    entry = line(rec)
    entry["retiredAt"] = at
    append(live_dir, entry)


def retire_file(live_dir, dep, old_dir, stamp):
    """Moves deployment.json to old/ with retiredAt set and logs the retirement; the file is moved even if unreadable."""
    at = utc_now()
    os.makedirs(str(old_dir), exist_ok=True)
    dest = os.path.join(str(old_dir), "deployment.%s.json" % stamp)
    try:
        prev = json.loads(open(dep).read())
    except (OSError, ValueError):
        prev = None
    if not isinstance(prev, dict):
        os.replace(dep, dest)
        return
    prev.setdefault("retiredAt", at)
    tmp = dest + ".tmp"
    with open(tmp, "w") as f:
        f.write(json.dumps(prev))
    os.replace(tmp, dest)
    os.unlink(dep)
    retired(live_dir, prev, prev["retiredAt"])
