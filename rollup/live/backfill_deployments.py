#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""One-off: build <live_dir>/deployments.jsonl from live/old/*.json and the current deployment.json.

Usage: backfill_deployments.py LIVE_DIR   (refuses to overwrite an existing deployments.jsonl)
Old records without retiredAt take the time in their file name.
"""
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import deployments  # noqa: E402

STAMP = re.compile(r"deployment\.(\d{4}-\d\d-\d\d)T(\d\d)(\d\d)(\d\d)(?:\.\d+)?Z\.json$")


def stamp_time(name):
    m = STAMP.match(name)
    return "%sT%s:%s:%sZ" % m.groups() if m else None


def main(argv):
    if len(argv) != 2:
        print(__doc__)
        return 2
    live = Path(argv[1])
    out = live / deployments.FILE
    if out.exists():
        print("%s exists; not overwriting" % out)
        return 1
    rows = []
    for f in sorted((live / "old").glob("deployment.*.json")):
        try:
            rec = json.loads(f.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(rec, dict) and rec.get("rangeVerifier"):
            rows.append((rec, rec.get("retiredAt") or stamp_time(f.name)))
    cur = live / "deployment.json"
    try:
        rec = json.loads(cur.read_text())
        if isinstance(rec, dict) and rec.get("rangeVerifier"):
            rows.append((rec, None))
    except (OSError, ValueError):
        pass
    rows.sort(key=lambda r: r[0].get("deployedAt") or "")
    with open(out, "w") as f:
        for rec, at in rows:
            e = deployments.line(rec)
            if at:
                e["retiredAt"] = at
            f.write(json.dumps(e, separators=(",", ":")) + "\n")
    print("%d deployments written to %s" % (len(rows), out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
