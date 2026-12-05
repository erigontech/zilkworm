#!/usr/bin/env python3
"""Operator CLI: close one open incident with a written reason (loopback tool, writes the tracker database).

  resolve.py --config <config.json> [--list] [--id N --reason TEXT [--recheck]]

missed_blocks: the incident's span is recorded as a skipped span, so it stays closed.
publics_mismatch with --recheck: the proof is re-verified against a re-fetched parent block, and the incident
re-opens by itself if the mismatch is real.
"""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from indexer import connect  # noqa: E402


def resolve(db, inc_id, reason, now=None, recheck=False):
    now = now or time.time()
    r = db.execute("SELECT * FROM incident WHERE id=? AND status='open'", (inc_id,)).fetchone()
    if not r:
        raise SystemExit(f"no open incident {inc_id}")
    if not reason.strip():
        raise SystemExit("a reason is required")
    note = f"operator: {reason.strip()}"
    if r["type"] == "missed_blocks":
        db.execute("INSERT OR REPLACE INTO skipped_span VALUES(?,?,?,?,?,?)",
                   (r["prover_id"], "", r["block_from"], r["block_to"], now, note))
    elif recheck and r["type"] == "publics_mismatch":
        p = r["key"].split(":")
        if len(p) == 4:
            db.execute("UPDATE proof SET publics_check='pending', superseded=0 WHERE prover_id=? AND block_number=? AND claimed_hash=?",
                       (p[1], int(p[2]), p[3]))
            db.execute("UPDATE block SET fetched_at=NULL WHERE number=?", (int(p[2]) - 1,))
    db.execute("UPDATE incident SET status='resolved', resolved_at=?, detail=? WHERE id=?",
               (now, f"{r['detail']} [{note}]", inc_id))
    db.commit()
    return dict(r)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", required=True)
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--id", type=int)
    ap.add_argument("--reason", default="")
    ap.add_argument("--recheck", action="store_true")
    a = ap.parse_args()
    cfg = json.load(open(a.config))
    db = connect(cfg.get("db") or os.path.join(cfg["run_dir"], "gnoproofs.sqlite"))
    if a.id is None:
        for r in db.execute("SELECT id, type, prover_id, block_from, block_to, status FROM incident WHERE status='open' ORDER BY id"):
            print(*tuple(r))
        return
    r = resolve(db, a.id, a.reason, recheck=a.recheck)
    print(f"resolved incident {r['id']} ({r['type']}, {r['prover_id']}, blocks {r['block_from']}-{r['block_to']})")


if __name__ == "__main__":
    main()
