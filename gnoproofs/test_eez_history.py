#!/usr/bin/env python3
"""Unit tests for the EEZ history builder: python3 -m unittest test_eez_history."""
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import eez_history  # noqa: E402

H = lambda n: "0x%064x" % n
ECDSA, ZPS, APS = "0x" + "e7" * 20, "0x" + "94" * 20, "0x" + "12" * 20
REGISTER = "vkey 0x9a\naddProofSystem zisk 0x1 0xe 53169\naddProofSystem airbender 0x1 0xf 53169\nremoveProofSystem ecdsa 0x1 0x10 30452\nsetThreshold 0x1 0x11 34611\nthreshold 2\n"


def ev(ts, **e):
    return dict(e, ts="2026-12-09T20:%s.000Z" % ts)


def batch(ts, f, to, ms=(16000, 29000)):
    p = H(f)
    return [ev(ts, event="proof", leg="zisk", **{"from": f, "to": to}, p=p, ms=ms[0], proofBytes=6752, queueMs=5000, proveMs=7600, wrapMs=3700, gpu=0),
            ev(ts, event="finalize", ok=True, **{"from": f, "to": to}, p=p, terminalHash=H(to), inputBytes=280000, emuSteps=4000000, ms=ms[0] + 1500),
            ev(ts, event="proof", leg="airbender", **{"from": f, "to": to}, p=p, ms=ms[1], proofBytes=64726, queueMs=9000, l1WrapMs=12200, gpu=1),
            ev(ts, event="finalize", ok=True, **{"from": f, "to": to}, p=p, terminalHash=H(to), inputBytes=280000, emuSteps=4000000, ms=ms[1] + 1500)]


def raw(block, ts, anchor, terminal, systems=(APS, ZPS), live=False, ok=True):
    return {"l1_tx": "0x%064X" % block, "l1_block": block, "ts": ts, "settled": ok, "gas_used": 3_776_000 + block, "calldata_bytes": 73_124,
            "blobs": 1, "live": live, "entries": 3 if live else 1, "proofs": len(systems), "ps_list": list(systems),
            "input": "0xe4a480e4" + "00" * 64 + H(anchor)[2:] + "00" * 32 + H(terminal)[2:]}


class Build(unittest.TestCase):
    def test_rows_join_their_own_batch_not_the_anchor(self):
        events = batch("01:00", 1, 60) + batch("02:00", 61, 120) + batch("03:00", 121, 180)
        l1 = [raw(9, 1_796_846_100, 0, 0, systems=(ECDSA,)), raw(18, 1_796_846_470, 0, 60), raw(19, 1_796_846_530, 60, 120, live=True),
              raw(20, 1_796_846_570, 120, 999)]  # 20: a batch whose events were not kept
        onchain = [{"l1_tx": l1[2]["l1_tx"], "out_groups": 1, "in_deliveries": 2}]
        rows = eez_history.rows("run 3", l1, events, onchain, REGISTER, l1_slot_s=60, l2_block_s=2)
        by = {r.get("l1_block"): r for r in rows}
        self.assertEqual([(r.get("l1_block"), r["status"], r.get("first"), r.get("shape")) for r in rows],
                         [(9, "accepted", None, "timeless blob"), (18, "accepted", 1, "timeless blob"), (19, "accepted", 61, "live mixed"),
                          (20, "accepted", None, "timeless blob"), (None, "proved", 121, None)])
        self.assertNotIn("threshold", by[9])
        self.assertEqual((by[18]["threshold"], by[18]["request_ms"], by[18]["zisk"]["ms"], by[18]["airbender"]["wrap_ms"], by[18]["p"], by[18]["l1_tx"]),
                         (2, 30500, 16000, 12200, H(1), "0x%064x" % 18))
        self.assertEqual((by[19]["out_groups"], by[19]["in_deliveries"], by[19]["entries"]), (1, 2, 3))
        self.assertTrue(all(r["run"] == "run 3" and r["l1_slot_s"] == 60 and r["l2_block_s"] == 2 for r in rows))
        self.assertNotIn("out_groups", by[18])
        self.assertTrue(all(v is not None for r in rows for v in r.values()))

    def test_window_and_unrecorded_groups(self):
        events = batch("01:00", 1, 60) + batch("40:00", 61, 120)
        rows = eez_history.rows("r", [raw(5, 1, 0, 120, live=True)], events, until=eez_history.eez.ts("2026-12-09T20:30:00Z"))
        self.assertEqual([(r["status"], r.get("first"), r.get("shape")) for r in rows], [("accepted", None, "live"), ("proved", 1, None)])
        self.assertEqual(eez_history.threshold_from("setThreshold 0x0 0x11 1\nthreshold 1\n"), None)

    def test_cli_writes_one_json_row_per_line(self):
        with tempfile.TemporaryDirectory() as td:
            paths = {}
            for name, rows in (("l1", [raw(18, 1_796_847_000, 0, 60)]), ("events", batch("01:00", 1, 60))):
                paths[name] = os.path.join(td, name + ".jsonl")
                with open(paths[name], "w") as f:
                    f.write("".join(json.dumps(r) + "\n" for r in rows))
            out = io.StringIO()
            with redirect_stdout(out):
                eez_history.main(["--run", "x", "--l1", paths["l1"], "--events", paths["events"], "--l1-slot-s", "120"])
        r, = [json.loads(ln) for ln in out.getvalue().splitlines()]
        self.assertEqual((r["run"], r["first"], r["l1_slot_s"], "threshold" in r), ("x", 1, 120, False))


if __name__ == "__main__":
    unittest.main()
