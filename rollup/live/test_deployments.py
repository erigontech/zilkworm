#!/usr/bin/env python3
# Copyright 2026 The Zilkworm Authors
# SPDX-License-Identifier: Apache-2.0
"""Deployment record tests: python3 -m unittest rollup/live/test_deployments.py"""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import backfill_deployments  # noqa: E402
import deployments  # noqa: E402

REC = {"chainId": 11155111, "settleChain": "sepolia", "rangeVerifier": "0xab", "deployTx": "0x01", "deployGas": 7,
       "anchor": {"number": 5}, "reason": "restart", "deployedAt": "2026-12-01T00:00:00Z"}


def lines(live):
    return [json.loads(x) for x in (live / deployments.FILE).read_text().splitlines()]


class DeploymentsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.live = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)

    def test_deploy_and_retire_append_one_line_each(self):
        deployments.deployed(self.live, REC)
        (self.live / "deployment.json").write_text(json.dumps(REC))
        deployments.retire_file(self.live, self.live / "deployment.json", self.live / "old", "S1")
        a, b = lines(self.live)
        self.assertEqual((a["address"], a["chain"], a["anchor"], a["reason"], a["tx"], a["gas"], "retiredAt" in a),
                         ("0xab", "sepolia", 5, "restart", "0x01", 7, False))
        self.assertIn("retiredAt", b)
        moved = json.loads((self.live / "old" / "deployment.S1.json").read_text())
        self.assertEqual(moved["retiredAt"], b["retiredAt"])
        self.assertFalse((self.live / "deployment.json").exists())

    def test_retire_keeps_an_existing_retired_at_and_moves_an_unreadable_file(self):
        (self.live / "deployment.json").write_text(json.dumps(dict(REC, retiredAt="2026-12-02T00:00:00Z")))
        deployments.retire_file(self.live, self.live / "deployment.json", self.live / "old", "S1")
        self.assertEqual(lines(self.live)[0]["retiredAt"], "2026-12-02T00:00:00Z")
        (self.live / "deployment.json").write_text("{")
        deployments.retire_file(self.live, self.live / "deployment.json", self.live / "old", "S2")
        self.assertTrue((self.live / "old" / "deployment.S2.json").exists())
        self.assertEqual(len(lines(self.live)), 1)

    def test_anvil_record_names_chain_anvil(self):
        self.assertEqual(deployments.line({"chainId": 31337, "chain": "gnosis", "rangeVerifier": "0x1"})["chain"], "anvil")

    def test_backfill_uses_old_files_and_the_current_record(self):
        (self.live / "old").mkdir()
        (self.live / "old" / "deployment.2026-12-05T193014.830Z.json").write_text(json.dumps(REC))
        (self.live / "old" / "deployment.2026-12-06T080913Z.json").write_text(json.dumps(dict(REC, retiredAt="X", deployedAt="2026-12-02")))
        (self.live / "deployment.json").write_text(json.dumps(dict(REC, deployedAt="2026-12-03")))
        self.assertEqual(backfill_deployments.main(["x", str(self.live)]), 0)
        got = lines(self.live)
        self.assertEqual([("retiredAt" in g) and g["retiredAt"] for g in got], ["2026-12-05T19:30:14Z", "X", False])
        self.assertEqual(backfill_deployments.main(["x", str(self.live)]), 1)


if __name__ == "__main__":
    unittest.main()
