#!/usr/bin/env python3
"""Unit tests for /api/sources: python3 -m unittest test_sources."""
import json
import os
import sqlite3
import sys
import time
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import server  # noqa: E402
import test_ranges  # noqa: E402
import sources  # noqa: E402

FULL = "a" * 40
CFG = {"settlement_chains": [{"name": "Sepolia", "chain_id": 11155111, "explorer_address": "https://sepolia.etherscan.io/address/<addr>"}],
       "settlement_keys": {"guest_elf_sha256": "0xe7", "airbender_guest_sha256": "0xea", "zisk_version": "1.4.0-alpha"},
       "pins": {"repo": "o/z", "commit": "b" * 40,
                "zisk": {"repo": "x/zisk", "tag": "v1", "commit": "c" * 40},
                "airbender": {"repo": "m/ab", "rev": "d" * 40, "prs": [{"number": 609, "label": "p609"}, {"number": 586, "label": "p586"}],
                              "patches_dir": "p/patches"},
                "eez": [{"name": "eez-rollup0", "repo": "e/r", "rev": "4c20a5bb"}]}}
CUR = {"address": "0xaa", "url": "https://sepolia.etherscan.io/address/0xaa", "verifier": "0xbb", "chain_id": 11155111, "threshold": 2}


def urls(v):
    if isinstance(v, dict):
        for k, x in v.items():
            if k.endswith("url") or k == "url":
                yield x
            yield from urls(x)
    elif isinstance(v, list):
        for x in v:
            yield from urls(x)


class Sources(unittest.TestCase):
    def test_values_come_from_config_and_deployed(self):
        d = sources.build(CFG, FULL, CUR, {})
        self.assertEqual(d["repo"], {"name": "o/z", "commit": FULL, "commit_url": "https://github.com/o/z/tree/" + FULL})
        self.assertEqual(d["guest"]["dirs"][0], {"label": "ZisK guest source", "url": "https://github.com/o/z/tree/%s/prover/guest_zisk" % FULL})
        self.assertEqual((d["guest"]["zisk_elf_sha256"], d["guest"]["airbender_bin_sha256"]), ("0xe7", "0xea"))
        z, a = d["zkvms"]
        self.assertEqual((z["version"], z["version_url"], z["commit_url"], z["repo_url"], z["pq"]),
                         ("1.4.0-alpha", "https://github.com/x/zisk/releases/tag/v1", "https://github.com/x/zisk/tree/" + "c" * 40, "https://github.com/x/zisk", False))
        self.assertEqual((a["commit_url"], a["prs"][0], a["patches_url"], a["pq"]),
                         ("https://github.com/m/ab/tree/" + "d" * 40, {"label": "p609", "url": "https://github.com/m/ab/pull/609"},
                          "https://github.com/o/z/tree/%s/p/patches" % FULL, True))
        self.assertEqual(d["contracts"], [{"label": "Range verifier (2 of 2)", "address": "0xaa", "url": CUR["url"]},
                                          {"label": "ZisK verifier adapter", "address": "0xbb", "url": "https://sepolia.etherscan.io/address/0xbb"}])
        self.assertEqual(d["eez"], [{"name": "eez-rollup0", "url": "https://github.com/e/r", "rev": "4c20a5bb", "rev_url": "https://github.com/e/r/tree/4c20a5bb"}])
        self.assertEqual(d["docs"]["security_sheet"], "https://github.com/o/z/blob/%s/docs/rollup/security_sheet.md" % FULL)
        self.assertEqual(sorted(d["docs"]), ["eez_gnosis", "gip_153", "public_values", "security_sheet", "two_of_two"])
        u = list(urls(d)) + list(d["docs"].values())
        self.assertTrue(u and all(x.startswith("https://") for x in u))

    def test_commit_falls_back_to_pins_then_is_omitted(self):
        self.assertEqual(sources.build(CFG, None, CUR, {})["repo"]["commit"], "b" * 40)
        cfg = json.loads(json.dumps(CFG))
        del cfg["pins"]["commit"]
        d = sources.build(cfg, None, CUR, {})
        self.assertEqual((d["repo"], sorted(d["docs"])), ({"name": "o/z"}, ["gip_153"]))
        self.assertNotIn("dirs", d["guest"])
        self.assertNotIn("patches_url", d["zkvms"][1])

    def test_missing_config_omits_fields(self):
        d = sources.build({}, None, None, {})
        self.assertEqual((d["repo"], d["contracts"], d["eez"]), ({}, [], []))
        self.assertEqual([sorted(z) for z in d["zkvms"]], [["name", "pq", "text"], ["name", "pq", "text"]])
        self.assertEqual(sorted(d), ["contracts", "docs", "eez", "guest", "repo", "zkvms"])

    def test_contract_falls_back_to_loop_status(self):
        loop = {"rangeVerifier": "0xcc", "publicSettle": {"contractUrl": "https://s/0xcc"}}
        self.assertEqual(sources.build({}, None, None, loop)["contracts"], [{"label": "Range verifier", "address": "0xcc", "url": "https://s/0xcc"}])

    def test_deployed_file(self):
        with tempfile.TemporaryDirectory() as td:
            p = os.path.join(td, "DEPLOYED")
            self.assertIsNone(sources.read_deployed(p))
            open(p, "w").write(FULL.upper() + "\n")
            self.assertEqual(sources.read_deployed(p), FULL)
            open(p, "w").write("not a sha\n")
            self.assertIsNone(sources.read_deployed(p))
            self.assertEqual(sources.deployed_path("/r/gnoproofs"), "/r/DEPLOYED")

    def test_endpoint(self):
        class Ix:
            state = {"loop_status": {"rangeVerifier": "0xcc"}}

        with tempfile.TemporaryDirectory() as td:
            dep = os.path.join(td, "DEPLOYED")
            open(dep, "w").write(FULL)
            db = os.path.join(td, "t.sqlite")
            src = test_ranges.today()
            src.execute("INSERT INTO contract(chain_id,address,anchor,deployed_at) VALUES(11155111,'0xdd',1,?)", (time.time() - 60,))
            src.commit()
            dst = sqlite3.connect(db)
            src.backup(dst)
            dst.close()
            api = server.Api(dict(CFG, db=db, deployed_file=dep), Ix())
            d = json.loads(json.dumps(server.scrub(api.sources({}))))
            self.assertEqual(d["repo"]["commit"], FULL)
            self.assertEqual(d["contracts"][0]["address"], "0xdd")
            self.assertEqual(sorted(d), ["contracts", "docs", "eez", "guest", "repo", "zkvms"])


if __name__ == "__main__":
    unittest.main()
