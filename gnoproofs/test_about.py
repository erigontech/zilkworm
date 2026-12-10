#!/usr/bin/env python3
"""Unit tests for the About text the tracker writes: python3 -m unittest test_about."""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import about  # noqa: E402
import sources  # noqa: E402

CFG = {"settlement_keys": {"zisk_version": "1.4.0-alpha"}, "pins": {"airbender": {"rev": "1132405b5db980a30dca0bbbeb79d3c365b1d835"}}}
BANNED = re.compile(r"\bleaf\b|\bloop\b|\bfold|—|waiting", re.I)


def doc(name):
    with open(os.path.join(HERE, "..", "docs", "rollup", name)) as f:
        return f.read()


class About(unittest.TestCase):
    def test_table_has_one_cell_per_system_in_every_row(self):
        t = about.proof_systems(CFG, {"rangeSize": 10})
        self.assertEqual(t["columns"], ["ZisK", "Airbender"])
        self.assertEqual([r[0] for r in t["rows"]], ["Proves each range as", "Wrapped for Ethereum as", "Proof size on Ethereum", "Trusted setup",
                                                     "Post-quantum safe", "Version"])
        self.assertTrue(all(len(r) == 3 and all(isinstance(c, str) and c for c in r) for r in t["rows"]))

    def test_range_shape_follows_the_range_prover(self):
        rows = dict((r[0], r[1:]) for r in about.proof_systems(CFG, {"rangeSize": 10})["rows"])
        self.assertEqual(rows["Proves each range as"], ["one 10-block proof", "two 5-block proofs, joined inside a third proof"])
        other = dict((r[0], r[1:]) for r in about.proof_systems(CFG, {"rangeSize": 20})["rows"])
        self.assertEqual(other["Proves each range as"], ["one 20-block proof", "batch proofs of up to 5 blocks, joined inside a third proof"])
        self.assertEqual(about.range_size({}), 10)
        self.assertEqual(about.zisk_text({"rangeSize": 10}), "One proof per 10-block range, wrapped as a pairing-based SNARK.")
        self.assertEqual(about.airbender_text({"rangeSize": 10}), "Two 5-block proofs joined inside a third, wrapped as a hash-based proof: post-quantum safe.")

    def test_post_quantum_cells(self):
        rows = dict((r[0], r[1:]) for r in about.proof_systems(CFG, {})["rows"])
        self.assertEqual(rows["Post-quantum safe"], ["no", "yes (soundness conjectured, not proven)"])
        self.assertIn("pairing-based SNARK", rows["Wrapped for Ethereum as"][0])
        self.assertIn("hash-based", rows["Wrapped for Ethereum as"][1])
        self.assertIn("post-quantum safe", about.airbender_text({}))
        self.assertNotIn("post-quantum", about.zisk_text({}))

    def test_sizes_and_setup_equal_the_security_sheet(self):
        sheet, rows = doc("security_sheet.md"), dict((r[0], r[1:]) for r in about.proof_systems(CFG, {})["rows"])
        self.assertEqual(rows["Proof size on Ethereum"], ["6,752 bytes", "64,726 bytes"])
        self.assertIn("proof 6,752 bytes", sheet)
        self.assertIn("proof 64,726 bytes", sheet)
        self.assertIn("pilfflonk over BN254", sheet)
        self.assertIn("GKR + WHIR over Proth120", sheet)
        self.assertIn("| Setup | No trusted setup.", sheet)
        self.assertIn("powersOfTau", sheet)
        self.assertIn("conjectured, not proven", sheet)

    def test_one_proof_per_range_is_what_the_docs_say(self):
        self.assertIn("one block proof of all 10 blocks is one proof and one wrap, no fold", doc("aggregator.md"))
        self.assertIn("`rollup/ops` runs N = 10: one proof per range", doc("proving_api.md"))

    def test_versions_come_from_the_config(self):
        rows = dict((r[0], r[1:]) for r in about.proof_systems(CFG, {})["rows"])
        self.assertEqual(rows["Version"], ["1.4.0-alpha", "commit 1132405b with our join patch"])
        self.assertNotIn("Version", [r[0] for r in about.proof_systems({}, {})["rows"]])

    def test_wording_rules(self):
        text = " ".join(c for r in about.proof_systems(CFG, {})["rows"] for c in r) + about.guest_text() + about.zisk_text({}) + about.airbender_text({})
        self.assertIsNone(BANNED.search(text))
        self.assertNotIn("http", text)
        self.assertIn("guest", sources.build({}, None, None, {}))
        self.assertIn("Zilkworm re-executing each block from its witness", about.guest_text())

    def test_docs_links_exist_in_the_repo(self):
        for _, p in about.DOCS:
            self.assertTrue(os.path.exists(os.path.join(HERE, "..", p)), p)
        self.assertEqual(about.docs(None), {"gip_153": about.GIP_153})
        self.assertTrue(about.GIP_153.startswith("https://forum.gnosis.io/t/gip-153-"))
        self.assertEqual(about.docs(lambda p: "https://x/" + p)["eez_gnosis"], "https://x/docs/eez/gnosis.md")


if __name__ == "__main__":
    unittest.main()
