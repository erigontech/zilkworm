#!/usr/bin/env python3
"""EEZ labels after rollup 1, and the Proofs mirror: python3 -m unittest test_round6."""
import os, re, unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


class EezLabels(unittest.TestCase):
    """Rollup 1 is gone: the EEZ page speaks of the registry accepting the Gnosis ranges of Proofs."""

    def test_hero_and_track_name_acceptance(self):
        p = read("eez_view.html")
        self.assertIn('<div class="lede">Accepted through, Gnosis block</div>', p)
        self.assertIn('names:{"Settled through":"Accepted through", "Head, proved through":"Proved through",', p)
        self.assertIn("nm0 = x => (o.names && o.names[x]) || x", read("ui.js"))

    def test_table_quiet_line_and_range_links_say_gnosis_ranges(self):
        p = read("eez_view.html")
        sec = p[p.index('id="bH"'):p.index('id="batches"')]
        self.assertIn('The same ranges as on <a href="/proofs">Proofs</a>, under the same block numbers.', sec)
        self.assertIn("const onProofs = r => r.first != null && r.last != null ? `/proofs#r=${r.first}-${r.last}` : \"/proofs\";", p)
        self.assertIn("`${int(r.first)}–${int(r.last)}`", p)  # full span
        self.assertNotRegex(p, r"(?i)L2 block|rollup 1\b|rollup ID 1|6290|batchLabel")
        pr = read("proofs_view.html")
        self.assertIn("let want = (/^#r=(\\d+-\\d+)$/.exec(location.hash) || [])[1];", pr)  # Proofs opens the linked range

    def test_expanded_row_names_the_sepolia_block_and_roots(self):
        p = read("eez_view.html")
        d = p[p.index("function detail(r){"):p.index("// ---------- reference")]
        for want in ("`Sepolia block ${int(r.l1_block)}`", '"registry root before "', '"registry root after "', "`gas ${int(r.gas_used)}`", "No block data is posted; it stays on Gnosis.", "proof times and blocks on Proofs"):
            self.assertIn(want, d)
        for gone in ("ms", "proof_bytes", "stages"):
            self.assertNotRegex(d, r"\b" + gone + r"\b")

    def test_terms_define_the_range_and_the_registry(self):
        p = read("eez_view.html")
        self.assertIn('["Range", "First and last Gnosis block, as on Proofs. The number opens the range there."]', p)
        self.assertIn('["registry", "The EEZ contract on Sepolia. It holds one root per rollup and moves it when a batch\'s proofs verify."]', p)
        self.assertIn('["root", "One hash that stands for a Gnosis block: keccak256 of its number, block hash and state root."]', p)


class ProofsMirror(unittest.TestCase):
    def test_header_hover_says_gnosis_blocks_and_terms_carry_no_eez_rollup(self):
        p = read("proofs_view.html")
        self.assertIn('["Range", "First and last Gnosis block of the range."]', p)
        self.assertIn("headNote:COL.Range", p)
        self.assertIn('<div class="lede">Settled through, Gnosis block</div>', p)
        gloss = p[p.index("const GLOSS = ["):p.index("];", p.index("const GLOSS = ["))]
        terms = re.findall(r'^\s*\["([^"]+)",', gloss, re.M)
        self.assertIn("range", terms)
        self.assertNotIn("batch", terms)
        self.assertNotIn("L2 block", terms)
        self.assertNotRegex(p, r"(?i)rollup 1|6290|L2 block")

    def test_no_banned_words_or_em_dashes_in_the_new_text(self):
        for name in ("eez_view.html", "proofs_view.html"):
            p = read(name)
            for s in ("Batch numbers", "BATCH_NOTE", '"L2 block"', "Gnosis block numbers"):
                if s not in p:
                    continue
                i = p.index(s)
                chunk = p[i:i + 600]
                self.assertNotIn("—", chunk, name)
                self.assertNotRegex(chunk.lower(), r"\b(loop|leaf)\b", name)


if __name__ == "__main__":
    unittest.main()
