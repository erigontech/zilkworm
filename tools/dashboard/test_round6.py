#!/usr/bin/env python3
"""EEZ labels after rollup 1, and the Proofs mirror: python3 -m unittest test_round6."""
import os, re, unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


class EezLabels(unittest.TestCase):
    """Rollup 1 is gone: the EEZ page speaks of Gnosis ranges with the numbers of Proofs."""

    def test_hero_and_track_name_gnosis_blocks(self):
        p = read("eez_view.html")
        self.assertIn('<div class="lede">Settled through, Gnosis block</div>', p)
        self.assertIn('clear($("hSettled")).append(int(v.settled_through), h("small", null, rollName()));', p)
        self.assertIn('const rollName = () => "Gnosis in EEZ";', p)
        self.assertIn('provedFoot:"Gnosis block", settledFoot:"Gnosis block"', p)
        self.assertIn('mk(xp, "mp", "Proved through", p0, o.provedFoot)', read("ui.js"))

    def test_table_header_rows_and_quiet_line_say_gnosis_ranges(self):
        p = read("eez_view.html")
        sec = p[p.index('id="bH"'):p.index('id="batches"')]
        self.assertIn('The Gnosis ranges of <a href="/proofs">Proofs</a>, with the same block numbers, as the EEZ registry on Sepolia accepts them.', sec)
        self.assertIn('const RANGE_NOTE = "Gnosis block numbers: the first and last block of the range, as on Proofs";', p)
        self.assertIn('const CFG = {noun:"Range", headNote:RANGE_NOTE, label:span,', p)
        self.assertIn("`${int(r.first)}–${int(r.last)}`", p)  # full span, no shared-prefix elision
        self.assertNotRegex(p, r"(?i)L2 block|rollup 1\b|rollup ID 1|6290|batchLabel")
        ui = read("ui.js")
        self.assertIn("[cfg.head || noun, null, cfg.headNote]", ui)
        self.assertIn("cfg.label ? cfg.label(r) : range(r.first, r.last)", ui)

    def test_expanded_row_names_the_sepolia_block(self):
        p = read("eez_view.html")
        self.assertIn('const l1Block = r => `${PUBLIC_L1[(r.settlement || {}).chain_id] || "L1"} block`;', p)
        self.assertNotIn("` · L1 block ${", p)
        self.assertNotIn("accepted in L1 block", p)
        self.assertIn('h("h3", null, `On ${PUBLIC_L1[s.chain_id] || "L1"}`)', p)

    def test_terms_define_the_range_and_the_registry(self):
        p = read("eez_view.html")
        self.assertIn('["Range", "10 consecutive Gnosis blocks, numbered as on Gnosis and on Proofs"]', p)
        self.assertIn('["Registry", "The EEZ contract on Sepolia that registers Gnosis with a rollup ID and a state root"]', p)
        self.assertNotIn("<h4>Batch numbers</h4>", p)


class ProofsMirror(unittest.TestCase):
    def test_header_hover_says_gnosis_blocks_and_terms_carry_no_eez_rollup(self):
        p = read("proofs_view.html")
        self.assertIn('headNote:"Gnosis block numbers: the first and last block of the range"', p)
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
