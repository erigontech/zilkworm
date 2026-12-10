#!/usr/bin/env python3
"""What EEZ batch numbers mean, and the batch ordinal: python3 -m unittest test_round6."""
import os, re, unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


class EezLabels(unittest.TestCase):
    def test_hero_and_track_name_the_unit_and_the_rollup(self):
        p = read("eez_view.html")
        self.assertIn('<div class="lede">Settled through, L2 block</div>', p)
        self.assertIn('clear($("hSettled")).append(int(v.settled_through), h("small", null, rollName()));', p)
        self.assertIn('`EEZ rollup${id != null ? " " + id : ""} on ${pubName(sel)}`', p)
        self.assertIn('provedFoot:"L2 block", settledFoot:"L2 block"', p)
        self.assertIn('mk(xp, "mp", "Proved through", p0, o.provedFoot)', read("ui.js"))

    def test_table_header_rows_and_quiet_line_say_l2_blocks_of_a_separate_chain(self):
        p = read("eez_view.html")
        line = "L2 blocks of the EEZ rollup, a separate chain from Gnosis. Gnosis ranges are on "
        sec = p[p.index('id="bH"'):p.index('id="batches"')]
        self.assertIn(line + '<a href="/proofs">Proofs</a>.', sec)
        self.assertIn('const BATCH_NOTE = "' + line + "Proofs.", p)
        self.assertIn('head:"Batch (L2 blocks)", headNote:BATCH_NOTE, label:batchLabel', p)
        self.assertIn('[h("span", {class:"ord"}, `#${ord(r)}`), " · ", span(r)]', p)
        self.assertIn("`${int(r.first)}–${int(r.last)}`", p)  # full span, no shared-prefix elision
        self.assertIn("const ord = r => (r.eez || {}).seq;", p)
        ui = read("ui.js")
        self.assertIn("[cfg.head || noun, null, cfg.headNote]", ui)
        self.assertIn("cfg.label ? cfg.label(r) : range(r.first, r.last)", ui)

    def test_expanded_row_names_the_sepolia_block(self):
        p = read("eez_view.html")
        self.assertIn('const l1Block = r => `${PUBLIC_L1[(r.settlement || {}).chain_id] || "L1"} block`;', p)
        self.assertNotIn("` · L1 block ${", p)
        self.assertNotIn("accepted in L1 block", p)
        self.assertIn('h("h3", null, `On ${PUBLIC_L1[s.chain_id] || "L1"}`)', p)

    def test_terms_and_explainer_define_batch_numbers(self):
        p = read("eez_view.html")
        self.assertIn('["Batch (L2 blocks)", "#N, the batch\'s place in the run\'s order of accepted batches on L1', p)
        self.assertIn('["L2 block", "A block of the EEZ rollup\'s own chain', p)
        defs = p[p.index("<h4>Batch numbers</h4>"):p.index("<h4>Timing</h4>")]
        for s in ("starts at block 1", "rollup ID 1 on Sepolia", "in L1 order, from 1", "stays the same when the page starts later", "a different chain"):
            self.assertIn(s, defs)
        top = p[:p.index('id="essayH"')]
        self.assertNotIn("postAndVerifyBatch</code> transactions in L1 order", top)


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
