"""What the EEZ page says about a finished devnet run, its request times and narrow screens."""
import os
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def page():
    with open(os.path.join(HERE, "eez_view.html")) as f:
        return f.read()


class EezPage(unittest.TestCase):
    def test_a_finished_run_reads_as_one_and_live_states_stay(self):
        p = page()
        self.assertNotIn("No devnet connected", p)
        for want in ("`Devnet run, ${day(run.last_at)}`", '"No devnet run recorded"', '"Devnet not running"', '"Devnet running"',
                     '"Devnet running, ProveStream service down"', ", ProveStream service answering", "last batch ${ago(", "past:"):
            self.assertIn(want, p)

    def test_shapes_come_from_the_records_and_say_why_it_is_not_live(self):
        p = page()
        self.assertLess(p.index("How this prover plugs in"), p.index("Shapes run on the devnet"))
        self.assertLess(p.index("Shapes run on the devnet"), p.index('id="batches"'))
        self.assertIn("d.status_rows ? d.status_rows.map(", p)
        self.assertIn(": sh;", p)
        self.assertNotIn("statusNote", p)
        self.assertLess(p.index('id="notlive"'), p.index('class="card intro"'))
        self.assertIn("Every batch on this page ran on a local devnet (L1 chain 7331) that is started for a run and torn down after it. "
                      "EEZ on Sepolia has not started.", p)
        self.assertIn("Slot on the public L1: ${pub} s.", p)

    def test_batch_table_has_run_shape_block_and_time_columns(self):
        p = page()
        heads = re.findall(r'h\("th", \{[^}]*\}, "([^"]+)"\)', p[p.index("function batches()"):p.index("function earlier()")])
        self.assertEqual(heads, ["Run", "Shape", "L1 block", "L1 block time (UTC)", "L2 blocks", "Txs", "ZisK proof", "Airbender proof", "Both proofs in",
                                 "Accepted on L1", "Batch gas", "Transaction"])
        self.assertNotIn('"When"', p)
        self.assertIn('const utc = t => new Date(t*1000).toISOString().replace("T", " ").slice(0, 19);', p)
        self.assertIn('"All runs"', p)
        self.assertIn('aria-label="Figures of every recorded batch"', p)

    def test_every_column_has_a_definition_and_a_legend(self):
        p = page()
        body = p[p.index("function batches()"):p.index("function earlier()")]
        self.assertEqual(body.count("title:DEF."), 11)
        for want in ("queue behind the Gnosis loop included", "the longer of its two Finalize calls, one per proof system",
                     "every listed proof verified and their number met the threshold", "not the verify call alone"):
            self.assertIn(want, p)
        self.assertIn('$("bLegend").textContent = "ZisK proof, Airbender proof:', p)
        self.assertLess(p.index('id="batches"'), p.index('id="bLegend"'))

    def test_legible_at_500_px(self):
        p = page()
        self.assertIn('<div class="flowwrap"><svg class="flow"', p)
        self.assertRegex(p, r"svg\.flow\{[^}]*min-width:600px")
        self.assertRegex(p, r"\.flowwrap\{overflow-x:auto")
        for tid in ("ps", "batches", "status"):
            self.assertIn(f'class="tablewrap" id="{tid}"', p)

    def test_empty_verify_gas_column_and_flat_p90(self):
        p = page()
        self.assertIn("gas = ps.some(x => x.verify_gas)", p)
        self.assertIn('gas ? h("th"', p)
        self.assertIn('"p90 the same"', p)

    def test_explainer_defines_roles_statement_shapes_and_timing(self):
        p = page()
        d = p[p.index('<details class="def">'):p.index("</details>")]
        for want in ("<h3>Roles</h3>", "<b>Registry.</b>", "<b>Rollup contract.</b>", "<b>Proof system.</b>", "<b>Threshold.</b>", "<b>Composer.</b>",
                     "<h3>The statement</h3>", "P = keccak256(shared ‖ acc_k)", "<h3>Batch shapes</h3>", "<b>Timeless.</b>", "<b>Live.</b>", "0x45",
                     "<h3>Timing</h3>", '"Threshold lives on the manager"', '"Per-PS publicInputsHash (two-stage)"', "ThresholdNotMet"):
            self.assertIn(want, d)
        self.assertLess(p.index('<details class="def">'), p.index('<div class="flowwrap">'))

    def test_wrap_column_says_which_leg_is_post_quantum(self):
        p = page()
        self.assertIn('ZisK: ["pilfflonk over BN254", "pairing-based SNARK', p)
        self.assertIn('Airbender: ["GKR + WHIR over Proth120, keccak256 Merkle commitments", "hash-based: no pairing, no trusted setup, so post-quantum safe.', p)
        self.assertIn("pessimistic conjecture, not proven", p)
        self.assertIn("this page makes no such claim for the 2 of 2 as a whole", p)
        self.assertNotRegex(p, r'(?i)2 of 2[^."]*is post-quantum')

    def test_wording_rules(self):
        p = page()
        self.assertNotRegex(p, r"(?i)\bleaf\b")
        self.assertNotIn("—", p)
        self.assertNotRegex(p, r"(?i)waiting")
        self.assertNotRegex(p, r"/home/|127\.0\.0\.1")
        self.assertNotRegex(p, r"(?i)\b(seamless|powerful|cutting-edge|revolutionary|robust)\b")


if __name__ == "__main__":
    unittest.main()
