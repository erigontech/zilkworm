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

    def test_shapes_heading_and_a_shared_note_once(self):
        p = page()
        self.assertNotIn("What is live", p)
        self.assertLess(p.index("How this prover plugs in"), p.index("Shapes run on the devnet"))
        self.assertLess(p.index("Shapes run on the devnet"), p.index('id="batches"'))
        self.assertIn('id="statusNote"', p)
        self.assertIn("seen[n] > 1", p)

    def test_one_headline_set_of_request_times(self):
        p = page()
        self.assertNotIn("both proofs today", p)
        self.assertNotIn("both_proofs_s", p)
        self.assertIn("Request to both proofs in the run of ${day(run.last_at)}", p)
        self.assertIn("totals || {}).request_ms", p)
        self.assertIn("These cover every shape run on the devnet", p)
        self.assertEqual(p.count('$("slotNote")'), 0)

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

    def test_wording_rules(self):
        p = page()
        self.assertNotRegex(p, r"(?i)\bleaf\b")
        self.assertNotIn("—", p)
        self.assertNotRegex(p, r"(?i)waiting")
        self.assertNotRegex(p, r"/home/|127\.0\.0\.1")


if __name__ == "__main__":
    unittest.main()
