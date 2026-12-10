#!/usr/bin/env python3
"""Hero without sentences, a moving track, the EEZ display run on the page: python3 -m unittest test_round5."""
import json, os, re, shutil, subprocess, sys, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


class Hero(unittest.TestCase):
    def test_hero_is_label_figure_track_and_the_facts_live_once_in_about(self):
        for name in ("proofs_view.html", "eez_view.html"):
            p = read(name)
            hero = p[p.index('<section class="hero'):p.index("</section>", p.index('<section class="hero'))]
            self.assertNotIn("<p", hero.replace('<p class="notlive', ""), name)
            self.assertNotIn("hSub", p, name)
            about = p[p.index('id="aboutH"'):p.index('id="notes"')]
            self.assertEqual(p.count('id="what"'), 1, name)
            self.assertIn('id="what"', about, name)
        self.assertIn('body.append(h("p", null, "Current contract ", c.url ? ext(c.url, short(c.address), "mono", c.address)', read("proofs_view.html"))  # in the Contracts note
        for name in ("proofs_view.html", "eez_view.html"):  # one short paragraph, then the notes
            what = re.search(r'<p class="ctx about1" id="what">(.*?)</p>', read(name)).group(1)
            self.assertLessEqual(len(re.findall(r"\.(?: |$)", re.sub(r"<[^>]+>", "", what))), 2, name)


class Track(unittest.TestCase):
    def test_moving_segments_share_the_steppers_march_and_stop_for_reduced_motion(self):
        css, ui = read("ui.css"), read("ui.js")
        self.assertIn('h("div", {class:"tl h", style:`left:${xp}%;width:${xh - xp}%`})', ui)
        for sel in (".trk .tl.p{", ".trk .tl.h{", "ol.steps li.now .bar{"):
            rule = css[css.index(sel):css.index("}", css.index(sel))]
            self.assertIn("animation:march 1s linear infinite", rule, sel)
            self.assertIn("background-size:20px", rule, sel)
        rm = css[css.index("@media (prefers-reduced-motion:reduce){"):]
        self.assertIn("*,*::before,*::after{animation:none!important", rm[:120])


class EezDisplay(unittest.TestCase):
    def test_one_run_hides_chips_devnet_shapes_and_earlier_phases(self):
        v = read("eez_view.py")
        self.assertLess(v.index('if out.get("display"):'), v.index('out["earlier"] = dict('))


class Parses(unittest.TestCase):
    def test_every_page_script_parses(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        for name in ("index.html", "proofs_view.html", "eez_view.html"):
            for src in re.findall(r"<script>(.*?)</script>", read(name), re.S):
                r = subprocess.run([node, "-e", "new Function(require('fs').readFileSync(0, 'utf8'))"], input=src, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, name + ": " + r.stderr[-300:])


if __name__ == "__main__":
    unittest.main()
