#!/usr/bin/env python3
"""Provers pill, EEZ Live pill, chart titles, Node layout, Node name, About size, the 15-row fold: python3 -m unittest test_round4."""
import json, os, re, shutil, subprocess, sys, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import node_dashboard as nd  # noqa: E402
import proving_view as pv  # noqa: E402
from test_proofs_page import piece  # noqa: E402

NOW = 1_800_000_000.0


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


def node(js):
    exe = shutil.which("node")
    if not exe:
        raise unittest.SkipTest("node not installed")
    return json.loads(subprocess.run([exe, "-e", js], capture_output=True, text=True, check=True).stdout)


def rule(css, sel):
    m = re.search(r"(?:^|[}\n])" + re.escape(sel) + r"\{([^}]*)\}", css)
    return m and m.group(1)


class ProversPill(unittest.TestCase):
    def test_page_shows_the_server_label_and_no_old_wording(self):
        p = read("proofs_view.html")
        self.assertIn("p.append(h(\"i\"), hl.label)", p)
        self.assertNotIn("Proving and settling", p)
        legs = dict(state="proved", at=NOW - 20)
        d = dict(loop=dict(state="proving", posting={}), items=[dict(first=1, last=10, zisk=legs, airbender=legs)],
                 last_settlement=dict(chain="Sepolia", legs=2, threshold=2, at=NOW - 40))
        self.assertEqual(pv.health(d, 1, NOW)["label"], "2 provers running")
        self.assertEqual(pv.running(d, NOW + 400), [])


EEZ_FAKE = """
const el = () => ({cls:"", text:"", kids:[], classList:{toggle(){}, add(){}}, set className(v){ this.cls = v; }, get className(){ return this.cls; },
  set textContent(v){ this.text = v; }, append(...k){ this.kids.push(...k); }});
const E = {}; const $ = id => E[id] || (E[id] = el()); const clear = e => { e.kids = []; return e; };
const h = (tag, a, ...k) => k.flat().filter(x => x != null).join("");
const int = v => String(v); const ago = s => `${Math.round(s)} s ago`; let V = {window:{}};
"""


class EezPill(unittest.TestCase):
    def run_state(self, d):
        src = read("eez_view.html")
        js = EEZ_FAKE + "".join(piece(src, s) for s in ("const day", "const PUBLIC_L1", "function state")) + \
            "const winPub = () => true; let D = %s; const PEND = () => !!(D.display && D.display.pending);\nstate(); console.log(JSON.stringify([E.pill.cls, E.pill.kids[1], E.why.text]));" % json.dumps(d)
        return node(js)

    def base(self, **sv):
        return dict(now=NOW, live=True, devnet=dict(configured=True, up=True, l1_chain_id=11155111), service=dict(up=True, **sv),
                    run=dict(batches=19, two_of_two=18, last_at=NOW - 120), all=dict(batches=19, two_of_two=18, runs=3))

    def test_live_paused_waiting_not_live(self):
        self.assertEqual(self.run_state(self.base()), ["pill good", "Live", "Settling 2 of 2 on Sepolia · 18 of 19 batches 2 of 2 in this run"])
        cls, label, why = self.run_state(self.base(paused=True, paced=True))
        self.assertEqual((cls, label), ("pill idle", "Paused"))
        self.assertIn("range prover has priority", why)
        self.assertIn("Settling 2 of 2 on Sepolia", why)
        d = self.base()
        d["run"]["last_at"] = NOW - 1800
        self.assertEqual(self.run_state(d)[:2], ["pill idle", "Not posting"])
        d = self.base()
        d["devnet"] = dict(configured=False)
        d["run"]["last_at"] = NOW - 86400 * 3
        self.assertEqual(self.run_state(d)[:2], ["pill idle", "Not live"])
        d = self.base(); d["display"] = {"pending": True}
        self.assertEqual(self.run_state(d)[:2], ["pill idle", "Connecting Gnosis"])  # neutral until Gnosis is accepted


class ChartsAndLayout(unittest.TestCase):
    def test_titles_sit_above_every_plot(self):
        css = read("ui.css")
        self.assertIn("grid-template-columns:minmax(0,1fr)", rule(css, ".mult .row"))
        self.assertNotIn("150px", rule(css, ".mult .row"))
        idx = read("index.html")
        rows = re.findall(r'<div class="row"[^>]*><div class="t">([^<]+)<small[^>]*>[^<]*</small></div><svg id="(c\w+)">', idx)
        self.assertEqual([r[1] for r in rows], ["cPay", "cMgas", "cFlt", "cRd"])
        for name in ("proofs_view.html", "eez_view.html"):
            for fig in re.findall(r"<figure>(.*?)</figure>", read(name), re.S):
                self.assertLess(fig.index("<figcaption>"), fig.index("<svg"), name)

    def test_two_columns_hold_to_900px_and_stages_come_last(self):
        css = read("ui.css")
        wide = css[css.index("@media (max-width:1180px){"):css.index("@media (max-width:900px){")]
        narrow = css[css.index("@media (max-width:900px){"):css.index("@media (max-width:759px){")]
        self.assertNotIn(".ovgrid", wide)
        self.assertIn(".cols3,.ovgrid{grid-template-columns:minmax(0,1fr)}", narrow)
        # at 900 px the Recent blocks column is 500 px, 29% under its 707 px at the old 1180 px stack
        content, side = 900 - 2 * 40, 300
        self.assertEqual(content - 20 - side, 500)
        self.assertAlmostEqual(1 - 500 / ((1180 - 80 - 20) * 1.9 / 2.9), .29, delta=.02)
        idx = read("index.html")
        side_col = idx[idx.index('<div class="ovside">'):idx.index('<div class="cols3"')]
        self.assertEqual(re.findall(r'<h2 id="\w+">([^<]+)</h2>', side_col), ["System", "Txfeed"])
        order = [idx.index(">%s</h2>" % t) for t in ("Recent blocks", "System", "Txfeed", "Recent errors", "Processing stages")]
        self.assertEqual(order, sorted(order))
        self.assertEqual(re.findall(r"<h2 id=\"\w+\">([^<]+)</h2>", idx[idx.index('<div class="cols3"'):idx.index('id="v-logs"')])[-1], "Processing stages")


class NodeName(unittest.TestCase):
    def test_overview_is_node_everywhere_and_old_urls_work(self):
        ui, idx = read("ui.js"), read("index.html")
        self.assertIn('const PAGES = [["node", "/", "Node"]', ui)
        self.assertIn("<title>Node · zilkworm-node</title>", idx)
        for name in ("ui.js", "index.html", "proofs_view.html", "eez_view.html", "README.md"):
            self.assertNotRegex(read(name), r"\bOverview\b", name)
        self.assertIn('elif path.rstrip("/") in ("/overview", "/node"):', read("node_dashboard.py"))
        self.assertIn('location.hash === "#logs" ? "logs" : "node"', idx)  # any other hash, #overview too, is the Node page
        self.assertTrue(nd.LOG_NAMES["node"][1].startswith("The node's own log"))


class AboutAndFold(unittest.TestCase):
    def test_about_type_one_step_up_on_both_pages(self):
        css = read("ui.css")
        self.assertIn("font:500 22px/1.25 var(--serif)", rule(css, "details.en>summary .tt"))
        self.assertIn("font:15px/1.45 var(--sans)", rule(css, "details.en>summary .ss"))
        self.assertIn("font-size:15px", rule(css, "details.en .body"))
        self.assertIn("font-size:14px", rule(css, "table.ledger"))  # the ranges body it now matches or tops
        for name in ("proofs_view.html", "eez_view.html"):
            self.assertIn('<div class="notes" id="notes"></div>', read(name))

    def test_fold_at_15_on_band_boundaries(self):
        ui = read("ui.js")
        self.assertIn("ledger, foldAt, FOLD:15};", ui)
        js = piece(ui, "const BAND_S") + piece(ui, "function foldAt") + """
const at = ts => ts.map(t => ({t}));
const T = r => r.t;
const a = at([1190, 1150, 1100, 1050, 1000, 950, 900, 850, 800, 750, 700, 650, 600, 590, 580, 570, 560]);
const b = at(Array.from({length:20}, (_, i) => 5990 - i * 10));
console.log(JSON.stringify([foldAt(a, T, 15), foldAt(a.slice(0, 10), T, 15), foldAt(b, T, 15), foldAt(at([10, null, null]).concat(at(Array(14).fill(null))), T, 15)]));
"""
        self.assertEqual(node(js), [13, 10, 15, 15])
        p = read("proofs_view.html")
        self.assertIn("/api/proofs?limit=${UI.FOLD + 1}", p)
        self.assertIn("fold(d); mergeFlight(d.items); heroFlight(d); D = d;", p)
        self.assertIn("/api/proofs?limit=60&before=${nextBefore}", p)
        self.assertIn("const items = (D.items || []).concat(older.filter(x => x.first < low));", p)
        e = read("eez_view.html")
        self.assertIn("k = UI.foldAt(rows, CFG.timeOf, shown)", e)
        self.assertIn('id="older" type="button">Older ranges</button>', e)


if __name__ == "__main__":
    unittest.main()
