"""What the EEZ page says about a finished devnet run, its request times and narrow screens."""
import json
import os
import re
import shutil
import subprocess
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
        for a, b in (('id="notlive"', 'id="tiles"'), ('id="tiles"', 'id="batches"'), ('id="batches"', 'id="bLegend"'), ('id="bLegend"', 'id="shapes"'),
                     ('id="shapes"', 'id="psys"'), ('id="psys"', 'id="srcs"'), ('id="srcs"', 'id="expl"'), ('id="expl"', '<div class="flowwrap">')):
            self.assertLess(p.index(a), p.index(b))
        self.assertLess(p.index('id="early"'), p.index('id="expl"'))
        self.assertIn("d.status_rows ? d.status_rows.map(", p)
        self.assertIn(": sh;", p)
        self.assertNotIn("statusNote", p)
        self.assertIn("Every batch on this page ran on a local devnet (L1 chain 7331) that is started for a run and torn down after it. "
                      "EEZ on Sepolia has not started.", p)
        self.assertIn("Slot on the public L1: ${pub} s.", p)

    def test_batch_table_has_the_proofs_columns(self):
        p = page()
        self.assertIn('UI.rt.head("Batch", HEAD_TITLES)', p)
        with open(os.path.join(HERE, "ui.js")) as f:
            u = f.read()
        heads = re.findall(r'\["([^"]+)"', re.search(r"HEADS: (\[.*\]),\n", u).group(1))
        self.assertEqual(heads, ["Range", "Time (UTC)", "Proofs", "Proofs ready", "Settled", "Settled in", "Transaction"])
        with open(os.path.join(HERE, "proofs_view.html")) as f:
            self.assertIn("UI.rt.head()", f.read())
        for gone in ('"ZisK proof"', '"Airbender proof"', '"L1 block"', '"Both proofs in"', '"Accepted on L1"', '"Batch gas"', '"Txs"'):
            self.assertNotIn("h(\"th\"", p[p.index("function batches()"):p.index("function earlier()")])
            self.assertNotIn("th\", {class:\"num\"}, " + gone, p)
        self.assertIn("UI.rt.cells({", p)
        self.assertNotIn('"When"', p)
        self.assertIn('"All runs"', p)
        self.assertIn('aria-label="Figures of every recorded batch"', p)
        tiles = re.findall(r'<div class="lbl"[^>]*>([^<]+)</div>', p[p.index('id="tiles"'):p.index('</section>', p.index('id="tiles"'))])
        self.assertEqual(tiles, ["Proved through", "Settled through", "Last settlement", "2 of 2", "Proofs ready", "Gas per settlement"])

    def test_every_column_has_a_legend(self):
        p = page()
        for want in ("the longer of its two Finalize calls, one per proof system", "Hash of the postAndVerifyBatch transaction", "not posted: proofs made, no transaction"):
            self.assertIn(want, p)
        self.assertIn('<dl class="terms" id="bLegend" aria-label="Column meanings">', p)
        self.assertIn("LEGEND.flatMap(([k, v]) => [h(\"dt\", null, k), h(\"dd\", null, v)])", p)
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
        i = p.index('<details class="def">')
        d = p[i:p.index("</details>", i)]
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

    def test_uses_the_shared_layer(self):
        p = page()
        self.assertIn('<link rel="stylesheet" href="/ui.css">', p)
        self.assertIn('<header class="top" id="top" data-page="eez"></header><script src="/ui.js"></script>', p)
        self.assertEqual(re.findall(r"<link[^>]*>", p), ['<link rel="stylesheet" href="/ui.css">'])
        self.assertEqual(re.findall(r'src="([^"]+)"', p), ["/ui.js"])
        for gone in ("<nav", ":root{", "--plane:", "const THEMES", "function applyTheme", "zdash.theme", "const UI", "window.UI"):
            self.assertNotIn(gone, p)
        self.assertIn("const {$, h, clear, int, fmt, ago, short} = UI;", p)

    def test_no_raw_urls_in_page_copy(self):
        p = page()
        self.assertNotIn("https://", p)
        self.assertEqual(re.findall(r"https?://", p), [])

    def test_no_failure_highlighting(self):
        p = page()
        for gone in ('"critical"', '"warning"', "--bad", "--warn", "warnwash", "badwash", 'class="notice"'):
            self.assertNotIn(gone, p)
        self.assertIn('<p class="notice neutral" id="notlive">', p)
        tiles = p[p.index("function tiles()"):p.index("const WRAP")]
        self.assertNotRegex(tiles, r"(?i)revert|not posted|fail")
        head = p[p.index("function state()"):p.index("const t = d.timing")]
        self.assertNotRegex(head, r"(?i)revert|fail")
        self.assertIn('kind:"plain", text:"failed"', p)
        self.assertNotIn("quiet", p[p.index("function batchRows("):p.index("function runLine(")])

    def test_all_runs_shows_the_newest_run_and_folds_older_ones(self):
        p = page()
        body = p[p.index("function batches()"):p.index("function earlier()")]
        self.assertIn("const fold = runPick === null && runs.length > 1;", body)
        self.assertIn("if (run.label !== newest) runLine(body, run, every.filter(r => r.run === run.label));", body)
        line = p[p.index("function runLine("):p.index("function batches()")]
        self.assertIn("`${int(run.batches)} batches · ${int(run.two_of_two)} accepted 2 of 2`", line)
        self.assertIn('"aria-expanded":String(on)', line)
        self.assertIn('if (e.key === "Enter" || e.key === " ")', p)


DOM = r"""
class N { constructor(tag){ this.tagName = tag; this.childNodes = []; this.attrs = {}; this.style = {}; this.dataset = {}; this.className = ""; }
  append(...k){ for (const c of k) this.childNodes.push(typeof c === "object" ? c : {text:String(c), childNodes:[]}); }
  appendChild(c){ this.append(c); return c; }
  get firstChild(){ return this.childNodes[0] || null; }
  removeChild(c){ this.childNodes.splice(this.childNodes.indexOf(c), 1); return c; }
  removeAttribute(k){ delete this.attrs[k]; }
  setAttribute(k, v){ this.attrs[k] = String(v); }
  get textContent(){ return this.childNodes.map(c => c.text != null ? c.text : c.textContent).join(""); }
  set textContent(v){ this.childNodes = [{text:String(v), childNodes:[]}]; }
  set innerHTML(v){ this.html = v; }
}
const els = {sources: new N("div")};
Object.assign(globalThis, {window:globalThis, location:{search:""}, addEventListener(){}, localStorage:{getItem(){ return null; }, setItem(){}},
  document:{getElementById: id => els[id] || null, createElement: t => new N(t), createElementNS: (ns, t) => new N(t), documentElement: new N("html")}});
const links = n => (n.tagName === "a" ? [{text:n.textContent, href:n.attrs.href, target:n.attrs.target, rel:n.attrs.rel}] : []).concat(...(n.childNodes || []).map(links));
"""
FIXTURE = {"guest": {"text": "One Zilkworm guest program re-executes each block.", "dirs": [{"label": "ZisK guest source", "url": "https://example.org/zisk"}],
                     "zisk_elf_sha256": "0x" + "ab" * 32},
           "zkvms": [{"name": "ZisK", "text": "Wrapped in a pairing-based SNARK.", "version": "1.4.0-alpha", "version_url": "https://example.org/v", "pq": False},
                     {"name": "Airbender", "text": "Wrapped with a hash-based proof for L1: post-quantum safe.", "commit": "1132405b5db980a3", "commit_url": "https://example.org/c", "pq": True}],
           "contracts": [{"label": "Range verifier", "address": "0x878dd6790da59d17e2b3036608aa414a9159d759", "url": "https://example.org/a"}],
           "eez": [{"name": "eez-rollup0", "url": "https://example.org/eez", "rev": "4c20a5bb", "rev_url": "https://example.org/eez/4c20a5bb"}]}


def sources_block(fetch_js):
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node not installed")
    p = page()
    i = p.index("\nasync function sourcesBlock(")
    fn = p[i:p.index("\n}\n", i) + 3]
    with open(os.path.join(HERE, "ui.js")) as f:
        ui = f.read()
    js = (DOM + "globalThis.fetch = " + fetch_js + ";\n" + ui + "\nconst {$, h, clear} = UI; let srcLast;\n" + fn +
          "sourcesBlock().then(() => console.log(JSON.stringify({text: els.sources.textContent, links: links(els.sources), busy: els.sources.attrs['aria-busy'] || null})));")
    return json.loads(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout)


class EezSources(unittest.TestCase):
    def test_sources_block_renders_from_the_api(self):
        out = sources_block("async () => ({ok:true, json: async () => (%s)})" % json.dumps(FIXTURE))
        for want in ("Guest program", "ZisK", "Airbender", "post-quantum safe", "Verifier contracts", "EEZ sources", "eez-rollup0", "1.4.0-alpha"):
            self.assertIn(want, out["text"])
        self.assertNotIn("https://", out["text"])
        self.assertIn({"text": "eez-rollup0", "href": "https://example.org/eez", "target": "_blank", "rel": "noopener noreferrer"}, out["links"])
        self.assertTrue(all(x["target"] == "_blank" and x["rel"] == "noopener noreferrer" for x in out["links"]))
        self.assertIsNone(out["busy"])

    def test_sources_not_available_reads_plainly(self):
        out = sources_block("async () => { throw new Error('HTTP 404'); }")
        self.assertEqual((out["text"], out["links"]), ("Sources not available.", []))


class RunForwarding(unittest.TestCase):
    def setUp(self):
        import io
        import sys
        sys.path.insert(0, HERE)
        import eez_view
        self.ev, self.urls = eez_view, []

        class Opener:
            def open(o, url, timeout=None):
                self.urls.append(url)
                return io.BytesIO(json.dumps({"url": url}).encode())
        self.real, eez_view.NO_PROXY = eez_view.NO_PROXY, Opener()
        self.addCleanup(setattr, eez_view, "NO_PROXY", self.real)
        self.v = eez_view.View(dict(view_opts=dict(tracker="http://t/")), None, None)

    def test_valid_run_is_forwarded_and_cached_per_run(self):
        body = lambda q: json.loads(self.v.get("/api/eez", q)[0])  # noqa: E731
        self.assertEqual(body({"run": "2026-12-09 run 3"})["url"], "http://t/api/eez?limit=500&run=2026-12-09+run+3")
        body({"run": "2026-12-09 run 3"})
        self.assertEqual(body({"run": "all"})["url"], "http://t/api/eez?limit=500&run=all")
        self.assertEqual(body({})["url"], "http://t/api/eez?limit=500")
        self.assertEqual(len(self.urls), 3)

    def test_invalid_run_is_not_forwarded(self):
        for bad in ("a&b=1", "x" * 41, "../x/", "r\n"):
            self.v.cache.clear()
            self.v.get("/api/eez", {"run": bad})
            self.assertEqual(self.urls[-1], "http://t/api/eez?limit=500")


if __name__ == "__main__":
    unittest.main()
