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
        for want in ('"Live"', '"Paused"', '"Not posting"', 'label = "Not live"', "Last run ${day(run.last_at)}: ${won}", "Devnet running", "ProveStream service down",
                     "last batch ${ago(", "Settling 2 of 2 on ${pub}"):
            self.assertIn(want, p)
        self.assertNotIn("Proving and settling", p)

    def test_shapes_come_from_the_records_and_say_why_it_is_not_live(self):
        p = page()
        for a, b in (('id="notlive"', 'class="figs"'), ('class="figs"', 'id="batches"'), ('id="batches"', 'id="notes"'), ('id="notes"', 'id="essayH"'),
                     ('id="essayH"', '<div class="flowwrap">')):
            self.assertLess(p.index(a), p.index(b))
        notes = p[p.index("const NOTES = ["):p.index("NOTES.forEach")]
        self.assertEqual(re.findall(r'\["(\w+)", "', notes), ["cost", "psys", "ver", "srcs", "gloss", "inc"])
        self.assertIn("D.status_rows ? D.status_rows.map(", p)
        self.assertIn(": sh;", p)
        self.assertNotIn("statusNote", p)
        self.assertIn("Every batch on this page ran on a local devnet that is started for a run and torn down after it. "
                      "EEZ on Sepolia has not settled a batch yet.", p)
        self.assertIn("Slot on the public L1: ${pub} s.", p)

    def test_batch_table_has_the_proofs_columns(self):
        p = page()
        with open(os.path.join(HERE, "proofs_view.html")) as f:
            pr = f.read()
        self.assertIn('noun:"Range"', p)
        self.assertIn('noun:"Range"', pr)
        self.assertIn("UI.ledger(host, items, Object.assign(CFG", p)
        self.assertIn("UI.ledger(host, items, Object.assign(CFG", pr)
        table = p[p.index("// ---------- batches"):p.index("// ---------- about")]
        self.assertNotIn('h("th"', table)  # EEZ-only facts stay in the expanded row
        for want in ("l1Block(r)", "`gas ${", "calldata", "e.shape", "run ${e.run", '"P "', "legLine(\"ZisK\"", "legLine(\"Airbender\""):
            self.assertIn(want, table[table.index("function detail("):])
        self.assertNotIn('"When"', p)
        self.assertIn('"All runs"', p)
        figs = lambda src: re.findall(r'<span class="cap">([^<]+)</span>', src[src.index('class="figs"'):src.index('class="charts"')])  # noqa: E731
        self.assertEqual(figs(p), ["Head", "Proved through", "Settled through", "Last settlement", "2 of 2", "Blocks settled", "Gas per settlement"])
        self.assertEqual(figs(p), figs(pr))

    def test_every_column_has_a_legend(self):
        p = page()
        for want in ("From the request to both proofs returned", "Hash of the postAndVerifyBatch transaction on Sepolia", "both proofs verified and their number met the threshold of 2"):
            self.assertIn(want, p)
        self.assertIn('clear($("glossBody")).append(dl(LEGEND));', p)
        self.assertIn('["gloss", "Terms", "what each column and fact means"]', p)
        with open(os.path.join(HERE, "ui.js")) as f:
            self.assertIn('text:"not posted", title:"proofs made, no postAndVerifyBatch', f.read())

    def test_legible_at_500_px(self):
        p = page()
        self.assertIn('<div class="flowwrap"><svg class="flow"', p)
        self.assertIn('<ol class="flowlist">', p)  # the diagram as a list on a phone
        with open(os.path.join(HERE, "ui.css")) as f:
            css = f.read()
        self.assertRegex(css, r"\.flowlist\{display:none")
        self.assertRegex(css, r"\.lowpri\{display:none")
        self.assertGreaterEqual(p.count('h("div", {class:"tablewrap"}'), 2)

    def test_empty_verify_gas_column_and_flat_p90(self):
        p = page()
        self.assertIn("gas = ps.some(x => x.verify_gas)", p)
        self.assertIn('gas ? h("th"', p)
        self.assertIn("o.p90 != null && o.p90 !== o.p50", p)

    def test_explainer_defines_roles_statement_shapes_and_timing(self):
        p = page()
        i = p.index("<summary>Definitions")
        d = p[i:p.index("</details>", i)]
        for want in ("<h4>Roles</h4>", "<b>Registry.</b>", "<b>Rollup contract.</b>", "<b>Proof system.</b>", "<b>Threshold.</b>", "<b>Range prover.</b>",
                     "<h4>The statement</h4>", "P = keccak256(shared ‖ acc_k)", "consensus and finality are not part of the statement",
                     '"Threshold lives on the manager"', '"Per-PS publicInputsHash (two-stage)"', "ThresholdNotMet"):
            self.assertIn(want, d)
        self.assertLess(i, p.index('<div class="flowwrap">'))
        self.assertLess(p.index('id="batches"'), i)

    def test_wrap_column_says_which_leg_is_post_quantum(self):
        p = page()
        self.assertIn('ZisK:["pilfflonk over BN254", "pairing-based SNARK', p)
        self.assertIn('Airbender:["GKR + WHIR over Proth120, keccak256 Merkle commitments", "hash-based: no pairing, no trusted setup, so post-quantum safe.', p)
        self.assertIn("pessimistic conjecture, not proven", p)
        self.assertIn("the Airbender wrap is post-quantum safe, the ZisK wrap is not, so the 2 of 2 as a whole is not", p)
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
        self.assertIn('<header id="mast"></header>', p)
        self.assertIn('UI.shell("eez");', p)
        self.assertEqual(re.findall(r"<link[^>]*>", p), ['<link rel="stylesheet" href="/ui.css">'])
        self.assertEqual(re.findall(r'src="([^"]+)"', p), ["/ui.js"])
        for gone in ("<nav", ":root{", "--plane:", "const THEMES", "function applyTheme", "zdash.theme", "const UI", "window.UI"):
            self.assertNotIn(gone, p)
        self.assertIn("const {$, h, clear, int, fmt, ago, dur, secs, range, tail, stamp, ext, short, dl, SYS} = UI;", p)

    def test_no_raw_urls_in_page_copy(self):
        p = page()
        self.assertNotIn("https://", p)
        self.assertEqual(re.findall(r"https?://", p), [])

    def test_no_failure_highlighting(self):
        p = page()
        for gone in ('"critical"', '"warning"', "--bad", "--warn", "warnwash", "badwash", 'class="notice"'):
            self.assertNotIn(gone, p)
        self.assertIn('<p class="notlive hidden" id="notlive"></p>', p)
        with open(os.path.join(HERE, "ui.css")) as f:
            self.assertRegex(f.read(), r"\.notlive\{[^}]*color:var\(--ink2\)")
        tiles = p[p.index("function figures()"):p.index("// in flight: the three panels")]
        self.assertNotRegex(tiles, r"(?i)revert|not posted|fail")
        head = p[p.index("function state()"):p.index("const onChain")]
        self.assertNotRegex(head, r"(?i)revert|fail")
        self.assertIn('kind:"idle", text:"signer only"', p)

    def test_runs_are_the_window_control(self):
        p = page()
        self.assertIn('choices:(out.runs || []).map(r => r.label).concat(["all"])', p)
        self.assertIn('RUN || (d.run || {}).label || "all"', p)
        self.assertIn('h("button", {type:"button", "aria-pressed":String(c === sel), "data-r":c, title:c}, runName(c))', p)
        with open(os.path.join(HERE, "ui.js")) as f:
            self.assertIn('if (e.key === "Enter" || e.key === " ")', f.read())

    def test_run_chain_comes_from_the_api_and_the_date_guess_is_a_fallback(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        p = page()
        fns = "".join(p[p.index("\n" + k) + 1:p.index("\n", p.index("\n" + k) + 1) + 1] for k in ("const runOf", "const hasChain"))
        fns += p[p.index("\nconst isPub") + 1:p.index("\nfunction fixChains")]
        fns += p[p.index("\nfunction fixChains") + 1:p.index("\n}\n", p.index("\nfunction fixChains")) + 3]
        fns += p[p.index("\nconst winPub") + 1:p.index("\n", p.index("\nconst winPub") + 1) + 1]
        new = {"runs": [{"label": "r2", "chain": "local devnet, L1 chain 7331", "chain_id": 7331, "public": False, "current": False, "title": "r2"},
                        {"label": "cur", "chain": "Sepolia", "chain_id": 11155111, "public": True, "current": True, "title": "Sepolia, from 2027-01-15"}],
               "devnet": {"l1_chain_id": 11155111}, "window": {"selected": "r2"}, "window_public": False,
               "items": [{"state": "settled", "eez": {"run": "cur"}, "settlement": {"chain": "Sepolia", "url": "u", "at": 5}}]}
        old = {"runs": [{"label": "2026-12-09 run 3"}, {"label": "sep1"}], "devnet": {"l1_chain_id": 11155111},
               "items": [{"state": "settled", "eez": {"run": "2026-12-09 run 3"}, "settlement": {"chain": "Sepolia", "url": "u", "at": 5}}]}
        js = ("const PUBLIC_L1 = {1:\"Ethereum\", 11155111:\"Sepolia\"}; const UI = {dayOf: t => \"d\"}; let D;\n" + fns +
              "const out = [];\nfor (const d of [%s, %s]){ D = d; const v = fixChains(JSON.parse(JSON.stringify(d)));\n"
              "  out.push({names: d.runs.map(r => runName(r.label)), pub: d.runs.map(r => isPub(r.label)), win: winPub(d.runs[0].label), chain: v.items[0].settlement.chain}); }\n"
              "console.log(JSON.stringify(out));") % (json.dumps(new), json.dumps(old))
        a, b = json.loads(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout)
        self.assertEqual(a, {"names": ["Devnet r2", "Sepolia, from 2027-01-15"], "pub": [False, True], "win": False, "chain": "Sepolia"})
        self.assertEqual(b, {"names": ["Devnet 2026-12-09 run 3", "Sepolia · sep1"], "pub": [False, True], "win": False, "chain": "a local devnet"})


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
const els = {srcsBody: new N("div")};
Object.assign(globalThis, {setInterval: () => 0, window:globalThis, location:{search:""}, addEventListener(){}, localStorage:{getItem(){ return null; }, setItem(){}},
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
    i = p.index("\nasync function sourcesPanel(")
    fn = p[i:p.index("\n", i + 1) + 1]
    with open(os.path.join(HERE, "ui.js")) as f:
        ui = f.read()
    js = (DOM + "globalThis.fetch = " + fetch_js + ";\n" + ui + "\nconst {$, h, clear} = UI; let srcLast;\n" + fn +
          "sourcesPanel().then(() => console.log(JSON.stringify({text: els.srcsBody.textContent, links: links(els.srcsBody)})));")
    return json.loads(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout)


class EezSources(unittest.TestCase):
    def test_sources_block_renders_from_the_api(self):
        out = sources_block("async () => ({ok:true, json: async () => (%s)})" % json.dumps(FIXTURE))
        for want in ("Guest program", "ZisK", "Airbender", "post-quantum safe", "Verifier contracts", "EEZ sources", "eez-rollup0", "1.4.0-alpha"):
            self.assertIn(want, out["text"])
        self.assertNotIn("https://", out["text"])
        self.assertIn({"text": "eez-rollup0", "href": "https://example.org/eez", "target": "_blank", "rel": "noopener noreferrer"}, out["links"])
        self.assertTrue(all(x["target"] == "_blank" and x["rel"] == "noopener noreferrer" for x in out["links"]))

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
