"""The EEZ page: the registry step of the Proofs ranges, its feed and narrow screens."""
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


FEED = {"label": "Gnosis Chain as an EEZ rollup (GIP-153)", "registry_label": "EEZ registry on Sepolia", "rollup_id": 2, "registry": "0x" + "95" * 20,
        "manager": "0x" + "4f" * 20, "proof_systems": [{"name": "ZisK", "address": "0x" + "21" * 20}, {"name": "Airbender", "address": "0x" + "67" * 20}],
        "threshold": 2, "explorer_tx": "https://sepolia.etherscan.io/tx/<hash>", "l1": {"l1_up": True},
        "follower": {"registry_root_matches_node": True, "last_range_checked": 20, "behind_l1_blocks": 1, "matches": 2, "mismatches": 0},
        "rows": [{"kind": "batch", "first": 11, "last": 20, "blocks": 10, "tx": "0x" + "b2" * 32, "l1_block": 7, "at": 1000, "gas_used": 400000,
                  "root_before": "0x" + "01" * 32, "root_after": "0x" + "02" * 32, "proof_systems": [{"name": "ZisK", "address": "0x" + "21" * 20, "verified": True}], "node_match": True},
                 {"kind": "batch", "first": 1, "last": 10, "blocks": 10, "tx": "0x" + "b1" * 32, "l1_block": 6, "at": 900, "gas_used": 380000, "node_match": None},
                 {"kind": "anchor", "first": 1, "last": None, "anchor_block": 0, "tx": "0x" + "a0" * 32, "at": 800}], "total": 3, "now": 1100}
PROOFS = {"proved_through": 30, "items": [{"first": 11, "last": 20, "zisk": {"at": 970}, "airbender": {"at": 980}}, {"first": 1, "last": 10, "zisk": {"at": 860}, "airbender": {"at": 870}}]}


def run_page(feed, proofs):
    """The page's figures, pill and table in a stub DOM: what the visitor reads."""
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node not installed")
    p = page()
    js = p[p.index('<script>\n"use strict"') + 8:p.rindex("</script>")]
    js = js[:js.index("// ---------- polling")]
    with open(os.path.join(HERE, "ui.js")) as f:
        ui = f.read()
    prog = (DOM + "for (const id of ['pill','why','hAcc','track','flight','tN','tNF','tLat','tLatF','tGas','tGasF','tFol','tFolF','batches','moreRow','notes','regBody','folBody','glossBody','srcsBody','what','err']) els[id] = new N('div');\n"
            "for (const e of Object.values(els)) e.classList = {toggle(){}, add(){}, remove(){}};\n" + ui + "\n" + js +
            "G = %s; PR = %s; state(); hero(); figures(); paint(); regPanel(); folPanel();\n"
            "const t = id => els[id].textContent;\n"
            "console.log(JSON.stringify({pill: t('pill'), why: t('why'), hero: t('hAcc'), n: t('tN'), lat: t('tLat'), latF: t('tLatF'), gas: t('tGas'), fol: t('tFol'),"
            " table: t('batches'), links: links(els.batches).map(x => x.href), reg: t('regBody')}));")
    prog = prog.replace("G = %s; PR = %s;", "G = %s; PR = %s;" % (json.dumps(feed), json.dumps(proofs)))
    r = subprocess.run([node, "-e", prog], capture_output=True, text=True)
    if r.returncode:
        raise AssertionError(r.stderr[-1500:])
    return json.loads(r.stdout)


class EezPage(unittest.TestCase):
    """EEZ shows only the registry step: acceptance of the Proofs ranges, and the follower."""

    def test_order_hero_panel_figures_table_reference(self):
        p = page()
        for a, b in (('id="hAcc"', 'id="track"'), ('id="track"', 'id="flight"'), ('id="flight"', 'class="figs"'), ('class="figs"', 'id="batches"'),
                     ('id="batches"', 'id="notes"'), ('id="notes"', 'id="essayH"'), ('id="essayH"', '<div class="flowwrap">')):
            self.assertLess(p.index(a), p.index(b), (a, b))
        notes = p[p.index("const NOTES = ["):p.index("NOTES.forEach")]
        self.assertEqual(re.findall(r'\["(\w+)", "', notes), ["reg", "fol", "srcs", "gloss"])

    def test_explainer_follows_the_registry_step_in_two_sentences(self):
        p = page()
        self.assertLess(p.index('class="figs"'), p.index('id="howH"'))  # right after The registry step
        for gone in ('id="cLat"', 'id="cGas"', "charts two", "UI.lines("):
            self.assertNotIn(gone, p)  # no charts on EEZ (owner)
        self.assertLess(p.index('id="howH"'), p.index('id="bH"'))
        self.assertIn('<h2 id="howH">How Gnosis settles through EEZ</h2>', p)
        how = p[p.index('<p class="ctx about1" id="how">'):p.index("</p>", p.index('id="how"'))]
        text = re.sub(r"<[^>]+>", "", how)
        self.assertEqual(text, "The ZisK and Airbender proofs shown on Proofs are forwarded unchanged to the EEZ registry on Sepolia, and each range moves Gnosis's root "
                               "there only when both proof system contracts accept it. Execution is proved; block data and consensus are still Gnosis's own, so this "
                               "shows today's Gnosis blocks as the rollup GnosisDAO approved in GIP-153.")
        self.assertEqual(len(re.findall(r"\.(?: |$)", text)), 2)  # two sentences, visible, no rows
        for link in ('<a href="/proofs">Proofs</a>', '<span data-x="registry">registry</span>', '<a href="#reg" id="howReg">both proof system contracts</a>',
                     '<span data-x="gip_153">GIP-153</span>'):
            self.assertIn(link, how)
        for bad in ("—", "https://", "<details", "<dt>"):
            self.assertNotIn(bad, how)
        self.assertNotIn("dl.explain", open(os.path.join(HERE, "ui.css")).read())
        self.assertIn('$("howReg").onclick = () => { $("reg").open = true; };', p)

    def test_no_proving_story_repeated(self):
        p = page()
        figs = re.findall(r'<span class="cap">([^<]+)</span>', p[p.index('class="figs"'):p.index('</section>', p.index('class="figs"'))])
        self.assertEqual(figs, ["Ranges accepted", "Accepted in", "Gas per range", "Follower check"])  # the live panel holds the last acceptance
        self.assertEqual(p.count('<svg class="plot"'), 0)  # no charts (owner)
        for gone in ("GPU work", "panels3", "proof_bytes", "Head</span>", "Blocks settled", "ProveStream", "legLine"):
            self.assertNotIn(gone, p)
        self.assertIn('"the proving happens on ", h("a", {href:"/proofs"}, "Proofs")', p)
        self.assertEqual(p.count("forwarded unchanged"), 1)  # said once, in the explainer
        self.assertIn('The same ranges as on <a href="/proofs">Proofs</a>, under the same block numbers.', p)
        self.assertEqual(p.count('<span class="cap">Accepted in</span>') + p.count('["Accepted in", "'), 2)  # one name on tile and column

    def test_live_feed_reads_true_numbers(self):
        o = run_page(FEED, PROOFS)
        self.assertEqual((o["pill"], o["n"]), ("Live", "2"))
        self.assertEqual(o["why"], "Gnosis Chain is rollup 2 in the EEZ registry on Sepolia")
        self.assertTrue(o["hero"].startswith("20"), o["hero"])
        self.assertEqual((o["lat"], o["fol"]), ("20 s", "Matches"))  # median of 20 s and 30 s by nearest rank
        self.assertIn("p90 30 s", o["latF"])
        self.assertEqual(o["gas"], "0.38M gas")  # nearest rank; M gas as on Proofs
        for want in ("11–20", "accepted 2 of 2", "anchor not proved", "registry root matches the node", "0xb2b2"):
            self.assertIn(want, o["table"])
        self.assertIn("/proofs#r=11-20", o["links"])
        self.assertIn("post-quantum safe", o["reg"])

    def test_an_old_last_acceptance_reads_not_accepting(self):
        f = json.loads(json.dumps(FEED))
        f["now"] = 1000 + 3600
        o = run_page(f, PROOFS)
        self.assertEqual(o["pill"], "Not accepting")
        self.assertIn("last acceptance", o["why"])

    def test_empty_feed_reads_connecting_gnosis(self):
        o = run_page({"error": "HTTPError", "now": 1100}, None)
        self.assertEqual(o["pill"], "Connecting Gnosis")
        self.assertIn("No Gnosis range has been accepted by the EEZ registry yet.", o["table"])
        self.assertEqual(o["why"], "No Gnosis range has been accepted by the EEZ registry yet.")
        for k in ("Range", "Time (UTC)", "Accepted", "Accepted in", "Transaction", "Follower"):
            self.assertIn(k, o["table"])  # headers even with no rows
        self.assertEqual(o["n"], "–")

    def test_every_column_has_a_legend(self):
        p = page()
        cols = re.findall(r'\["([^"]+)", "[^"]+\."\]', p[p.index("const COLS = ["):p.index("const HCLS")])
        self.assertEqual(cols, ["Range", "Time (UTC)", "Accepted", "Accepted in", "Transaction", "Follower"])
        self.assertIn("const HEADS = COLS.map(([n, t]) => [n, HCLS[n] || null, t]);", p)  # the header hover
        self.assertIn('h("h3", null, "Columns"), dl(COLS)', p)  # and the Terms note, for screens without hover
        self.assertIn('["Follower", "Registry root against the node\'s root for the last block."]', p)
        self.assertNotIn("node's state root", p)  # the registry root is a hash of number, block hash and state root

    def test_follower_reference_explains_the_check(self):
        p = page()
        for want in ("The node gets its blocks from Lighthouse (Engine API, newPayload).", "Each accepted range's root is recomputed from the node's own chain and compared with the registry's.",
                     "No block data is posted to Ethereum, so a full follower is not built.", '"Node head"', '"Registry root"', "f.l1_head"):
            self.assertIn(want, p)

    def test_explainer_defines_roles_and_the_statement(self):
        p = page()
        i = p.index("<summary>Exactly what the registry checks")
        d = p[i:p.index("</details>", i)]
        for want in ("<b>Root.</b>", "keccak256(abi.encode(number, block hash, state root))", "<b>Batch.</b>", "No calls, no ether, no blobs, empty call data: the block data stays on Gnosis",
                     "<b>P.</b>", "P = keccak256(shared ‖ acc_k)", "<b>verify(proof, P).</b>", "the caller is the registry", "<b>Not proved.</b>",
                     "Fork choice, finality, and any root set by hand", 'data-doc="eez_gnosis"'):
            self.assertIn(want, d)
        gloss = p[p.index("const GLOSS = ["):p.index('clear($("glossBody"))')]
        self.assertEqual(re.findall(r'\["([^"]+)", "', gloss), ["EEZ", "registry", "root", "batch", "proof system", "forwarder", "accepted", "anchor"])
        self.assertIn('["Threshold", `${int(thr)}: a range needs both proofs`]', p)  # the threshold is a row of the registry note
        steps = p[p.index('<ol class="flowlist">'):p.index("</ol>")]
        self.assertEqual(steps.count("<li>"), 7)
        self.assertIn("The <b>forwarder</b> passes them to the <b>EEZ registry</b> (postAndVerifyBatch).", steps)  # not the range prover
        self.assertNotRegex(p, r"range prover[^.<]*posts[^.<]*registry")
        with open(os.path.join(HERE, "..", "..", "docs", "eez", "gnosis.md")) as f:
            doc = f.read()
        for home in ("synchronous composability", "ThresholdNotMet", "bindMsgSenderInPublicInput"):  # what left the page lives in the docs
            self.assertIn(home, doc)

    def test_wrap_column_says_which_leg_is_post_quantum(self):
        p = page()
        self.assertIn('const WRAP = {zisk:"pairing-based SNARK", airbender:"hash-based, post-quantum safe"};', p)
        self.assertIn("sysName = x => (UI.SYS[sysKey(x)] || [x.name])[0]", p)  # the feed's zisk reads ZisK
        self.assertIn("The Airbender wrap is post-quantum safe, the ZisK wrap is not, so the 2 of 2 as a whole is not.", p)
        self.assertIn('h("a", {href:"/proofs#psys"}, "Proof systems on Proofs")', p)  # the full comparison is written once
        self.assertNotRegex(p, r'(?i)2 of 2[^."]*is post-quantum')

    def test_legible_at_500_px(self):
        p = page()
        self.assertIn('<ol class="flowlist">', p)  # the steps on narrow screens, the diagram on wide ones
        with open(os.path.join(HERE, "ui.css")) as f:
            css = f.read()
        self.assertRegex(css, r"\.flowlist\{display:none")
        self.assertRegex(css, r"\.flowwrap\{display:none\}")
        self.assertIn("@media (max-width:900px){.ip3,.ip.ip1,.charts.two{grid-template-columns:minmax(0,1fr)}", css)

    def test_wording_rules(self):
        p = page()
        self.assertNotRegex(p, r"(?i)\bleaf\b|\bloop\b|waiting|L2 block|6290|rollup 1\b")
        self.assertNotIn("—", p)
        self.assertNotRegex(p, r"/home/|127\.0\.0\.1")
        self.assertNotRegex(p, r"(?i)\b(seamless|powerful|cutting-edge|revolutionary|robust)\b")

    def test_no_top_level_name_shadows_a_window_property(self):
        p = page()
        js = p[p.index('<script>\n"use strict"'):p.rindex("</script>")]
        names = re.findall(r"^(?:const|let)\s+(?:\{[^}]*\}|([A-Za-z_$][\w$]*))", js, re.M)
        for bad in ("top", "window", "document", "location"):  # non-configurable in browsers
            self.assertNotIn(bad, names)

    def test_uses_the_shared_layer(self):
        p = page()
        self.assertIn('<link rel="stylesheet" href="/ui.css">', p)
        self.assertIn('<header id="mast"></header>', p)
        self.assertIn('UI.shell("eez");', p)
        self.assertEqual(re.findall(r'src="([^"]+)"', p), ["/ui.js"])
        for gone in ("<nav", ":root{", "const THEMES", "window.UI"):
            self.assertNotIn(gone, p)

    def test_no_raw_urls_in_page_copy(self):
        self.assertEqual(re.findall(r"https?://", page()), [])

    def test_no_failure_highlighting(self):
        p = page()
        for gone in ('"critical"', '"warning"', "--bad", "--warn", 'class="notice"'):
            self.assertNotIn(gone, p)
        self.assertIn('"mismatch" : "checking"', p)  # stated in words, no colour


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
    js = (DOM + "globalThis.fetch = " + fetch_js + ";\n" + ui + "\nconst {$, h, clear} = UI; let srcLast, SRC; const docSpans = () => {};\n" + fn +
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
