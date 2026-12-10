#!/usr/bin/env python3
"""Proofs page additions, the page's JS run in node where it is installed: python3 -m unittest test_proofs_page."""
import json, os, re, shutil, subprocess, sys, threading, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import node_dashboard as nd  # noqa: E402
import proving_view as pv  # noqa: E402

NOW = 1_800_000_000.0
STUB = ('const h = (tag, attrs, ...kids) => kids.flat().filter(x => x != null && x !== false).join("");\n'
        'const int = v => v == null ? "–" : Number(v).toLocaleString("en-US");\n')


def page(name="proofs_view.html"):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


def ui_src():
    with open(os.path.join(HERE, "ui.js")) as f:
        return f.read()


def piece(src, start):
    """One top-level declaration of the page script, from its first line to its closing line."""
    i = src.index("\n" + start) + 1
    line_end = src.index("\n", i)
    first = src[i:line_end].rstrip()
    if first.endswith(";") and not first.startswith("function") or first.startswith("function") and first.endswith("}"):
        return src[i:line_end] + "\n"
    return src[i:src.index("\n}\n", i) + 3]


def run_js(src, starts, expr, prelude=""):
    node = shutil.which("node")
    if not node:
        raise unittest.SkipTest("node not installed")
    js = STUB + prelude + "".join(piece(src, s) for s in starts) + "console.log(JSON.stringify(%s))" % expr
    return json.loads(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout)


def health_input(open_ranges=None):
    inc = {"items": [{"kind": "failure", "at": NOW - 9000, "open": True, "first": 1, "last": 10},
                     {"kind": "failure", "at": NOW - 8000, "open": True, "first": 1, "last": 10}]}
    if open_ranges is not None:
        inc["open_ranges"] = open_ranges
    legs = dict(state="proved", at=NOW - 40)
    return dict(now=NOW, incidents=inc, loop=dict(state="proving", posting={}), items=[dict(first=1, last=10, zisk=legs, airbender=legs)],
                last_settlement=dict(chain="Sepolia", legs=2, threshold=2, at=NOW - 40))


class SettleAndReady(unittest.TestCase):
    def test_settle_steps_line(self):
        src = page()
        out = run_js(src, ["const sec1", "const SETTLE_STEPS", "function settleSteps"],
                     "[settleSteps({waitMs:3000, preSendMs:200, prepMs:100, submitMs:400, confirmMs:50000, signerMs:50500, postConfirmMs:2100}),"
                     " settleSteps({waitMs:1000, signerMs:5000}), settleSteps({}), settleSteps(undefined)]")
        self.assertEqual(out[0], "55.8 s settle = queued 3.0 s + prepare 0.2 s + sign 0.1 s + send 0.4 s + L1 inclusion 50.0 s + log read 2.1 s")
        self.assertEqual(out[1], "6.0 s settle = queued 1.0 s + send to receipt 5.0 s")
        self.assertEqual(out[2:], [None, None])
        self.assertIn("settleSteps(st && st.breakdown)", src)
        self.assertNotRegex(src, r"(?i)\"waiting")

    def test_leg_ready_time_kept_beside_the_labelled_total(self):
        src = page()
        facts = src[src.index("function legFacts"):src.index("function detail")]
        self.assertIn("ready ${secs(l.ready_ms)} after the last block", facts)
        self.assertIn("TOTAL[k]", facts)
        u = ui_src()
        self.assertIn("l.ready_ms", u[u.index("function legState"):u.index("function proofsOf")])


def leg(state, **kw):
    return dict(state=state, **kw)


class ProofsColumn(unittest.TestCase):
    PRELUDE = 'const secs = ms => (ms / 1000).toFixed(0) + " s";\n'
    ZW = "ZisK: one 10-block proof, wrapped as a pairing-based SNARK. "
    AW = "Airbender: two 5-block proofs joined inside a third, wrapped as a hash-based proof (post-quantum safe). "

    def of(self, *ranges):
        out = run_js(ui_src(), ["const SYS", "function legState", "function proofsOf"], "%s.map(proofsOf)" % json.dumps(ranges), prelude=self.PRELUDE)
        titles = run_js(page(), ["const LEG_WHAT", "const legTitle"], "%s.map(legTitle)" % json.dumps(ranges),
                        prelude=self.PRELUDE + piece(ui_src(), "const SYS") + piece(ui_src(), "function legState") + "const UI = {legState};\n")
        return [dict(x, title=t) for x, t in zip(out, titles)]

    def test_cell_text(self):
        both = dict(blocks=10, zisk=leg("proved", ready_ms=21000), airbender=leg("proved", ready_ms=25000))
        one = dict(blocks=10, zisk=leg("proved"), airbender=leg("pending"), progress=dict(zisk=10, airbender=5))
        early = dict(blocks=10, zisk=leg("pending"), airbender=leg("pending"), progress=dict(zisk=5, airbender=5))
        failed = dict(blocks=10, zisk=leg("proved"), airbender=leg("failed", reason="join rejected"))
        none = dict(blocks=10, zisk=leg("proved"), airbender=leg("none", reason="jumped"))
        out = self.of(both, one, early, failed, none, dict(blocks=10, zisk=leg("failed"), airbender=leg("failed")))
        self.assertEqual([(x["kind"], x["text"]) for x in out],
                         [("good", "2 of 2"), ("pending", "1 of 2"), ("pending", ["5", " of ", "/", "10", " blocks"]), ("critical", "Airbender failed"),
                          ("idle", "1 of 2"), ("critical", "both failed")])

    def test_hover_says_what_each_proof_is_and_its_state(self):
        out = self.of(dict(blocks=10, zisk=leg("proved", ready_ms=21000), airbender=leg("pending"), progress=dict(airbender=5)),
                      dict(blocks=10, zisk=leg("failed", reason="fold timeout"), airbender=leg("none")))
        self.assertEqual(out[0]["title"], self.ZW + "proved, ready 21 s after the last block.\n" + self.AW + "proving, 5 of 10 blocks.")
        self.assertEqual(out[1]["title"], self.ZW + "failed: fold timeout.\n" + self.AW + "not proved.")

    def test_one_column_and_detail_kept(self):
        src = page()
        self.assertIn("legTitle, timeOf:r => r.last_ts", src)
        self.assertIn("x = (cfg.proofsOf || proofsOf)(r)", ui_src())
        self.assertNotIn("function legCell", src)
        self.assertIn('legFacts("zisk", d.zisk, d), legFacts("airbender", d.airbender, d)', src)


class SettledColumn(unittest.TestCase):
    def test_settlement_state_not_proof_count(self):
        rs = [dict(state="settled", settlement=dict(legs=2, threshold=2, chain="Sepolia")),
              dict(state="settled", settlement=dict(legs=2, threshold=2, chain="local")),
              dict(state="settling", settlement=dict(status="reported")),
              dict(state="settling", settlement=dict(state="pending", reason="queued for sepolia")),
              dict(state="failed", settlement=dict(state="failed", legs=1, threshold=2, reason="leg 2 rejected")),
              dict(state="failed", settlement=dict(status="reported")),
              dict(state="unsettled", note="loop restarted"),
              dict(state="proving", settlement=dict(state="pending"))]
        out = run_js(ui_src(), ["function settleOf"], "%s.map(settleOf)" % json.dumps(rs))
        self.assertEqual([x and (x["kind"], x["text"], x.get("extra")) for x in out],
                         [("good", "settled", None), ("good", "settled", "local"), ("pending", "confirming", None), ("pending", "queued", None),
                          ("critical", "failed", None), ("critical", "failed", None), ("idle", "not settled", None), None])
        self.assertEqual([x and x["title"] for x in out][:6],
                         ["2 of 2 on Sepolia", "2 of 2 on a local chain", "Sent to Sepolia. It counts as settled once the contract's RangeVerified log is read.",
                          "queued for sepolia", "1 of 2, reverted: leg 2 rejected", "posted, not on chain"])
        self.assertNotIn("`${st.legs} of ${st.threshold}`, st.chain", page())
        # with the EEZ registry as the settlement, a proved range the registry has not accepted reads confirming, not queued
        eez = run_js(ui_src(), ["function settleOf"], "%s.map(settleOf)" % json.dumps(
            [dict(state="settling", settlement=dict(state="confirming", via="eez", tx=None)), dict(state="settled", settlement=dict(legs=2, threshold=2, chain="Sepolia", via="eez"))]))
        self.assertEqual([(x["text"], x["title"]) for x in eez], [("confirming", "Proved; the EEZ registry has not accepted it yet."), ("settled", "2 of 2 on Sepolia")])
        src = page()
        self.assertIn('const viaEez = () => !!(D && D.settlement_source && D.settlement_source.source === "eez");', src)
        self.assertIn('const fill = t => t.replace("{where}", viaEez() ? "the EEZ registry on Sepolia" : "the settlement contract on Sepolia");', src)
        for want in ('["settled", "Accepted by {where}: both proofs verified there."]', '["Settled", "Whether {where} has accepted the range."]',
                     'viaEez() ? "Settled means accepted by the " : "Settled ranges are then forwarded to the "'):
            self.assertIn(want, src)
        self.assertIn("so = settleOf(r)", ui_src())
        self.assertIn("mark(so.kind, so.text, so.extra)", ui_src())


class PostQuantum(unittest.TestCase):
    def test_panel_note_scopes_the_claim_to_the_airbender_wrap(self):
        note = re.search(r'const PQ_NOTE = "([^"]+)";', page()).group(1)
        self.assertEqual(note, "The 2 of 2 as a whole is not post-quantum safe: the ZisK wrap is not, and settlement relies on Ethereum's ECDSA signatures.")
        self.assertIn('h("p", {id:"pq"}, PQ_NOTE, " More in ", docLink("security_sheet", "the security sheet"), ".")', page())
        # the claim per wrap is one table row, written by the tracker, and the leg hover
        about = open(os.path.join(HERE, "..", "..", "gnoproofs", "about.py")).read()
        self.assertIn('["Post-quantum safe", "no", "yes (soundness conjectured, not proven)"]', about)
        self.assertIn('"a pairing-based SNARK (pilfflonk over BN254)", "a hash-based proof (GKR and WHIR over keccak256)"', about)
        self.assertIn('["Trusted setup", "yes: a universal powers-of-tau file", "none"]', about)
        self.assertIn('airbender:"two 5-block proofs joined inside a third, wrapped as a hash-based proof (post-quantum safe)"', page())
        self.assertNotRegex(page(), r'(?i)2 of 2[^."]*is post-quantum')
        sheet = open(os.path.join(HERE, "..", "..", "docs", "rollup", "security_sheet.md")).read()
        self.assertIn("| Post-quantum | Yes for the wrap verifier", sheet)
        self.assertIn("The 2 of 2 as a whole is not post-quantum safe", sheet)


class TimeColumn(unittest.TestCase):
    def test_utc_clock_and_date_when_not_today(self):
        # NOW is 2027-01-15 08:00:00 UTC
        out = run_js(ui_src(), ["const stamp", "const dayOf", "function timeOf"],
                     "[timeOf(N - 125, N), timeOf(N - 9 * 3600, N), timeOf(N - 40 * 86400, N), timeOf(null, N)]",
                     prelude="const ago = s => `${s} s ago`; const N = %d;\n" % NOW)
        self.assertEqual(out[0], {"text": "07:57:55", "title": "125 s ago · 2027-01-15 07:57:55 UTC"})
        self.assertEqual(out[1]["text"], "Jan 14, 23:00:00")
        self.assertEqual(out[2]["text"], "Dec 6, 08:00:00")
        self.assertIsNone(out[3])

    def test_chart_clock_is_utc_and_labelled(self):
        out = run_js(ui_src(), ["const clock"], "clock(%d)" % (NOW - 3600 * 3 - 300))
        self.assertEqual(out, "04:55")
        self.assertNotIn("toLocaleTimeString", page())
        self.assertNotIn("toLocaleTimeString", ui_src())
        self.assertIn('u.textContent = "UTC";', ui_src())  # every chart's axis
        self.assertEqual(page().count('class="plot"'), 3)

    def test_time_is_the_second_column(self):
        src = page()
        heads = re.search(r"const heads = (\[.*?\]);\n", ui_src(), re.S).group(1)
        self.assertEqual(re.findall(r'\[\[?(cfg\.head \|\| noun|h\("span", \{class:"lg"\}, "[^"]+"|"[^"]+")', heads)[:3], ["cfg.head || noun", 'h("span", {class:"lg"}, "Time (UTC)"', '"Proofs"'])
        self.assertIn('noun:"Range"', src)
        self.assertNotIn("Block age", src)
        self.assertIn("timeOf:r => r.last_ts", src)


class OpenIncidents(unittest.TestCase):
    def test_open_incidents_stay_out_of_the_head(self):
        h = pv.health(health_input(1), 125, NOW)
        self.assertEqual((h["kind"], h["why"], "open" in h), ("good", "", False))
        src = page()
        self.assertIn('$("why").textContent = hl.why || "";', src)
        self.assertNotIn("hl.gaps", src)

    def test_page_subtitle(self):
        out = run_js(page(), ["const plural", "function gapNote"], "[gapNote({failed:1}, 2, 1), gapNote({}, 3), gapNote({jumps:2}, 0, 4)]",
                     prelude='const WLBL = {"1h":"last hour"}; let W = "1h";\n')
        self.assertEqual(out, ["1 failed range in the last hour · 2 incidents open (1 range), last 24 h",
                               "no failed range or jump in the last hour · 3 incidents open, last 24 h", "2 jumps in the last hour"])
        self.assertIn("gapNote(t, op, i.open_ranges)", page())  # in the Incidents panel


class Contracts(unittest.TestCase):
    def test_proxied_and_paged(self):
        asked, page1 = [], dict(count=2, retired=1, items=[dict(address="0xa", retired_at=None, retired_inferred=False)], next_before=17.5)

        def fetch(base, path, timeout=20):
            asked.append(path)
            if path.startswith("/api/contracts"):
                return page1
            raise OSError("no")

        class Feed:
            lock, rows, version = threading.Lock(), {}, "v"
        v = pv.View(dict(network="gnosis"), Feed(), pv.Tracker("http://t", fetch, start=False))
        d = json.loads(v.get("/api/proofs/contracts", {"before": "17.5", "limit": "999"})[0])
        self.assertEqual((d["count"], d["next_before"], d["source"]["ok"]), (2, 17.5, True))
        v.get("/api/proofs/contracts", {"before": "nan"})
        v.get("/api/proofs/contracts", {"before": "x"})
        self.assertEqual(asked, ["/api/contracts?limit=200&before=17.5", "/api/contracts?limit=50"])
        self.assertNotIn("source", page1)
        v = pv.View(dict(network="gnosis"), Feed(), pv.Tracker("http://t", lambda *a, **k: (_ for _ in ()).throw(OSError("x")), start=False))
        d = json.loads(v.get("/api/proofs/contracts", {})[0])
        self.assertEqual((d["items"], d["source"]["ok"]), ([], False))

    def test_page_opens_the_list_from_the_contract_line(self):
        src = page()
        self.assertIn('["cons", "Contracts"', src)
        self.assertIn('`${int(n.count)} deployed in the last 24 h`', src)  # in the note's one-line answer
        self.assertNotIn("function contract()", src)  # the current contract is named in the Contracts note
        cons = src[src.index("function consList"):src.index('$("cons").addEventListener')]
        for want in ('"Current contract "', "from anchor block ${int(c.anchor)}", "settled on the current contract"):
            self.assertIn(want, cons)
        self.assertIn("/api/proofs/contracts?limit=50", src)
        self.assertIn("x.retired_inferred", src)
        self.assertIn('h("td", {title:x.reason || ""}', src)
        self.assertIn("d.next_before", src)


class VerifyCode(unittest.TestCase):
    def test_code_rows_and_link(self):
        v = dict(expected=dict(legs=["zisk", "airbender"], multi_code="0xAA", zisk=dict(verifier_code="0xb1", inner="zisk()", inner_code="0xc1"),
                               airbender=dict(verifier_code="0xb2", inner_code="0xc2")),
                 onchain=dict(multi_code="0xaa", legs=[dict(verifier_code="0xb1", inner_code="0xc1"), dict(verifier_code="0xb2", inner_code="0xc2")],
                              diffs=["zisk inner_code", "airbender inner"]),
                 derive="docs/x.md#d", derive_url="https://h/blob/b/docs/x.md#d", derive_code="gnoproofs/README.md#code-hashes")
        out = run_js(page(), ["function codeLink", "function codeRows"], "[codeRows(V, V.expected.legs), codeLink(V), codeLink({derive_code:'x'})]",
                     prelude='const SYS = {zisk:["ZisK"], airbender:["Airbender"]}; const V = %s;\n' % json.dumps(v))
        rows, link, none = out
        self.assertEqual([(r["what"], r["ok"]) for r in rows], [("Settlement contract", True), ("ZisK verifier", True), ("ZisK inner verifier (zisk())", False),
                                                               ("Airbender verifier", True), ("Airbender inner verifier", False)])
        self.assertEqual((link, none), ("https://h/blob/b/gnoproofs/README.md#code-hashes", None))
        self.assertIn("codeTable(v, names)", page())


class NearestRank(unittest.TestCase):
    CASES = [([1, 2, 3, 4], 50, 2), ([4, 3, 2, 1], 90, 4), ([1, 2, 3, 4, 5], 50, 3), (list(range(1, 101)), 99, 99), ([7], 99, 7), ([1, 2], 0, 1)]

    def test_python(self):
        for xs, p, want in self.CASES:
            self.assertEqual(nd.q(xs, p), want, (xs, p))
        self.assertIsNone(nd.q([], 50))

    def test_browser(self):
        expr = "%s.map(([xs, p]) => [F(xs, p)])" % json.dumps([[xs, p] for xs, p, _ in self.CASES])
        want = [[w] for _, _, w in self.CASES]
        self.assertEqual(run_js(ui_src(), ["function nearest"], expr, prelude="const F = (a, p) => nearest(a, p);\n"), want)
        idx = page("index.html")
        self.assertTrue("UI.nearest(" in idx or "function q(" in idx)

    def test_labels_say_nearest_rank(self):
        src = page()
        self.assertIn("UI.nearest(v, 50)", src)
        self.assertIn('pnote(k, "ranges")', src)
        self.assertIn("took this long or less (nearest rank).`", src)
        self.assertIn('const PSHARE = {p50:"half of the", p90:"9 in 10", p99:"99 in 100"};', src)
        eez = page("eez_view.html")
        self.assertIn("by nearest rank", eez)
        self.assertIn("Math.ceil(q * xs.length) - 1", eez)
        self.assertEqual(len(re.findall(r'title="p\d\d, nearest rank', page("index.html"))), 3)

SOURCES = {"repo": {"commit": "acabb58c5d47a835", "commit_url": "https://g/tree/acabb58c5d47a835"},
           "guest": {"text": "One guest program.", "dirs": [{"label": "ZisK guest source", "url": "https://g/zisk"}], "zisk_elf_sha256": "0x" + "e7" * 32},
           "zkvms": [{"name": "ZisK", "text": "Folded, then wrapped.", "version": "1.4.0-alpha", "version_url": "https://g/v1.4.0", "commit": "64a1f166", "commit_url": "https://g/c/64a1"},
                     {"name": "Airbender", "text": "Joined, hash-based wrap.", "commit": "1132405b", "commit_url": "https://g/c/1132", "pq": True}],
           "contracts": [{"label": "Range verifier", "address": "0x878dd6790da59d17e2b3036608aa414a9159d759", "url": "https://e/address/0x878d"}],
           "eez": [{"name": "eez-rollup0", "url": "https://g/eez"}]}

# minimal DOM for ui.js in node: elements keep tag, attributes and children
DOM = r"""
class El { constructor(t){ this.tag = t; this.attrs = {}; this.kids = []; this.style = {}; this.classList = {add(){}, remove(){}, toggle(){}, contains(){ return false; }}; this.dataset = {}; }
  setAttribute(k, v){ this.attrs[k] = String(v); } removeAttribute(k){ delete this.attrs[k]; } getAttribute(k){ return this.attrs[k]; }
  set className(v){ this.attrs.class = v; } get className(){ return this.attrs.class || ""; }
  append(...cs){ for (const c of cs) this.kids.push(typeof c === "object" ? c : String(c)); } appendChild(c){ this.kids.push(c); return c; }
  get firstChild(){ return this.kids[0]; } removeChild(c){ this.kids.splice(this.kids.indexOf(c), 1); }
  set textContent(v){ this.kids = [String(v)]; } get textContent(){ return this.kids.map(k => typeof k === "string" ? k : k.textContent).join(""); }
  set innerHTML(v){ this.kids = []; } }
const links = e => typeof e === "string" ? [] : (e.tag === "a" ? [[e.attrs.href, e.textContent, e.attrs.target, e.attrs.rel]] : []).concat(...e.kids.map(links));
globalThis.document = {createElement: t => new El(t), createElementNS: (n, t) => new El(t), getElementById: () => null, body: new El("body"), documentElement: new El("html")};
globalThis.setInterval = () => 0; globalThis.location = {search: ""}; globalThis.localStorage = {getItem(){ return null; }, setItem(){}}; globalThis.addEventListener = () => {}; globalThis.window = globalThis;
"""


def tracker_view(fetch):
    class Feed:
        lock, rows, version = threading.Lock(), {}, "v"
    return pv.View(dict(network="gnosis"), Feed(), pv.Tracker("http://t", fetch, start=False))


class Sources(unittest.TestCase):
    def test_proxy_caches_and_reports_errors(self):
        asked = []

        def fetch(base, path, timeout=20):
            asked.append(path)
            return SOURCES
        v = tracker_view(fetch)
        body, ctype = v.get("/api/proofs/sources", {})
        self.assertEqual((json.loads(body), ctype), (SOURCES, "application/json"))
        v.get("/api/proofs/sources", {})
        self.assertEqual(asked, ["/api/sources"])  # 60 s cache
        v = tracker_view(lambda *a, **k: (_ for _ in ()).throw(OSError("refused")))
        self.assertEqual(json.loads(v.get("/api/proofs/sources", {})[0]), {"error": "OSError"})

    def test_page_renders_the_block_from_the_api(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        body = tracker_view(lambda *a, **k: SOURCES).get("/api/proofs/sources", {})[0].decode()
        src = page()
        js = (DOM + open(os.path.join(HERE, "ui.js")).read() + "\nconst {$: _unused} = UI; const host = new El('div'); const $ = id => host; let SRC, D = null; const docSpans = () => {};\n"
              + "globalThis.fetch = async () => ({json: async () => (%s)});\n" % body + re.search(r"^async function sourcesPanel.*$", src, re.M).group(0) + "\n"
              + "sourcesPanel().then(() => console.log(JSON.stringify({text: host.textContent, links: links(host)})));")
        out = json.loads(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout)
        for want in ("Guest program", "One guest program.", "ZisK", "Airbender", "Range verifier", "This deployment"):
            self.assertIn(want, out["text"])
        self.assertNotIn("eez-rollup0", out["text"])  # EEZ sources only on the EEZ page
        self.assertNotIn("https://", out["text"])
        self.assertIn(["https://g/v1.4.0", "1.4.0-alpha", "_blank", "noopener noreferrer"], out["links"])
        self.assertIn(["https://e/address/0x878d", "0x878d…d759", "_blank", "noopener noreferrer"], out["links"])
        self.assertIn('SRC = await UI.sources(); UI.refs($("srcsBody"), SRC, {eez:false});', src)

    def test_no_raw_url_text_in_the_page(self):
        src = page()
        self.assertNotIn("https://", src)
        self.assertNotIn("http://", src)


class SharedLayer(unittest.TestCase):
    def test_page_uses_ui_css_and_ui_js_only(self):
        src = page()
        self.assertIn('<link rel="stylesheet" href="/ui.css">', src)
        self.assertIn('<script src="/ui.js"></script>', src)
        self.assertIn('<header id="mast"></header>', src)
        self.assertIn('UI.shell("proofs");', src)
        for gone in ("--plane:#", "applyTheme(", "zdash.theme", "<nav", "const NS =", "function h(", "window.UI", "const UI"):
            self.assertNotIn(gone, src)
        self.assertIn("UI.onTheme(", src)

    def test_quiet_rows_and_low_priority_columns(self):
        src = page()
        u = ui_src()
        self.assertIn('note("2 of 2", cfg.twoNote)', u)
        self.assertIn("twoNote:TWO_NOTE", src)
        note = re.search(r'const TWO_NOTE = "([^"]+)";', src).group(1)
        for want in ("Both range proofs are ready.", "ZisK: one 10-block proof", "Airbender: two 5-block proofs", "(post-quantum safe)", "Both must verify on Sepolia for the range to settle."):
            self.assertIn(want, note)
        heads = re.search(r"const heads = (\[.*?\]);\n", u, re.S).group(1)
        self.assertEqual(re.findall(r'\["(Proofs ready|Settled in|Transaction)", "([^"]*)"', heads),
                         [("Proofs ready", "num lowpri"), ("Settled in", "num lowpri"), ("Transaction", "lowpri")])
        glyphs = u[u.index("const GLYPH = {"):u.index("const glyph =")]
        self.assertEqual(set(re.findall(r"var\((--\w+)\)", glyphs)), {"--live", "--ink2", "--ink3", "--paper"})  # no alarm colour for a failure
        crit = glyphs[glyphs.index("critical:"):]
        self.assertEqual(set(re.findall(r"var\((--\w+)\)", crit)), {"--ink3"})
        self.assertIn("var(--live)", glyphs[glyphs.index("good:"):glyphs.index("pending:")])  # green only for settled
        self.assertIn('h("tr", {class:"quiet"}, h("td", {colspan:String(n)}, `${range(r.first, r.last)} · ${int(r.blocks)} block', u)
        self.assertIn('class:(cfg.fixed ? "" : "rg") + (isOpen ? " open" : "")', u)

    def test_about_panels_in_order_with_incidents_last(self):
        src = page()
        notes = src[src.index("const NOTES = ["):src.index("for (const [id, t, sub] of NOTES)")]
        self.assertEqual(re.findall(r'\["(\w+)", "', notes), ["prv", "psys", "ver", "cost", "cons", "srcs", "gloss", "inc"])  # reading order, incidents last
        self.assertEqual(re.findall(r'\["\w+", "([^"]+)", ', notes), ["What is proved", "Proof systems", "Verify it yourself", "Cost", "Contracts", "Sources and versions", "Terms", "Incidents"])
        self.assertNotIn("notes, collapsed", src)
        self.assertLess(src.index('id="ranges"'), src.index('id="notes"'))
        self.assertIn('h("details", {class:"en", id}', ui_src())  # collapsed
        inc = src[src.index("function incidents"):src.index("// ---------- ranges")]
        self.assertNotIn('h("b"', inc)
        self.assertNotIn("<b>", inc)


if __name__ == "__main__":
    unittest.main()
