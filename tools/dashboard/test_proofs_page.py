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
    return dict(now=NOW, incidents=inc, loop=dict(state="proving", posting={}),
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
        cell = src[src.index("function legState"):src.index("function proofsOf")]
        self.assertIn("l.ready_ms", cell)


def leg(state, **kw):
    return dict(state=state, **kw)


class ProofsColumn(unittest.TestCase):
    PIECES = ["const SYS", "const LEG_WHAT", "function legState", "function proofsOf"]
    PRELUDE = 'const secs = ms => (ms / 1000).toFixed(0) + " s";\n'
    ZW = "ZisK: block proofs folded, SNARK wrap (pairing based). "
    AW = "Airbender: two 5-block batch proofs joined in-proof, hash-based wrap (post-quantum safe). "

    def of(self, *ranges):
        return run_js(page(), self.PIECES, "%s.map(proofsOf)" % json.dumps(ranges), prelude=self.PRELUDE)

    def test_cell_text(self):
        both = dict(blocks=10, zisk=leg("proved", ready_ms=21000), airbender=leg("proved", ready_ms=25000))
        one = dict(blocks=10, zisk=leg("proved"), airbender=leg("pending"), progress=dict(zisk=10, airbender=5))
        early = dict(blocks=10, zisk=leg("pending"), airbender=leg("pending"), progress=dict(zisk=5, airbender=5))
        failed = dict(blocks=10, zisk=leg("proved"), airbender=leg("failed", reason="join rejected"))
        none = dict(blocks=10, zisk=leg("proved"), airbender=leg("none", reason="jumped"))
        out = self.of(both, one, early, failed, none, dict(blocks=10, zisk=leg("failed"), airbender=leg("failed")))
        self.assertEqual([(x["kind"], x["text"]) for x in out],
                         [("good", "2 of 2"), ("pending", "1 of 2"), ("pending", "5 of 10 blocks"), ("critical", "Airbender failed"),
                          ("idle", "1 of 2"), ("critical", "both failed")])

    def test_hover_says_what_each_proof_is_and_its_state(self):
        out = self.of(dict(blocks=10, zisk=leg("proved", ready_ms=21000), airbender=leg("pending"), progress=dict(airbender=5)),
                      dict(blocks=10, zisk=leg("failed", reason="fold timeout"), airbender=leg("none")))
        self.assertEqual(out[0]["title"], self.ZW + "proved, ready 21 s after the last block.\n" + self.AW + "proving, 5 of 10 blocks.")
        self.assertEqual(out[1]["title"], self.ZW + "failed: fold timeout.\n" + self.AW + "not proved.")

    def test_one_column_and_detail_kept(self):
        src = page()
        self.assertIn("proofsCell(r),", src)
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
        out = run_js(page(), ["function settleOf"], "%s.map(settleOf)" % json.dumps(rs))
        self.assertEqual([x and (x["kind"], x["text"], x.get("extra")) for x in out],
                         [("good", "settled", None), ("good", "settled", "local"), ("pending", "confirming", None), ("pending", "queued", None),
                          ("critical", "failed", None), ("critical", "failed", None), ("idle", "not settled", None), None])
        self.assertEqual([x and x["title"] for x in out][:6],
                         ["2 of 2 on Sepolia", "2 of 2 on a local chain", "posted; settled once the tracker reads its RangeVerified log",
                          "queued for sepolia", "1 of 2, reverted: leg 2 rejected", "posted, not on chain"])
        src = page()
        self.assertNotIn("`${st.legs} of ${st.threshold}`, st.chain", src)
        self.assertIn('Object.assign(settledCell(r), {className:"st"})', src)


class PostQuantum(unittest.TestCase):
    def test_panel_note_scopes_the_claim_to_the_airbender_wrap(self):
        note = re.search(r'const PQ_NOTE = "([^"]+)";', page()).group(1)
        self.assertIn("The Airbender wrap is post-quantum safe: it is hash-based", note)
        self.assertIn("no pairing and no trusted setup; its soundness is conjectured, not proven", note)
        self.assertIn("The ZisK wrap is a pairing-based SNARK (pilfflonk over BN254) and is not", note)
        self.assertIn("The 2 of 2 as a whole is not post-quantum safe", note)
        self.assertIn('h("p", {id:"pq"}, PQ_NOTE)', page())
        sheet = open(os.path.join(HERE, "..", "..", "docs", "rollup", "security_sheet.md")).read()
        self.assertIn("| Post-quantum | Yes for the wrap verifier", sheet)
        self.assertIn("The 2 of 2 as a whole is not post-quantum safe", sheet)


class TimeColumn(unittest.TestCase):
    def test_utc_clock_and_date_when_not_today(self):
        # NOW is 2027-01-15 08:00:00 UTC
        out = run_js(page(), ["const stamp", "function timeOf"],
                     "[timeOf(N - 125, N), timeOf(N - 9 * 3600, N), timeOf(N - 40 * 86400, N), timeOf(null, N)]",
                     prelude="const ago = s => `${s} s ago`; const N = %d;\n" % NOW)
        self.assertEqual(out[0], {"text": "07:57:55", "title": "125 s ago · 2027-01-15 07:57:55 UTC"})
        self.assertEqual(out[1]["text"], "Jan 14, 23:00:00")
        self.assertEqual(out[2]["text"], "Dec 6, 08:00:00")
        self.assertIsNone(out[3])

    def test_time_is_the_second_column(self):
        src = page()
        heads = re.search(r"const HEADS = (\[.*\]);", src).group(1)
        self.assertEqual(re.findall(r'\["([^"]+)"', heads)[:2], ["Range", "Time"])
        self.assertNotIn("Block age", src)
        self.assertIn("range(r.first, r.last)), timeCell(r.last_ts)", src)


class OpenIncidents(unittest.TestCase):
    def test_health_counts_ranges_when_the_tracker_sends_them(self):
        self.assertEqual(pv.health(health_input(), 125, NOW)["why"], "2 incidents open, last 24 h")
        h = pv.health(health_input(1), 125, NOW)
        self.assertEqual((h["why"], h["open"], h["open_ranges"]), ("2 incidents open (1 range), last 24 h", 2, 1))

    def test_page_subtitle(self):
        out = run_js(page(), ["const plural", "function gapNote"], "[gapNote({failed:1}, 2, 1), gapNote({}, 3), gapNote({jumps:2}, 0, 4)]",
                     prelude='const WLBL = {"1h":"last hour"}; let W = "1h";\n')
        self.assertEqual(out, ["1 failed range in the last hour · 2 incidents open (1 range), last 24 h",
                               "no failed range or jump in the last hour · 3 incidents open, last 24 h", "2 jumps in the last hour"])
        self.assertIn("gapNote(t, hl.open, hl.open_ranges)", page())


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
        self.assertIn('id="cons"', src)
        self.assertIn('href:"#cons"', src)
        self.assertIn("/api/proofs/contracts?limit=50", src)
        self.assertIn("c.retired_inferred", src)
        self.assertIn('h("td", {title:c.reason || ""}', src)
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
        self.assertEqual(run_js(page(), ["function nearest"], expr, prelude="const F = (a, p) => nearest(a, p);\n"), want)
        self.assertEqual(run_js(page("index.html"), ["function q"], expr, prelude="const F = (a, p) => q(a, p);\n"), want)

    def test_labels_say_nearest_rank(self):
        src = page()
        self.assertIn("med = a => nearest(a, 50)", src)
        self.assertIn("`${k}, ${NEAREST}`", src)
        self.assertEqual(page("eez_view.html").count("by nearest rank"), 10)
        self.assertEqual(len(re.findall(r'class="foot" title="p\d\d, nearest rank', page("index.html"))), 3)


if __name__ == "__main__":
    unittest.main()
