#!/usr/bin/env python3
"""In-flight panels and the Gnosis-pending EEZ page: python3 -m unittest test_round7."""
import json, os, re, shutil, subprocess, sys, tempfile, threading, time, unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import node_dashboard as nd  # noqa: E402
from test_public import fetch, free_port, wait  # noqa: E402


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


PENDING = {"display": {"run": None, "pending": True}, "items": [], "batches": [], "head": None, "settled_through": None, "proved_through": None,
           "threshold": 2, "proof_systems": [{"name": "ZisK", "address": "0x" + "11" * 20}, {"name": "Airbender", "address": "0x" + "22" * 20}],
           "devnet": {"registry": "0x" + "33" * 20, "l1_chain_id": 11155111}, "series": {"points": [], "totals": {"ranges": 0}}}


class PendingTracker(BaseHTTPRequestHandler):
    def do_GET(self):
        body = json.dumps(PENDING if self.path.startswith("/api/eez") else {}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class EezPending(unittest.TestCase):
    """The EEZ tab stays; rollup 1 is gone and the page waits for Gnosis."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        t = ThreadingHTTPServer(("127.0.0.1", 0), PendingTracker)
        threading.Thread(target=t.serve_forever, daemon=True).start()
        cls.trk, cls.bases = t, []
        for public in (False, True):
            log = os.path.join(cls.tmp.name, "node%d.log" % public)
            open(log, "w").close()
            port = free_port()
            cfg = dict(network="gnosis", bind="127.0.0.1", port=port, node_log=log, node_container="node-ct", logs={}, containers=[], units=[],
                       allowed_hosts={"127.0.0.1"}, disks={}, build_tag_file=None, public=public, public_rate=6000, public_burst=400,
                       views=[os.path.join(HERE, "proving_view.py"), os.path.join(HERE, "eez_view.py")],
                       view_opts={"tracker": "http://127.0.0.1:%d" % t.server_address[1]})
            feed, status = nd.Feed(cfg["node_log"]), nd.Status(cfg, usage=False)
            threading.Thread(target=nd.web, args=(cfg, feed, status, .1), daemon=True).start()
            wait(port)
            cls.bases.append("http://127.0.0.1:%d" % port)

    @classmethod
    def tearDownClass(cls):
        cls.trk.shutdown()
        cls.tmp.cleanup()

    def test_tab_and_full_page_stay_private_and_public_without_rollup_1(self):
        for base in self.bases:
            for p in ("/", "/proofs", "/eez"):
                code, _, body = fetch(base, p)
                self.assertEqual(code, 200, (base, p))
                self.assertNotIn(b'name="eez" content="off"', body, (base, p))
                self.assertNotRegex(body.decode(), r"(?i)rollup 1\b|6290|L2 block|rollup ID 1", (base, p))
            body = fetch(base, "/eez")[2].decode()
            for part in ('id="hAcc"', 'id="track"', 'id="flight"', 'class="figs"', 'id="batches"', 'id="aboutH"', 'id="essayH"'):
                self.assertIn(part, body, (base, part))
            self.assertEqual(json.loads(fetch(base, "/api/eez")[2])["display"]["pending"], True)
            nav = json.loads(fetch(base, "/api?n=20")[2]).get("nav") or []
            self.assertIn("/eez", [n["href"] for n in nav])
        ui = read("ui.js")
        self.assertIn('h("nav", {class:"island", "aria-label":"Pages"}, PAGES.map(', ui)
        self.assertIn('["eez", "/eez", "EEZ"]', ui)

    def test_empty_states_read_as_waiting_for_gnosis(self):
        e = read("eez_view.html")
        self.assertIn('let kind = "idle", label = "Connecting Gnosis"', e)  # neutral, not Live
        self.assertIn('"No Gnosis range has been accepted by the EEZ registry yet."', e)
        self.assertIn('here Gnosis Chain is <span id="whatRid">a rollup</span> in a registry deployed on Sepolia for this demo.', e)
        self.assertIn('$("whatRid").textContent = rid || "a rollup";', e)  # no rollup number before the feed names it

    def test_switch_is_display_only(self):
        sys.path.insert(0, os.path.join(HERE, "..", "..", "gnoproofs"))
        import inflight
        self.assertTrue(inflight.eez_off({"display": {"eez": "off"}}))
        self.assertFalse(inflight.eez_off({"display": {}}))
        self.assertIsNone(inflight.InFlight({"display": {"eez": "off"}, "sources": []}, lambda p: None, lambda *a: None).eez)


class NodePage(unittest.TestCase):
    def test_performance_is_the_name_and_cpu_keeps_one_caption(self):
        idx = read("index.html")
        self.assertIn('<h2 id="rbH">Performance</h2>', idx)
        self.assertNotIn("Recent blocks", idx)
        self.assertIn('<button class="btn" id="tableToggle" type="button" aria-pressed="false">Table</button>', idx)
        self.assertIn('data-n="100">100</button>', idx)
        cpu = idx[idx.index("const cpuWhat"):idx.index("requestAnimationFrame(() => cpuChart")]
        self.assertIn('h("table", {class:"tt", title:cpuWhat}', cpu)  # cores, model and sampling live in the hover
        self.assertEqual(cpu.count('class:"k"'), 1)
        self.assertNotIn("Node memory, process", idx)
        st = idx[idx.index("// storage: the Zilkworm database"):idx.index("const bx = st.box;")]
        self.assertIn('h("td", {class:"k"}, "Zilkworm database")', st)  # one item: database and free space
        self.assertIn('" free"', st)
        for gone in ("total_gib", "% free", "mkey(", '+ " disk"'):
            self.assertNotIn(gone, st)
        self.assertIn('!/^(system|export)/i.test(k)', st)  # no system disk line
        self.assertIn('"dev", "mount"', read("public_mode.py"))  # device and mount stay off the public copy


def replay_panels():
    """Panels after each event of the recorded overlap, from the tracker's own code."""
    sys.path.insert(0, os.path.join(HERE, "..", "..", "gnoproofs"))
    import test_inflight
    tc = unittest.TestCase()
    R = test_inflight.PanelReplay(tc, "inflight_overlap.jsonl")
    out = [R.play(i) for i in range(len(R.ev))]
    over = R.at("20670", "block", "running")
    tc.doCleanups()
    return out, over


class FlightPanels(unittest.TestCase):
    def test_exactly_three_panels_through_every_event_and_the_overlap(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        ui = read("ui.js")
        src = ui[ui.index("const tick1 = "):ui.index("\n}", ui.index("function panels3(")) + 2]
        panels, over = replay_panels()
        js = r"""
const mk = (tag, a, ...k) => ({tag, a: a || {}, k: k.flat(9).filter(x => x != null && x !== false), append(...x){ this.k.push(...x.flat(9).filter(y => y != null)); }, set textContent(v){ this.k = [String(v)]; }, get dataset(){ const o = {}; for (const [k, v] of Object.entries(this.a)) if (k.startsWith("data-")) o[k.slice(5)] = v; return o; }});
const h = mk, clear = e => { e.k = []; return e; }, ext = (u, t) => mk("a", {href: u}, t), short = x => x.slice(0, 6), secs = ms => (ms / 1000).toFixed(1) + " s", dur = s => Math.round(s) + " s";
const int = n => String(n), fmt = (n, d) => Number(n).toFixed(d), SYS = {zisk: ["ZisK"], airbender: ["Airbender"]};
const range = (a, b) => a + "-" + b, document = {querySelectorAll: () => []}, setInterval = () => 0;
""" + src + r"""
const all = JSON.parse(require("fs").readFileSync(0, "utf8"));
const text = n => typeof n === "string" ? n : (n.k || []).map(text).join(" ");
const res = all.map(P => { const el = mk("div"); panels3(el, P, {skew: 0, span: range});
  const grid = el.k.find(x => x.a && x.a.class === "ip3"), secs3 = grid.k.filter(x => x.tag === "section");
  return {n: secs3.length, names: secs3.map(s => s.a["aria-label"]), text: secs3.map(text),
    lanes: secs3.map(s => s.k.filter(x => x.a && /\blane\b/.test(x.a.class || "")).map(x => x.a.class)), clocks: JSON.stringify(secs3[1]).split("data-since").length - 1}; });
console.log(JSON.stringify(res));
"""
        r = subprocess.run([node, "-e", js], input=json.dumps(panels), capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr[-800:])
        out = json.loads(r.stdout)
        self.assertEqual(len(out), len(panels))
        for i, o in enumerate(out):
            self.assertEqual((o["n"], o["names"]), (3, ["Blocks", "Proving", "Settled"]), i)
            self.assertEqual([len(x) for x in o["lanes"]], [1, 2, 2], i)  # both provers at all times
            self.assertNotRegex(" ".join(o["text"]), r"\+\d|undefined|NaN", i)
        o = out[over]
        self.assertIn("49720671-49720680", o["text"][0])
        self.assertIn("0 of 10", o["text"][0])
        self.assertIn("latest 49720670", o["text"][0])
        self.assertRegex(o["text"][1], r"ZisK 49720661-49720670 proving")
        self.assertRegex(o["text"][1], r"Airbender 49720661-49720665 batch 1")  # batch 1's own blocks
        self.assertEqual(o["lanes"][1], ["lane z now", "lane a now"])
        self.assertEqual(o["clocks"], 2)  # each running prover has its own clock
        self.assertIn("Posting 49720651-49720660", o["text"][2])
        self.assertIn("2 of 2", o["text"][2])
        self.assertIn("idle", out[-1]["text"][1])
        self.assertRegex(out[-1]["text"][1], r"last finished 49720661-49720670 +in +[0-9.]+ s")

    def test_hero_figure_then_track_then_in_flight_at_every_width(self):
        for name in ("proofs_view.html", "eez_view.html"):
            p = read(name)
            hero = p[p.index('<section class="hero wide"'):p.index("</section>", p.index('<section class="hero wide"'))]
            self.assertLess(hero.index('class="display"'), hero.index('<div id="track" class="htrack"></div>'), name)
            self.assertLess(hero.index('id="track"'), hero.index('id="flight"'), name)
        css = read("ui.css")
        self.assertIn(".hero.wide{grid-template-columns:fit-content(46%) minmax(0,1fr);", css)  # wide: track right of the figure
        self.assertIn(".flight.inflight{align-self:stretch;grid-column:1/-1}", css)  # In flight below both
        self.assertIn("@media (max-width:860px){.hero.wide{grid-template-columns:minmax(0,1fr);", css)  # side by side from 861 px, so at 1280
        self.assertIn('nm = x => C ? nm0(x).replace(/ through$/, "") : nm0(x)', read("ui.js"))  # compact labels on a short track
        self.assertIn(".trk.c .mk small,.trk.c .gp em{display:none}", css)
        self.assertIn('`batch ${i + 1}, ${bsp(mine[i])}`', read("proofs_view.html"))  # batch times carry their blocks
        ui = read("ui.js")
        self.assertIn("el.append(trk); unclash(trk, ms);", ui)  # marker labels never overlap
        self.assertIn("if (b.left < R.left) on(k, \"start\", \"end\"); else if (b.right > R.right) on(k, \"end\", \"start\");", ui)

    def test_page_polls_the_endpoint_on_its_own_and_rows_follow_it(self):
        p = read("proofs_view.html")
        self.assertIn('await fetch("/api/inflight", {cache:"no-store"})', p)
        self.assertIn("UI.poll(pollFlight, () => ((F && F.poll_s) || 3) * 1000, {fast:true});", p)
        self.assertIn("fold(d); mergeFlight(d.items); heroFlight(d); D = d;", p)
        self.assertIn("if (D && heroFlight(D)) tiles();", p)
        self.assertIn("if (D && mergeFlight(D.items)) paint();", p)
        self.assertIn('stale:age > 6 ? `data ${dur(age)} old` : null', p)
        self.assertIn("UI.panels3($(\"flight\"), P,", p)
        css = read("ui.css")
        self.assertIn(".ip a.txbig{display:inline-flex;align-items:center;min-height:40px;font:500 15px var(--mono);", css)  # a real tap target
        self.assertEqual(read("ui.js").count('"txbig", '), 2)
        self.assertIn(".ip{min-height:132px;", css)  # fixed heights, no jumping
        self.assertIn("@media (max-width:900px){.ip3,.ip.ip1,.charts.two{grid-template-columns:minmax(0,1fr)}", css)  # stacks in order on a phone
        v = read("proving_view.py")
        self.assertIn('self.cfg.get("public_inflight_poll_s", 3) if self.cfg.get("public") else self.cfg.get("inflight_poll_s", 1)', v)
        self.assertIn('FAST = "/api/inflight"', read("node_dashboard.py"))


if __name__ == "__main__":
    unittest.main()


class EezSettlement(unittest.TestCase):
    """Settled means accepted by the EEZ registry; the standalone transaction is secondary."""

    def test_settled_cell_links_to_eez_and_the_registry_tx_leads(self):
        ui, pv = read("ui.js"), read("proofs_view.html")
        self.assertIn('so.eez ? h("a", {href:"/eez", class:"plain"}', ui)
        self.assertIn('eez:st.via === "eez"', ui)
        self.assertIn('text:"confirming", eez:true, title:"Proved; not yet accepted by the EEZ registry."', ui)
        self.assertIn('x.standalone ? h("p", {class:"small"}, "also verified by the standalone range verifier"', pv)
        self.assertIn('ls.via === "eez" ? "acceptance" : "receipt"', ui)
        self.assertIn("a.plain{color:inherit;text-decoration:none}", read("ui.css"))


class ProofsOrder(unittest.TestCase):
    def test_last_hour_is_the_last_section(self):
        p = read("proofs_view.html")
        main = p[p.index("<main"):p.index("</main>")]
        order = ['id="track"', 'id="flight"', 'id="ranges"', 'id="aboutH"', 'id="winH"', 'id="win"', 'class="figs', 'id="cSettle"', 'id="cCover"']
        for a, b in zip(order, order[1:]):
            self.assertLess(main.index(a), main.index(b), (a, b))
        self.assertEqual(main.count("<section"), main[:main.index('id="winH"')].count("<section"))  # nothing after it
        self.assertIn('<section class="sec first" aria-labelledby="rH">', p)
        self.assertIn('$("win").onclick', p)


class NarrowLayout(unittest.TestCase):
    """Phones and mid widths: no lone tiles, no sideways tables, no collisions."""

    def test_narrow_rules(self):
        css = read("ui.css")
        phone = css[css.index("@media (max-width:759px){"):]
        self.assertIn(".figs.c3{grid-template-columns:repeat(2,minmax(0,1fr))}", phone)  # six tiles as three rows of two
        self.assertIn(".pct td{white-space:nowrap;word-spacing:-.3em;padding-left:4px}", phone)
        self.assertIn("table.ledger>thead>tr>th{white-space:normal!important;vertical-align:bottom}", phone)
        mid = css[css.index("@media (min-width:760px) and (max-width:1100px){"):]
        mid = mid[:mid.index("}}") + 2]
        for want in (".brand .cap,.brand .ver{display:none}", "#ranges table.ledger .lowpri,#batches table.ledger .lowpri{display:none}", "#ranges .phonefacts,#batches .phonefacts{display:block"):
            self.assertIn(want, mid)  # tag clear of the island; hidden columns move into the open row
        self.assertIn(".ip .lane{display:grid;grid-template-columns:118px minmax(0,1fr);", css)  # LAST SETTLED on one line
        self.assertIn(".trk .mk.nf small{visibility:hidden}", css)
        self.assertIn('k.classList.toggle("nf", gl.some(g => hit(box(f), g)))', read("ui.js"))
        self.assertIn(".ip p.ex.more{display:block;text-align:center}", css)
        self.assertIn(".figs.ov .fig:last-child:nth-child(even){grid-column:1/-1;", read("index.html"))  # no lone half tile on Node
        self.assertIn('pf = h("div", {class:"phonefacts"}, "Accepted in "', read("eez_view.html"))  # hidden columns live in the open row
        self.assertIn(".ip.prove,.ip.settle{display:grid;grid-template-columns:repeat(2,minmax(0,1fr))", css)  # two lanes side by side mid width
        self.assertIn("if (!/\\d/.test(el.textContent)) continue;", read("ui.js"))  # "Matches" stays a value, not a unit


class PhoneCells(unittest.TestCase):
    def test_proofs_cell_wraps_instead_of_clipping(self):
        phone = read("ui.css")[read("ui.css").index("@media (max-width:759px){"):]
        self.assertIn(".pf2{display:flex;flex-wrap:wrap;gap:2px 6px;align-items:flex-start}", phone)  # "collecting" under the squares
        self.assertIn('UI.mark("good", [h("span", {class:"lg"}, "accepted "), "2 of 2"])', read("eez_view.html"))  # "2 of 2" on phones
        self.assertIn("#batches table.ledger>thead>tr>th:nth-child(3){width:30%}", phone)
        self.assertIn("table.ledger tr.rg>td:first-child{font-size:12px;white-space:normal!important;overflow-wrap:anywhere}", phone)  # long spans break after the dash


POLL_JS = r"""
const timers = new Map(), seen = {}, out = []; let id = 0, clock = 0;
const doc = {hidden:false, on:{}, addEventListener(t, f){ (this.on[t] = this.on[t] || []).push(f); }, documentElement:{setAttribute(){}, dataset:{}, getAttribute:k => seen.pub && k === "data-public" ? "" : null},
  getElementById:() => null, createElement:() => ({}), createElementNS:() => ({}), querySelectorAll:() => []};
Object.assign(globalThis, {window:globalThis, document:doc, location:{search:""}, addEventListener(){}, setInterval:() => 0, matchMedia:() => ({matches:false, addEventListener(){}}),
  localStorage:{getItem:() => null, setItem(){}}, setTimeout:(f, ms) => (timers.set(++id, [clock + ms, f]), id), clearTimeout:k => timers.delete(k)});
%s
const flush = () => new Promise(r => setImmediate(r));
async function advance(ms){ const end = clock + ms; for (;;){ const due = [...timers].filter(([, [at]]) => at <= end).sort((a, b) => a[1][0] - b[1][0])[0];
  if (!due) break; timers.delete(due[0]); clock = due[1][0]; due[1][1](); await flush(); } clock = end; }
const count = {a:0, f:0};
(async () => {
  seen.pub = %s;
  UI.poll(() => { count.a++; }, 2000); UI.poll(() => { count.f++; }, () => 3000, {fast:true}); await flush();
  out.push([count.a, count.f]); await advance(30000); out.push([count.a, count.f]);
  doc.hidden = true; doc.on.visibilitychange.forEach(f => f()); await advance(60000); out.push([count.a, count.f, timers.size]);
  doc.hidden = false; doc.on.visibilitychange.forEach(f => f()); await flush(); out.push([count.a, count.f]);
  console.log(JSON.stringify(out));
})();
"""


class Polling(unittest.TestCase):
    def run_js(self, public):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        return json.loads(subprocess.run([node, "-e", POLL_JS % (read("ui.js"), json.dumps(public))], capture_output=True, text=True, check=True).stdout)

    def test_hidden_tab_stops_polling_and_visible_refreshes_at_once(self):
        # private: 2 s and 3 s; nothing while hidden; one immediate request each on return
        self.assertEqual(self.run_js(False), [[1, 1], [16, 11], [16, 11, 0], [17, 12]])

    def test_public_copy_waits_10_s_except_in_flight(self):
        self.assertEqual(self.run_js(True), [[1, 1], [4, 11], [4, 11, 0], [5, 12]])

    def test_every_page_polls_through_ui_poll(self):
        for p in ("index.html", "proofs_view.html", "eez_view.html"):
            src = read(p)
            self.assertNotRegex(src, r"setInterval\((tick|paintProofs|pollFlight)|setTimeout\(pollFlight|loadLogs\(false\); \}, 3000\)", p)
            self.assertIn("UI.poll(tick, ", src, p)
        self.assertIn('UI.poll(paintProofs, 10000);', read("index.html"))


FLIGHT_JS = r"""
const lanes = [], UI = {lane:(c, n, w, st, ex) => (lanes.push([c, n, w, [].concat(st).map(x => typeof x === "string" ? x : "<clock>").join(""), ex]), {})};
const h = () => ({}), clear = () => ({append(){}}), $ = () => null, dur = x => x + " s", span = r => r.first + "-" + r.last, clk = () => "<clock>";
const txLink = t => t, now = () => 1000, feedOk = () => true;
let G = {rows:%s}, fOk = Date.now(), F = {now:1000, ranges:{panels:{settle:%s}}};
const batches = () => G.rows;
%s
flight(); console.log(JSON.stringify(lanes));
"""


class EezForwarding(unittest.TestCase):
    def run_flight(self, rows, settle):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        src = read("eez_view.html")
        fn = src[src.index("function flight(){"):src.index("async function pollFlight(){")]
        return json.loads(subprocess.run([node, "-e", FLIGHT_JS % (json.dumps(rows), json.dumps(settle), fn)], capture_output=True, text=True, check=True).stdout)

    def test_confirming_range_shows_while_the_last_accepted_equals_the_registry(self):
        rows = [dict(first=71, last=80, at=990, tx="0xa")]
        prev = dict(first=71, last=80, at=990, tx="0xa")
        got = self.run_flight(rows, dict(state="confirming", first=81, last=90, start=995, note="in the EEZ registry", prev=prev))
        self.assertEqual(got, [["now", "Forwarding", "81-90", "confirming <clock>", "in the EEZ registry"], ["done", "Last accepted", "71-80", "2 of 2 · <clock>", "0xa"]])
        got = self.run_flight(rows, dict(state="sending", first=81, last=90, start=995, note="to Sepolia", prev=prev))
        self.assertEqual(got[0], ["now", "Forwarding", "81-90", "sending <clock>", "to Sepolia"])

    def test_idle_and_a_newer_acceptance_from_the_tracker(self):
        rows = [dict(first=71, last=80, at=990, tx="0xa")]
        got = self.run_flight(rows, dict(state="idle", prev=dict(first=81, last=90, at=999, tx="0xb")))
        self.assertEqual(got, [["idle", "Forwarding", "idle", "nothing to forward", None], ["done", "Last accepted", "81-90", "2 of 2 · <clock>", "0xb"]])


class EezTotals(unittest.TestCase):
    def test_accepted_count_is_the_api_total_and_matches_name_their_window(self):
        e = read("eez_view.html")
        self.assertIn('put("tN", feedOk() ? int(G.batches ?? bs.length) : "–",', e)
        self.assertIn('f.checked < G.batches ? `${int(f.matches)} of the last ${int(f.checked)} ranges`', e)


class LagFromNodeHead(unittest.TestCase):
    def node(self, js):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        return json.loads(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout)

    def test_node_page_counts_behind_from_the_node_latest_block(self):
        src = read("index.html")
        fn = src[src.index("function proofFeet(){"):src.index("async function paintProofs(){")]
        js = """const els = {}, $ = k => els[k] = els[k] || {textContent:""}, int = n => String(n);
let S = {last:{block:49723035}}, PF = {head:49723032, proved_through:49723020, settled_through:49723010};
%s
proofFeet(); console.log(JSON.stringify([els.kProvedF.textContent, els.kSettledF.textContent]));""" % fn
        self.assertEqual(self.node(js), ["15 blocks behind the head", "25 blocks behind the head"])
        self.assertIn("  proofFeet();", src[src.index("function render(){"):])

    def test_proofs_head_follows_the_in_flight_latest_block(self):
        src = read("proofs_view.html")
        fn = src[src.index("function heroFlight(d){"):src.index("// table rows take the same in-flight facts")]
        js = """let F = {ranges:{items:[], panels:{blocks:{tip:49723037, tip_at:1000}}}};
%s
const d = {head:49723035, node_head:49723035, head_ts:990};
const ch = heroFlight(d), d2 = {head:49723040, node_head:49723040};
console.log(JSON.stringify([ch, d.head, d.node_head, d.head_ts, heroFlight(d2), d2.head]));""" % fn
        self.assertEqual(self.node(js), [True, 49723037, 49723037, 1000, False, 49723040])
        self.assertIn("D.head > b.tip ? Object.assign({}, R.panels, {blocks:Object.assign({}, b, {tip:D.head", src)


class SmallFixes(unittest.TestCase):
    def test_verify_names_the_standalone_verifier_and_lane_time_stays_whole(self):
        p, ui = read("proofs_view.html"), read("ui.js")
        self.assertIn('"the standalone range verifier on Sepolia holds the expected keys"', p)
        self.assertNotRegex(p, r'"the range verifier on Sepolia|`the range verifier differs|"compare the range verifier')
        self.assertIn('[" in ", h("span", {class:"nw"}, secs(l.ms))]', ui)
        self.assertIn(".ip .lane .nw{white-space:nowrap}", read("ui.css"))

    def test_not_settled_key_only_when_something_is_unsettled(self):
        self.assertIn('...(t.settled_blocks < t.blocks ? [h("span", null, h("i", {class:"box", style:"background:var(--rule)"}), "not settled")] : [])', read("proofs_view.html"))
