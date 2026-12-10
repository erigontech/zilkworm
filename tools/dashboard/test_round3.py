#!/usr/bin/env python3
"""Mono numerals, live green, log layout, logo, chart containers, three-state theme: python3 -m unittest test_round3."""
import hashlib, json, os, re, shutil, subprocess, sys, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import node_dashboard as nd  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PAGES = ("index.html", "proofs_view.html", "eez_view.html")


def read(name):
    with open(os.path.join(HERE, name)) as f:
        return f.read()


def styles():
    """ui.css plus every page's own style block."""
    out = [("ui.css", read("ui.css"))]
    for p in PAGES:
        out += [(p, b) for b in re.findall(r"<style>(.*?)</style>", read(p), re.S)]
    return out


def rule(css, selector):
    m = re.search(r"(?:^|[}\n,])\s*" + re.escape(selector) + r"\s*[,{][^{}]*?\{?([^{}]*)\}", css)
    return m.group(1) if m else None


class MonoNumerals(unittest.TestCase):
    def test_digits_borrow_mono_inside_any_text(self):
        css = read("ui.css")
        faces = re.findall(r'@font-face\{font-family:"Num";src:url\(/fonts/(ibm-plex-mono-\d+)\.woff2\)[^}]*unicode-range:([^;}]+)', css)
        self.assertEqual({f for f, _ in faces}, {"ibm-plex-mono-400", "ibm-plex-mono-500", "ibm-plex-mono-600"})
        for _, ur in faces:
            self.assertIn("U+0030-0039", ur)
            self.assertIn("U+0025", ur)
        for var in ("--sans", "--serif"):
            self.assertRegex(css, var + r':"Num",')
        self.assertRegex(css, r'--mono:"Plex Mono"')

    def test_no_font_family_outside_the_three_tokens(self):
        # a raw family would skip the Num face and draw proportional digits
        for name, css in styles():
            body = re.sub(r"@font-face\{[^}]*\}", "", css)
            body = re.sub(r"--(serif|sans|mono):[^;]+;", "", body)
            for decl in re.findall(r"font(?:-family)?:([^;}]+)", body):
                fams = re.findall(r'"[^"]+"|\b(?:serif|sans-serif|monospace|Georgia|system-ui|ui-monospace)\b', re.sub(r"var\(--\w+\)", "", decl))
                self.assertFalse(fams, f"{name}: font:{decl}")
        for name in PAGES + ("ui.js",):
            self.assertNotRegex(read(name), r"style[^>\n]*(font-family|font:)", name)

    def test_every_figure_element_is_set_in_mono(self):
        u, css = read("ui.js"), read("ui.css")
        figs = [x.strip() for x in re.search(r'const FIGS = "([^"]+)"', u).group(1).split(",")]
        self.assertEqual(set(figs), {".display", ".fig .v", ".trk .mk b", ".share b", ".cpuv"})
        allcss = css + "".join(b for _, b in styles()[1:])
        for sel in figs:
            decls = re.findall(r"(?:^|[}\n])\s*(?:[^{}]*,\s*)?" + re.escape(sel.replace(".cpuv", ".tt .cpuv") if sel == ".cpuv" else sel) + r"\s*(?:,[^{}]*)?\{([^}]*)\}", allcss)
            self.assertTrue(any("var(--mono)" in d for d in decls), sel)
        self.assertRegex(css, r"svg text\{font:[^}]*var\(--mono\)")
        for p in PAGES:
            for cls in re.findall(r'class="(display|v)"', read(p)):
                self.assertIn("." + cls if cls == "display" else ".fig .v", figs, p)
        # ledger, log and table numbers stay mono as well
        for sel in ("table.ledger td.tm", "table.tt td.v", ".pct td", ".mb", ".mend .clock"):
            self.assertRegex(css, re.escape(sel) + r"\{[^}]*var\(--mono\)", sel)

    def test_large_figures_tuned(self):
        css = read("ui.css")
        self.assertRegex(css, r"\.display\{font:500 [^}]*var\(--mono\);letter-spacing:-\.0\d+em")
        self.assertRegex(css, r"\.sep\{margin:0 -\.\d+em\}")
        self.assertIn('h("span", {class:"sep"', read("ui.js"))


class LiveGreen(unittest.TestCase):
    def test_token_in_both_themes_and_used_for_live_state(self):
        css = read("ui.css")
        light, dark = css[css.index(":root{"):css.index("}", css.index(":root{"))], css[css.index('[data-theme="dark"]{'):]
        self.assertRegex(light, r"--live:#[0-9A-F]{6}")
        self.assertRegex(dark[:dark.index("}")], r"--live:#[0-9A-F]{6}")
        self.assertRegex(css, r"\.pill\.good\{[^}]*var\(--live\)")
        self.assertRegex(css, r"\.pill\.good i\{background:var\(--live\)")
        self.assertRegex(css, r"\.cap\.live\{[^}]*var\(--live\)")
        self.assertRegex(css, r"\n\.upd::before\{[^}]*var\(--live\)")
        self.assertIn('h("span", {class:"cap" + (o.live ? " live" : "")}', read("ui.js"))
        # no failure highlighting: warning and critical pills stay off green and off alarm fills
        self.assertNotRegex(css, r"\.pill\.(warning|critical)\{[^}]*background")


class Logs(unittest.TestCase):
    def test_note_sits_under_the_toolbar_above_the_lines(self):
        p = read("index.html")
        logs = p[p.index('id="v-logs"'):p.index("</main>")]
        order = [logs.index(x) for x in ('id="lsrc"', 'id="lbar"', 'id="lmeta"', 'id="loglist"')]
        self.assertEqual(order, sorted(order))
        meta = logs[logs.index('id="lmeta"'):logs.index('id="loglist"')]
        self.assertIn('id="lcount"', meta)
        self.assertIn("newest at the bottom", p)
        self.assertNotIn("lfoot", p)

    def test_sheet_fills_the_viewport_and_scrolls_inside(self):
        p = read("index.html")
        self.assertRegex(p, r"body\.logsview\{height:100vh;height:100dvh;overflow:hidden;display:flex;flex-direction:column\}")
        self.assertRegex(p, r"body\.logsview>main\{flex:1 1 auto;min-height:0")
        self.assertRegex(p, r"body\.logsview #v-logs\{flex:1 1 auto;min-height:0")
        self.assertRegex(p, r"\.sheet\{flex:1 1 auto;min-height:0;overflow-y:auto")
        self.assertIn('document.body.classList.toggle("logsview", view === "logs")', p)
        self.assertNotIn("--sheet-h", p)
        self.assertIn("const stick = reset || atBottom()", p)

    def test_time_column_fixed_width_and_level_colours(self):
        p = read("index.html")
        self.assertRegex(p, r"\.lr\{display:grid;grid-template-columns:8ch ")
        self.assertIn('return h("span", {class:"t", title:t ? t + " UTC" : null}, t || "");', p)
        for lv, tok in (("info", "--info"), ("warn", "--warn"), ("error", "--crit")):
            self.assertRegex(p, rf"\.lr\.{lv} \.lv\{{color:var\({tok}\)")
        self.assertNotRegex(p, r"\.lr\.(info|warn|error)[^{]*\{[^}]*background")
        css = read("ui.css")
        for tok in ("--info", "--warn", "--crit"):
            self.assertEqual(len(re.findall(tok + r":#[0-9A-F]{6}", css)), 2, tok)


class Logo(unittest.TestCase):
    SHA = {"zilkworm-logo.svg": "158ca35c2feb662b02d8f0db503f3bdbcf4afaa8dd5a8263b3334bc4a3f2ec8d",
           "zilkworm-logo-white.svg": "9f265670fecc8f0b7ee7b7fd47761804296f934034aeae26f3b66f7689c824ec"}

    def test_logo_in_the_top_bar_unaltered(self):
        u, css = read("ui.js"), read("ui.css")
        for name, sha in self.SHA.items():
            with open(os.path.join(HERE, name), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), sha, name)
            self.assertIn(f'src:"/{name}"', u)
            self.assertIn("/" + name, nd.STATIC)
        self.assertIn('alt:"Zilkworm"', u)
        self.assertIn('[data-theme="dark"] .brand .logo-d{display:block}', css)
        self.assertNotIn('h("b", null, "Zilkworm")', u)


class Containers(unittest.TestCase):
    def test_charts_sit_in_rounded_panels(self):
        css = read("ui.css")
        box = re.search(r"\.box,\.charts figure\{([^}]*)\}", css).group(1)
        for want in ("background:var(--panel)", "border:1px solid var(--edge)", "border-radius:14px"):
            self.assertIn(want, box)
        self.assertRegex(css, r"\.charts\{display:grid;[^}]*gap:16px")
        for p, cls, n in (("proofs_view.html", "charts", 3), ("eez_view.html", "charts two", 2)):
            src = read(p)
            charts = src[src.index(f'<div class="{cls}">'):]
            self.assertEqual(charts[:charts.index("</div>\n  </section>")].count("<figure>"), n, p)
        ov = read("index.html")
        for h2 in ("rbH", "sysH", "stH", "txH", "errH"):
            self.assertIn(f'<section class="sec box" aria-labelledby="{h2}">', ov)


class UpdatedBesideStatus(unittest.TestCase):
    def test_age_follows_the_status_pill_on_every_page(self):
        kicks = {"index.html": r'<span class="cap">Node · execution</span><span class="pill idle" id="status" role="status"><i></i>Loading</span><span class="upd"></span></div>',
                 "proofs_view.html": r'<span class="cap">Proofs</span><span class="pill" id="pill"><i></i>Loading</span><span class="upd"></span>',
                 "eez_view.html": r'<span class="cap">EEZ</span><span class="pill" id="pill"><i></i>Loading</span><span class="upd"></span>'}
        for p, want in kicks.items():
            self.assertIn(want, read(p), p)
        self.assertIn('<p class="utc">Times are UTC <span class="upd"></span></p>', read("index.html"))

    def test_top_bar_has_no_age_and_stale_is_neutral(self):
        u, css = read("ui.js"), read("ui.css")
        shell = u[u.index("function shell("):u.index("function updated(")]
        self.assertNotIn("upd", shell)
        self.assertIn('document.querySelectorAll("main .upd")', u)
        self.assertIn('(stale ? "Last update " : "Updated ") + ago(age)', u)
        self.assertNotIn("Stale,", u)
        for decl in re.findall(r"\.upd[^{]*\{([^}]*)\}", css):
            self.assertNotRegex(decl, r"--(warn|crit)")
        self.assertRegex(css, r"\.upd\.stale::before,\.upd\.wait::before\{background:var\(--rule2\)\}")


class Theme(unittest.TestCase):
    def test_three_states_in_the_source(self):
        u = read("ui.js")
        self.assertIn('const THEMES = [["auto", "Auto"], ["light", "Light"], ["dark", "Dark"]], THEME_KEY = "zdash.b.theme";', u)
        self.assertIn(': "auto";', u)
        self.assertIn('sysDark.addEventListener("change", () => { if (mode === "auto") applyTheme("auto"); });', u)
        self.assertIn("store.set(THEME_KEY, n); applyTheme(n);", u)

    def test_one_icon_button_cycles_auto_light_dark(self):
        u = read("ui.js")
        self.assertIn('h("button", {class:"themes", id:"theme", type:"button"})', u)
        self.assertIn('$("theme").onclick = cycleTheme;', u)
        self.assertNotIn('role:"group", "aria-label":"Theme"', u)
        self.assertIn("b.replaceChildren(svgIcon(ICON[m]));", u)
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        js = """
const attrs = {}, saved = [], btn = {dataset:{}, attrs:{}, kids:[], setAttribute(k, v){ this.attrs[k] = v; }, replaceChildren(...k){ this.kids = k; }};
const el = () => ({setAttribute(){}, append(){}, appendChild(){}, classList:{toggle(){}, add(){}}, style:{}, dataset:{}, innerHTML:""});
Object.assign(globalThis, {window:globalThis, location:{search:""}, addEventListener(){}, setInterval:() => 0,
  matchMedia:() => ({matches:false, addEventListener(){}}), localStorage:{getItem:() => null, setItem:(k, v) => saved.push(v)},
  document:{getElementById:k => k === "theme" ? btn : null, createElement:el, createElementNS:el, querySelectorAll:() => [],
    documentElement:{setAttribute:(k, v) => attrs[k] = v, getAttribute:k => attrs[k] ?? null, dataset:{}}}});
%s
UI.applyTheme(UI.mode);
const out = [[UI.mode, attrs["data-theme"], btn.attrs["aria-label"], btn.title, btn.kids.length]];
for (let i = 0; i < 3; i++){ UI.cycleTheme(); out.push([UI.mode, attrs["data-theme"], btn.attrs["aria-label"], btn.title, btn.kids.length]); }
console.log(JSON.stringify({out, saved}));
""" % read("ui.js")
        got = json.loads(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout)
        self.assertEqual([o[:2] for o in got["out"]], [["auto", "light"], ["light", "light"], ["dark", "dark"], ["auto", "light"]])
        self.assertEqual(got["saved"], ["light", "dark", "auto"])
        self.assertEqual([o[2] for o in got["out"]], ["Theme: Auto (follows the system). Switch to Light", "Theme: Light. Switch to Dark",
                                                       "Theme: Dark. Switch to Auto", "Theme: Auto (follows the system). Switch to Light"])
        self.assertTrue(all(o[2] == o[3] and o[4] == 1 for o in got["out"]))

    def run_ui(self, stored, dark, search=""):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not installed")
        js = """
const attrs = {}, listeners = [];
const el = () => ({setAttribute(){}, append(){}, appendChild(){}, classList:{toggle(){}, add(){}}, style:{}, dataset:{}});
const mq = {matches:%s, addEventListener(t, f){ listeners.push(f); }};
Object.assign(globalThis, {window:globalThis, location:{search:%s}, addEventListener(){}, setInterval:() => 0, matchMedia:() => mq,
  localStorage:{getItem:k => k === "zdash.b.theme" ? %s : null, setItem(){}},
  document:{getElementById:() => null, createElement:el, createElementNS:el, querySelectorAll:() => [],
    documentElement:{setAttribute:(k, v) => attrs[k] = v, getAttribute:k => attrs[k] ?? null, dataset:{}}}});
%s
const out = [UI.mode, attrs["data-theme"]];
mq.matches = !mq.matches; listeners.forEach(f => f());
out.push(attrs["data-theme"]);
console.log(JSON.stringify(out));
""" % (json.dumps(dark), json.dumps(search), json.dumps(stored), read("ui.js"))
        return json.loads(subprocess.run([node, "-e", js], capture_output=True, text=True, check=True).stdout)

    def test_auto_is_the_default_and_follows_the_system_live(self):
        self.assertEqual(self.run_ui(None, True), ["auto", "dark", "light"])
        self.assertEqual(self.run_ui(None, False), ["auto", "light", "dark"])
        self.assertEqual(self.run_ui("auto", False), ["auto", "light", "dark"])

    def test_light_and_dark_stick_when_the_system_changes(self):
        self.assertEqual(self.run_ui("light", True), ["light", "light", "light"])
        self.assertEqual(self.run_ui("dark", False), ["dark", "dark", "dark"])
        self.assertEqual(self.run_ui("auto", False, "?theme=dark"), ["dark", "dark", "dark"])
        self.assertEqual(self.run_ui("bogus", False), ["auto", "light", "dark"])


if __name__ == "__main__":
    unittest.main()
