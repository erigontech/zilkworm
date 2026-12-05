/* Shared UI kit for the node, proving and gno-proofs pages. Text always goes in as text nodes. */
"use strict";
window.__uiErrors = [];
addEventListener("error", e => window.__uiErrors.push(String(e.message)));
addEventListener("unhandledrejection", e => window.__uiErrors.push(String(e.reason)));
const U = (() => {
  const NS = "http://www.w3.org/2000/svg";
  const store = {get(k){ try { return localStorage.getItem(k); } catch (e) { return null; } }, set(k, v){ try { localStorage.setItem(k, v); } catch (e) {} }};

  function h(tag, attrs, ...kids){
    const e = document.createElement(tag);
    for (const k in (attrs || {})) {
      const v = attrs[k];
      if (v == null || v === false) continue;
      if (k === "class") e.className = v; else if (k === "style") e.style.cssText = v;
      else if (k.startsWith("on")) e[k] = v; else e.setAttribute(k, v === true ? "" : v);
    }
    for (const c of kids.flat(3)) if (c != null && c !== false) e.append(c);
    return e;
  }
  function s(tag, attrs, parent, text){
    const e = document.createElementNS(NS, tag);
    for (const k in (attrs || {})) if (attrs[k] != null) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    if (parent) parent.appendChild(e);
    return e;
  }
  const clear = e => { e.replaceChildren(); return e; };

  // icons: 16px grid, currentColor
  const ICONS = {
    check: '<path d="M3.5 8.4l2.9 2.9 6.1-6.6" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
    cross: '<path d="M4.3 4.3l7.4 7.4M11.7 4.3l-7.4 7.4" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>',
    alert: '<path d="M8 2.2l6.4 11.3H1.6z" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"/><path d="M8 6.4v3.3" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"/><circle cx="8" cy="11.6" r=".95" fill="currentColor"/>',
    dot: '<circle cx="8" cy="8" r="4" fill="currentColor"/>',
    ring: '<circle cx="8" cy="8" r="4.6" fill="none" stroke="currentColor" stroke-width="1.7"/>',
    half: '<circle cx="8" cy="8" r="4.6" fill="none" stroke="currentColor" stroke-width="1.7"/><path d="M8 3.4a4.6 4.6 0 010 9.2z" fill="currentColor"/>',
    minus: '<path d="M3.5 8h9" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>',
    down: '<path d="M8 3v9.5M3.8 8.4L8 12.6l4.2-4.2" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>',
    up: '<path d="M8 13V3.5M3.8 7.6L8 3.4l4.2 4.2" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>',
    pause: '<path d="M5.5 3.5v9M10.5 3.5v9" stroke="currentColor" stroke-width="2" stroke-linecap="round"/>',
    info: '<circle cx="8" cy="8" r="6.3" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 7.2v4" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/><circle cx="8" cy="4.9" r=".95" fill="currentColor"/>',
    copy: '<rect x="5.3" y="5.3" width="8" height="8" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M10.7 3.6V3.2a1.2 1.2 0 00-1.2-1.2H3.4a1.2 1.2 0 00-1.2 1.2v6.1a1.2 1.2 0 001.2 1.2h.4" fill="none" stroke="currentColor" stroke-width="1.4"/>',
    ext: '<path d="M9.5 2.5h4v4M13.5 2.5L7.5 8.5M12 9.5v3a1 1 0 01-1 1H3.5a1 1 0 01-1-1V5a1 1 0 011-1h3" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>',
    sun: '<circle cx="8" cy="8" r="3" fill="currentColor"/><g stroke="currentColor" stroke-width="1.4" stroke-linecap="round"><path d="M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M3.4 12.6l1.1-1.1M11.5 4.5l1.1-1.1"/></g>',
    moon: '<path d="M13 9.5A5.5 5.5 0 016.5 3a5.5 5.5 0 106.5 6.5z" fill="currentColor"/>',
    auto: '<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 2a6 6 0 010 12z" fill="currentColor"/>',
    spin: '<path d="M8 2.2a5.8 5.8 0 105.8 5.8" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>'
  };
  function icon(k, cls){ const e = s("svg", {viewBox:"0 0 16 16", "aria-hidden":"true", class:cls || null}); e.innerHTML = ICONS[k] || ""; return e; }

  // badges: one shape + one word per state
  const BADGE = {
    real:["real","dot","REAL"], mock:["mock","half","MOCK"], fake:["fake","half","FAKE"], mixed:["mock","half","MIXED"],
    match:["good","check","match"], verified:["good","check","verified"], ok:["good","check","ok"], done:["good","check","done"],
    mismatch:["bad","cross","MISMATCH"], failed:["bad","cross","failed"], open:["bad","alert","open"],
    pending:["idle","ring","pending"], checking:["idle","ring","checking"], resolved:["idle","check","resolved"], idle:["idle","ring","idle"],
    missed:["serious","minus","missed"], warn:["warn","alert","warning"], running:["info","spin","running"], info:["info","info",""],
    behind:["bad","down","FALLING BEHIND"], keeping:["good","check","keeping up"], unknown:["idle","ring","not available"]
  };
  function badge(kind, text, o = {}){
    const d = BADGE[kind] || ["idle", "ring", kind];
    return h("span", {class:"badge " + d[0] + (o.lg ? " lg" : "") + (o.pulse ? " pulse" : ""), title:o.title || null}, icon(o.icon || d[1]), text != null ? text : d[2]);
  }
  const kindBadge = (mock, o) => badge(mock ? "mock" : "real", null, o);

  // formatting
  const NA = (t = "not available") => h("span", {class:"na"}, t);
  const n = (v, d = 0) => v == null || !isFinite(v) ? "not available" : Number(v).toLocaleString("en-US", {minimumFractionDigits:d, maximumFractionDigits:d});
  const num = (v, d = 0) => v == null || !isFinite(v) ? NA() : n(v, d);
  const ms = v => v == null || !isFinite(v) ? NA() : msText(v);
  const msText = v => v == null ? "not available" : v < 1000 ? n(v) + " ms" : v < 60000 ? n(v / 1000, v < 10000 ? 2 : 1) + " s" : Math.floor(v / 60000) + " min " + String(Math.round(v % 60000 / 1000)).padStart(2, "0") + " s";
  const pct = (v, d = 1) => v == null || !isFinite(v) ? NA() : n(v * 100, d) + "%";
  const compact = v => v == null ? "–" : Math.abs(v) >= 1e9 ? n(v / 1e9, 1) + "B" : Math.abs(v) >= 1e6 ? n(v / 1e6, Math.abs(v) >= 1e7 ? 0 : 1) + "M" : Math.abs(v) >= 1e4 ? n(v / 1e3, 0) + "K" : n(v);
  const bytes = b => b == null ? NA() : b < 1024 ? n(b) + " B" : b < 1048576 ? n(b / 1024, 1) + " KiB" : b < 1073741824 ? n(b / 1048576, 1) + " MiB" : n(b / 1073741824, 2) + " GiB";
  const age = sec => sec == null || !isFinite(sec) ? "not available" : sec < 90 ? Math.max(0, Math.round(sec)) + " s" : sec < 5400 ? Math.round(sec / 60) + " min" : sec < 172800 ? n(sec / 3600, 1) + " h" : n(sec / 86400, 1) + " d";
  const ago = (t, now = Date.now() / 1000) => t == null ? NA() : h("span", {title:when(t)}, age(now - t) + " ago");
  const when = t => t == null ? "not available" : new Date(t * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
  const clock = t => t == null ? "–" : new Date(t * 1000).toLocaleTimeString([], {hour12:false});

  // hashes with copy
  async function copyText(t){
    try { await navigator.clipboard.writeText(t); return true; } catch (e) {
      const ta = h("textarea", {style:"position:fixed;opacity:0;top:0;left:0"}); ta.value = t; document.body.append(ta); ta.select();
      let ok = false; try { ok = document.execCommand("copy"); } catch (e2) {} ta.remove(); return ok;
    }
  }
  function copyBtn(value, label){
    const b = h("button", {class:"copy", type:"button", title:"Copy " + (label || "value"), "aria-label":"Copy " + (label || "value")}, icon("copy"));
    b.onclick = async ev => { ev.preventDefault(); ev.stopPropagation(); const ok = await copyText(value); b.classList.toggle("done", ok); b.replaceChildren(icon(ok ? "check" : "cross")); setTimeout(() => { b.classList.remove("done"); b.replaceChildren(icon("copy")); }, 1200); };
    return b;
  }
  function hash(v, o = {}){
    if (!v) return NA();
    const head = o.head || 10, tail = o.tail == null ? 6 : o.tail;
    const t = v.length > head + tail + 2 ? v.slice(0, head) + "…" + (tail ? v.slice(-tail) : "") : v;
    const inner = o.href ? h("a", {href:o.href, title:v, target:o.ext ? "_blank" : null, rel:o.ext ? "noopener noreferrer" : null}, t) : h("span", {title:v}, t);
    return h("span", {class:"hash"}, inner, o.ext ? icon("ext") : null, o.copy === false ? null : copyBtn(v, o.label || "hash"));
  }
  const full = v => v ? h("span", {class:"full"}, v, " ", copyBtn(v)) : NA();

  // tables: cols [{t, n, u, cls}], rows [[cell...]] or {cells, cls}
  function table(cols, rows, o = {}){
    if (!rows.length) return h("div", {class:"empty"}, o.empty || "Nothing to show.");
    const head = h("tr", null, cols.map(c => h("th", {class:(c.n ? "n " : "") + (c.cls || ""), scope:"col", title:c.title || null}, c.t, c.u ? h("span", {class:"u"}, " (" + c.u + ")") : null)));
    const body = h("tbody", null, rows.map(r => {
      const cells = Array.isArray(r) ? r : r.cells;
      return h("tr", {class:Array.isArray(r) ? null : r.cls}, cells.map((v, i) => h("td", {class:((cols[i] || {}).n ? "n " : "") + ((cols[i] || {}).cls || "")}, v == null ? NA() : v)));
    }));
    return h("div", {class:"tablewrap" + (o.tall ? " tall" : ""), style:o.max ? "max-height:" + o.max + "px" : null}, h("table", null, h("thead", null, head), body));
  }
  const kv = pairs => h("div", {class:"kv"}, pairs.filter(Boolean).flatMap(([k, v]) => [h("div", null, k), h("div", null, v == null ? NA() : v)]));
  function tile(o){
    return h("section", {class:"card tile " + (o.cls || "c3") + (o.hero ? " hero" : "") + (o.state ? " " + o.state : ""), "aria-label":o.aria || null},
      h("div", {class:"lab"}, o.lab, o.badge || null),
      o.val === "" ? null : h("div", {class:"val"}, o.val == null ? NA() : o.val, o.unit ? h("small", null, o.unit) : null),
      o.body || null, h("div", {class:"sub"}, o.sub || " "));
  }
  function card(title, o = {}, ...kids){
    return h("section", {class:"card " + (o.cls || ""), id:o.id || null},
      title ? h("div", {class:"cardhead"}, h("h2", null, title), o.sub ? h("span", {class:"sub"}, o.sub) : null, o.tools ? h("div", {class:"tools"}, o.tools) : null) : null, kids);
  }

  // provers: identity follows the entity, fixed slot and marker shape
  const PROVERS = {"zilkworm":{slot:1, shape:"circle", short:"mock emulator"}, "zilkworm-zisk":{slot:2, shape:"square", short:"ZisK"}, "zilkworm-airbender":{slot:3, shape:"triangle", short:"Airbender"}};
  const extra = [];
  function prover(id){
    if (PROVERS[id]) return PROVERS[id];
    if (!extra.includes(id)) extra.push(id);
    return {slot:Math.min(6, 4 + extra.indexOf(id)), shape:["diamond", "circle", "square"][extra.indexOf(id) % 3], short:id};
  }
  const color = slot => "var(--s" + slot + ")";
  function marker(shape, x, y, r, fill, parent, ring){
    const st = "fill:" + fill + (ring ? ";stroke:var(--surface);stroke-width:1.5" : "");
    if (shape === "square") return s("rect", {x:x - r * .9, y:y - r * .9, width:r * 1.8, height:r * 1.8, rx:1, style:st}, parent);
    if (shape === "triangle") return s("path", {d:`M${x} ${y - r * 1.15}L${x + r * 1.1} ${y + r * .8}L${x - r * 1.1} ${y + r * .8}Z`, style:st}, parent);
    if (shape === "diamond") return s("path", {d:`M${x} ${y - r * 1.2}L${x + r * 1.2} ${y}L${x} ${y + r * 1.2}L${x - r * 1.2} ${y}Z`, style:st}, parent);
    return s("circle", {cx:x, cy:y, r, style:st}, parent);
  }
  function key(shape, fill, kind){
    const e = s("svg", {viewBox:"0 0 14 14", width:14, height:14, "aria-hidden":"true"});
    if (kind === "line") s("path", {d:"M1 7h12", style:"stroke:" + fill + ";stroke-width:2;stroke-linecap:round"}, e);
    else if (kind === "rect") s("rect", {x:1.5, y:2.5, width:11, height:9, rx:2, style:"fill:" + fill}, e);
    else marker(shape, 7, 7, 4.2, fill, e);
    return h("span", {class:"key"}, e);
  }
  const proverKey = id => { const p = prover(id); return key(p.shape, color(p.slot)); };
  const proverName = id => h("span", {class:"badges", style:"flex-wrap:nowrap;white-space:nowrap"}, proverKey(id), h("span", null, id));

  // theme
  const THEMES = ["auto", "light", "dark"];
  const qTheme = new URLSearchParams(location.search).get("theme");
  let theme = THEMES.includes(qTheme) ? qTheme : store.get("ui.theme") || "auto";
  function applyTheme(){
    if (theme === "auto") document.documentElement.removeAttribute("data-theme"); else document.documentElement.setAttribute("data-theme", theme);
    const b = document.getElementById("themeBtn");
    if (b) { b.replaceChildren(icon(theme === "dark" ? "moon" : theme === "light" ? "sun" : "auto"), theme === "auto" ? "Auto" : theme === "light" ? "Light" : "Dark"); b.title = "Theme: " + theme + " (click to change)"; }
    dispatchEvent(new Event("themechange"));
  }
  applyTheme();

  // header shared by the three pages
  const DEV = ["8690", "8691", "8693"].includes(location.port);
  const SITES = [["node", "Node", DEV ? 8690 : 8590], ["proving", "Proving", DEV ? 8691 : 8591], ["proofs", "Proofs", DEV ? 8693 : 8592]];
  function header(o){
    const nav = h("nav", {class:"pnav", "aria-label":"Pages"}, (o.nav || []).map(([href, label]) => h("a", {href}, label)));
    const sites = h("nav", {class:"sites", "aria-label":"Dashboards"}, SITES.map(([id, label, port]) =>
      h("a", {href:location.protocol + "//" + location.hostname + ":" + port + "/", "data-site":id, "aria-current":id === o.site ? "page" : null, title:label + " dashboard, port " + port}, label)));
    const live = h("span", {class:"live", role:"status"}, h("i"), h("span", null, "connecting"));
    const tb = h("button", {class:"btn", id:"themeBtn", type:"button"});
    tb.onclick = () => { theme = THEMES[(THEMES.indexOf(theme) + 1) % 3]; store.set("ui.theme", theme); applyTheme(); };
    const bar = h("header", {class:"bar"}, h("div", {class:"bar-in"},
      h("a", {class:"brand", href:"/"}, h("span", {class:"mark", "aria-hidden":"true"}, o.mark), h("span", null, h("b", null, o.title), h("span", {id:"brandSub"}, o.sub || ""))),
      nav, h("div", {class:"right"}, o.right || null, live, sites, tb)));
    document.body.prepend(bar);
    applyTheme();
    function markNav(path){ for (const a of nav.querySelectorAll("a")) { const on = o.isCurrent ? o.isCurrent(a.getAttribute("href"), path) : a.getAttribute("href") === path; if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); } }
    let last = 0, fails = 0;
    setInterval(() => paint(), 1000);
    function paint(){
      const sec = last ? (Date.now() - last) / 1000 : null;
      live.className = "live" + (fails > 1 ? " down" : sec != null && sec > 20 ? " stale" : "");
      live.lastChild.textContent = fails > 1 ? "offline, retrying" : sec == null ? "connecting" : "updated " + age(sec) + " ago";
    }
    const port = (id, p) => { const a = sites.querySelector("[data-site=\"" + id + "\"]"); if (a && !DEV) a.href = location.protocol + "//" + location.hostname + ":" + p + "/"; };
    return {markNav, port, ok(){ last = Date.now(); fails = 0; paint(); }, fail(){ fails++; paint(); }, sub(t){ document.getElementById("brandSub").textContent = t; }};
  }

  // tooltip
  let tipEl = null;
  function tip(head, rows, x, y){
    if (!tipEl) { tipEl = h("div", {class:"tooltip", role:"tooltip"}); document.body.append(tipEl); }
    if (head == null) { tipEl.style.display = "none"; return; }
    tipEl.replaceChildren(h("div", {class:"th"}, head), rows.map(r => h("div", {class:"tr"}, r.k ? h("span", {class:"k", style:"background:" + r.k}) : null, h("b", null, r.v), h("span", {class:"l"}, r.l || ""))));
    tipEl.style.display = "block";
    tipEl.style.left = Math.max(8, Math.min(innerWidth - tipEl.offsetWidth - 8, x + 14)) + "px";
    tipEl.style.top = Math.max(8, Math.min(innerHeight - tipEl.offsetHeight - 8, y + 14)) + "px";
  }
  const hideTip = () => tip(null);

  function niceTicks(lo, hi, count = 4){
    if (!(hi > lo)) hi = lo + 1;
    const raw = (hi - lo) / count, p = Math.pow(10, Math.floor(Math.log10(raw))), m = raw / p;
    const step = (m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10) * p;
    const a = Math.floor(lo / step + 1e-9) * step, b = Math.ceil(hi / step - 1e-9) * step, t = [];
    for (let v = a; v <= b + step / 1e6; v += step) t.push(+v.toFixed(6));
    return {lo:a, hi:b, ticks:t, step};
  }

  // xy chart: dots, spans (x..x2) or lines; nearest-point hover, arrow keys, legend toggles
  function xy(fig, o){
    const hidden = new Set(o.hidden || []);
    const legend = o.legendEl;
    let pts = [];
    function draw(){
      const svg = s("svg", {role:"img", "aria-label":o.aria || o.title || "chart"});
      const W = Math.max(280, fig.clientWidth || 600), H = o.height || 220, L = o.left || 50, R = o.right || 16, T = 10, B = 26;
      svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.setAttribute("height", H);
      const vis = o.series.filter(x => !hidden.has(x.id));
      const all = vis.flatMap(x => x.points);
      pts = [];
      if (!all.length) { s("text", {x:L, y:H / 2}, svg, o.empty || "No data to plot."); fig.replaceChildren(svg); return; }
      const xs = all.flatMap(p => p.x2 != null ? [p.x, p.x2] : [p.x]), ys = all.map(p => p.y).filter(v => v != null);
      const xlo = o.xmin != null ? o.xmin : Math.min(...xs), xhi = o.xmax != null ? o.xmax : Math.max(...xs);
      let ymax = Math.max(...ys, ...(o.refs || []).map(r => r.y || 0)); if (o.ycap) ymax = Math.min(ymax, o.ycap);
      const yt = niceTicks(o.ymin != null ? o.ymin : 0, ymax * 1.04 || 1, o.yticks || 4);
      const pw = W - L - R, ph = H - T - B, xspan = Math.max(1e-9, xhi - xlo);
      let X = v => L + (xspan ? pw * (v - xlo) / xspan : pw / 2), clusters = null;
      const Y = v => T + ph - ph * (Math.min(v, yt.hi) - yt.lo) / (yt.hi - yt.lo);
      if (o.gaps) {
        // collapse empty stretches of x into a fixed break so separate runs stay readable
        const u = [...new Set(xs)].sort((a, b) => a - b), thr = Math.max(o.gaps, xspan * .02);
        clusters = [[u[0], u[0]]];
        for (const v of u.slice(1)) { const c = clusters[clusters.length - 1]; if (v - c[1] > thr) clusters.push([v, v]); else c[1] = v; }
        if (clusters.length > 1) {
          const BRK = 16, room = pw - BRK * (clusters.length - 1), wts = clusters.map(c => Math.max(c[1] - c[0], xspan * .004));
          const tw = wts.reduce((a, b) => a + b, 0); let acc = L;
          clusters.forEach((c, i) => { c.px0 = acc; c.pw = Math.max(10, room * wts[i] / tw); acc += c.pw + BRK; });
          const sc = (pw - BRK * (clusters.length - 1)) / clusters.reduce((a, c) => a + c.pw, 0); acc = L;
          clusters.forEach(c => { c.pw *= sc; c.px0 = acc; acc += c.pw + BRK; });
          X = v => { let c = clusters.find(c => v <= c[1]) || clusters[clusters.length - 1]; if (v < c[0]) c = clusters[Math.max(0, clusters.indexOf(c) - 1)];
            return c.px0 + (c[1] > c[0] ? c.pw * (Math.min(Math.max(v, c[0]), c[1]) - c[0]) / (c[1] - c[0]) : c.pw / 2); };
        } else clusters = null;
      }
      for (const v of yt.ticks) {
        s("line", {x1:L, x2:L + pw, y1:Y(v), y2:Y(v), style:"stroke:" + (v === yt.lo ? "var(--axis)" : "var(--grid)") + ";stroke-width:1"}, svg);
        s("text", {x:L - 8, y:Y(v) + 3.5, "text-anchor":"end"}, svg, (o.yfmt || compact)(v));
      }
      if (clusters) {
        let lastEnd = -Infinity;
        clusters.forEach((c, i) => {
          if (i) { const bx = c.px0 - 8; s("path", {d:`M${bx - 3} ${T + ph + 4}l3 -8M${bx + 1} ${T + ph + 4}l3 -8`, style:"stroke:var(--ink2);stroke-width:1"}, svg); }
          const label = (o.xfmt || compact)(c[0]), w = label.length * 6.2, x0 = c.px0;
          const xx = Math.min(x0, W - 2 - w);
          if (xx > lastEnd + 8) { s("text", {x:xx, y:H - 6, "text-anchor":"start"}, svg, label); lastEnd = xx + w; }
        });
      } else {
        const xt = o.xticks ? o.xticks(xlo, xhi, pw) : niceTicks(xlo, xhi, Math.max(2, Math.min(6, Math.floor(pw / 130)))).ticks.filter(v => v >= xlo && v <= xhi);
        xt.forEach(v => s("text", {x:X(v), y:H - 6, "text-anchor":"middle"}, svg, (o.xfmt || compact)(v)));
      }
      for (const r of (o.refs || [])) if (r.y != null && r.y <= yt.hi) {
        s("line", {x1:L, x2:L + pw, y1:Y(r.y), y2:Y(r.y), style:"stroke:var(--ink2);stroke-width:1;stroke-opacity:.55"}, svg);
        s("text", {x:L + pw - 2, y:Y(r.y) - 4, "text-anchor":"end"}, svg, r.label);
      }
      for (const sr of vis) {
        const col = sr.color, g = s("g", null, svg);
        if (o.line) {
          let d = "", run = 0;
          sr.points.forEach((p, i) => { if (p.y == null || (i && o.gap && o.gap(sr.points[i - 1], p))) { run = 0; if (p.y == null) return; } d += (run++ ? "L" : "M") + X(p.x).toFixed(1) + " " + Y(p.y).toFixed(1); });
          s("path", {d, style:`fill:none;stroke:${col};stroke-width:2;stroke-linejoin:round;stroke-linecap:round`}, g);
        }
        for (const p of sr.points) {
          if (p.y == null) continue;
          const cy = Y(p.y);
          if (p.x2 != null && p.x2 > p.x) {
            s("path", {d:`M${X(p.x)} ${cy}H${X(p.x2)}`, style:`stroke:${col};stroke-width:3;stroke-linecap:round`}, g);
            s("path", {d:`M${X(p.x)} ${cy - 4}v8M${X(p.x2)} ${cy - 4}v8`, style:`stroke:${col};stroke-width:1.5`}, g);
            pts.push({p, sr, cx:(X(p.x) + X(p.x2)) / 2, cy, x1:X(p.x), x2:X(p.x2)});
          } else {
            if (!o.line || o.markers) marker(sr.shape, X(p.x), cy, o.r || (all.length > 400 ? 2.6 : 3.4), col, g, all.length <= 400);
            pts.push({p, sr, cx:X(p.x), cy});
          }
        }
        if (o.endLabel && sr.points.length) { const lp = sr.points[sr.points.length - 1]; if (lp.y != null) { marker(sr.shape, X(lp.x), Y(lp.y), 4, col, g, true); s("text", {x:X(lp.x) + 8, y:Y(lp.y) + 4, class:"strong"}, g, o.endLabel(lp, sr)); } }
      }
      const hl = s("g", {visibility:"hidden"}, svg);
      const vline = s("line", {y1:T, y2:T + ph, style:"stroke:var(--ink2);stroke-width:1"}, hl);
      const ring = s("circle", {r:7, style:"fill:none;stroke:var(--ink);stroke-width:1.5"}, hl);
      const hit = s("rect", {x:L - 6, y:0, width:pw + 12, height:H, style:"fill:transparent;cursor:" + (o.href ? "pointer" : "crosshair")}, svg);
      pts.sort((a, b) => a.cx - b.cx);
      let cur = -1;
      const show = (i, cx, cy) => {
        cur = i;
        if (i < 0) { hl.setAttribute("visibility", "hidden"); hideTip(); return; }
        const q = pts[i]; hl.setAttribute("visibility", "visible");
        vline.setAttribute("x1", q.cx); vline.setAttribute("x2", q.cx); ring.setAttribute("cx", q.cx); ring.setAttribute("cy", q.cy);
        const r = svg.getBoundingClientRect(), sx = r.width / W;
        const t = o.tip(q.p, q.sr);
        tip(t.head, t.rows, cx != null ? cx : r.left + q.cx * sx, cy != null ? cy : r.top + q.cy * sx);
      };
      const nearest = (mx, my) => {
        let bi = -1, bd = Infinity;
        for (let i = 0; i < pts.length; i++) {
          const q = pts[i], dx = q.x1 != null ? (mx < q.x1 ? q.x1 - mx : mx > q.x2 ? mx - q.x2 : 0) : q.cx - mx, dy = q.cy - my, d = dx * dx + dy * dy * .35;
          if (d < bd) { bd = d; bi = i; }
        }
        return bd < 40 * 40 ? bi : -1;
      };
      hit.addEventListener("pointermove", e => { const r = svg.getBoundingClientRect(), sx = W / r.width; show(nearest((e.clientX - r.left) * sx, (e.clientY - r.top) * sx), e.clientX, e.clientY); });
      hit.addEventListener("pointerleave", () => show(-1));
      if (o.href) hit.addEventListener("click", () => { if (cur >= 0 && o.href(pts[cur].p)) location.href = o.href(pts[cur].p); });
      fig.onkeydown = e => {
        if (!pts.length) return;
        let i = cur < 0 ? pts.length - 1 : cur;
        if (e.key === "ArrowLeft") i = Math.max(0, i - 1); else if (e.key === "ArrowRight") i = Math.min(pts.length - 1, i + 1);
        else if (e.key === "Home") i = 0; else if (e.key === "End") i = pts.length - 1;
        else if (e.key === "Enter" && o.href && cur >= 0) { location.href = o.href(pts[cur].p); return; }
        else if (e.key === "Escape") { show(-1); return; } else return;
        e.preventDefault(); show(i);
      };
      fig.onblur = () => show(-1);
      fig.replaceChildren(svg);
    }
    fig.tabIndex = 0;
    fig.setAttribute("aria-label", (o.aria || "chart") + "; arrow keys step through the points");
    if (legend) {
      legend.replaceChildren(...o.series.map(sr => {
        const b = h("button", {type:"button", "aria-pressed":String(!hidden.has(sr.id)), title:"Show or hide " + sr.label}, key(sr.shape, sr.color, o.line && !o.markers ? "line" : null), sr.label + (sr.count != null ? " (" + n(sr.count) + ")" : ""));
        b.onclick = () => { if (hidden.has(sr.id)) hidden.delete(sr.id); else hidden.add(sr.id); b.setAttribute("aria-pressed", String(!hidden.has(sr.id))); draw(); };
        return b;
      }));
    }
    draw();
    return {draw};
  }

  // column chart, optionally stacked; bars <= 24px, 4px data-end, 2px surface gap
  function columns(fig, o){
    let cur = -1;
    function draw(){
      const svg = s("svg", {role:"img", "aria-label":o.aria || "column chart"});
      const W = Math.max(280, fig.clientWidth || 600), H = o.height || 200, L = o.left || 46, R = 10, T = 10, B = o.xlabels === false ? 8 : 26;
      svg.setAttribute("viewBox", `0 0 ${W} ${H}`); svg.setAttribute("height", H);
      const nC = o.cats.length, pw = W - L - R, ph = H - T - B;
      const tot = i => o.series.reduce((a, sr) => a + (sr.values[i] || 0), 0);
      if (!nC || !o.cats.some((c, i) => tot(i) > 0)) { s("text", {x:L, y:H / 2}, svg, o.empty || "No data to plot."); fig.replaceChildren(svg); return; }
      const max = Math.max(...o.cats.map((c, i) => o.stacked ? tot(i) : Math.max(...o.series.map(sr => sr.values[i] || 0))));
      const yt = niceTicks(0, max * 1.04, o.yticks || 4);
      const Y = v => T + ph - ph * v / yt.hi;
      for (const v of yt.ticks) { s("line", {x1:L, x2:L + pw, y1:Y(v), y2:Y(v), style:"stroke:" + (v === 0 ? "var(--axis)" : "var(--grid)") + ";stroke-width:1"}, svg); s("text", {x:L - 8, y:Y(v) + 3.5, "text-anchor":"end"}, svg, (o.yfmt || compact)(v)); }
      const band = pw / nC, bw = Math.max(2, Math.min(24, band - 2)), groups = [];
      for (let i = 0; i < nC; i++) {
        const cx = L + band * i + band / 2, g = s("g", null, svg);
        let y0 = Y(0);
        const segs = o.series.map((sr, j) => [sr, sr.values[i] || 0, j]).filter(x => x[1] > 0);
        segs.forEach(([sr, v], k) => {
          const hh = Math.max(1, ph * v / yt.hi), top = k === segs.length - 1, gap = k ? 2 : 0, y = y0 - hh, x = cx - bw / 2;
          const r = top ? Math.min(4, bw / 2, hh - gap) : 0, hgt = hh - gap;
          if (hgt <= 0) { y0 = y; return; }
          s("path", {d:`M${x} ${y0 - gap}V${y + r}${r ? `Q${x} ${y} ${x + r} ${y}` : ""}H${x + bw - r}${r ? `Q${x + bw} ${y} ${x + bw} ${y + r}` : ""}V${y0 - gap}Z`, style:"fill:" + sr.color}, g);
          y0 = y;
        });
        if (o.valueLabels && segs.length && bw >= 14) s("text", {x:cx, y:y0 - 4, "text-anchor":"middle"}, g, o.valueLabels(i));
        groups.push({g, cx, top:y0});
      }
      if (o.xlabels !== false) {
        const every = Math.max(1, Math.ceil(nC / Math.max(2, Math.floor(pw / (o.xlabelW || 70)))));
        o.cats.forEach((c, i) => { if (i % every === 0 || i === nC - 1 && nC < 16) s("text", {x:L + band * i + band / 2, y:H - 7, "text-anchor":"middle"}, svg, c); });
      }
      const hit = s("rect", {x:L, y:0, width:pw, height:H, style:"fill:transparent"}, svg);
      const show = (i, ex, ey) => {
        groups.forEach((gr, j) => gr.g.style.opacity = i >= 0 && j !== i ? ".55" : "1"); cur = i;
        if (i < 0) { hideTip(); return; }
        const t = o.tip(i), r = svg.getBoundingClientRect(), sx = r.width / W;
        tip(t.head, t.rows, ex != null ? ex : r.left + groups[i].cx * sx, ey != null ? ey : r.top + groups[i].top * sx);
      };
      hit.addEventListener("pointermove", e => { const r = svg.getBoundingClientRect(); show(Math.max(0, Math.min(nC - 1, Math.floor(((e.clientX - r.left) * W / r.width - L) / band))), e.clientX, e.clientY); });
      hit.addEventListener("pointerleave", () => show(-1));
      fig.onkeydown = e => {
        let i = cur < 0 ? nC - 1 : cur;
        if (e.key === "ArrowLeft") i = Math.max(0, i - 1); else if (e.key === "ArrowRight") i = Math.min(nC - 1, i + 1); else if (e.key === "Escape") { show(-1); return; } else return;
        e.preventDefault(); show(i);
      };
      fig.onblur = () => show(-1);
      fig.replaceChildren(svg);
    }
    fig.tabIndex = 0;
    fig.setAttribute("aria-label", (o.aria || "chart") + "; arrow keys step through the columns");
    if (o.legendEl) o.legendEl.replaceChildren(...o.series.map(sr => h("span", null, key(null, sr.color, "rect"), sr.label)));
    draw();
    return {draw};
  }

  // chart card with a table view twin
  function figure(title, o, build){
    const fig = h("div", {class:"fig"}), leg = h("div", {class:"legend"}), tbl = h("div", {class:"hidden"});
    const tb = h("button", {class:"btn", type:"button", "aria-pressed":"false"}, "Table");
    const c = card(title, {cls:o.cls, sub:o.sub, tools:[leg, tb]}, fig, tbl, o.cap ? h("div", {class:"cap"}, o.cap) : null);
    let chart = null;
    tb.onclick = () => { const on = tb.getAttribute("aria-pressed") !== "true"; tb.setAttribute("aria-pressed", String(on)); tb.textContent = on ? "Chart" : "Table";
      fig.classList.toggle("hidden", on); tbl.classList.toggle("hidden", !on); if (on && !tbl.firstChild) tbl.append(o.table()); if (!on && chart) chart.draw(); };
    requestAnimationFrame(() => { chart = build(fig, leg); FIGS.push(chart); });
    return c;
  }
  const FIGS = [];
  let rt;
  addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(() => FIGS.forEach(f => f.draw()), 150); });
  const resetFigs = () => { FIGS.length = 0; };

  async function api(p){ const r = await fetch(p, {cache:"no-store"}); if (!r.ok) throw new Error(p + ": HTTP " + r.status); return r.json(); }

  // swap a region's content without moving the reader
  function swap(el, kids){
    const y = scrollY, hgt = el.offsetHeight, foc = document.activeElement && document.activeElement.id;
    el.style.minHeight = hgt + "px";
    el.replaceChildren(...[kids].flat());
    if (foc && document.getElementById(foc)) document.getElementById(foc).focus({preventScroll:true});
    requestAnimationFrame(() => { el.style.minHeight = ""; if (Math.abs(scrollY - y) > 1) scrollTo(0, y); });
  }
  // true while the reader is hovering a chart, selecting text or has focus inside el
  const busy = el => !!(tipEl && tipEl.style.display === "block") || String(getSelection()).length > 0 || (el && el.contains(document.activeElement) && document.activeElement !== document.body && document.activeElement.tagName !== "A");

  return {h, s, clear, icon, badge, kindBadge, NA, n, num, ms, msText, pct, compact, bytes, age, ago, when, clock, hash, full, copyBtn, table, kv, tile, card,
    prover, color, marker, key, proverKey, proverName, header, tip, hideTip, niceTicks, xy, columns, figure, resetFigs, api, swap, busy, store};
})();
