"use strict";
// Direction B shared: shell, theme, tips, references, charts, ledger table
(function(){
const errors = [];
addEventListener("error", e => errors.push(String(e.message || e)));
addEventListener("unhandledrejection", e => errors.push(String((e.reason && e.reason.message) || e.reason)));
const NS = "http://www.w3.org/2000/svg";
const $ = id => document.getElementById(id);
const store = {get(k){try{return localStorage.getItem(k)}catch(e){return null}}, set(k,v){try{localStorage.setItem(k,v)}catch(e){}}};
function h(tag, attrs, ...kids){
  const e = document.createElement(tag);
  for (const k in (attrs||{})) { const v = attrs[k]; if (v == null || v === false) continue;
    if (k === "class") e.className = v; else if (k === "style") e.style.cssText = v; else if (k.startsWith("on") && typeof v === "function") e[k] = v; else e.setAttribute(k, v); }
  for (const c of kids.flat(3)) if (c != null && c !== false) e.append(c);
  return e;
}
function s(tag, attrs, parent){ const e = document.createElementNS(NS, tag); for (const k in (attrs||{})) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; }
function clear(e){ while (e.firstChild) e.removeChild(e.firstChild); return e; }
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
function svgIcon(paths, vb){ const e = s("svg", {viewBox:vb || "0 0 16 16", "aria-hidden":"true"}); e.innerHTML = paths; return e; }
const ext = (href, text, cls, title) => h("a", {href, target:"_blank", rel:"noopener noreferrer", class:cls, title}, text);

// ---------- formatting
const int = v => v == null ? "–" : Number(v).toLocaleString("en-US");
const fmt = (v, d=1) => v == null || isNaN(v) ? "–" : Number(v).toLocaleString("en-US", {minimumFractionDigits:d, maximumFractionDigits:d});
function ago(sec){ if (sec == null) return "–"; sec = Math.max(0, sec);
  return sec < 90 ? `${Math.round(sec)} s ago` : sec < 5400 ? `${Math.round(sec/60)} min ago` : sec < 172800 ? `${Math.round(sec/3600)} h ago` : `${Math.round(sec/86400)} d ago`; }
const short = (x, a=8, b=4) => !x ? "" : !b ? x.slice(0, a) : x.length > a + b + 1 ? `${x.slice(0, a)}…${x.slice(-b)}` : x;
function dur(sec){ if (sec == null) return "–"; if (sec < 59.5) return fmt(sec, sec < 9.95 ? 1 : 0) + " s";
  const t = Math.round(sec), m = Math.floor(t/60), r = t%60; return m < 60 ? `${m} m ${String(r).padStart(2, "0")} s` : `${Math.floor(m/60)} h ${m%60} m`; }
const secs = ms => ms == null ? "–" : dur(ms/1000);
function range(a, b){ if (a == null) return "–"; if (a === b) return int(a); const A = int(a), B = int(b); let i = 0;
  while (i < A.length && A[i] === B[i]) i++; while (i > 0 && /\d/.test(B[i-1]) && i < B.length && /\d/.test(B[i])) i--;
  return A + "–" + (A.length === B.length && i > 0 ? B.slice(i) : B); }
const tail = (a, b) => String(a).slice(-3) + "–" + String(b).slice(-3);
const clock = t => new Date(t*1000).toISOString().slice(11, 16);
const stamp = t => new Date(t*1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
const dayOf = t => new Date(t*1000).toLocaleDateString("en-US", {month:"short", day:"numeric", timeZone:"UTC"});
function timeOf(t, now){
  if (t == null) return null;
  const iso = new Date(t*1000).toISOString(), today = new Date(now*1000).toISOString().slice(0, 10);
  return {text:(iso.slice(0, 10) === today ? "" : dayOf(t) + ", ") + iso.slice(11, 19), title:`${ago(now - t)} · ${stamp(t)}`};
}
function nearest(xs, p){ xs = xs.filter(v => v != null); if (!xs.length) return null; const a = xs.slice().sort((x, y) => x - y); return a[Math.min(a.length - 1, Math.max(0, Math.ceil(p/100*a.length) - 1))]; }
function niceMax(v){ if (!(v > 0)) return 1; const p = Math.pow(10, Math.floor(Math.log10(v))), m = v/p; return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10) * p; }

// ---------- icons
const ICON = {
  node:'<path d="M2 2.5h12M2 13.5h12M2 5.5h5.5v5H2zM9.5 5.5H14M9.5 8H14M9.5 10.5H14" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>',
  logs:'<path d="M2 3.5h12M2 6.5h9M2 9.5h12M2 12.5h7" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>',
  proofs:'<path d="M8 1.8l5 2v4c0 3-2.2 5.2-5 6.4C5.2 13 3 10.8 3 7.8v-4zM5.8 8l1.6 1.6 3-3.2" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>',
  eez:'<path d="M2 11l3-4 3 2 3-5 3 3M2 14h12" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>',
  auto:'<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 2a6 6 0 010 12z" fill="currentColor"/>',
  dark:'<path d="M13 9.5A5.5 5.5 0 016.5 3a5.5 5.5 0 106.5 6.5z" fill="currentColor"/>',
  light:'<circle cx="8" cy="8" r="3" fill="currentColor"/><g stroke="currentColor" stroke-width="1.4" stroke-linecap="round"><path d="M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M3.4 12.6l1.1-1.1M11.5 4.5l1.1-1.1"/></g>'
};
// state glyphs: ink only, never alarm colours
const GLYPH = {
  good:'<circle cx="8" cy="8" r="7" fill="var(--live)"/><path d="M4.8 8.2l2.1 2.1 4.3-4.6" stroke="var(--paper)" stroke-width="1.8" fill="none" stroke-linecap="round" stroke-linejoin="round"/>',
  pending:'<circle cx="8" cy="8" r="6" fill="none" stroke="var(--ink2)" stroke-width="1.6" stroke-dasharray="2.6 2.2"/>',
  idle:'<circle cx="8" cy="8" r="6" fill="none" stroke="var(--ink3)" stroke-width="1.5"/>',
  critical:'<circle cx="8" cy="8" r="6" fill="none" stroke="var(--ink3)" stroke-width="1.5"/><path d="M5.8 10.2l4.4-4.4" stroke="var(--ink3)" stroke-width="1.5" stroke-linecap="round"/>'
};
const glyph = k => svgIcon(GLYPH[k] || GLYPH.idle);
const mark = (kind, text, extra, title) => h("span", {class:"st", title}, glyph(kind), text, extra ? h("small", null, extra) : null);
const dash = () => h("span", {class:"muted"}, "–");

// ---------- theme and masthead
const PAGES = [["node", "/", "Node"], ["logs", "/#logs", "Logs"], ["proofs", "/proofs", "Proofs"], ["eez", "/eez", "EEZ"]];
const urlq = new URLSearchParams(location.search);
// Auto follows the system setting; ?theme= overrides this load only
const THEMES = [["auto", "Auto"], ["light", "Light"], ["dark", "Dark"]], THEME_KEY = "zdash.b.theme";
const isMode = t => THEMES.some(x => x[0] === t);
const sysDark = typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: dark)") : {matches:false, addEventListener(){}};
let mode = isMode(urlq.get("theme")) ? urlq.get("theme") : isMode(store.get(THEME_KEY)) ? store.get(THEME_KEY) : "auto";
const resolve = m => m === "auto" ? (sysDark.matches ? "dark" : "light") : m;
let theme = resolve(mode);
const themeHooks = [];
function applyTheme(m){
  mode = m; const t = resolve(m), changed = t !== document.documentElement.getAttribute("data-theme");
  theme = t; document.documentElement.setAttribute("data-theme", t); document.documentElement.dataset.mode = m;
  const b = document.getElementById("theme");
  if (b){
    const i = THEMES.findIndex(x => x[0] === m), next = THEMES[(i + 1) % THEMES.length];
    const say = `Theme: ${THEMES[i][1]}${m === "auto" ? " (follows the system)" : ""}. Switch to ${next[1]}`;
    b.dataset.mode = m; b.setAttribute("aria-label", say); b.title = say;
    b.replaceChildren(svgIcon(ICON[m]));
  }
  if (changed) for (const f of themeHooks) try { f(t); } catch (e) { errors.push(String(e.message || e)); }
}
function cycleTheme(){ const n = THEMES[(THEMES.findIndex(x => x[0] === mode) + 1) % THEMES.length][0]; store.set(THEME_KEY, n); applyTheme(n); }
sysDark.addEventListener("change", () => { if (mode === "auto") applyTheme("auto"); });
addEventListener("storage", e => { if (e.key === THEME_KEY && isMode(e.newValue) && !isMode(urlq.get("theme"))) applyTheme(e.newValue); });
document.documentElement.setAttribute("data-theme", theme);
function shell(page){
  const m = $("mast"); if (!m || m.dataset.done) return; m.dataset.done = "1";
  m.className = "mast";
  m.append(h("div", {class:"wrap"},
    h("a", {class:"brand", href:"/", "aria-label":"Zilkworm node"}, h("img", {class:"logo-l", src:"/zilkworm-logo.svg", alt:"Zilkworm", width:"97", height:"27"}),
      h("img", {class:"logo-d", src:"/zilkworm-logo-white.svg", alt:"Zilkworm", width:"97", height:"27"}), h("span", {class:"cap", id:"network"}), h("span", {class:"ver", id:"version"})),
    h("span", {class:"grow"}),
    h("div", {class:"mend"}, h("span", {class:"clock", id:"clock", title:"Coordinated Universal Time"}),
      h("button", {class:"themes", id:"theme", type:"button"}))));
  document.body.prepend(h("div", {class:"topband", "aria-hidden":"true"}));
  const sc = () => document.body.classList.toggle("scrolled", scrollY > 30); addEventListener("scroll", sc, {passive:true}); sc();
  document.body.prepend(h("nav", {class:"island", "aria-label":"Pages"}, PAGES.map(([id, href, label]) =>
    h("a", {href, "aria-current":id === page ? "page" : null}, svgIcon(ICON[id]), label))));
  $("theme").onclick = cycleTheme;
  applyTheme(mode);
  const tickClock = () => { $("clock").textContent = new Date().toISOString().slice(11, 19) + " UTC"; };
  tickClock(); setInterval(tickClock, 1000);
}
// data age beside each page's status pill; neutral when stale
function updated(lastOkMs, everyS, err){
  for (const e of document.querySelectorAll("main .upd")){
    e.classList.toggle("wait", !lastOkMs);
    if (!lastOkMs){ e.textContent = err ? "Not reachable" : "Loading"; e.classList.remove("stale"); continue; }
    const age = (Date.now() - lastOkMs) / 1000, stale = age > 3 * everyS;
    e.textContent = (stale ? "Last update " : "Updated ") + ago(age);
    e.classList.toggle("stale", stale); e.title = err ? "Last request failed: " + err : "";
  }
}
function chrome(d){ if (!d) return; if (d.network) $("network").textContent = d.network; if (d.version){ $("version").textContent = d.version; $("version").title = d.version; } }

// ---------- tips
let tipEl = null;
function tipBox(){ if (!tipEl){ tipEl = h("div", {class:"tooltip", role:"tooltip"}); document.body.append(tipEl); } return tipEl; }
function place(x, y, below){
  const t = tipBox(), tw = t.offsetWidth, th = t.offsetHeight;
  t.style.left = Math.min(Math.max(8, x), innerWidth - tw - 8) + "px";
  t.style.top = (below && y + th > innerHeight - 8 ? y - th - 40 : Math.min(Math.max(8, y), innerHeight - th - 8)) + "px";
}
function tipShow(anchor, text){
  const t = tipBox(); clear(t).append(text); t.classList.add("on");
  const r = anchor.getBoundingClientRect(); t.style.maxWidth = Math.min(320, innerWidth - 16) + "px";
  place(r.left + r.width/2 - t.offsetWidth/2, r.bottom + 8, true);
}
function tipHide(){ if (tipEl) tipEl.classList.remove("on"); }
function note(label, text, cls){
  const b = h("button", {type:"button", class:"tip-btn" + (cls ? " " + cls : ""), "aria-label":label + ". " + text}, label);
  b.onmouseenter = b.onfocus = () => tipShow(b, text);
  b.onmouseleave = b.onblur = tipHide;
  b.onclick = e => { e.stopPropagation(); tipEl && tipEl.classList.contains("on") ? tipHide() : tipShow(b, text); };
  return b;
}
function chartTip(ev, svg, cx, title, rows){
  const t = tipBox(); clear(t).append(h("div", {class:"th"}, title), ...rows.map(r => h("div", {class:"tr"}, r[2] ? h("i", {style:`background:${r[2]}`}) : null, h("b", null, r[0]), h("span", null, r[1]))));
  t.style.maxWidth = "none"; t.classList.add("on");
  const b = svg.getBoundingClientRect(), px = ev ? ev.clientX : b.left + cx, py = ev ? ev.clientY : b.top + 20;
  place(px + 16, py + 16);
}
addEventListener("scroll", tipHide, {passive:true});

function copyBtn(text, what){
  const b = h("button", {type:"button", class:"copy", title:"Copy " + (what || "value")}, "Copy");
  b.onclick = async e => { e.stopPropagation(); try { await navigator.clipboard.writeText(text); b.textContent = "Copied"; } catch (x) { b.textContent = "Select"; } setTimeout(() => b.textContent = "Copy", 1500); };
  return b;
}
function hash(full, what){ return h("span", {class:"hash", title:full}, short(full, 10, 4), copyBtn(full, what)); }

// ---------- guest program and zkVMs reference, from /api/proofs/sources
function refs(el, d, opts){
  clear(el);
  if (!d || d.error){ el.append(h("p", {title:(d && d.error) || ""}, "Sources not available.")); return; }
  const dl = h("dl", {class:"refs"}), g = d.guest || {};
  if (g.dirs || g.zisk_elf_sha256 || g.airbender_bin_sha256){
    const meta = h("div", {class:"meta"});
    for (const x of g.dirs || []) meta.append(ext(x.url, x.label));
    if (g.zisk_elf_sha256) meta.append(h("span", null, "ZisK ELF ", hash(g.zisk_elf_sha256, "ZisK ELF sha256")));
    if (g.airbender_bin_sha256) meta.append(h("span", null, "Airbender .bin ", hash(g.airbender_bin_sha256, "Airbender .bin sha256")));
    dl.append(h("dt", null, "Guest program"), h("dd", null, h("div", null, g.text || ""), meta));
  }
  for (const z of d.zkvms || []){
    const meta = h("div", {class:"meta"});
    if (z.version) meta.append(h("span", null, "version ", z.version_url ? ext(z.version_url, z.version) : z.version));
    if (z.commit) meta.append(h("span", null, "commit ", z.commit_url ? ext(z.commit_url, short(z.commit, 8, 0), "mono", z.commit) : z.commit));
    if (z.pr) meta.append(ext(z.pr.url, "upstream PR " + z.pr.number));
    for (const p of z.prs || []) meta.append(ext(p.url, p.label));
    if (z.patches_url) meta.append(ext(z.patches_url, "our patches"));
    if (z.repo_url) meta.append(ext(z.repo_url, "repository"));
    dl.append(h("dt", null, z.name), h("dd", null, h("div", null, z.text || ""), meta));
  }
  const cs = (d.contracts || []).filter(c => c.address);
  if (cs.length) dl.append(h("dt", null, "Verifier contracts"), h("dd", null, h("div", {class:"meta"},
    cs.map(c => h("span", null, c.label + " ", c.url ? ext(c.url, short(c.address, 6, 4), "mono", c.address) : h("span", {class:"mono", title:c.address}, short(c.address, 6, 4)))))));
  if (opts && opts.eez && (d.eez || []).length) dl.append(h("dt", null, "EEZ sources"), h("dd", null, h("div", {class:"meta"},
    d.eez.map(x => h("span", null, x.url ? ext(x.url, x.name) : x.name, x.rev ? " at " : "", x.rev ? (x.rev_url ? ext(x.rev_url, short(x.rev, 8, 0), "mono", x.rev) : x.rev) : "")))));
  if (d.repo && d.repo.commit) dl.append(h("dt", null, "This deployment"), h("dd", null, h("div", {class:"meta"},
    h("span", null, "code at ", d.repo.commit_url ? ext(d.repo.commit_url, d.repo.commit.slice(0, 9), "mono", d.repo.commit) : d.repo.commit.slice(0, 9)))));
  el.append(dl);
}
const srcCache = {at:0, data:null};
async function sources(){
  if (srcCache.data && Date.now() - srcCache.at < 300000) return srcCache.data;
  try { const d = await (await fetch("/api/proofs/sources", {cache:"no-store"})).json(); srcCache.data = d; srcCache.at = Date.now(); return d; }
  catch (e) { return {error:String(e.message || e)}; }
}
// endnote: numbered, collapsed
function endnote(id, no, title, sub){
  return h("details", {class:"en", id}, h("summary", null, h("span", {class:"no"}, no), h("span", null, h("span", {class:"tt"}, title), h("span", {class:"ss", id:id + "Sum"}, sub || "")), h("span", {class:"pm", "aria-hidden":"true"}, "+")),
    h("div", {class:"body", id:id + "Body"}));
}
const dl = rows => h("dl", null, rows.filter(Boolean).flatMap(r => [h("dt", null, r[0]), h("dd", null, r[1])]));

// ---------- charts
const TSTEPS = [60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400, 172800, 604800];
function frame(svg, o){
  clear(svg);
  const w = svg.clientWidth || 400, H = o.H || 190, L = o.L ?? 40, R = o.R ?? 12, T = o.T ?? 14, B = 22, pw = Math.max(40, w - L - R), ph = H - T - B;
  svg.setAttribute("viewBox", `0 0 ${w} ${H}`);
  const yMax = o.yMax, x = t => L + pw * (t - o.x0) / Math.max(1, o.x1 - o.x0), y = v => T + ph - ph * Math.min(Math.max(v, 0), yMax) / yMax;
  const yt = o.yTicks || (() => { const st = niceStep(yMax / 4), a = []; for (let v = 0; v <= yMax + 1e-9; v += st) a.push(+v.toFixed(6)); return a; })(), yTop = yt[yt.length - 1];
  for (const v of yt){
    s("line", {x1:L, x2:L + pw, y1:y(v), y2:y(v), stroke:v === 0 ? css("--ink") : css("--rule"), "stroke-width":v === 0 ? 1 : 1, "stroke-dasharray":v === 0 ? "" : "1 3"}, svg);
    const t = s("text", {x:L - 8, y:y(v) + 4, "text-anchor":"end"}, svg); t.textContent = o.yFmt(v, v === yTop);
  }
  const span = o.x1 - o.x0, st = TSTEPS.find(z => span / z <= Math.max(3, Math.min(6, Math.floor(pw / 64)))) || 604800;
  const lab = t => st >= 86400 ? dayOf(t) : span > 86400 && clock(t) === "00:00" ? dayOf(t) : clock(t);
  for (let t = Math.ceil(o.x0 / st) * st; t <= o.x1; t += st){
    const X = x(t); if (X < L + 12 || X > L + pw - 40) continue;
    s("line", {x1:X, x2:X, y1:T + ph, y2:T + ph + 4, stroke:css("--ink"), "stroke-width":1}, svg);
    const e = s("text", {x:X, y:H - 4, "text-anchor":"middle"}, svg); e.textContent = lab(t);
  }
  const u = s("text", {x:L + pw, y:H - 4, "text-anchor":"end", class:"ann"}, svg); u.textContent = "UTC";
  return {w, H, L, T, pw, ph, x, y};
}
function emptyPlot(svg, text, H){ clear(svg); const w = svg.clientWidth || 400; H = H || 216; svg.setAttribute("viewBox", `0 0 ${w} ${H}`);
  s("line", {x1:0, x2:w, y1:H - 22, y2:H - 22, stroke:css("--rule")}, svg);
  const t = s("text", {x:w/2, y:H/2, "text-anchor":"middle", class:"ann"}, svg); t.textContent = text; }
function hover(svg, f, n, xOf, show){
  const gx = s("g", {visibility:"hidden"}, svg), ln = s("line", {y1:f.T, y2:f.T + f.ph, stroke:css("--ink"), "stroke-width":1}, gx);
  const hit = s("rect", {x:f.L, y:0, width:f.pw, height:f.H, fill:"transparent"}, svg);
  let cur = null;
  const set = (i, ev) => { cur = i;
    if (i == null){ gx.setAttribute("visibility", "hidden"); tipHide(); return; }
    ln.setAttribute("x1", xOf(i)); ln.setAttribute("x2", xOf(i)); gx.setAttribute("visibility", "visible"); show(i, ev, gx); };
  const near = px => { let b = 0, bd = 1e9; for (let i = 0; i < n; i++){ const d = Math.abs(xOf(i) - px); if (d < bd){ bd = d; b = i; } } return b; };
  hit.addEventListener("pointermove", e => set(near(e.clientX - svg.getBoundingClientRect().left), e));
  hit.addEventListener("pointerleave", () => set(null));
  svg.onkeydown = e => { let i = cur == null ? n - 1 : cur;
    if (e.key === "ArrowLeft") i = Math.max(0, i - 1); else if (e.key === "ArrowRight") i = Math.min(n - 1, i + 1); else if (e.key === "Escape"){ set(null); return; } else return;
    e.preventDefault(); set(i); };
  svg.onblur = () => set(null);
}
// end labels pushed apart
function endLabels(svg, ends, top, bottom){
  ends.sort((a, b) => a.y - b.y);
  for (let i = 1; i < ends.length; i++) ends[i].y = Math.max(ends[i].y, ends[i-1].y + 15);
  const over = ends.length ? ends[ends.length-1].y - bottom : 0;
  if (over > 0) for (let i = ends.length - 1; i >= 0; i--) ends[i].y = i === ends.length - 1 ? ends[i].y - over : Math.min(ends[i].y, ends[i+1].y - 15);
  for (const e of ends){ const t = s("text", {x:e.x, y:Math.max(top + 4, e.y) + 4, class:e.cls || "lbl", fill:e.color, "text-anchor":e.anchor || "start"}, svg); t.textContent = e.text; }
}
let gid = 0;
// time series: area under the first series, direct end labels, reference lines
function lines(svg, pts, series, o){
  const vals = pts.flatMap(p => series.map(q => p[q.key]).filter(v => v != null)).sort((a, b) => a - b);
  if (!vals.length) return emptyPlot(svg, o.none || "no data in this window");
  const top = vals[Math.min(vals.length - 1, Math.floor(vals.length * .995))];
  const yMax = Math.max(top, o.min || 10) * 1.2, R = o.R ?? 104;
  const f = frame(svg, {x0:o.x0, x1:o.x1, yMax, H:o.H || 216, yFmt:(v, isTop) => fmt(v, 0) + (isTop && o.unit ? " " + o.unit : ""), R});
  const brk = o.brk || 240, ends = [];
  const defs = s("defs", null, svg);
  for (const q of series){
    const col = css(q.color); let dd = "", last = null, seg = [], area = "";
    const flush = () => { if (q.area && seg.length > 1) area += `M${f.x(seg[0].t).toFixed(1)} ${f.y(0)}` + seg.map(p => `L${f.x(p.t).toFixed(1)} ${f.y(p[q.key]).toFixed(1)}`).join("") + `L${f.x(seg[seg.length-1].t).toFixed(1)} ${f.y(0)}Z`; seg = []; };
    for (const p of pts){ const v = p[q.key]; if (v == null) continue;
      const join = last && p.t - last.t <= brk; if (!join) flush();
      dd += (join ? "L" : "M") + f.x(p.t).toFixed(1) + " " + f.y(v).toFixed(1); seg.push(p); last = p; }
    flush();
    if (area){ const id = "g" + (++gid), gr = s("linearGradient", {id, x1:0, y1:0, x2:0, y2:1}, defs);
      s("stop", {offset:"0", "stop-color":col, "stop-opacity":.24}, gr); s("stop", {offset:"1", "stop-color":col, "stop-opacity":.02}, gr);
      s("path", {d:area, fill:`url(#${id})`}, svg); }
    s("path", {d:dd, fill:"none", stroke:col, "stroke-width":q.area ? 1.8 : 1.5, "stroke-dasharray":q.dash ? "4 3" : "", "stroke-linejoin":"round", "stroke-linecap":"round"}, svg);
    if (last){ s("circle", {cx:f.x(last.t), cy:f.y(last[q.key]), r:3.5, fill:col, stroke:css("--panel"), "stroke-width":1.5}, svg);
      ends.push({x:f.L + f.pw + 8, y:f.y(last[q.key]), text:`${q.label} ${o.endFmt ? o.endFmt(last[q.key]) : fmt(last[q.key], 0)}`, color:col}); }
  }
  for (const r of o.refs || []){ if (r.v == null || r.v > yMax) continue;
    s("line", {x1:f.L, x2:f.L + f.pw + 4, y1:f.y(r.v), y2:f.y(r.v), stroke:css("--ink2"), "stroke-width":1, "stroke-dasharray":"1 3"}, svg);
    ends.push({x:f.L + f.pw + 8, y:f.y(r.v), text:r.label, color:css("--ink2"), cls:"ann"}); }
  endLabels(svg, ends, f.T, f.T + f.ph);
  hover(svg, f, pts.length, i => f.x(pts[i].t), (i, ev, gx) => {
    for (const c of gx.querySelectorAll("circle")) c.remove();
    for (const q of series) if (pts[i][q.key] != null) s("circle", {cx:f.x(pts[i].t), cy:f.y(pts[i][q.key]), r:4, fill:css(q.color), stroke:css("--panel"), "stroke-width":2}, gx);
    chartTip(ev, svg, f.x(pts[i].t), o.title(pts[i]), o.tip(pts[i]).map(r => [r[0], r[1], r[2] ? css(r[2]) : null]));
  });
}
// share of blocks settled per bucket
const COVER_GRACE_S = 180;
function niceStep(v){ if (!(v > 0)) return 1; const p = Math.pow(10, Math.floor(Math.log10(v))), m = v/p; return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10) * p; }
function bucketState(c, bucket, now){ const open = bucket ? c[0] + bucket > now - COVER_GRACE_S : false; return !c[1] ? (open ? "pending" : "none") : open ? "open" : c[2] ? "bar" : "zero"; }
function columns(svg, cov, bucket, o){
  const now = o.now, st = c => bucketState(c, bucket, now);
  const rows = cov.map(c => ({c, st:st(c)}));
  if (!rows.some(r => r.c[1] > 0)) return emptyPlot(svg, "no blocks in this window", o.H);
  const f = frame(svg, {x0:o.x0, x1:o.x1, yMax:100, yTicks:[0, 25, 50, 75, 100], yFmt:v => v + "%", H:o.H || 176, R:8});
  const per = bucket ? f.pw * bucket / Math.max(1, o.x1 - o.x0) : f.pw / Math.max(8, rows.length * 1.6);
  const bw = Math.max(2, Math.min(14, per - 2)), xc = c => Math.min(f.L + f.pw - bw/2, Math.max(f.L + bw/2, f.x(c[0] + (bucket || 0)/2)));
  for (const {c, st: k} of rows){
    if (k === "none" || k === "pending") continue;
    const x0 = xc(c) - bw/2, pct = 100 * c[2] / c[1];
    s("rect", {x:x0, y:f.y(100), width:bw, height:f.y(0) - f.y(100), fill:css("--rule"), stroke:k === "open" ? css("--rule2") : "none", "stroke-width":1, "stroke-dasharray":k === "open" ? "2 2" : ""}, svg);
    if (pct > 0) s("rect", {x:x0, y:f.y(pct), width:bw, height:f.y(0) - f.y(pct), fill:css("--ink"), "fill-opacity":k === "open" ? .35 : 1}, svg);
  }
  hover(svg, f, rows.length, i => xc(rows[i].c), (i, ev) => { const {c, st: k} = rows[i], span = bucket ? `${clock(c[0])} to ${clock(c[0] + bucket)}` : stamp(c[0]);
    const pct = c[1] ? fmt(100 * c[2] / c[1], c[2] === c[1] ? 0 : 1) + "%" : "–";
    if (k === "none" || k === "pending") return chartTip(ev, svg, xc(c), span, [["–", k === "none" ? "no blocks" : "in progress: no blocks counted yet"]]);
    chartTip(ev, svg, xc(c), span, k === "open" ? [["in progress", `${int(c[2])} of ${int(c[1])} blocks so far`], [pct, "settled so far"]] : [[pct, "settled"], [`${int(c[2])} of ${int(c[1])}`, "blocks settled"]]); });
}
function spark(svg, vals, color){
  clear(svg); vals = vals.filter(v => v != null);
  const w = svg.clientWidth || 140, H = 26; svg.setAttribute("viewBox", `0 0 ${w} ${H}`); svg.setAttribute("aria-hidden", "true");
  if (vals.length < 2) return;
  const lo = Math.min(...vals), hi = Math.max(...vals), sp = hi - lo || 1, x = i => w * i / (vals.length - 1), y = v => 3 + (H - 6) * (1 - (v - lo) / sp);
  const d = vals.map((v, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(v).toFixed(1)}`).join("");
  s("path", {d:d + `L${w} ${H}L0 ${H}Z`, fill:css(color || "--ink"), "fill-opacity":.08}, svg);
  s("path", {d, fill:"none", stroke:css(color || "--ink"), "stroke-width":1.2, "stroke-linejoin":"round"}, svg);
  s("circle", {cx:w, cy:y(vals[vals.length-1]), r:2.5, fill:css(color || "--ink")}, svg);
}

// ---------- pipeline track: settled, proved, head on one line, gaps in blocks
function track(el, o){
  clear(el);
  const [S, P, Hd] = [o.settled, o.proved, o.head];
  if (Hd == null) return;
  const s0 = S ?? P ?? Hd, p0 = P ?? s0, g1 = Math.max(0, p0 - s0), g2 = Math.max(0, Hd - p0);
  // history 18%, gaps share 74% with 24% minimum each, 8% ahead
  const W = el.clientWidth || 900, H0 = W < 600 ? 12 : 18, AV = W < 600 ? 84 : 74, MIN = Math.max(24, 10500 / W), tot = g1 + g2 || 1;
  let w1 = AV * g1 / tot, w2 = AV - w1;
  if (!g1 || !g2){ w1 = g1 ? AV * .6 : 0; w2 = g2 ? AV * .6 : 0; }
  else if (w1 < MIN){ w1 = MIN; w2 = AV - MIN; } else if (w2 < MIN){ w2 = MIN; w1 = AV - MIN; }
  const xs = H0, xp = H0 + w1, xh = xp + w2, unit = o.unit || "blocks";
  const xb = b => b <= s0 ? H0 - Math.min(H0, (s0 - b) * H0 / Math.max(1, o.history || 40)) : b <= p0 ? xs + (b - s0) / Math.max(1, g1) * w1 : b <= Hd ? xp + (b - p0) / Math.max(1, g2) * w2 : Math.min(100, xh + (b - Hd) * 0.4);
  const kids = [h("div", {class:"tl"}), h("div", {class:"tl s", style:`width:${xs}%`}), h("div", {class:"tl p", style:`left:${xs}%;width:${xp - xs}%`}), h("div", {class:"tl h", style:`left:${xp}%;width:${xh - xp}%`}), h("div", {class:"tl a", style:`left:${xh}%;width:${100 - xh}%`})];
  for (const b of o.ticks || []) if (b > s0 - (o.history || 40) && b <= Hd) kids.push(h("i", {class:"tk", style:`left:${xb(b)}%`, title:`${o.tickName || "range"} ends at ${int(b)}`}));
  const C = W < 600, nm0 = x => (o.names && o.names[x]) || x, nm = x => C ? nm0(x).replace(/ through$/, "") : nm0(x);
  const mk = (x, cls, name, n, foot) => h("div", {class:"mk " + cls, style:`left:${x}%`}, h("span", {class:"cap"}, nm(name)), h("b", null, int(n)), foot ? h("small", null, foot) : null);
  const gap = (a, b, n, what) => h("div", {class:"gp", style:`left:${a}%;width:${b - a}%`}, h("span", null, `${int(n)} ${n === 1 ? unit.replace(/s$/, "") : unit}`, h("em", null, nm(what))));
  const ms = [], gs = [];
  if (!g1 && !g2) ms.push(mk(xh, "ms", "Head, proved and settled", Hd, o.headFoot));
  else if (!g1) ms.push(mk(xs, "ms", "Proved and settled through", s0, o.settledFoot), mk(xh, "mh", "Head", Hd, o.headFoot));
  else if (!g2) ms.push(mk(xs, "ms", "Settled through", s0, o.settledFoot), mk(xh, "mp", "Head, proved through", Hd, o.headFoot));
  else ms.push(mk(xs, "ms", "Settled through", s0, o.settledFoot), mk(xp, "mp", "Proved through", p0, o.provedFoot), mk(xh, "mh", "Head", Hd, o.headFoot));
  if (g1) gs.push(gap(xs, xp, g1, "proved, not settled")); if (g2) gs.push(gap(xp, xh, g2, "not proved yet"));
  kids.push(...ms, ...gs);
  if (W < 600 && ms.length === 3) for (const k of ms.slice(1)) k.classList.add("end");
  if (W < 600) for (const k of ms) if (parseFloat(k.style.left) < 20 && !k.classList.contains("end")) k.classList.add("start");
  const trk = h("div", {class:"trk" + (C ? " c" : ""), role:"img", "aria-label":`${nm0("Settled through")} ${int(s0)}, proved through ${int(p0)}, head ${int(Hd)}: ${int(g1)} ${unit} ${nm0("proved, not settled")}, ${int(g2)} not proved yet`}, kids);
  el.append(trk); unclash(trk, ms);
}
// shift marker labels apart when they would overlap
function unclash(trk, ms){
  if (!trk.getBoundingClientRect) return;
  const R = trk.getBoundingClientRect(), box = k => k.getBoundingClientRect(), on = (k, c, off) => { k.classList.add(c); k.classList.remove(off); };
  if (!R.width) return;
  for (const k of ms){ const b = box(k); if (b.left < R.left) on(k, "start", "end"); else if (b.right > R.right) on(k, "end", "start"); }
  for (let i = 0; i + 1 < ms.length; i++){
    if (box(ms[i]).right + 10 <= box(ms[i + 1]).left) continue;
    if (!ms[i].classList.contains("start")) on(ms[i], "end", "start");
    if (box(ms[i]).right + 10 > box(ms[i + 1]).left && !ms[i + 1].classList.contains("end")) on(ms[i + 1], "start", "end");
    if (box(ms[i]).right + 10 > box(ms[i + 1]).left) ms[i + 1].classList.add("low");
  }
  // a marker's foot gives way to a gap label
  const hit = (a, b) => a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
  const gl = [...trk.querySelectorAll(".gp span")].map(box);
  for (const k of ms){ const f = k.querySelector("small"); if (f) k.classList.toggle("nf", gl.some(g => hit(box(f), g))); }
}
// newest range in flight: five steps, live seconds on the running one
function stepper(el, o){
  clear(el);
  if (!o){ el.append(h("p", {class:"small"}, "Nothing in flight.")); return; }
  el.append(h("div", {class:"fh"}, h("span", {class:"cap" + (o.live ? " live" : "")}, o.kicker), h("b", null, o.title), o.sub ? h("span", {class:"small"}, o.sub) : null),
    h("ol", {class:"steps"}, o.steps.map(st => h("li", {class:st.state},
      h("span", {class:"bar", "aria-hidden":"true"}), h("span", {class:"nm"}, st.name),
      h("span", {class:"tv", "data-since":st.since != null ? String(st.since) : null, "data-pre":st.pre || null}, st.time || (st.state === "todo" ? "–" : "")),
      st.note ? h("span", {class:"nt"}, st.note) : null))));
}
const tick1 = e => { e.textContent = (e.dataset.pre || "") + dur(Math.max(0, Date.now() / 1000 - +e.dataset.since)) + (e.dataset.post || ""); };
setInterval(() => { for (const e of document.querySelectorAll("[data-since]")) tick1(e); }, 1000);
function clockOf(start, skew, post){ const e = h("span", {class:"clk", "data-since":String(start - skew), "data-post":post || null}); tick1(e); return e; }
// in flight as three independent panels: blocks coming in, the two provers, settlement
function lane(cls, name, where, what, extra){
  return h("div", {class:"lane " + cls}, h("span", {class:"bar", "aria-hidden":"true"}), h("span", {class:"nm"}, name), h("span", {class:"rg"}, where || ""),
    h("span", {class:"st"}, what || ""), h("span", {class:"ex"}, extra || ""));
}
function panels3(el, P, o){
  P = P || {}; const sk = o.skew || 0, sp = o.span, b = P.blocks;
  const blocks = b ? [lane("in", "Collecting", sp(b.first, b.last), `${b.have} of ${b.size}`, null),
      h("div", {class:"cells", role:"img", "aria-label":`${b.have} of ${b.size} blocks of this range arrived`}, Array.from({length:b.size}, (_, i) => h("i", {class:i < b.have ? "on" : ""}))),
      h("div", {class:"ex"}, `latest ${int(b.tip)}`, b.tip_at ? [" · ", clockOf(b.tip_at, sk, " ago")] : null, b.block_s ? ` · a block every ${fmt(b.block_s, 0)} s` : null)]
    : [lane("idle", "Collecting", null, o.noBlocks || "no block feed yet")];
  const prover = k => { const x = P[k], nm = SYS[k][0], c = k === "zisk" ? "z" : "a";
    if (x && x.state === "running") return lane(c + " now", nm, sp(x.first, x.last), [x.stage, " ", clockOf(x.start, sk)], [x.note, x.queued ? `${x.queued} queued` : null].filter(Boolean).join(" · "));
    const l = x && x.prev;
    return lane(c + " idle", nm, "idle", l ? [`last finished ${sp(l.first, l.last)}`, l.ms != null ? [" in ", h("span", {class:"nw"}, secs(l.ms))] : null] : (o.noProver || "nothing finished yet"), x && x.queued ? `${x.queued} queued` : null); };
  const s = P.settle || {}, ls = s.prev, WORD = {sending:"sending", confirming:"confirming", queued:"queued", waiting:"waiting"};
  const cur = s.state && s.state !== "idle"
    ? lane("now", "Posting", sp(s.first, s.last), [s.tx ? (s.url ? ext(s.url, short(s.tx), "txbig", s.tx) : short(s.tx)) : null, s.tx ? " " : null, WORD[s.state] || s.state, " ", clockOf(s.start, sk)],
        [s.note, s.waiting ? `${s.waiting} more waiting` : null].filter(Boolean).join(" · "))
    : lane("idle", "Posting", "idle", "nothing to post", null);
  const last = ls ? lane("done", "Last settled", sp(ls.first, ls.last), [`${ls.legs} of ${ls.threshold}`, " · ", clockOf(ls.at, sk, " ago")],
      ls.tx ? [ls.url ? ext(ls.url, short(ls.tx), "txbig", ls.tx) : short(ls.tx), ls.ms != null ? ` · ${secs(ls.ms)} from sending to ${ls.via === "eez" ? "acceptance" : "receipt"}` : ""] : null)
    : lane("idle", "Last settled", null, o.noSettled || "none yet", null);
  const box = (cls, title, kids) => h("section", {class:"ip " + cls, "aria-label":title}, h("h3", {class:"cap"}, title), kids);
  clear(el).append(h("div", {class:"iphead"}, h("span", {class:"cap" + (o.live ? " live" : "")}, o.kicker || "In flight"), o.sub ? h("span", {class:"small"}, o.sub) : null,
      o.stale ? h("span", {class:"small stale", role:"status"}, o.stale) : null),
    h("div", {class:"ip3"}, box("blocks", "Blocks", blocks), box("prove", "Proving", [prover("zisk"), prover("airbender")]), box("settle", "Settled", [cur, last, o.settleMore || null])));
}
// lane timeline for one range: seconds from a zero event
function lanes(host, o){
  const svg = s("svg", {class:"lanes", role:"img", "aria-label":o.label || "timeline"});
  clear(host).append(svg);
  const draw = () => {
    clear(svg);
    const w = svg.clientWidth || host.clientWidth || 900, LW = Math.min(150, w * .28), R = 16, LH = 30, T = 8, n = o.lanes.length, H = T + n * LH + 30;
    svg.setAttribute("viewBox", `0 0 ${w} ${H}`); svg.style.height = H + "px";
    const pw = w - LW - R, x = t => LW + pw * (t - o.x0) / Math.max(1e-9, o.x1 - o.x0);
    const st = niceStep((o.x1 - o.x0) / Math.max(3, Math.min(8, Math.floor(pw / 80))));
    for (let t = Math.ceil(o.x0 / st) * st; t <= o.x1 + 1e-9; t += st){
      s("line", {x1:x(t), x2:x(t), y1:T, y2:T + n * LH, stroke:css(t === 0 ? "--ink" : "--rule"), "stroke-width":1, "stroke-dasharray":t === 0 ? "" : "1 3"}, svg);
      const e = s("text", {x:x(t), y:T + n * LH + 16, "text-anchor":"middle"}, svg); e.textContent = (t > 0 ? "+" : t < 0 ? "−" : "") + fmt(Math.abs(t), 0) + (t ? " s" : "");
    }
    const z = s("text", {x:x(0) + 4, y:T + n * LH + 28, class:"ann"}, svg); z.textContent = o.zero;
    o.lanes.forEach((ln, i) => {
      const y0 = T + i * LH, cy = y0 + LH / 2;
      s("line", {x1:0, x2:w - R, y1:y0 + LH, y2:y0 + LH, stroke:css("--rule")}, svg);
      if (ln.color) s("rect", {x:0, y:cy - 5, width:10, height:10, fill:css(ln.color)}, svg);
      const nm = s("text", {x:ln.color ? 16 : 0, y:cy + 4, class:"lbl"}, svg); nm.textContent = ln.name;
      for (const g of ln.segs || []){ const a = x(Math.max(o.x0, g.a)), b = x(Math.min(o.x1, g.b));
        s("rect", {x:a, y:cy - (g.thin ? 3 : 7), width:Math.max(1.5, b - a), height:g.thin ? 6 : 14, fill:g.fill ? css(g.fill) : "none", "fill-opacity":g.op ?? 1, stroke:g.stroke ? css(g.stroke) : "none", "stroke-width":1},
          svg).append(Object.assign(document.createElementNS(NS, "title"), {textContent:g.title || ""})); }
      for (const m of ln.marks || []){ const X = x(m.t); s("line", {x1:X, x2:X, y1:cy - 10, y2:cy + 10, stroke:css("--ink"), "stroke-width":2}, svg); }
      if (ln.text){ const X = ln.textAt != null ? x(ln.textAt) + 6 : LW + 4, right = X + ln.text.length * 6.4 > w - R;
        const e = s("text", {x:right ? x(ln.textAt) - 6 : X, y:cy + 4, class:"ann", "text-anchor":right ? "end" : "start"}, svg); e.textContent = ln.text; }
    });
  };
  requestAnimationFrame(draw);
}

// ---------- the ledger: ranges or batches in time bands
const SYS = {zisk:["ZisK", "--zisk"], airbender:["Airbender", "--air"]};
function legState(l, n, blocks){
  if (!l) return "no record";
  if (l.state === "proved") return l.ready_ms != null ? `proved, ready ${secs(l.ready_ms)} after the last block` : l.ms != null ? `proved in ${secs(l.ms)}` : "proved";
  if (l.state === "failed") return "failed" + (l.reason ? `: ${l.reason}` : "");
  if (l.state === "none") return l.reason || "not proved";
  return n != null ? `proving, ${n} of ${blocks} blocks` : "proving";
}
function proofsOf(r){
  const p = r.progress || {}, ks = ["zisk", "airbender"], ls = ks.map(k => r[k] || {});
  const done = ls.filter(l => l.state === "proved").length, bad = ks.filter((k, i) => ls[i].state === "failed");
  const legs = ls.map(l => l.state === "proved" ? "on" : l.state === "failed" || l.state === "none" || !l.state ? "no" : "");
  if (bad.length) return {kind:"critical", text:bad.length === 2 ? "both failed" : `${SYS[bad[0]][0]} failed`, legs};
  if (done === 2) return {kind:"good", text:"2 of 2", legs};
  if (ls.some(l => l.state === "none")) return {kind:"idle", text:`${done} of 2`, legs};
  if (done) return {kind:"pending", text:"1 of 2", legs};
  if (r.stage) return {kind:"pending", text:r.stage, legs};
  return {kind:"pending", text:r.blocks ? [`${Math.min(...ks.map(k => p[k] ?? 0))}`, h("span", {class:"lg"}, " of "), h("span", {class:"sm"}, "/"), `${r.blocks}`, h("span", {class:"lg"}, " blocks")] : "proving", legs};
}
function settleOf(r){
  const st = r.settlement || {}, on = st.chain === "local" ? "a local chain" : st.chain;
  if (r.state === "settled") return {kind:st.legs >= st.threshold ? "good" : "idle", text:"settled", extra:st.chain === "local" ? "local" : null, eez:st.via === "eez",
    title:`${st.legs} of ${st.threshold}` + (on ? ` on ${on}` : "")};
  if (r.state === "failed") return {kind:"critical", text:"failed", title:[st.status === "reported" ? "posted, not on chain" : st.state === "failed" ? `${st.legs ?? 0} of ${st.threshold ?? 2}, reverted` : "not settled", st.reason].filter(Boolean).join(": ")};
  if (r.state === "reverted") return {kind:"critical", text:"reverted", title:"the postAndVerifyBatch transaction reverted"};
  if (r.state === "not posted") return {kind:"idle", text:"not posted", title:"proofs made, no postAndVerifyBatch for the batch in the L1 record"};
  if (r.state === "settling" && st.via === "eez" && st.state === "confirming") return {kind:"pending", text:"confirming", eez:true, title:"Proved; not yet accepted by the EEZ registry."};
  if (r.state === "settling") return st.status === "reported" ? {kind:"pending", text:"confirming", title:"Sent to Sepolia; settled once its RangeVerified log is read."}
    : {kind:"pending", text:"queued", title:st.reason || "Both range proofs ready; not sent yet."};
  if (r.state === "unsettled") return {kind:"idle", text:"not settled", title:r.note || "A later range settled, or the range prover restarted, before this one was sent"};
  return null;
}
function microbar(v, scale){
  if (v == null) return dash();
  return h("span", {class:"mb"}, dur(v), h("span", {class:"bar", "aria-hidden":"true"}, h("b", {style:`width:${Math.min(100, 100 * v / scale).toFixed(1)}%`})));
}
const BAND_S = 600;
// rows before the fold: whole bands up to n; one band past n cuts at n
function foldAt(rows, timeOf, n){
  if (rows.length <= n) return rows.length;
  const b = r => { const t = timeOf(r); return t == null ? null : Math.floor(t / BAND_S); }, cut = b(rows[n]);
  let k = n;
  if (cut != null) while (k > 0 && b(rows[k-1]) === cut) k--;
  return k || n;
}
function ledger(host, items, cfg){
  const noun = cfg.noun, nouns = noun.toLowerCase() + (noun === "Batch" ? "es" : "s"), now = cfg.now;
  const heads = [[cfg.head || noun, null, cfg.headNote], [[h("span", {class:"lg"}, "Time (UTC)"), h("span", {class:"sm"}, "UTC")], null, cfg.timeNote], ["Proofs", null, cfg.proofsHead], ["Proofs ready", "num lowpri", cfg.readyNote],
    ["Settled", null, cfg.settledNote], ["Settled in", "num lowpri", cfg.settleInNote], ["Transaction", "lowpri", cfg.txNote]];
  const n = heads.length;
  const vs = items.flatMap(r => [r.proved_s, r.settle_s]).filter(v => v != null);
  const scale = niceMax(Math.max(30, nearest(vs, 95) || 0));
  const body = h("tbody");
  let band = undefined, bandRow = null, bandN = 0;
  const closeBand = () => { if (bandRow) bandRow.querySelector(".n").textContent = `${bandN} ${bandN === 1 ? noun.toLowerCase() : nouns}`; };
  for (const r of items){
    const t = cfg.timeOf(r), b = t == null ? (band === undefined ? "now" : band) : Math.floor(t / BAND_S);
    if (!r.kind && b !== band && !cfg.fixed){
      closeBand(); band = b; bandN = 0;
      const label = b === "now" ? "In progress" : (() => { const a = b * BAND_S, today = new Date(now*1000).toISOString().slice(0, 10) === new Date(a*1000).toISOString().slice(0, 10);
        return (today ? "" : dayOf(a) + " · ") + `${clock(a)} to ${clock(a + BAND_S)} UTC`; })();
      bandRow = h("tr", {class:"band"}, h("td", {colspan:String(n)}, h("div", {class:"bandh"}, h("span", {class:"t"}, label), h("span", {class:"n"}))));
      body.append(bandRow);
    }
    if (r.kind === "head"){ body.append(h("tr", {class:"quiet"}, h("td", {colspan:String(n)}, cfg.headLine(r)))); continue; }
    if (r.kind === "gap"){ body.append(h("tr", {class:"quiet"}, h("td", {colspan:String(n)}, `${range(r.first, r.last)} · ${int(r.blocks)} block${r.blocks === 1 ? "" : "s"} not proved` + (r.reason ? ` · ${r.reason}` : "")))); continue; }
    bandN++;
    const key = cfg.keyOf(r), isOpen = cfg.fixed || cfg.open.has(key), st = r.settlement || {}, x = (cfg.proofsOf || proofsOf)(r), so = settleOf(r), tm = timeOf(t, now);
    const pcell = x.kind === "good" ? h("span", {class:"pf2"}, h("span", {class:"sq", "aria-hidden":"true"}, h("i", {class:"on"}), h("i", {class:"on"})), note("2 of 2", cfg.twoNote))
      : h("span", {class:"pf2", title:cfg.legTitle(r)}, h("span", {class:"sq", "aria-hidden":"true"}, h("i", {class:x.legs[0]}), h("i", {class:x.legs[1]})), x.text);
    const txc = st.tx ? (st.url ? ext(st.url, short(st.tx), "tx", st.tx) : h("span", {class:"tx", title:st.tx}, short(st.tx))) : dash();
    const tr = h("tr", {class:(cfg.fixed ? "" : "rg") + (isOpen ? " open" : ""), tabindex:cfg.fixed ? null : "0", "aria-expanded":cfg.fixed ? null : String(isOpen), "data-key":key},
      h("td", null, cfg.fixed ? null : h("span", {class:"chev", "aria-hidden":"true"}, "›"), cfg.label ? cfg.label(r) : range(r.first, r.last)),
      h("td", {class:"tm", title:tm ? tm.title : null}, tm ? [tm.text.slice(0, -3), h("span", {class:"ss"}, tm.text.slice(-3))] : dash()),
      h("td", null, pcell),
      h("td", {class:"num lowpri"}, microbar(r.proved_s, scale)),
      h("td", {title:so ? so.title : cfg.settledNote}, so ? (so.eez ? h("a", {href:"/eez", class:"plain"}, mark(so.kind, so.text, so.extra)) : mark(so.kind, so.text, so.extra)) : dash()),
      h("td", {class:"num lowpri"}, microbar(r.settle_s, scale)),
      h("td", {class:"lowpri"}, txc));
    body.append(tr);
    if (!cfg.fixed){
      tr.onclick = e => { if (!e.target.closest("a, button")) cfg.toggle(key, r); };
      tr.onkeydown = e => { if (e.key === "Enter" || e.key === " "){ e.preventDefault(); cfg.toggle(key, r); } };
    }
    if (isOpen){
      const pf = h("div", {class:"phonefacts"}, "Proofs ready ", h("b", null, dur(r.proved_s)), " · settled in ", h("b", null, dur(r.settle_s)), st.tx ? [" · ", st.url ? ext(st.url, short(st.tx), "mono") : h("span", {class:"mono"}, short(st.tx))] : null);
      body.append(h("tr", {class:"detail"}, h("td", {colspan:String(n)}, pf, cfg.detail(r, key))));
    }
  }
  closeBand();
  clear(host).append(h("table", {class:"ledger" + (cfg.fixed ? " fixed" : "")}, h("thead", null, h("tr", null, heads.map(c => h("th", {class:c[1], title:c[2]}, c[0])))), body));
}

// ---------- figures: commas and points narrowed inside mono figures
const FIGS = ".display, .fig .v, .trk .mk b, .share b, .cpuv";
function tighten(){
  for (const el of document.querySelectorAll(FIGS)){
    if (!/\d/.test(el.textContent)) continue;  // a word alone is the value, not a unit
    const w = document.createTreeWalker(el, NodeFilter.SHOW_TEXT), todo = [];
    for (let n = w.nextNode(); n; n = w.nextNode()) if (/[,.]|[A-Za-z]/.test(n.nodeValue) && !n.parentElement.closest(".sep, .w, small")) todo.push(n);
    for (const n of todo){ const f = document.createDocumentFragment();
      // separators narrowed; words beside a figure set as its unit
      for (const part of n.nodeValue.split(/(\d[,.](?=\d)| ?[A-Za-z][A-Za-z ]*)/)) if (part){
        if (/^\d[,.]$/.test(part)) f.append(part[0], h("span", {class:"sep" + (part[1] === "." ? " pt" : "")}, part[1]));
        else if (/^ ?[A-Za-z]/.test(part)) f.append(h("span", {class:"w"}, part.trim()), part.endsWith(" ") ? " " : "");
        else f.append(part); }
      n.replaceWith(f); }
  }
}
// microtask, so no frame ever shows the untightened text
if (typeof MutationObserver === "function") new MutationObserver(tighten).observe(document.documentElement, {subtree:true, childList:true, characterData:true});

// ---------- polling: paused while the tab is hidden; the public copy asks no faster than every 10 s
const isPublic = () => document.documentElement.getAttribute("data-public") != null;
const every = (ms, fast) => isPublic() && !fast ? Math.max(ms, 10000) : ms;
function poll(fn, ms, o){
  o = o || {}; let t = 0, gen = 0;
  const wait = () => every(typeof ms === "function" ? ms() : ms, o.fast);
  const run = async () => { clearTimeout(t); const g = ++gen; if (document.hidden) return;
    try { await fn(); } catch (e) {}
    if (g === gen && !document.hidden) t = setTimeout(run, wait()); };
  document.addEventListener("visibilitychange", () => { if (document.hidden){ clearTimeout(t); gen++; } else run(); });
  if (o.lazy) t = setTimeout(run, wait()); else run();
  return run;
}

window.UI = {errors, poll, every, FIGS, tighten, NS, $, h, s, clear, css, store, svgIcon, ext, int, fmt, ago, short, dur, secs, range, tail, clock, stamp, dayOf, timeOf, nearest, niceMax,
  glyph, mark, dash, shell, updated, chrome, applyTheme, cycleTheme, get mode(){ return mode; }, onTheme:f => themeHooks.push(f), get theme(){ return theme; },
  note, tipShow, tipHide, chartTip, copyBtn, hash, refs, sources, endnote, dl, frame, emptyPlot, hover, endLabels, lines, columns, spark, track, stepper, panels3, lane, lanes, niceStep,
  SYS, legState, proofsOf, settleOf, ledger, foldAt, FOLD:15};
})();
