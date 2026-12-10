"use strict";
// Direction A (Signal): shell, helpers, charts, chain track and the range/batch table
(function(){
const NS = "http://www.w3.org/2000/svg";
const errors = [];
addEventListener("error", e => errors.push(String(e.message || e)));
addEventListener("unhandledrejection", e => errors.push(String((e.reason && e.reason.message) || e.reason)));
const $ = id => document.getElementById(id);
const store = {get(k){try{return localStorage.getItem(k)}catch(e){return null}}, set(k,v){try{localStorage.setItem(k,v)}catch(e){}}};
function h(tag, attrs, ...kids){
  const e = document.createElement(tag);
  for (const k in (attrs||{})) { const v = attrs[k]; if (v == null || v === false) continue;
    if (k === "class") e.className = v; else if (k === "style") e.style.cssText = v; else if (k.startsWith("on") && typeof v === "function") e[k] = v; else e.setAttribute(k, v); }
  for (const c of kids.flat()) if (c != null && c !== false) e.append(c);
  return e;
}
function s(tag, attrs, parent){ const e = document.createElementNS(NS, tag); for (const k in (attrs||{})) if (attrs[k] != null) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; }
function clear(e){ while (e.firstChild) e.removeChild(e.firstChild); return e; }
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const ext = (href, text, cls, title) => h("a", {href, target:"_blank", rel:"noopener noreferrer", class:cls, title}, text);
const int = v => v == null ? "–" : Number(v).toLocaleString("en-US");
const fmt = (v, d=1) => v == null || isNaN(v) ? "–" : Number(v).toLocaleString("en-US", {minimumFractionDigits:d, maximumFractionDigits:d});
function ago(sec){ if (sec == null) return "–"; sec = Math.max(0, sec);
  return sec < 90 ? `${Math.round(sec)} s ago` : sec < 5400 ? `${Math.round(sec/60)} min ago` : sec < 172800 ? `${Math.round(sec/3600)} h ago` : `${Math.round(sec/86400)} d ago`; }
const short = (x, a=8, b=4) => !x ? "" : !b ? x.slice(0, a) : x.length > a + b + 1 ? `${x.slice(0, a)}…${x.slice(-b)}` : x;
function dur(sec){ if (sec == null) return "–"; if (sec < 59.5) return fmt(sec, sec < 9.95 ? 1 : 0) + " s";
  const t = Math.round(sec), m = Math.floor(t/60), r = t%60; return m < 60 ? `${m} m ${String(r).padStart(2, "0")} s` : `${Math.floor(m/60)} h ${m%60} m`; }
const secs = ms => ms == null ? "–" : dur(ms/1000);
function range(a, b){ if (a === b) return int(a); const A = int(a), B = int(b); let i = 0;
  while (i < A.length && A[i] === B[i]) i++; while (i > 0 && /\d/.test(B[i-1]) && i < B.length && /\d/.test(B[i])) i--;
  return A + "–" + (A.length === B.length && i > 0 ? B.slice(i) : B); }
const tail = (a, b) => String(a).slice(-3) + "–" + String(b).slice(-3);
const clock = t => new Date(t*1000).toISOString().slice(11, 16);
const stamp = t => new Date(t*1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
function nearest(xs, p){ if (!xs.length) return null; const a = xs.slice().sort((x, y) => x - y); return a[Math.min(a.length - 1, Math.max(0, Math.ceil(p/100*a.length) - 1))]; }
const NEAREST = "nearest rank: value number ceil(p/100 * n) of the n sorted values";
const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

// ---------- icons (16 px, stroke)
const I = {
  overview:'<rect x="1.5" y="1.5" width="5.5" height="7" rx="1.6"/><rect x="9" y="1.5" width="5.5" height="4" rx="1.6"/><rect x="1.5" y="10.5" width="5.5" height="4" rx="1.6"/><rect x="9" y="7.5" width="5.5" height="7" rx="1.6"/>',
  logs:'<path d="M2 3.5h12M2 6.5h9M2 9.5h12M2 12.5h7"/>',
  proofs:'<path d="M8 1.8l5 2v4c0 3-2.2 5.2-5 6.4C5.2 13 3 10.8 3 7.8v-4zM5.8 8l1.6 1.6 3-3.2"/>',
  eez:'<path d="M2 11l3-4 3 2 3-5 3 3M2 14h12"/>',
  sun:'<circle cx="8" cy="8" r="3"/><path d="M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M3.4 12.6l1.1-1.1M11.5 4.5l1.1-1.1"/>',
  moon:'<path d="M13 9.5A5.5 5.5 0 016.5 3a5.5 5.5 0 106.5 6.5z"/>',
  chev:'<path d="M6 4l4 4-4 4"/>',
  copy:'<rect x="5.5" y="5.5" width="8" height="8" rx="2"/><path d="M10.5 3.5v-.5a1.5 1.5 0 00-1.5-1.5H4A1.5 1.5 0 002.5 3v5A1.5 1.5 0 004 9.5h.5"/>',
  ext:'<path d="M9.5 2.5h4v4M13.5 2.5L7.5 8.5M12 9.5v3a1 1 0 01-1 1H3.5a1 1 0 01-1-1V5a1 1 0 011-1h3"/>',
  search:'<circle cx="7" cy="7" r="4.5"/><path d="M10.5 10.5l3 3"/>',
  cpu:'<rect x="4" y="4" width="8" height="8" rx="1.5"/><path d="M6 1.5v2M10 1.5v2M6 12.5v2M10 12.5v2M1.5 6h2M1.5 10h2M12.5 6h2M12.5 10h2"/>',
  info:'<circle cx="8" cy="8" r="6.3"/><path d="M8 7.2v4M8 4.9v.1"/>'
};
function icon(name, cls){ const e = s("svg", {viewBox:"0 0 16 16", "aria-hidden":"true", class:"ic" + (cls ? " " + cls : "")}); e.innerHTML = I[name] || name; return e; }

// status glyphs: lime for settled, rings for in flight, grey for the rest
const G = {
  settled:'<circle cx="8" cy="8" r="7" class="g-lime"/><path d="M4.8 8.2l2.1 2.1 4.3-4.6" class="g-on-lime"/>',
  confirming:'<circle cx="8" cy="8" r="6" class="g-ring-lime"/><path d="M8 2a6 6 0 016 6H8z" class="g-lime"/>',
  pending:'<circle cx="8" cy="8" r="5.8" class="g-dash"/>',
  idle:'<circle cx="8" cy="8" r="5.8" class="g-ring"/>',
  failed:'<circle cx="8" cy="8" r="5.8" class="g-ring"/><path d="M5.6 10.4l4.8-4.8" class="g-stroke"/>'
};
function glyph(kind){ const e = s("svg", {viewBox:"0 0 16 16", "aria-hidden":"true", class:"glyph"}); e.innerHTML = G[kind] || G.idle; return e; }

// ---------- tooltip, notes, copy
let tipEl = null;
function tipBox(){ if (!tipEl){ tipEl = h("div", {class:"tip", role:"tooltip", id:"uitip"}); document.body.append(tipEl); } return tipEl; }
function tipShow(anchor, content){
  const t = tipBox(); clear(t); if (typeof content === "string") t.textContent = content; else t.append(content);
  t.classList.add("on");
  const r = anchor.getBoundingClientRect(), tw = t.offsetWidth, th = t.offsetHeight;
  let x = Math.min(Math.max(8, r.left + r.width/2 - tw/2), innerWidth - tw - 8), y = r.bottom + 8;
  if (y + th > innerHeight - 8) y = r.top - th - 8;
  t.style.left = x + "px"; t.style.top = y + "px";
}
function tipAt(px, py, content){
  const t = tipBox(); clear(t); t.append(content); t.classList.add("on");
  t.style.left = Math.max(8, Math.min(innerWidth - t.offsetWidth - 8, px + 16)) + "px";
  t.style.top = Math.max(8, Math.min(innerHeight - t.offsetHeight - 8, py + 16)) + "px";
}
function tipHide(){ if (tipEl) tipEl.classList.remove("on"); }
addEventListener("scroll", tipHide, {passive:true});
function note(label, text, cls){
  const b = h("button", {type:"button", class:"note" + (cls ? " " + cls : ""), "aria-label":(typeof label === "string" ? label : "") + ". " + (typeof text === "string" ? text : "")}, label);
  b.onmouseenter = b.onfocus = () => tipShow(b, typeof text === "function" ? text() : text);
  b.onmouseleave = b.onblur = tipHide;
  b.onclick = e => { e.stopPropagation(); tipEl && tipEl.classList.contains("on") ? tipHide() : tipShow(b, typeof text === "function" ? text() : text); };
  return b;
}
function copyBtn(text, what){
  const b = h("button", {type:"button", class:"copy", title:"Copy " + (what || "value"), "aria-label":"Copy " + (what || "value")}, icon("copy"));
  b.onclick = async e => { e.stopPropagation(); try { await navigator.clipboard.writeText(text); b.classList.add("done"); } catch (x) { b.title = "Copy failed; select the text"; } setTimeout(() => b.classList.remove("done"), 1400); };
  return b;
}
function hash(full, what, a=10, b=4){ return h("span", {class:"hash", title:full}, short(full, a, b), copyBtn(full, what)); }

// ---------- theme
const urlq = new URLSearchParams(location.search);
const themeHooks = [];
let theme = ["dark", "light"].includes(urlq.get("theme")) ? urlq.get("theme") : store.get("zdash.a.theme") || "dark";
function applyTheme(t){
  theme = t; document.documentElement.setAttribute("data-theme", t);
  const b = $("themeBtn"); if (b){ clear(b).append(icon(t === "dark" ? "moon" : "sun"), h("span", {class:"lbl"}, t === "dark" ? "Dark" : "Light")); b.setAttribute("aria-label", "Theme: " + t + ". Switch to " + (t === "dark" ? "light" : "dark")); }
  for (const f of themeHooks) try { f(t); } catch (e) { errors.push(String(e.message || e)); }
}
applyTheme(theme);

// ---------- shell: brand and controls in the header, the nav island floats
const NAV = [["overview", "/design/a/overview", "Overview"], ["logs", "/#logs", "Logs"], ["proofs", "/design/a/proofs", "Proofs"], ["eez", "/design/a/eez", "EEZ"]];
function shell(){
  const top = $("top"); if (!top || top.dataset.done) return;
  top.dataset.done = "1";
  const page = top.dataset.page;
  top.append(
    h("a", {class:"brand", href:"/design/a/overview", "aria-label":"zilkworm-node overview"},
      h("img", {class:"logo-l", src:"/zilkworm-logo.svg", alt:"Zilkworm", width:"104", height:"29"}),
      h("img", {class:"logo-d", src:"/zilkworm-logo-white.svg", alt:"Zilkworm", width:"104", height:"29"}),
      h("span", {id:"network", class:"chip"}), h("span", {id:"version", class:"ver"})),
    h("div", {class:"topend"}, h("span", {id:"updated", class:"updated", "aria-live":"polite"}), h("button", {id:"themeBtn", class:"ghost", type:"button"})));
  const nav = h("nav", {class:"island", "aria-label":"Pages"}, NAV.map(([id, href, label]) =>
    h("a", {href, "aria-current":id === page ? "page" : null}, icon(id), h("span", null, label))));
  top.after(nav);
  $("themeBtn").onclick = () => { const t = theme === "dark" ? "light" : "dark"; store.set("zdash.a.theme", t); applyTheme(t); };
  applyTheme(theme);
}
function updated(lastOkMs, everyS, err){
  const e = $("updated"); if (!e) return;
  if (!lastOkMs){ e.textContent = err ? "Not reachable" : "Loading"; e.classList.toggle("stale", !!err); return; }
  const age = (Date.now() - lastOkMs) / 1000, stale = age > 3 * everyS;
  clear(e).append(h("i", {class:"beat" + (stale ? " off" : "")}), stale ? "Stale, " + ago(age).replace(" ago", "") : "Updated " + ago(age));
  e.classList.toggle("stale", stale); e.title = err ? "Last request failed: " + err : "";
}

// ---------- references from /api/proofs/sources
function refs(el, d, opts){
  clear(el);
  if (!d || d.error){ el.append(h("p", {class:"muted", title:(d && d.error) || ""}, "Sources not available.")); return; }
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
  try { const r = await fetch("/api/proofs/sources", {cache:"no-store"}); const d = await r.json(); srcCache.data = d; srcCache.at = Date.now(); return d; }
  catch (e) { return {error:String(e.message || e)}; }
}

// ---------- charts
function niceTicks(max, count=4){
  if (!(max > 0)) return {max:1, ticks:[0, 1], step:1};
  const raw = max/count, p = Math.pow(10, Math.floor(Math.log10(raw))), m = raw/p;
  const step = (m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10) * p;
  const top = Math.ceil(max/step - 1e-9) * step, ticks = [];
  for (let v = 0; v <= top + step/1e6; v += step) ticks.push(+v.toFixed(6));
  return {max:top, ticks, step};
}
let gid = 0;
function gradient(svg, color, a0, a1){
  const id = "g" + (++gid), defs = svg.querySelector("defs") || s("defs", null, svg);
  const lg = s("linearGradient", {id, x1:0, y1:0, x2:0, y2:1}, defs);
  s("stop", {offset:"0%", "stop-color":color, "stop-opacity":a0}, lg); s("stop", {offset:"100%", "stop-color":color, "stop-opacity":a1}, lg);
  return `url(#${id})`;
}
// frame: y ticks, x labels; x is time (UTC) or an index with labels
function frame(svg, o){
  clear(svg);
  const w = Math.max(200, svg.clientWidth || svg.parentNode.clientWidth || 400), H = o.height || 200, L = o.left ?? 54, R = o.right ?? 14, T = o.top ?? 14, B = o.bottom ?? 26;
  svg.setAttribute("viewBox", `0 0 ${w} ${H}`); svg.setAttribute("height", H);
  const pw = w - L - R, ph = H - T - B, tk = niceTicks(o.yMax, o.yTicks || 4);
  const y = v => T + ph - ph * Math.min(Math.max(v, 0), tk.max)/tk.max, x = t => L + pw * (t - o.x0)/Math.max(1e-9, o.x1 - o.x0);
  for (const v of tk.ticks){
    s("line", {x1:L, x2:L + pw, y1:y(v), y2:y(v), class:v === 0 ? "ax0" : "grid"}, svg);
    const t = s("text", {x:L - 8, y:y(v) + 4, "text-anchor":"end", class:"axt"}, svg); t.textContent = o.yFmt(v) + (o.unit && v === tk.max ? " " + o.unit : "");
  }
  const nx = Math.max(2, Math.min(o.xTicks || 5, Math.floor(pw / 110) + 1));
  for (let j = 0; j < nx; j++){ const t = o.x0 + (o.x1 - o.x0) * j/(nx - 1), a = j === 0 ? "start" : j === nx - 1 ? "end" : "middle";
    const e = s("text", {x:x(t), y:H - 7, "text-anchor":a, class:"axt"}, svg); e.textContent = (o.xFmt || clock)(t); }
  return {w, H, L, R, T, pw, ph, x, y, max:tk.max};
}
function emptyPlot(svg, text, H=200){ clear(svg); const w = svg.clientWidth || 400; svg.setAttribute("viewBox", `0 0 ${w} ${H}`); svg.setAttribute("height", H);
  const t = s("text", {x:w/2, y:H/2, "text-anchor":"middle", class:"axt"}, svg); t.textContent = text; }
function tipRows(title, rows){
  return h("div", null, h("div", {class:"tt"}, title), ...rows.map(r => h("div", {class:"tr"}, r[2] ? h("i", {style:`background:${r[2]}`}) : h("i", {class:"none"}), h("b", null, r[0]), h("span", null, r[1]))));
}
// crosshair hover with keyboard; show(i, ev, g) draws the markers and the tip
function hover(svg, f, n, xOf, show){
  const g = s("g", {visibility:"hidden"}, svg), ln = s("line", {y1:f.T, y2:f.T + f.ph, class:"xh"}, g), marks = s("g", null, g);
  const hit = s("rect", {x:f.L, y:0, width:f.pw, height:f.H, fill:"transparent"}, svg);
  let cur = null;
  const set = (i, ev) => { cur = i;
    if (i == null){ g.setAttribute("visibility", "hidden"); tipHide(); return; }
    ln.setAttribute("x1", xOf(i)); ln.setAttribute("x2", xOf(i)); clear(marks); g.setAttribute("visibility", "visible");
    const b = svg.getBoundingClientRect(), vb = f.w / b.width;
    const tip = show(i, marks); tipAt(ev ? ev.clientX : b.left + xOf(i)/vb, ev ? ev.clientY : b.top + 20, tip); };
  const near = px => { let b = 0, bd = 1e9; for (let i = 0; i < n; i++){ const d = Math.abs(xOf(i) - px); if (d < bd){ bd = d; b = i; } } return b; };
  hit.addEventListener("pointermove", e => { const b = svg.getBoundingClientRect(); set(near((e.clientX - b.left) * f.w / b.width), e); });
  hit.addEventListener("pointerleave", () => set(null));
  svg.onkeydown = e => { let i = cur == null ? n - 1 : cur;
    if (e.key === "ArrowLeft") i = Math.max(0, i - 1); else if (e.key === "ArrowRight") i = Math.min(n - 1, i + 1); else if (e.key === "Escape"){ set(null); return; } else return;
    e.preventDefault(); set(i); };
  svg.onblur = () => set(null);
}
// end labels pushed apart
function endLabels(svg, ends, x, top, bottom){
  const GAP = 14; ends.sort((a, b) => a.y - b.y);
  for (let i = 1; i < ends.length; i++) ends[i].y = Math.max(ends[i].y, ends[i-1].y + GAP);
  const over = ends.length ? ends[ends.length-1].y - bottom : 0;
  if (over > 0) for (let i = ends.length - 1; i >= 0; i--) ends[i].y = i === ends.length - 1 ? ends[i].y - over : Math.min(ends[i].y, ends[i+1].y - GAP);
  for (const e of ends){ const t = s("text", {x, y:Math.max(top + 4, e.y) + 4, class:"endl", fill:e.color}, svg); t.textContent = e.text; }
}
/* area/line chart. o: {pts, x0, x1, xOf(p), series:[{key,color,label,fill}], yFmt, unit, height, refs:[{v,label}], tip(p) -> node, none, brk, endFmt} */
function lineChart(svg, o){
  const vals = o.pts.flatMap(p => o.series.map(q => p[q.key]).filter(v => v != null)).sort((a, b) => a - b);
  if (!vals.length) return emptyPlot(svg, o.none || "no data in this window", o.height);
  const top = vals[Math.min(vals.length - 1, Math.floor(vals.length * .995))];
  const f = frame(svg, {yMax:Math.max(top, o.minMax || 10) * 1.12, yTicks:o.height < 200 ? 3 : 4, yFmt:o.yFmt, x0:o.x0, x1:o.x1, xFmt:o.xFmt, height:o.height, unit:o.unit, right:o.endFmt ? 64 : 14});
  const X = p => f.x(o.xOf(p)), ends = [];
  for (const q of o.series){
    const color = css(q.color); let d = "", area = "", seg = [], last = null;
    const flush = () => { if (seg.length > 1 && q.fill) area += `M${X(seg[0]).toFixed(1)} ${f.y(0)}` + seg.map(p => `L${X(p).toFixed(1)} ${f.y(p[q.key]).toFixed(1)}`).join("") + `L${X(seg[seg.length-1]).toFixed(1)} ${f.y(0)}Z`; seg = []; };
    for (const p of o.pts){ const v = p[q.key]; if (v == null) continue;
      if (last && o.brk && o.xOf(p) - o.xOf(last) > o.brk) flush();
      d += (seg.length ? "L" : "M") + X(p).toFixed(1) + " " + f.y(v).toFixed(1); seg.push(p); last = p; }
    flush();
    if (area) s("path", {d:area, fill:gradient(svg, color, q.fillTop ?? .34, 0), stroke:"none"}, svg);
    s("path", {d, fill:"none", stroke:color, "stroke-width":q.width || 2, "stroke-linejoin":"round", "stroke-linecap":"round", class:q.dash ? "dash" : null}, svg);
    if (last){ s("circle", {cx:X(last), cy:f.y(last[q.key]), r:4, fill:color, class:"enddot"}, svg);
      if (o.endFmt) ends.push({y:f.y(last[q.key]), text:o.endFmt(last[q.key]), color}); }
  }
  for (const r of o.refs || []){
    if (r.v == null || r.v > f.max) continue;
    s("line", {x1:f.L, x2:f.L + f.pw, y1:f.y(r.v), y2:f.y(r.v), class:"ref"}, svg);
    const t = s("text", {x:f.L + f.pw - 4, y:f.y(r.v) - 6, "text-anchor":"end", class:"reft"}, svg); t.textContent = r.label;
  }
  if (ends.length) endLabels(svg, ends, f.L + f.pw + 8, f.T, f.T + f.ph);
  hover(svg, f, o.pts.length, i => X(o.pts[i]), (i, g) => {
    for (const q of o.series) if (o.pts[i][q.key] != null) s("circle", {cx:X(o.pts[i]), cy:f.y(o.pts[i][q.key]), r:4.5, fill:css(q.color), class:"enddot"}, g);
    return o.tip(o.pts[i]); });
  return f;
}
// columns with rounded tops; rows: [{x, v (0..yMax), ghost?, tip}]
function columnChart(svg, o){
  if (!o.rows.length) return emptyPlot(svg, o.none || "no data", o.height);
  const f = frame(svg, {yMax:o.yMax, yFmt:o.yFmt, x0:o.x0, x1:o.x1, height:o.height, yTicks:o.yTicks || 2, unit:o.unit});
  const bw = Math.max(3, Math.min(18, f.pw / Math.max(1, o.slots) - 3)), fill = gradient(svg, css(o.color), 1, .55);
  const xc = r => Math.min(f.L + f.pw - bw/2, Math.max(f.L + bw/2, f.x(r.x)));
  const col = (r, v, attrs) => { const top = f.y(v), ht = f.y(0) - top, rr = Math.min(4, bw/2, ht);
    if (ht > .5) s("path", Object.assign({d:`M${(xc(r)-bw/2).toFixed(1)} ${f.y(0)}v${-(ht-rr)}q0 ${-rr} ${rr} ${-rr}h${(bw-2*rr).toFixed(1)}q${rr} 0 ${rr} ${rr}v${ht-rr}z`}, attrs), svg); };
  for (const r of o.rows){
    if (r.ghost){ col(r, o.yMax, {class:"ghost"}); col(r, r.v, {fill, "fill-opacity":.45}); }
    else if (r.v != null) col(r, r.v, {fill});
  }
  hover(svg, f, o.rows.length, i => xc(o.rows[i]), i => o.rows[i].tip);
  return f;
}
function spark(svg, vals, color, o={}){
  clear(svg); const w = 120, H = 34; svg.setAttribute("viewBox", `0 0 ${w} ${H}`); svg.setAttribute("preserveAspectRatio", "none");
  const v = vals.filter(x => x != null); if (v.length < 2) return;
  let lo = o.zero ? 0 : Math.min(...v), hi = Math.max(...v); if (hi === lo){ lo -= 1; hi += 1; } const span = hi - lo, n = vals.length;
  const X = i => 1 + (w - 2) * i/(n - 1), Y = x => H - 3 - (H - 6) * (x - lo)/span;
  if (o.bars){ const bw = Math.max(1.5, (w - 2)/n - 1.5); vals.forEach((x, i) => { if (x == null) return; const y0 = Y(x);
      s("rect", {x:X(i) - bw/2, y:y0, width:bw, height:Math.max(1.5, H - 2 - y0), rx:1, fill:x >= hi && o.capFull ? color : color, "fill-opacity":o.dim && o.dim(i) ? .35 : 1}, svg); }); return; }
  let d = "", first = null, lastI = 0;
  vals.forEach((x, i) => { if (x == null) return; d += (first == null ? "M" : "L") + X(i).toFixed(1) + " " + Y(x).toFixed(1); if (first == null) first = i; lastI = i; });
  s("path", {d:d + `L${X(lastI)} ${H}L${X(first)} ${H}Z`, fill:gradient(svg, color, .3, 0)}, svg);
  s("path", {d, fill:"none", stroke:color, "stroke-width":1.6, "vector-effect":"non-scaling-stroke", "stroke-linejoin":"round"}, svg);
}
function ring(pct, color, size=88){
  const svg = s("svg", {viewBox:"0 0 88 88", width:size, height:size, class:"ring", "aria-hidden":"true"}), r = 36, c = 2*Math.PI*r, p = Math.max(0, Math.min(100, pct || 0));
  s("circle", {cx:44, cy:44, r, class:"ring-bg"}, svg);
  s("circle", {cx:44, cy:44, r, stroke:color, "stroke-dasharray":`${(c*p/100).toFixed(1)} ${c.toFixed(1)}`, transform:"rotate(-90 44 44)", class:"ring-fg"}, svg);
  return svg;
}

// ---------- the chain track: heights with distance brackets, then the last 24 ranges
/* m: {noun, nounPl, head, proved, settled, headFoot, provedFoot, settledFoot, items (newest first, ranges shape), now} */
function legFill(l, prog, blocks){
  if (!l) return 0;
  if (l.state === "proved") return 1;
  if (l.state === "pending" || l.state === "proving") return prog != null && blocks ? Math.min(1, prog / blocks) : 0;
  return 0;
}
function chainTrack(el, m){
  clear(el);
  const gap = (a, b) => a != null && b != null ? Math.max(0, b - a) : null;
  const fig = (cls, label, val, foot) => h("div", {class:"hfig " + cls}, h("div", {class:"hl"}, label), h("div", {class:"hv"}, int(val)), h("div", {class:"hf"}, foot || " "));
  const bracket = (n, what) => h("div", {class:"bracket", title:n == null ? "" : `${int(n)} block${n === 1 ? "" : "s"} ${what}`}, h("span", {class:"bl"}), h("span", {class:"bn"}, n == null ? "–" : int(n), h("small", null, n === 1 ? " block" : " blocks")), h("span", {class:"bl"}));
  el.append(h("div", {class:"heights"},
    fig("settled", "Settled through", m.settled, m.settledFoot), bracket(gap(m.settled, m.proved), "proved, not settled yet"),
    fig("proved", "Proved through", m.proved, m.provedFoot), bracket(gap(m.proved, m.head), "at the head, not proved yet"),
    fig("head", m.headLabel || "Head", m.head, m.headFoot)));
  const rs = (m.items || []).filter(r => !r.kind || r.kind === "gap").slice(0, 24).reverse(), atHead = (m.items || []).find(r => r.kind === "head");
  if (!rs.length) return;
  const track = h("div", {class:"track", role:"img", "aria-label":`Last ${rs.filter(r => !r.kind).length} ${m.nounPl}, oldest left: each has a ZisK rail and an Airbender rail that fill as the proofs arrive, and a lime cap when settled`});
  rs.forEach((r, i) => {
    if (r.kind === "gap"){ track.append(h("div", {class:"seg gap", title:`${range(r.first, r.last)} · ${int(r.blocks)} blocks not proved` + (r.reason ? ` · ${r.reason}` : "")}, h("span"))); return; }
    const p = r.progress || {}, z = legFill(r.zisk, p.zisk, r.blocks), a = legFill(r.airbender, p.airbender, r.blocks);
    const st = r.state, capCls = st === "settled" ? "on" : st === "settling" ? "half" : "";
    const title = `${m.Noun} ${range(r.first, r.last)} · ZisK ${r.zisk && r.zisk.state || "–"} · Airbender ${r.airbender && r.airbender.state || "–"} · ${st}`;
    const seg = h("div", {class:"seg" + (st === "proving" ? " live" : "") + (st === "failed" || st === "unsettled" ? " quiet" : ""), title},
      h("span", {class:"cap " + capCls}),
      h("span", {class:"rail z"}, h("i", {style:`height:${(z*100).toFixed(0)}%`})),
      h("span", {class:"rail a"}, h("i", {style:`height:${(a*100).toFixed(0)}%`})),
      h("span", {class:"sl"}, i % 4 === (rs.length - 1) % 4 ? (r.last >= 1e5 ? String(r.last).slice(-3) : int(r.last)) : ""));
    track.append(seg);
  });
  if (atHead) track.append(h("div", {class:"seg headseg", title:`${range(atHead.first, atHead.last)} · ${int(atHead.blocks)} blocks at the head, not in a ${m.noun} yet`}, h("span", {class:"hb"}, "+" + int(atHead.blocks)), h("span", {class:"sl"}, "head")));
  const t0 = rs.find(r => r.last_ts || r.at), t1 = [...rs].reverse().find(r => r.last_ts || r.at);
  el.append(h("div", {class:"trackwrap"}, track,
    h("div", {class:"trackkey"}, h("span", null, h("i", {class:"k z"}), "ZisK"), h("span", null, h("i", {class:"k a"}), "Airbender"), h("span", null, h("i", {class:"k cap"}), "settled"),
      h("span", {class:"grow"}), m.trackNote ? h("span", null, m.trackNote) : null,
      t0 && t1 ? h("span", {class:"mono"}, `${clock(t0.last_ts || t0.at)} to ${clock(t1.last_ts || t1.at)} UTC`) : null)));
}

// ---------- range or batch table, grouped by 10-minute UTC bands
/* cfg: {items, heads:[[label, cls, title]], row(r) -> {cells:[td], open, key, toggle, live, quiet} | tr, detail(r) -> node, timeOf(r), bandS} */
function bandLabel(t, now){
  const d = new Date(t*1000).toISOString(), today = new Date(now*1000).toISOString().slice(0, 10);
  const date = d.slice(0, 10) === today ? "" : new Date(t*1000).toLocaleDateString("en-US", {month:"short", day:"numeric", timeZone:"UTC"}) + " · ";
  return date + d.slice(11, 16);
}
function rangeTable(cfg){
  const n = cfg.heads.length, body = h("tbody"), band = cfg.bandS || 600;
  let cur = undefined, count = 0, bandRow = null;
  const closeBand = () => { if (bandRow && count) bandRow.querySelector(".bc").textContent = `${count} ${count === 1 ? cfg.noun : cfg.nounPl}`; };
  for (const r of cfg.items){
    const t = cfg.timeOf(r), b = t === undefined && cur !== undefined ? cur : t == null ? "now" : Math.floor(t / band);
    if (b !== cur){
      closeBand(); cur = b; count = 0;
      const lbl = b === "now" ? (cfg.nowLabel || "In flight") : `${bandLabel(b * band, cfg.now)} to ${clock((b + 1) * band)} UTC`;
      bandRow = h("tr", {class:"band"}, h("td", {colspan:String(n)}, h("span", {class:"bt"}, lbl), h("span", {class:"bc"})));
      body.append(bandRow);
    }
    const out = cfg.row(r);
    body.append(out.tr); if (!out.quiet) count++;
    if (out.open) body.append(h("tr", {class:"detail"}, h("td", {colspan:String(n)}, cfg.detail(r))));
  }
  closeBand();
  return h("table", {class:"rt"}, h("thead", null, h("tr", null, cfg.heads.map(c => h("th", {class:c[1], title:c[2]}, c[0])))), body);
}
// inline micro-bar on a shared scale
function micro(v, max, cls){ if (v == null) return h("span", {class:"muted"}, "–");
  return h("span", {class:"mb " + (cls || "")}, h("span", {class:"mbt"}, h("i", {style:`width:${Math.max(3, Math.min(100, 100 * v / max)).toFixed(1)}%`})), h("span", {class:"mbv"}, dur(v))); }
function toggleRow(tr, fn){
  tr.tabIndex = 0;
  tr.onclick = e => { if (!e.target.closest("a, button")) fn(); };
  tr.onkeydown = e => { if (e.key === "Enter" || e.key === " "){ e.preventDefault(); fn(); } };
}

// segmented control
function seg(el, items, cur, on){
  clear(el).append(...items.map(([v, label, title]) => { const b = h("button", {type:"button", "aria-pressed":String(v === cur), title}, label); b.onclick = () => on(v); return b; }));
}

window.UI = {errors, NS, $, h, s, clear, css, ext, store, int, fmt, ago, short, dur, secs, range, tail, clock, stamp, nearest, NEAREST, reduced,
  icon, glyph, note, tipShow, tipHide, tipAt, tipRows, copyBtn, hash, updated, refs, sources, shell, applyTheme, onTheme:f => themeHooks.push(f), get theme(){ return theme; },
  niceTicks, frame, emptyPlot, hover, lineChart, columnChart, spark, ring, gradient, chainTrack, rangeTable, micro, toggleRow, seg, legFill, bandLabel};
shell();
})();

// ---------- ranges page engine, shared by Proofs and EEZ
(function(){
const {h, s, clear, css, int, fmt, ago, short, dur, secs, range, tail, clock, stamp, nearest, NEAREST, ext, note, glyph, icon, tipRows, micro} = UI;
const SYS = {zisk:["ZisK", "--zisk"], airbender:["Airbender", "--air"]};
const sec = v => v == null ? null : v/1000;
// series point fields, as the tracker sends them
function pointsOf(SER, tOf){
  return (SER.points || []).map(p => { const o = {first:p[0], last:p[1], t:p[2], zisk:sec(p[3]), airbender:sec(p[4]), proved:p[5], settled:p[6], legs:p[7], thr:p[8], gas:p[9],
    zw:sec(p[10]), aw:sec(p[11]), zr:p[12], ar:p[13]}; if (o.t == null && tOf) o.t = tOf(o); return o; }).filter(o => o.t != null);
}
// past 240 points: 96 slice medians
function binned(pts, keys, x0, x1){
  if (pts.length <= 240) return {pts, step:0};
  const step = (x1 - x0) / 96, by = new Map();
  for (const p of pts){ const b = Math.floor((p.t - x0) / step); if (!by.has(b)) by.set(b, []); by.get(b).push(p); }
  return {step, pts:[...by.entries()].sort((a, b) => a[0] - b[0]).map(([b, ps]) => {
    const o = {t:x0 + (b + .5) * step, first:ps[0].first, last:ps[ps.length-1].last, n:ps.length};
    for (const k of keys){ const v = ps.map(p => p[k]).filter(v => v != null); o[k] = v.length ? nearest(v, 50) : null; }
    return o; })};
}
const xFmtFor = (x0, x1) => x1 - x0 > 20 * 3600 ? (t => new Date(t*1000).toISOString().slice(5, 10).replace("-", "/") + " " + clock(t)) : x1 - x0 < 900 ? (t => new Date(t*1000).toISOString().slice(11, 19)) : clock;
const nostage = "no stage data";
/* o: {SER, x0, x1, tOf, PV, noun, nounPl, Noun, ids:{settle, prove, cover, pct, pvT, pvSub, settleSub, coverSub}, wl, coverOpen(c, bucket)} */
function windowCharts(o){
  const SER = o.SER; if (!SER) return;
  const raw = pointsOf(SER, o.tOf), xf = xFmtFor(o.x0, o.x1);
  const bin = keys => binned(raw, keys, o.x0, o.x1);
  const title = p => p.n ? `Median of ${p.n} ${o.nounPl} · ${clock(p.t)} UTC` : `${o.Noun} ${range(p.first, p.last)} · ${clock(p.t)} UTC`;
  const b1 = bin(["proved", "settled"]), brk = b1.step ? b1.step * 1.5 : o.brk || 240;
  const l = (SER.totals || {}).latency || {};
  const hasSettled = b1.pts.some(p => p.settled != null);
  UI.lineChart(o.ids.settle, {pts:b1.pts, x0:o.x0, x1:o.x1, xOf:p => p.t, xFmt:xf, brk, height:innerWidth < 720 ? 220 : o.settleH || 286, unit:"s", yFmt:v => fmt(v, 0),
    series:[{key:"proved", color:"--air", fill:!hasSettled, fillTop:.18, width:1.6, dash:hasSettled}, {key:"settled", color:"--lime", fill:true, width:2.2}],
    refs: l.settled && l.settled.p50 != null ? [{v:l.settled.p50, label:`p50 settled ${dur(l.settled.p50)}`}] : l.proved && l.proved.p50 != null ? [{v:l.proved.p50, label:`p50 both proofs ${dur(l.proved.p50)}`}] : [],
    endFmt:v => dur(v), none:`no settled ${o.noun} in this window`,
    tip:p => tipRows(title(p), [[dur(p.settled), p.settled == null ? "settled: not timed" : o.noun === "range" ? `settled, about ${Math.round(p.settled/5)} blocks behind` : "settled", css("--lime")], [dur(p.proved), "both range proofs", css("--air")]])});
  const PV = o.PV, w = v => v == null ? nostage : dur(v);
  const b2 = bin(["zw", "aw", "zr", "ar"]);
  const keys = PV === "work" ? ["zw", "aw"] : ["zr", "ar"];
  UI.lineChart(o.ids.prove, {pts:b2.pts, x0:o.x0, x1:o.x1, xOf:p => p.t, xFmt:xf, brk, height:o.narrowH || 168, unit:"s", yFmt:v => fmt(v, 0),
    series:[{key:keys[0], color:"--zisk", fill:true, fillTop:.22}, {key:keys[1], color:"--air", fill:true, fillTop:.22}],
    none:PV === "work" ? "no stage data in this window" : "no proof time in this window",
    tip:p => tipRows(title(p), PV === "work" ? [[w(p.zw), "ZisK GPU work", css("--zisk")], [w(p.aw), "Airbender GPU work", css("--air")], [dur(p.zr), "ZisK ready after the last block"], [dur(p.ar), "Airbender ready after the last block"]]
      : [[dur(p.zr), "ZisK ready", css("--zisk")], [dur(p.ar), "Airbender ready", css("--air")], [w(p.zw), "ZisK GPU work"], [w(p.aw), "Airbender GPU work"]])});
  const many = raw.length > 240, mins = Math.round((o.x1 - o.x0) / 96 / 60), med = many ? `, median per ${mins} min` : "";
  if (o.ids.settleSub) o.ids.settleSub.textContent = "seconds after the last block" + med;
  if (o.ids.pvT) o.ids.pvT.textContent = PV === "work" ? `GPU work per ${o.noun}` : "Last block to proof ready";
  if (o.ids.pvSub) o.ids.pvSub.textContent = (PV === "work" ? "sum of stages, seconds" : "seconds") + med;
  // coverage: share of blocks in settled ranges per bucket
  const cov = SER.coverage || [], bucket = SER.bucket_s || (cov.length > 1 ? nearest(cov.slice(1).map((c, i) => c[0] - cov[i][0]).filter(x => x > 0), 50) : 300) || 300;
  const rows = cov.map(c => { const st = o.coverOpen ? o.coverOpen(c, bucket) : "bar", span = `${clock(c[0])} to ${clock(c[0] + bucket)} UTC`;
    const pct = c[1] ? 100 * c[2] / c[1] : null, pt = pct == null ? "–" : fmt(pct, c[2] === c[1] ? 0 : 1) + "%";
    if (!c[1]) return {x:c[0] + bucket/2, v:null, tip:tipRows(span, [["–", st === "pending" ? "in progress: no blocks counted yet" : "no blocks"]])};
    if (st === "open") return {x:c[0] + bucket/2, v:pct, ghost:true, tip:tipRows(span, [["in progress", `${int(c[2])} of ${int(c[1])} blocks so far`], [pt, "settled so far", css("--lime")]])};
    return {x:c[0] + bucket/2, v:pct, tip:tipRows(span, [[pt, "settled", css("--lime")], [`${int(c[2])} of ${int(c[1])}`, "blocks settled"]])}; });
  if (!rows.some(r => r.v != null)) UI.emptyPlot(o.ids.cover, "no blocks in this window", o.narrowH || 168);
  else UI.columnChart(o.ids.cover, {rows, x0:o.x0, x1:o.x1, yMax:100, yFmt:v => fmt(v, 0) + "%", height:o.narrowH || 168, slots:Math.max(1, (o.x1 - o.x0) / bucket), color:"--lime"});
  if (o.ids.coverSub) o.ids.coverSub.textContent = `share of blocks, per ${bucket >= 3600 ? "hour" : Math.round(bucket/60) + " min"}`;
  if (o.ids.pct){ const t = clear(o.ids.pct);
    if (l.settled || l.proved) t.append(h("thead", null, h("tr", null, h("th", null, o.wl), ["p50", "p90", "p99", "max"].map(k => h("th", {title:k === "max" ? null : `${k}, ${NEAREST}`}, k)))),
      h("tbody", null, [["settled", l.settled, "--lime"], ["both proofs", l.proved, "--air"]].map(([n, x, c]) => h("tr", null, h("td", null, h("i", {style:`background:var(${c})`}), n), ["p50", "p90", "p99", "max"].map(k => h("td", null, x && x.n ? dur(x[k]) : "–")))))); }
  return raw;
}
// four tiles: last settlement, 2 of 2, blocks settled, gas per settlement
function tile(label, value, foot, sparkFn, cls){
  const sv = s("svg", {class:"sp", "aria-hidden":"true"});
  const el = h("div", {class:"panel tile sp3" + (cls ? " " + cls : "")}, h("div", {class:"tl"}, label), h("div", {class:"tv"}, value), h("div", {class:"tf"}, foot || " "), sv);
  if (sparkFn) requestAnimationFrame(() => sparkFn(sv));
  return el;
}
function feet(parts){ const ps = parts.filter(Boolean); return ps.map((x, i) => { const el = typeof x === "string" ? h("span", null, x) : x; if (i < ps.length - 1) el.append(" · "); return el; }); }
/* o: {D (has last_settlement, now), SER, raw points, wl, noun, nounPl, chainName(ls)} */
function figureTiles(host, o){
  const D = o.D, t = (o.SER || {}).totals, ls = D.last_settlement, raw = o.raw || [];
  const lime = css("--lime"), ink3 = css("--ink3");
  const lsTile = tile("Last settlement", ls ? ago(D.now - ls.at) : "None yet",
    ls ? h("span", null, `${tail(ls.first, ls.last)} on `, ls.url ? ext(ls.url, ls.chain) : (ls.chain === "local" ? "a local chain" : ls.chain)) : " ",
    sv => UI.spark(sv, raw.slice(-48).map(p => p.settled != null ? p.settled : p.proved), lime), "accent");
  const two = t ? h("span", null, int(t.two), h("small", null, `of ${int(t.ranges)} ${t.ranges === 1 ? o.noun : o.nounPl}`)) : "–";
  const miss = t ? t.ranges - t.two : 0;
  const twoTile = tile(`2 of 2, ${o.wl}`, two, t ? h("span", null, ...feet(!t.ranges ? [`no closed ${o.noun}`] : !miss ? ["every " + o.noun + " verified by both"] : [t.confirming ? `${int(t.confirming)} confirming` : null, "the rest in Incidents"])) : " ",
    sv => UI.spark(sv, raw.slice(-48).map(p => p.legs || 0), lime, {bars:true, zero:true, dim:i => { const p = raw.slice(-48)[i]; return !(p && p.legs >= p.thr); }}));
  const cov = (o.SER || {}).coverage || [];
  const covTile = tile(`${o.coverLabel || "Blocks settled"}, ${o.wl}`, t && t.blocks ? h("span", null, fmt(100 * t.settled_blocks / t.blocks, t.settled_blocks === t.blocks ? 0 : 1), h("small", null, "%")) : "–",
    t && t.blocks ? `${int(t.settled_blocks)} of ${int(t.blocks)} blocks` : " ",
    sv => UI.spark(sv, cov.map(c => c[1] ? 100 * c[2] / c[1] : null), lime, {bars:true, zero:true}));
  const gasTile = tile("Gas per settlement", t && t.gas_p50 != null ? h("span", null, fmt(t.gas_p50/1e6, 2), h("small", null, "M gas")) : "–",
    t && t.gas_p50 != null ? h("span", {title:`p50, ${NEAREST}`}, `median, ${o.wl}`) : " ",
    sv => UI.spark(sv, raw.slice(-48).map(p => p.gas), ink3));
  clear(host).append(lsTile, twoTile, covTile, gasTile);
}

// ---------- table cells
const LEG_WHAT = {zisk:"block proofs folded, SNARK wrap (pairing based)", airbender:"two 5-block batch proofs joined in-proof, hash-based wrap (post-quantum safe)"};
const TWO_NOTE = "The ZisK range proof and the Airbender range proof, both checked by the settlement contract in one transaction.";
function legState(l, n, blocks){
  if (!l) return "no record";
  if (l.state === "proved") return l.ready_ms != null ? `proved, ready ${secs(l.ready_ms)} after the last block` : "proved";
  if (l.state === "failed") return "failed" + (l.reason ? `: ${l.reason}` : "");
  if (l.state === "none") return l.reason || "not proved";
  return n != null ? `proving, ${n} of ${blocks} blocks` : "proving";
}
function proofsOf(r, legWhat){
  const p = r.progress || {}, ks = ["zisk", "airbender"], ls = ks.map(k => r[k] || {}), lw = legWhat || LEG_WHAT;
  const title = ks.map(k => `${SYS[k][0]}: ${lw[k]}. ${legState(r[k], p[k], r.blocks)}.`).join("\n");
  const done = ls.filter(l => l.state === "proved").length, bad = ks.filter((k, i) => ls[i].state === "failed");
  if (bad.length) return {kind:"failed", text:bad.length === 2 ? "both failed" : `${SYS[bad[0]][0]} failed`, title};
  if (done === 2) return {kind:"good", text:"2 of 2", title};
  if (ls.some(l => l.state === "none")) return {kind:"idle", text:`${done} of 2`, title};
  if (done) return {kind:"pending", text:"1 of 2", title};
  return {kind:"pending", text:r.blocks ? `${Math.min(...ks.map(k => p[k] ?? 0))} of ${r.blocks} blocks` : "proving", title};
}
function duo(r){ const p = r.progress || {};
  const one = k => { const l = r[k] || {}, f = UI.legFill(l, p[k], r.blocks); return h("i", {class:(k === "zisk" ? "z" : "a") + (f >= 1 ? " on" : ""), style:f > 0 && f < 1 ? `background:linear-gradient(0deg,var(${SYS[k][1]}) ${(f*100).toFixed(0)}%,transparent ${(f*100).toFixed(0)}%)` : null}); };
  return h("span", {class:"duo", "aria-hidden":"true"}, one("zisk"), one("airbender")); }
function proofsCell(r, o){ const x = proofsOf(r, o && o.legWhat), twoNote = (o && o.twoNote) || TWO_NOTE;
  if (x.kind === "good") return h("td", {class:"pr"}, h("span", {class:"mk"}, duo(r), note("2 of 2", () => twoNote + "\n\n" + x.title)));
  return h("td", {class:"pr", title:x.title}, h("span", {class:"mk" + (x.kind === "failed" || x.kind === "idle" ? " muted" : "")}, duo(r), x.text)); }
function settleOf(r){
  const st = r.settlement || {}, on = st.chain === "local" ? "a local chain" : st.chain;
  if (r.state === "settled") return {kind:st.legs >= st.threshold ? "settled" : "idle", text:"settled", extra:st.chain === "local" ? "local" : null, title:`${st.legs} of ${st.threshold}` + (on ? ` on ${on}` : "")};
  if (r.state === "failed") return {kind:"failed", text:"failed", title:[st.status === "reported" ? "posted, not on chain" : st.state === "failed" ? `${st.legs ?? 0} of ${st.threshold ?? 2}, reverted` : "not settled", st.reason].filter(Boolean).join(": ")};
  if (r.state === "settling") return st.status === "reported" ? {kind:"confirming", text:"confirming", title:"posted; settled once the tracker reads its RangeVerified log"}
    : {kind:"pending", text:"queued", title:st.reason || "both range proofs ready, not posted yet"};
  if (r.state === "unsettled") return {kind:"idle", text:"not settled", title:r.note || "a later range settled, or the range prover restarted, before this one was posted"};
  return null;
}
function settledCell(r, o){ const x = (o && o.settleOf || settleOf)(r);
  return x ? h("td", {class:"st", title:x.title}, h("span", {class:"mk" + (x.kind === "failed" || x.kind === "idle" ? " muted" : "")}, glyph(x.kind), x.text, x.extra ? h("small", null, x.extra) : null))
    : h("td", {class:"st", title:"settles after both range proofs"}, h("span", {class:"muted"}, "–")); }
function timeOf(t, now){
  if (t == null) return null;
  const iso = new Date(t*1000).toISOString(), today = new Date(now*1000).toISOString().slice(0, 10);
  const date = iso.slice(0, 10) === today ? "" : new Date(t*1000).toLocaleDateString("en-US", {month:"short", day:"numeric", timeZone:"UTC"}) + ", ";
  return {text:date + iso.slice(11, 19), title:`${ago(now - t)} · ${stamp(t)}`};
}
function timeCell(t, now){ const x = timeOf(t, now); return x ? h("td", {class:"tm mid", title:x.title}, x.text) : h("td", {class:"tm mid"}, h("span", {class:"muted"}, "–")); }
function txCell(tx, url){ return h("td", {class:"tx lowpri"}, tx ? [url ? ext(url, short(tx), null, tx) : h("span", {class:"hash", title:tx}, short(tx)), UI.copyBtn(tx, "transaction hash")] : h("span", {class:"muted"}, "–")); }
function scaleOf(items){ const v = items.flatMap(r => [r.proved_s, r.settle_s]).filter(x => x != null); return Math.max(30, (nearest(v, 95) || 30) * 1.1); }
/* standard row: o {noun, open:Map|Set, now, scale, timeOf(r), onToggle(key), legWhat, twoNote, fixed} */
function rangeRow(r, o){
  const key = o.keyOf ? o.keyOf(r) : `${r.first}-${r.last}`, st = r.settlement || {}, live = r.state === "proving" || r.state === "settling", isOpen = o.fixed || o.open.has(key);
  const tr = h("tr", {class:(o.fixed ? "" : "rg") + (isOpen ? " open" : "") + (live ? " live" : ""), "aria-expanded":o.fixed ? null : String(isOpen), "data-key":key},
    h("td", null, o.fixed ? null : icon("chev", "chev"), range(r.first, r.last), h("span", {class:"ptime"}, (timeOf(o.timeOf(r), o.now) || {}).text || "")), timeCell(o.timeOf(r), o.now), proofsCell(r, o),
    h("td", {class:"num lowpri"}, UI.micro(r.proved_s, o.scale, "air")),
    settledCell(r, o),
    h("td", {class:"num lowpri"}, UI.micro(r.settle_s, o.scale, "lime")),
    txCell(st.tx, st.url));
  if (!o.fixed) UI.toggleRow(tr, () => o.onToggle(key));
  return {tr, open:isOpen};
}

// ---------- detail Gantt: lanes of [label, color, start, end, valueText] and marks
/* g: {title, sub, t0, t1, lanes:[{label, color, segs:[{a, b, color, title}], dots:[t], text}], marks:[{t, label}], unit} */
function gantt(g){
  const box = h("div", {class:"gantt"}, h("div", {class:"gh"}, h("b", null, g.title), h("span", null, g.sub || "")));
  const svg = s("svg", {class:"gsvg", role:"img", "aria-label":g.title});
  box.append(svg);
  requestAnimationFrame(() => {
    const w = Math.max(300, svg.clientWidth || box.clientWidth - 32), LW = Math.min(170, w * .32), R = 70, rowH = 26, T = 6, n = g.lanes.length, H = T + n * rowH + 26;
    svg.setAttribute("viewBox", `0 0 ${w} ${H}`); svg.setAttribute("height", H);
    const pw = w - LW - R, X = t => LW + pw * (t - g.t0) / Math.max(1e-9, g.t1 - g.t0);
    const tk = UI.niceTicks(g.t1 - g.t0, Math.max(2, Math.floor(pw / 90)));
    for (let v = 0; v <= g.t1 - g.t0 + 1e-9; v += tk.step){ const x = X(g.t0 + v);
      s("line", {x1:x, x2:x, y1:T, y2:T + n * rowH, class:"grid"}, svg);
      const t = s("text", {x, y:H - 6, "text-anchor":"middle", class:"axt"}, svg); t.textContent = g.tickFmt ? g.tickFmt(g.t0 + v) : fmt(g.t0 + v, 0) + " s"; }
    g.lanes.forEach((ln, i) => {
      const y = T + i * rowH, cy = y + rowH/2;
      const lt = s("text", {x:0, y:cy + 4, class:"lbl"}, svg); lt.textContent = ln.label;
      s("rect", {x:LW, y:cy - 7, width:pw, height:14, rx:5, class:"lane"}, svg);
      for (const sg of ln.segs || []){ const a = X(sg.a), b = Math.max(a + 2, X(sg.b));
        const r = s("rect", {x:a, y:cy - 7, width:b - a, height:14, rx:4, fill:css(sg.color || ln.color), "fill-opacity":sg.op ?? 1}, svg);
        if (sg.title){ const tt = s("title", null, r); tt.textContent = sg.title; } }
      for (const d of ln.dots || []){ s("circle", {cx:X(d), cy, r:3.2, class:"blk"}, svg); }
      if (ln.text){ const vt = s("text", {x:w - R + 8, y:cy + 4, class:"val"}, svg); vt.textContent = ln.text; }
    });
    for (const m of g.marks || []){ const x = X(m.t);
      s("line", {x1:x, x2:x, y1:T - 2, y2:T + n * rowH, stroke:css(m.color || "--lime"), "stroke-width":1.5, "stroke-dasharray":m.dash ? "3 3" : null}, svg); }
  });
  return box;
}
UI.RP = {SYS, pointsOf, binned, windowCharts, figureTiles, feet, proofsOf, proofsCell, settleOf, settledCell, timeOf, timeCell, txCell, scaleOf, rangeRow, gantt, LEG_WHAT, TWO_NOTE, legState, nostage};
})();
