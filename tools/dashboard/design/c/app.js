"use strict";
// Aurora preview: shell, island, icons, charts and the shared range/batch page
(function(){
const NS = "http://www.w3.org/2000/svg";
const $ = id => document.getElementById(id);
const errors = [];
addEventListener("error", e => errors.push(String(e.message || e)));
addEventListener("unhandledrejection", e => errors.push(String((e.reason && e.reason.message) || e.reason)));
const store = {get(k){ try { return localStorage.getItem(k); } catch (e) { return null; } }, set(k, v){ try { localStorage.setItem(k, v); } catch (e) {} }};
const sstore = {get(k){ try { return sessionStorage.getItem(k); } catch (e) { return null; } }, set(k, v){ try { sessionStorage.setItem(k, v); } catch (e) {} }};
function h(tag, attrs, ...kids){
  const e = document.createElement(tag);
  for (const k in (attrs || {})) { const v = attrs[k]; if (v == null || v === false) continue;
    if (k === "class") e.className = v; else if (k === "style") e.style.cssText = v; else if (k.startsWith("on") && typeof v === "function") e[k] = v; else e.setAttribute(k, v); }
  for (const c of kids.flat()) if (c != null && c !== false) e.append(c);
  return e;
}
function s(tag, attrs, parent){ const e = document.createElementNS(NS, tag); for (const k in (attrs || {})) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; }
function clear(e){ while (e.firstChild) e.removeChild(e.firstChild); return e; }
function icon(paths, vb){ const e = s("svg", {viewBox:vb || "0 0 16 16", "aria-hidden":"true"}); e.innerHTML = paths; return e; }
const ext = (href, text, cls, title) => h("a", {href, target:"_blank", rel:"noopener noreferrer", class:cls, title}, text);
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();

const ICONS = {
  overview: '<rect x="1.5" y="1.5" width="5.5" height="5.5" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.5"/><rect x="9" y="1.5" width="5.5" height="5.5" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.5"/><rect x="1.5" y="9" width="5.5" height="5.5" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.5"/><rect x="9" y="9" width="5.5" height="5.5" rx="1.6" fill="none" stroke="currentColor" stroke-width="1.5"/>',
  logs: '<path d="M2 3.5h12M2 6.5h9M2 9.5h12M2 12.5h7" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>',
  proofs: '<path d="M8 1.8l5 2v4c0 3-2.2 5.2-5 6.4C5.2 13 3 10.8 3 7.8v-4zM5.8 8l1.6 1.6 3-3.2" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>',
  eez: '<path d="M2 11l3-4 3 2 3-5 3 3M2 14h12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/>',
  sun: '<circle cx="8" cy="8" r="3" fill="currentColor"/><g stroke="currentColor" stroke-width="1.4" stroke-linecap="round"><path d="M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M3.4 12.6l1.1-1.1M11.5 4.5l1.1-1.1"/></g>',
  moon: '<path d="M13 9.5A5.5 5.5 0 016.5 3a5.5 5.5 0 106.5 6.5z" fill="currentColor"/>',
  check: '<path d="M3.5 8.3l3 3 6-6.4" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>',
  chev: '<path d="M6 3.5l4.5 4.5L6 12.5" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>',
  chevd: '<path d="M4 6l4 4 4-4" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>',
  coin: '<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 4.5v7M10 6.2c-.4-.6-1.1-.9-2-.9-1.1 0-1.9.5-1.9 1.3 0 1.9 4 1 4 2.9 0 .8-.9 1.4-2.1 1.4-.9 0-1.7-.4-2.1-1" fill="none" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>',
  doc: '<path d="M4 1.8h5l3 3v9.4H4z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/><path d="M6 8h4M6 10.5h4" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>',
  layers: '<path d="M8 2l6 3-6 3-6-3zM2 8l6 3 6-3M2 11l6 3 6-3" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>',
  key: '<circle cx="5.5" cy="10.5" r="3" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M7.7 8.3L13.5 2.5M11.5 4.5l1.5 1.5" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>',
  link: '<path d="M6.5 9.5l3-3M7 4.5l1.2-1.2a2.6 2.6 0 013.6 3.6L10.6 8M9 11.5l-1.2 1.2a2.6 2.6 0 01-3.6-3.6L5.4 8" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>',
  book: '<path d="M2.5 3c2-.8 3.8-.6 5.5.6 1.7-1.2 3.5-1.4 5.5-.6v10c-2-.8-3.8-.6-5.5.6-1.7-1.2-3.5-1.4-5.5-.6zM8 3.6v10" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>',
  clock: '<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M8 4.8V8l2.2 1.4" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/>',
  info: '<circle cx="8" cy="8" r="6.3" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 7.2v4" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><circle cx="8" cy="4.9" r=".9" fill="currentColor"/>',
  grid: '<path d="M2 2h12v12H2zM2 6h12M2 10h12M6 2v12M10 2v12" fill="none" stroke="currentColor" stroke-width="1.3"/>',
  cpu: '<rect x="4" y="4" width="8" height="8" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.5"/><path d="M6 1.5v2M10 1.5v2M6 12.5v2M10 12.5v2M1.5 6h2M1.5 10h2M12.5 6h2M12.5 10h2" stroke="currentColor" stroke-width="1.3" stroke-linecap="round"/>'
};
const NAV = [["overview", "/design/c/overview", "Overview"], ["logs", "/#logs", "Logs"], ["proofs", "/design/c/proofs", "Proofs"], ["eez", "/design/c/eez", "EEZ"]];

// theme: light is primary; ?theme= wins, then the stored choice
const themeHooks = [];
const urlq = new URLSearchParams(location.search);
let theme = ["light", "dark"].includes(urlq.get("theme")) ? urlq.get("theme") : store.get("zdash.c.theme") === "dark" ? "dark" : "light";
function applyTheme(t){
  theme = t; document.documentElement.setAttribute("data-theme", t);
  for (const b of document.querySelectorAll(".themebtn")) { clear(b).append(icon(t === "dark" ? ICONS.sun : ICONS.moon)); b.setAttribute("aria-label", t === "dark" ? "Switch to light theme" : "Switch to dark theme"); b.title = b.getAttribute("aria-label"); }
  for (const f of themeHooks) try { f(t); } catch (e) { errors.push(String(e.message || e)); }
}
document.documentElement.setAttribute("data-theme", theme);

function brand(){ return h("a", {class:"brand glass", href:"/design/c/overview", "aria-label":"zilkworm-node overview"},
  h("img", {class:"logo-l", src:"/zilkworm-logo.svg", alt:"Zilkworm", width:"86", height:"24"}),
  h("img", {class:"logo-d", src:"/zilkworm-logo-white.svg", alt:"Zilkworm", width:"86", height:"24"}),
  h("span", {class:"net"})); }
function tend(){
  const b = h("button", {class:"iconbtn themebtn", type:"button"});
  b.onclick = () => { const t = theme === "dark" ? "light" : "dark"; store.set("zdash.c.theme", t); applyTheme(t); };
  return h("div", {class:"tend glass"}, h("span", {class:"updated", "aria-live":"polite"}, h("i", {class:"live"}), "Loading"), b);
}
// island: a violet segment that slides to the tab under the pointer and back
function island(page){
  const slide = h("span", {class:"slide", "aria-hidden":"true"});
  const nav = h("nav", {class:"island glass", "aria-label":"Pages"}, slide, NAV.map(([id, href, label]) =>
    h("a", {href, "data-view":id, class:id === page ? "on" : null, "aria-current":id === page ? "page" : null}, icon(ICONS[id]), label)));
  const cur = () => nav.querySelector("a.on");
  const to = (a, anim) => { if (!a) return; if (!anim) slide.style.transition = "none";
    slide.style.width = a.offsetWidth + "px"; slide.style.transform = `translateX(${a.offsetLeft}px)`;
    if (!anim) { void slide.offsetWidth; slide.style.transition = ""; }
    for (const x of nav.querySelectorAll("a")) x.classList.toggle("on", x === a); };
  const place = () => {
    const prev = sstore.get("zdash.c.slide");
    const a = cur();
    if (prev && a) { const [x, w] = prev.split(",").map(Number); slide.style.transition = "none"; slide.style.width = w + "px"; slide.style.transform = `translateX(${x}px)`; void slide.offsetWidth; slide.style.transition = ""; requestAnimationFrame(() => to(a, true)); }
    else to(a, false);
  };
  const home = () => to(nav.querySelector(`a[data-view="${page}"]`), true);
  for (const a of nav.querySelectorAll("a")) {
    a.addEventListener("pointerenter", () => to(a, true)); a.addEventListener("focus", () => to(a, true));
    a.addEventListener("click", () => sstore.set("zdash.c.slide", `${a.offsetLeft},${a.offsetWidth}`));
  }
  nav.addEventListener("pointerleave", home); nav.addEventListener("focusout", e => { if (!nav.contains(e.relatedTarget)) home(); });
  addEventListener("resize", () => to(nav.querySelector(`a[data-view="${page}"]`), false));
  (document.fonts && document.fonts.ready ? document.fonts.ready : Promise.resolve()).then(place);
  return nav;
}
function shell(page){
  const top = $("top");
  top.append(brand(), island(page), tend());
  const main = document.querySelector("main");
  if (main) main.prepend(h("div", {class:"mbar"}, brand(), tend()));
  document.body.prepend(h("div", {class:"aurora", "aria-hidden":"true"}, h("i"), h("i"), h("i"), h("i"), h("i")));
  applyTheme(theme);
}
function network(n){ for (const e of document.querySelectorAll(".net")) e.textContent = n || ""; }
function updated(lastOkMs, everyS, err){
  for (const e of document.querySelectorAll(".updated")) {
    const dot = h("i", {class:"live"});
    if (!lastOkMs) { clear(e).append(dot, err ? "Not reachable" : "Loading"); e.classList.toggle("stale", !!err); continue; }
    const age = (Date.now() - lastOkMs) / 1000, stale = age > 3 * everyS;
    clear(e).append(dot, stale ? "Stale, " + ago(age).replace(" ago", "") : "Updated " + ago(age));
    e.classList.toggle("stale", stale); e.title = err ? "Last request failed: " + err : "";
  }
}

const int = v => v == null ? "–" : Number(v).toLocaleString("en-US");
const fmt = (v, d=1) => v == null || isNaN(v) ? "–" : Number(v).toLocaleString("en-US", {minimumFractionDigits:d, maximumFractionDigits:d});
function ago(sec){ if (sec == null) return "–"; sec = Math.max(0, sec);
  return sec < 90 ? `${Math.round(sec)} s ago` : sec < 5400 ? `${Math.round(sec/60)} min ago` : sec < 172800 ? `${Math.round(sec/3600)} h ago` : `${Math.round(sec/86400)} d ago`; }
const short = (x, a=8, b=4) => !x ? "" : !b ? x.slice(0, a) : x.length > a + b + 1 ? `${x.slice(0, a)}…${x.slice(-b)}` : x;

// hover note that also opens on focus and tap
let tipEl = null;
function tipShow(anchor, text){
  if (!tipEl) { tipEl = h("div", {class:"tooltip", role:"tooltip", style:"white-space:pre-line"}); document.body.append(tipEl); }
  tipEl.textContent = text; tipEl.classList.add("on");
  const r = anchor.getBoundingClientRect(), w = Math.min(320, innerWidth - 16);
  tipEl.style.maxWidth = w + "px";
  const tw = tipEl.offsetWidth, th = tipEl.offsetHeight;
  let x = Math.min(Math.max(8, r.left + r.width / 2 - tw / 2), innerWidth - tw - 8), y = r.bottom + 8;
  if (y + th > innerHeight - 8) y = r.top - th - 8;
  tipEl.style.left = x + "px"; tipEl.style.top = y + "px";
}
function tipHide(){ if (tipEl) tipEl.classList.remove("on"); }
function note(label, text, cls){
  const b = h("button", {type:"button", class:"tip-btn" + (cls ? " " + cls : ""), "aria-label":label + ". " + text}, label);
  b.onmouseenter = b.onfocus = () => tipShow(b, text);
  b.onmouseleave = b.onblur = tipHide;
  b.onclick = e => { e.stopPropagation(); tipEl && tipEl.classList.contains("on") ? tipHide() : tipShow(b, text); };
  return b;
}
addEventListener("scroll", tipHide, {passive:true});
function copyBtn(text, what){
  const b = h("button", {type:"button", class:"copy", title:"Copy " + (what || "value")}, "Copy");
  b.onclick = async e => { e.stopPropagation(); try { await navigator.clipboard.writeText(text); b.textContent = "Copied"; } catch (x) { b.textContent = "Select"; } setTimeout(() => b.textContent = "Copy", 1500); };
  return b;
}
function hash(full, what){ return h("span", {class:"hash", title:full}, short(full, 10, 4), copyBtn(full, what)); }

// guest program and zkVMs reference, from the tracker
function refs(el, d, opts){
  clear(el);
  if (!d || d.error) { el.append(h("p", {class:"small", title:(d && d.error) || ""}, "Sources not available.")); return; }
  const dl = h("dl", {class:"refs"}), g = d.guest || {};
  if (g.dirs || g.zisk_elf_sha256 || g.airbender_bin_sha256) {
    const meta = h("div", {class:"meta"});
    for (const x of g.dirs || []) meta.append(ext(x.url, x.label));
    if (g.zisk_elf_sha256) meta.append(h("span", null, "ZisK ELF ", hash(g.zisk_elf_sha256, "ZisK ELF sha256")));
    if (g.airbender_bin_sha256) meta.append(h("span", null, "Airbender .bin ", hash(g.airbender_bin_sha256, "Airbender .bin sha256")));
    dl.append(h("dt", null, "Guest program"), h("dd", null, h("div", null, g.text || ""), meta));
  }
  for (const z of d.zkvms || []) {
    const meta = h("div", {class:"meta"});
    if (z.version) meta.append(h("span", null, "version ", z.version_url ? ext(z.version_url, z.version) : z.version));
    if (z.commit) meta.append(h("span", null, "commit ", z.commit_url ? ext(z.commit_url, short(z.commit, 8, 0), "hash", z.commit) : z.commit));
    if (z.pr) meta.append(ext(z.pr.url, "upstream PR " + z.pr.number));
    for (const p of z.prs || []) meta.append(ext(p.url, p.label));
    if (z.patches_url) meta.append(ext(z.patches_url, "our patches"));
    if (z.repo_url) meta.append(ext(z.repo_url, "repository"));
    dl.append(h("dt", null, z.name), h("dd", null, h("div", null, z.text || ""), meta));
  }
  const cs = (d.contracts || []).filter(c => c.address);
  if (cs.length) dl.append(h("dt", null, "Verifier contracts"), h("dd", null, h("div", {class:"meta"},
    cs.map(c => h("span", null, c.label + " ", c.url ? ext(c.url, short(c.address, 6, 4), "hash", c.address) : h("span", {class:"hash", title:c.address}, short(c.address, 6, 4)))))));
  if (opts && opts.eez && (d.eez || []).length) dl.append(h("dt", null, "EEZ sources"), h("dd", null, h("div", {class:"meta"},
    d.eez.map(x => h("span", null, x.url ? ext(x.url, x.name) : x.name, x.rev ? " at " : "", x.rev ? (x.rev_url ? ext(x.rev_url, short(x.rev, 8, 0), "hash", x.rev) : x.rev) : "")))));
  if (d.repo && d.repo.commit) dl.append(h("dt", null, "This deployment"), h("dd", null, h("div", {class:"meta"},
    h("span", null, "code at ", d.repo.commit_url ? ext(d.repo.commit_url, d.repo.commit.slice(0, 9), "hash", d.repo.commit) : d.repo.commit.slice(0, 9)))));
  el.append(dl);
}
const sourcesCache = {at:0, data:null};
async function sources(){
  if (sourcesCache.data && Date.now() - sourcesCache.at < 300000) return sourcesCache.data;
  try { const r = await fetch("/api/proofs/sources", {cache:"no-store"}); const d = await r.json(); sourcesCache.data = d; sourcesCache.at = Date.now(); return d; }
  catch (e) { return {error:String(e.message || e)}; }
}

// ---------- chart helpers
let gid = 0;
function gradient(svg, color, a0, a1){
  const id = "cg" + (++gid), defs = s("defs", null, svg), g = s("linearGradient", {id, x1:0, y1:0, x2:0, y2:1}, defs);
  s("stop", {offset:"0", "stop-color":color, "stop-opacity":a0}, g); s("stop", {offset:"1", "stop-color":color, "stop-opacity":a1}, g);
  return `url(#${id})`;
}
function spark(svg, vals, color, opt){
  clear(svg); const o = opt || {}, w = 96, H = 36, n = vals.length;
  svg.setAttribute("viewBox", `0 0 ${w} ${H}`);
  const vs = vals.filter(v => v != null); if (vs.length < 2) return;
  const lo = o.zero ? 0 : Math.min(...vs), hi = Math.max(...vs), span = hi - lo || 1;
  const x = i => 2 + (w - 4) * i / Math.max(1, n - 1), y = v => H - 4 - (H - 8) * (v - lo) / span;
  let d = "", first = null, last = null;
  vals.forEach((v, i) => { if (v == null) return; d += (last == null ? "M" : "L") + x(i).toFixed(1) + " " + y(v).toFixed(1); if (first == null) first = i; last = i; });
  s("path", {d:d + `L${x(last).toFixed(1)} ${H}L${x(first).toFixed(1)} ${H}Z`, fill:gradient(svg, color, .35, 0)}, svg);
  s("path", {d, fill:"none", stroke:color, "stroke-width":2, "stroke-linejoin":"round", "stroke-linecap":"round"}, svg);
  s("circle", {cx:x(last), cy:y(vals[last]), r:3, fill:color}, svg);
}
function bars(svg, vals, color){
  clear(svg); const w = 96, H = 36, n = vals.length; svg.setAttribute("viewBox", `0 0 ${w} ${H}`);
  if (!n) return; const bw = Math.min(10, Math.max(2, (w - (n - 1) * 2) / n));
  vals.forEach((v, i) => { const ht = Math.max(2, (H - 2) * Math.min(1, v)); s("rect", {x:w - (n - i) * (bw + 2) + 2, y:H - ht, width:bw, height:ht, rx:Math.min(2, bw / 2), fill:color, "fill-opacity":v >= 1 ? 1 : .55}, svg); });
}
function ring(svg, frac, color, opt){
  const o = opt || {}, sz = o.size || 52, sw = o.width || 6, r = (sz - sw) / 2, c = 2 * Math.PI * r;
  clear(svg); svg.setAttribute("viewBox", `0 0 ${sz} ${sz}`);
  s("circle", {cx:sz/2, cy:sz/2, r, fill:"none", stroke:css("--edge2"), "stroke-width":sw}, svg);
  const f = Math.max(0, Math.min(1, frac || 0));
  if (f > 0) s("circle", {cx:sz/2, cy:sz/2, r, fill:"none", stroke:color, "stroke-width":sw, "stroke-linecap":"round", "stroke-dasharray":`${(c * f).toFixed(2)} ${c.toFixed(2)}`, transform:`rotate(-90 ${sz/2} ${sz/2})`}, svg);
  if (o.text != null) { const t = s("text", {x:sz/2, y:sz/2 + (o.sub ? -1 : 4), "text-anchor":"middle", style:`font:600 ${o.fs || 13}px var(--disp);fill:var(--ink)`}, svg); t.textContent = o.text;
    if (o.sub) { const u = s("text", {x:sz/2, y:sz/2 + 13, "text-anchor":"middle", style:"font:600 9.5px var(--sans);fill:var(--ink2)"}, svg); u.textContent = o.sub; } }
}
const clock = t => new Date(t*1000).toISOString().slice(11, 16);
const stamp = t => new Date(t*1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";

window.UI = {errors, NS, $, h, s, clear, icon, ICONS, ext, css, store, shell, applyTheme, onTheme: f => themeHooks.push(f), get theme(){ return theme; },
  network, updated, int, fmt, ago, short, note, tipShow, tipHide, copyBtn, hash, refs, sources, gradient, spark, bars, ring, clock, stamp};
})();

// ---------- the range page: Proofs and EEZ share it, two data sources
(function(){
const {$, h, s, clear, int, fmt, ago, css, ext, icon, ICONS} = UI;
const store = UI.store, clock = UI.clock, stamp = UI.stamp;

function dur(sec){ if (sec == null) return "–"; if (sec < 59.5) return fmt(sec, sec < 9.95 ? 1 : 0) + " s";
  const t = Math.round(sec), m = Math.floor(t/60), r = t%60; return m < 60 ? `${m} m ${String(r).padStart(2, "0")} s` : `${Math.floor(m/60)} h ${m%60} m`; }
const secs = ms => ms == null ? "–" : dur(ms/1000);
function range(a, b){ if (a === b) return int(a); const A = int(a), B = int(b); let i = 0;
  while (i < A.length && A[i] === B[i]) i++; while (i > 0 && /\d/.test(B[i-1]) && i < B.length && /\d/.test(B[i])) i--;
  return A + "–" + (A.length === B.length && i > 0 ? B.slice(i) : B); }
const tail = (a, b) => String(a).slice(-3) + "–" + String(b).slice(-3);
const short = x => UI.short(x);
const size = b => b == null ? null : b >= 1e6 ? fmt(b/1e6, 1) + " MB" : fmt(b/1e3, 1) + " kB";
const big = n => n == null ? null : n >= 1e9 ? fmt(n/1e9, 2) + " G" : n >= 1e6 ? fmt(n/1e6, 1) + " M" : int(n);
const SYS = {zisk:["ZisK", "--zisk"], airbender:["Airbender", "--air"]};
const dash = () => h("span", {class:"muted"}, "–");
const DOT = {good:"ok", pending:"idle", idle:"", critical:null};
const g = (kind, text, extra, title) => h("span", {class:"mk", title}, DOT[kind] != null ? h("i", {class:DOT[kind]}) : null, text, extra ? h("small", null, extra) : null);
const NEAREST = "nearest rank: value number ceil(p/100 * n) of the n sorted values";
function nearest(xs, p){ if (!xs.length) return null; const a = xs.slice().sort((x, y) => x - y); return a[Math.min(a.length - 1, Math.max(0, Math.ceil(p/100*a.length) - 1))]; }
function feet(e, parts){
  const ps = parts.filter(Boolean), els = ps.map((x, i) => { const el = typeof x === "string" ? h("span", null, x) : x; if (i < ps.length - 1) el.append(" ·"); return el; });
  clear(e).append(...(els.length ? els.flatMap((x, i) => i ? [" ", x] : [x]) : [" "]));
}
function timeOf(t, now){
  if (t == null) return null;
  const iso = new Date(t*1000).toISOString(), today = new Date(now*1000).toISOString().slice(0, 10);
  const date = iso.slice(0, 10) === today ? "" : new Date(t*1000).toLocaleDateString("en-US", {month:"short", day:"numeric", timeZone:"UTC"}) + ", ";
  return {text:date + iso.slice(11, 19), title:`${ago(now - t)} · ${stamp(t)}`};
}

function rangePage(cfg){
  const W1 = cfg.words.one, Wn = cfg.words.many, WU = W1[0].toUpperCase() + W1.slice(1);
  let D = null, SER = null, lastOk = 0, lastErr = null, W = cfg.initialWindow(), serAt = 0, nextBefore = null, shown = cfg.pageSize || 0;
  let PV = store.get("zdash.pview") === "ready" ? "ready" : "work";
  const older = [], open = new Map();
  const WL = () => cfg.windowLabel(W, D);

  // ---------- hero
  function pill(){
    const hl = cfg.health(D) || {kind:"idle", label:"No data"}, p = clear($("pill"));
    p.className = "pill " + hl.kind; p.append(h("span", {class:"pulse", "aria-hidden":"true"}), hl.label); p.title = hl.rule || "";
    $("why").textContent = hl.why || "";
  }
  function heights(){
    const d = D, head = d.head, now = d.now;
    const behind = n => n == null || head == null ? " " : `${int(Math.max(0, head - n))} behind the head`;
    $("tSettled").textContent = int(d.settled_through);
    const sd = d.settle_depth;
    feet($("tSettledF"), [behind(d.settled_through), sd != null ? h("span", {title:"Gnosis finalizes about 40 blocks (160 to 235 s) behind the head; this demo does not wait for finality."}, `depth ${int(sd)}, not final`) : null]);
    $("tHead").textContent = int(head);
    feet($("tHeadF"), cfg.headFoot(d));
    $("tProved").textContent = int(d.proved_through); $("tProvedF").textContent = behind(d.proved_through);
    // capsule: settled, proved, not proved yet, up to the head
    if (head != null && d.settled_through != null){
      const gap = Math.max(10, head - Math.min(d.settled_through, d.proved_through ?? d.settled_through)), lo = head - Math.ceil(gap * 2.2);
      const pc = n => n == null ? 0 : Math.max(0, Math.min(100, 100 * (n - lo) / (head - lo)));
      $("capS").style.width = pc(d.settled_through) + "%"; $("capP").style.width = pc(d.proved_through) + "%";
      $("capN").textContent = `last ${int(head - lo)} blocks to the head`;
    }
  }
  function stepState(r){
    const p = r.progress || {}, z = r.zisk || {state:"none"}, a = r.airbender || {state:"none"}, st = r.settlement || {}, head = D.head;
    const have = r.last_ts != null || (head != null && head >= r.last) || cfg.kind === "eez";
    const nb = head == null ? null : Math.max(0, Math.min(r.blocks, head - r.first + 1));
    const leg = (l, n, cls, name) => {
      if (l.state === "proved") return {cls:cls + " done", v:l.ready_ms != null ? "+" + secs(l.ready_ms) : l.ms != null ? secs(l.ms) : "proved"};
      if (l.state === "failed") return {cls, v:"failed"};
      if (l.state === "none") return {cls, v:"none"};
      return {cls:cls + " now", v:n != null ? `${n} of ${r.blocks}` : "proving"};
    };
    const settled = r.state === "settled" && (st.legs ?? 0) >= (st.threshold ?? 2), posted = settled || st.status === "reported" || st.status === "confirmed";
    return [
      {l:"Blocks", ...(have ? {cls:"done", v:r.last_ts != null ? clock(r.last_ts) : `${int(r.blocks)} blocks`} : {cls:"now", v:`${nb ?? "?"} of ${r.blocks}`})},
      {l:"ZisK proof", ...leg(z, p.zisk, "zisk")},
      {l:"Airbender proof", ...leg(a, p.airbender, "air")},
      {l:"Posted", ...(posted ? {cls:"done", v:st.status === "reported" ? "confirming" : (st.chain && st.chain.length < 14 ? st.chain : "on L1")} : r.state === "settling" ? {cls:"now", v:"queued"} : r.state === "reverted" ? {cls:"", v:"reverted"} : {cls:"", v:"–"})},
      {l:"Settled 2 of 2", ...(settled ? {cls:"done", v:r.settle_s != null ? "+" + dur(r.settle_s) : `${st.legs} of ${st.threshold}`} : st.status === "reported" ? {cls:"now", v:"confirming"} : {cls:"", v:"–"})}];
  }
  let flightRange = null;
  function flight(){
    const items = (D.items || []).filter(r => !r.kind);
    const r = items.find(x => x.state === "proving" || x.state === "settling") || items[0];
    const host = $("flight");
    if (!r){ clear(host).append(h("div", {class:"fh"}, h("b", null, `No ${W1} yet`))); return; }
    flightRange = r;
    const live = r.state === "proving" || r.state === "settling";
    const ol = h("ol", {class:"steps"}, stepState(r).map(x => h("li", {class:x.cls},
      h("span", {class:"node"}, x.cls.includes("done") ? icon(ICONS.check) : null), h("div", {class:"sl"}, x.l), h("div", {class:"sv"}, x.v))));
    const prev = items.find(x => x !== r && x.state === "settled" && x.settle_s != null);
    clear(host).append(h("div", {class:"fh"}, h("span", {class:"eyebrow"}, live ? "In flight" : `Newest ${W1}`),
      h("b", null, `${WU} ${range(r.first, r.last)}`), h("span", {class:"sub", id:"flightAge"})), ol,
      h("div", {class:"ff"}, cfg.flightFoot ? cfg.flightFoot(r, D, prev) : null));
    flightAge();
  }
  function flightAge(){
    const e = $("flightAge"), r = flightRange; if (!e || !r || !D) return;
    const now = D.now + (Date.now() - lastOk) / 1000;
    e.textContent = r.last_ts != null && r.state !== "settled" ? `last block ${dur(now - r.last_ts)} ago` : r.last_ts == null && r.state === "proving" ? `${int(r.blocks)}-block ${W1}` : (r.settlement && r.settlement.at ? `settled ${ago(now - r.settlement.at)}` : "");
  }
  // ---------- figure chips
  function chips(){
    const d = D, ls = d.last_settlement, now = d.now, t = (SER || {}).totals;
    if (ls){ $("tLast").textContent = ago(now - ls.at);
      clear($("tLastF")).append(`${tail(ls.first, ls.last)} on `, ls.url ? ext(ls.url, ls.chain) : (ls.chain === "local" ? "a local chain" : ls.chain)); }
    else { $("tLast").textContent = "None yet"; $("tLastF").textContent = " "; }
    $("tTwoL").textContent = `2 of 2, ${WL()}`; $("tCovL").textContent = `${WU === "Batch" ? "Blocks settled" : "Blocks settled"}, ${WL()}`;
    if (!t) return;
    clear($("tTwo")).append(int(t.two), h("small", null, `of ${int(t.ranges)} ${Wn}`));
    const miss = t.ranges - t.two;
    feet($("tTwoF"), !t.ranges ? [`no closed ${W1}`] : !miss ? [`every ${W1} verified by both`] : [t.confirming ? `${int(t.confirming)} confirming` : null, "the rest in Incidents"]);
    UI.ring($("rTwo"), t.ranges ? t.two / t.ranges : 0, css("--accent"), {text:t.ranges ? Math.round(100 * t.two / t.ranges) + "%" : "–", fs:12});
    if (t.blocks){ clear($("tCov")).append(fmt(100 * t.settled_blocks / t.blocks, t.settled_blocks === t.blocks ? 0 : 1), h("small", null, "%"));
      feet($("tCovF"), [`${int(t.settled_blocks)} of ${int(t.blocks)}`]); }
    else { $("tCov").textContent = "–"; $("tCovF").textContent = " "; }
    const cov = (SER.coverage || []).slice(-14).filter(c => c[1] > 0).map(c => c[2] / c[1]);
    UI.bars($("sCov"), cov, css("--accent"));
    if (t.gas_p50 != null){ clear($("tGas")).append(fmt(t.gas_p50/1e6, 2), h("small", null, "M gas")); $("tGasF").textContent = `median, ${WL()}`; $("tGasF").title = `p50, ${NEAREST}`; }
    else { $("tGas").textContent = "–"; $("tGasF").textContent = " "; }
    const pts = SER.points || [];
    UI.spark($("sGas"), pts.slice(-30).map(p => p[9]), css("--accent"));
    UI.spark($("sLast"), pts.slice(-30).map(p => p[6] ?? p[5]), css("--accent"), {zero:true});
  }

  // ---------- charts
  function niceMax(v){ const p = Math.pow(10, Math.floor(Math.log10(v))), m = v/p; return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 2.5 ? 2.5 : m <= 5 ? 5 : 10) * p; }
  const H = 178;
  function span(){ const x0 = SER.since ?? D.now - 3600, x1 = SER.bucket_s == null ? Math.max(x0 + 60, ...SER.points.map(p => p[2] || 0)) + 60 : D.now; return [x0, x1]; }
  function frame(svg, yMax, yFmt, x0, x1, unit){
    clear(svg);
    const w = svg.clientWidth || 400, L = 40, R = 14, T = 12, B = 24, pw = w - L - R, ph = H - T - B;
    svg.setAttribute("viewBox", `0 0 ${w} ${H}`);
    const y = v => T + ph - ph * Math.min(Math.max(v, 0), yMax)/yMax, x = t => L + pw * (t - x0)/Math.max(1, x1 - x0);
    for (const v of [0, yMax/4, yMax/2, 3*yMax/4, yMax]){
      s("line", {x1:L, x2:L+pw, y1:y(v), y2:y(v), stroke:css(v === 0 ? "--axis" : "--grid"), "stroke-width":1, "stroke-dasharray":v === 0 ? null : "2 4"}, svg);
      if (v === yMax/4 || v === 3*yMax/4) continue;
      const t = s("text", {x:L-8, y:y(v)+4, "text-anchor":"end"}, svg); t.textContent = yFmt(v);
    }
    if (unit){ const u = s("text", {x:L-8, y:T-2, "text-anchor":"end"}, svg); u.textContent = ""; }
    const nt = Math.max(1, Math.min(5, Math.floor(pw / (x1 - x0 < 900 ? 112 : 90))));
    for (let i = 0; i <= nt; i++){ const t = x0 + (x1 - x0) * i / nt, a = i === 0 ? "start" : i === nt ? "end" : "middle";
      s("line", {x1:x(t), x2:x(t), y1:T+ph, y2:T+ph+4, stroke:css("--axis")}, svg);
      const e = s("text", {x:x(t), y:H-4, "text-anchor":a}, svg); e.textContent = (x1 - x0 < 900 ? new Date(t*1000).toISOString().slice(11, 19) : clock(t)) + (i === nt ? " UTC" : ""); }
    return {w, L, T, pw, ph, x, y};
  }
  function emptyPlot(svg, text){ clear(svg); const w = svg.clientWidth || 400; svg.setAttribute("viewBox", `0 0 ${w} ${H}`);
    const t = s("text", {x:w/2, y:H/2, "text-anchor":"middle", class:"ann"}, svg); t.textContent = text; }
  function tipAt(svg, cx, ev, rows, title){
    const tip = clear($("tip"));
    tip.append(h("div", {class:"th"}, title), ...rows.map(r => h("div", {class:"tr"}, r[2] ? h("i", {class:"lk", style:`background:${r[2]}`}) : null, h("b", null, r[0]), h("span", null, r[1]))));
    tip.classList.add("on");
    const b = svg.getBoundingClientRect(), px = ev ? ev.clientX : b.left + cx, py = ev ? ev.clientY : b.top + 16;
    tip.style.left = Math.max(8, Math.min(innerWidth - tip.offsetWidth - 8, px + 14)) + "px";
    tip.style.top = Math.max(8, Math.min(innerHeight - tip.offsetHeight - 8, py + 14)) + "px";
  }
  function hover(svg, f, n, xOf, show){
    const gx = s("g", {visibility:"hidden"}, svg), ln = s("line", {y1:f.T, y2:f.T+f.ph, stroke:css("--ink3"), "stroke-width":1, "stroke-dasharray":"3 3"}, gx);
    const hit = s("rect", {x:f.L, y:0, width:f.pw, height:H, fill:"transparent"}, svg);
    let cur = null;
    const set = (i, ev) => { cur = i;
      if (i == null){ gx.setAttribute("visibility", "hidden"); $("tip").classList.remove("on"); return; }
      ln.setAttribute("x1", xOf(i)); ln.setAttribute("x2", xOf(i)); gx.setAttribute("visibility", "visible"); show(i, ev, gx); };
    const near = px => { let b = 0, bd = 1e9; for (let i = 0; i < n; i++){ const d = Math.abs(xOf(i) - px); if (d < bd){ bd = d; b = i; } } return b; };
    hit.addEventListener("pointermove", e => set(near(e.clientX - svg.getBoundingClientRect().left), e));
    hit.addEventListener("pointerleave", () => set(null));
    svg.onkeydown = e => { let i = cur == null ? n - 1 : cur;
      if (e.key === "ArrowLeft") i = Math.max(0, i-1); else if (e.key === "ArrowRight") i = Math.min(n-1, i+1); else if (e.key === "Escape"){ set(null); return; } else return;
      e.preventDefault(); set(i); };
    svg.onblur = () => set(null);
  }
  function binned(pts, keys, x0, x1){
    if (pts.length <= 240) return {pts, step:0};
    const step = (x1 - x0) / 96, by = new Map(), med = a => nearest(a, 50);
    for (const p of pts){ const b = Math.floor((p.t - x0) / step); if (!by.has(b)) by.set(b, []); by.get(b).push(p); }
    return {step, pts:[...by.entries()].sort((a, b) => a[0] - b[0]).map(([b, ps]) => {
      const o = {t:x0 + (b + .5) * step, first:ps[0].first, last:ps[ps.length-1].last, n:ps.length};
      for (const k of keys){ const v = ps.map(p => p[k]).filter(v => v != null); o[k] = v.length ? med(v) : null; }
      return o; })};
  }
  // area-filled lines with gradient, end labels and an optional p50 annotation
  function lines(svg, raw, series, tipRows, none, more, ann){
    const [x0, x1] = span();
    const {pts, step} = binned(raw.filter(p => p.t != null), series.map(q => q.key).concat(more || []), x0, x1), brk = step ? step * 1.5 : (SER.bucket_s == null ? 1e9 : 240);
    const vals = pts.flatMap(p => series.map(q => p[q.key]).filter(v => v != null)).sort((a, b) => a - b);
    if (!vals.length) return emptyPlot(svg, none || `no settled ${W1} in this window`);
    const top = vals[Math.min(vals.length - 1, Math.floor(vals.length * .995))];
    const yMax = niceMax(Math.max(top, 10) * 1.1), f = frame(svg, yMax, v => fmt(v, 0) + " s", x0, x1);
    for (const q of series){
      const col = css(q.color), segs = []; let cur = [], last = null;
      for (const p of pts){ const v = p[q.key]; if (v == null) continue; if (last && p.t - last.t > brk){ segs.push(cur); cur = []; } cur.push(p); last = p; }
      if (cur.length) segs.push(cur);
      const fill = q.area ? UI.gradient(svg, col, series.filter(x => x.area).length > 1 ? .2 : .32, 0) : null;
      for (const sg of segs){
        const d = sg.map((p, i) => (i ? "L" : "M") + f.x(p.t).toFixed(1) + " " + f.y(p[q.key]).toFixed(1)).join("");
        if (fill && sg.length > 1) s("path", {d:d + `L${f.x(sg[sg.length-1].t).toFixed(1)} ${f.y(0)}L${f.x(sg[0].t).toFixed(1)} ${f.y(0)}Z`, fill}, svg);
        s("path", {d, fill:"none", stroke:col, "stroke-width":q.area ? 2.4 : 1.8, "stroke-linejoin":"round", "stroke-linecap":"round", "stroke-dasharray":q.dash || null}, svg);
      }
      if (last){ s("circle", {cx:f.x(last.t), cy:f.y(last[q.key]), r:4.5, fill:col, stroke:css("--page"), "stroke-width":2}, svg); }
    }
    for (const a of ann || []){ if (a.v == null || a.v > yMax) continue;
      s("line", {x1:f.L, x2:f.L+f.pw, y1:f.y(a.v), y2:f.y(a.v), stroke:css("--accent"), "stroke-width":1, "stroke-dasharray":"5 4", "stroke-opacity":.8}, svg);
      const bg = s("rect", {x:f.L + 6, y:f.y(a.v) - 17, rx:6, height:15, fill:css("--accent")}, svg);
      const t = s("text", {x:f.L + 12, y:f.y(a.v) - 6, style:`font:700 10.5px var(--sans);fill:${css("--on-accent")}`}, svg); t.textContent = a.label;
      bg.setAttribute("width", t.getComputedTextLength() + 12);
    }
    hover(svg, f, pts.length, i => f.x(pts[i].t), (i, ev, gx) => {
      for (const c of gx.querySelectorAll("circle")) c.remove();
      for (const q of series) if (pts[i][q.key] != null) s("circle", {cx:f.x(pts[i].t), cy:f.y(pts[i][q.key]), r:4.5, fill:css(q.color), stroke:css("--page"), "stroke-width":2}, gx);
      tipAt(svg, f.x(pts[i].t), ev, tipRows(pts[i]).map(r => [r[0], r[1], r[2] ? css(r[2]) : null]),
        pts[i].n ? `Median of ${pts[i].n} ${Wn} · ${clock(pts[i].t)} UTC` : `${WU} ${range(pts[i].first, pts[i].last)} · ${clock(pts[i].t)} UTC`);
    });
  }
  const COVER_GRACE_S = 180;
  function bucketState(c, bucket, now){ if (!bucket) return c[1] ? (c[2] ? "bar" : "zero") : "none"; const open = c[0] + bucket > now - COVER_GRACE_S; return !c[1] ? (open ? "pending" : "none") : open ? "open" : c[2] ? "bar" : "zero"; }
  function columns(svg, cov, bucket){
    const rows = cov.filter(c => c[0] != null).map(c => ({c, st:bucketState(c, bucket, D.now)})), key = clear($("cCoverKey"));
    if (!rows.some(r => r.c[1] > 0)) return emptyPlot(svg, "no blocks in this window");
    const [x0, x1] = span(), f = frame(svg, 100, v => fmt(v, 0) + "%", x0, x1);
    const bw = bucket ? Math.max(3, Math.min(16, f.pw * bucket / Math.max(1, x1 - x0) - 3)) : Math.max(3, Math.min(10, f.pw / Math.max(1, rows.length) - 2));
    const xc = c => Math.min(f.L + f.pw - bw/2, Math.max(f.L + bw/2, f.x(c[0] + (bucket || 0)/2)));
    const fill = UI.gradient(svg, css("--accent"), 1, .45);
    const col = (c, pct, attrs) => { const top = f.y(pct), ht = f.y(0) - top, r = Math.min(5, bw/2, ht);
      if (ht > 0.5) s("path", Object.assign({d:`M${(xc(c)-bw/2).toFixed(1)} ${f.y(0)}v${-(ht-r)}q0 ${-r} ${r} ${-r}h${(bw-2*r).toFixed(1)}q${r} 0 ${r} ${r}v${ht-r}z`}, attrs), svg); };
    for (const {c, st} of rows){
      if (st === "bar") col(c, 100 * c[2] / c[1], {fill});
      else if (st === "open"){ col(c, 100, {fill:"none", stroke:css("--axis"), "stroke-width":1, "stroke-dasharray":"2 2"}); col(c, 100 * c[2] / c[1], {fill:css("--accent"), "fill-opacity":.35}); }
    }
    const has = k => rows.some(r => r.st === k);
    key.append(h("span", null, h("i", {class:"box", style:"background:var(--accent)"}), "settled share"));
    if (has("open")) key.append(h("span", null, h("i", {class:"box", style:"border:1px dashed var(--axis);background:var(--accent-soft2)"}), "in progress"));
    hover(svg, f, rows.length, i => xc(rows[i].c), (i, ev) => { const {c, st} = rows[i], sp = bucket ? `${clock(c[0])} to ${clock(c[0] + bucket)} UTC` : `${WU} at ${clock(c[0])} UTC`;
      const pct = c[1] ? fmt(100 * c[2] / c[1], c[2] === c[1] ? 0 : 1) + "%" : "–";
      if (st === "none" || st === "pending") return tipAt(svg, xc(c), ev, [["–", st === "none" ? "no blocks" : "in progress: no blocks counted yet"]], sp);
      tipAt(svg, xc(c), ev, st === "open" ? [["in progress", `${int(c[2])} of ${int(c[1])} blocks so far`], [pct, "settled so far"]]
        : [[pct, "settled"], [`${int(c[2])} of ${int(c[1])}`, "blocks settled"]], sp); });
  }
  const nostage = "no stage data";
  function charts(){
    if (!SER) return;
    const sec = v => v == null ? null : v/1000;
    const pts = SER.points.map(p => ({first:p[0], last:p[1], t:p[2], zisk:sec(p[3]), airbender:sec(p[4]), proved:p[5], settled:p[6], legs:p[7], thr:p[8],
      zw:sec(p[10]), aw:sec(p[11]), zr:p[12], ar:p[13]}));
    const lat = (SER.totals || {}).latency || {}, hasSettled = pts.some(p => p.settled != null);
    lines($("cSettle"), pts, [{key:"proved", color:"--ink3", dash:"4 3"}, {key:"settled", color:"--accent", area:true}],
      p => [[dur(p.settled), `settled, about ${p.settled == null ? "–" : Math.round(p.settled/5)} blocks behind`, "--accent"], [dur(p.proved), "both range proofs", "--ink3"]],
      null, null, [lat.settled && lat.settled.n ? {v:lat.settled.p50, label:`p50 ${dur(lat.settled.p50)}`} : lat.proved && lat.proved.n ? {v:lat.proved.p50, label:`p50 ${dur(lat.proved.p50)}`} : null].filter(Boolean));
    $("kSettled").classList.toggle("hidden", !hasSettled);
    const w = v => v == null ? nostage : dur(v);
    if (PV === "work") lines($("cProve"), pts, [{key:"zw", color:"--zisk", area:true}, {key:"aw", color:"--air", area:true}],
      p => [[w(p.zw), "ZisK GPU work", "--zisk"], [w(p.aw), "Airbender GPU work", "--air"], [dur(p.zr), "ZisK ready after the last block"], [dur(p.ar), "Airbender ready after the last block"]],
      "no stage data in this window", ["zr", "ar"]);
    else lines($("cProve"), pts, [{key:"zr", color:"--zisk", area:true}, {key:"ar", color:"--air", area:true}],
      p => [[dur(p.zr), "ZisK ready", "--zisk"], [dur(p.ar), "Airbender ready", "--air"], [w(p.zw), "ZisK GPU work"], [w(p.aw), "Airbender GPU work"]],
      "no proof time in this window", ["zw", "aw"]);
    const [x0, x1] = span(), many = SER.points.length > 240, mins = Math.round((x1 - x0) / 96 / 60), med = many ? `, median per ${mins} min` : "";
    $("cSettleSub").textContent = "seconds after the last block" + med;
    $("pvT").textContent = PV === "work" ? `GPU work per ${W1}` : "Last block to proof ready";
    $("cProveSub").textContent = (PV === "work" ? "seconds, sum of stages" : "seconds") + med;
    for (const b of $("pv").querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.dataset.v === PV));
    $("cCoverSub").textContent = SER.bucket_s ? `share of blocks, per ${SER.bucket_s >= 3600 ? "hour" : SER.bucket_s/60 + " min"}` : `share of blocks, per ${W1}`;
    columns($("cCover"), SER.coverage || [], SER.bucket_s);
    percentiles();
  }
  function percentiles(){
    const l = ((SER || {}).totals || {}).latency, t = clear($("pct"));
    if (!l) return;
    for (const k of ["p50", "p90", "p99", "max"])
      t.append(h("div", {title:k === "max" ? null : `${k}, ${NEAREST}`}, h("div", {class:"k"}, k),
        l.settled && l.settled.n ? h("div", {class:"v", title:"settled"}, h("i"), dur(l.settled[k])) : null, h("div", {class:l.settled && l.settled.n ? "v2" : "v", title:"both proofs"}, h("i", {style:"background:var(--ink3)"}), l.proved && l.proved.n ? dur(l.proved[k]) : "–")));
  }

  // ---------- table
  function legState(l, n, blocks){
    if (!l || !l.state) return "no record";
    if (l.state === "proved") return l.ready_ms != null ? `proved, ready ${secs(l.ready_ms)} after the last block` : l.ms != null ? `proved in ${secs(l.ms)}` : "proved";
    if (l.state === "failed") return "failed" + (l.reason ? `: ${l.reason}` : "");
    if (l.state === "none") return l.reason || "not proved";
    return n != null ? `proving, ${n} of ${blocks} blocks` : "proving";
  }
  function proofsOf(r){
    const p = r.progress || {}, ks = ["zisk", "airbender"], ls = ks.map(k => r[k] || {state:"none"});
    const title = ks.map(k => `${SYS[k][0]}: ${cfg.legWhat[k]}. ${legState(r[k], p[k], r.blocks)}.`).join("\n");
    const done = ls.filter(l => l.state === "proved").length, bad = ks.filter((k, i) => ls[i].state === "failed");
    if (bad.length) return {kind:"critical", text:bad.length === 2 ? "both failed" : `${SYS[bad[0]][0]} failed`, title, ls};
    if (done === 2) return {kind:"good", text:"2 of 2", title, ls};
    if (ls.some(l => l.state === "none")) return {kind:"idle", text:`${done} of 2`, title, ls};
    if (done) return {kind:"pending", text:"1 of 2", title, ls};
    return {kind:"pending", text:r.blocks ? `${Math.min(...ks.map(k => p[k] ?? 0))} of ${r.blocks} blocks` : "proving", title, ls};
  }
  function badges(ls){ return h("span", {class:"badges", "aria-hidden":"true"}, [["z", "Z"], ["a", "A"]].map(([c, t], i) =>
    h("b", {class:c + (ls[i].state === "proved" ? "" : ls[i].state === "pending" || ls[i].state === "proving" ? " run" : " off")}, t))); }
  function proofsCell(r){ const x = proofsOf(r);
    return h("td", null, h("span", {class:"proofs"}, badges(x.ls), UI.note(x.text, x.kind === "good" ? cfg.twoNote + "\n" + x.title : x.title))); }
  function settleOf(r){
    const st = r.settlement || {}, on = st.chain === "local" ? "a local chain" : st.chain;
    if (r.eez && r.eez.signer_only) return {kind:"idle", text:"signer only", title:`${st.legs} of ${st.threshold}: the reference signer's proof alone, before the threshold became 2`};
    if (r.state === "settled") return {kind:st.legs >= st.threshold ? "good" : "idle", text:st.legs >= st.threshold ? "settled" : `${st.legs} of ${st.threshold}`, extra:st.chain === "local" ? "local" : null, title:`${st.legs} of ${st.threshold}` + (on ? ` on ${on}` : "")};
    if (r.state === "failed") return {kind:"idle", text:"failed", title:[st.status === "reported" ? "posted, not on chain" : st.state === "failed" ? `${st.legs ?? 0} of ${st.threshold ?? 2}, reverted` : "not settled", st.reason].filter(Boolean).join(": ")};
    if (r.state === "reverted") return {kind:"idle", text:"reverted", title:"the postAndVerifyBatch transaction reverted"};
    if (r.state === "not posted") return {kind:"idle", text:"not posted", title:"proofs made, no postAndVerifyBatch for this batch in the L1 record"};
    if (r.state === "settling") return st.status === "reported" ? {kind:"pending", text:"confirming", title:"posted; settled once the tracker reads its RangeVerified log"}
      : {kind:"pending", text:"queued", title:st.reason || "both range proofs ready, not posted yet"};
    if (r.state === "unsettled") return {kind:"idle", text:"not settled", title:r.note || "a later range settled, or the range prover restarted, before this one was posted"};
    return null;
  }
  function settledCell(r){ const x = settleOf(r);
    return x ? h("td", {title:x.title}, h("span", {class:"st " + x.kind}, h("i"), x.text, x.extra ? h("small", null, x.extra) : null)) : h("td", {title:"settles after both range proofs"}, dash()); }
  let scale = 60;
  function mbar(v){ if (v == null) return dash(); const p = Math.max(3, Math.min(100, 100 * v / scale));
    return h("span", {class:"mb"}, h("span", {class:"bar", "aria-hidden":"true"}, h("i", {style:`width:${p.toFixed(1)}%`})), h("span", {class:"t"}, dur(v))); }
  const rTime = r => r.last_ts ?? (cfg.kind === "eez" && r.settlement ? r.settlement.at : null);
  function rangeRow(r, colspan, fixed){
    if (r.kind === "head"){ const pv = D.proved_through == null ? 0 : Math.max(0, Math.min(D.proved_through, r.last) - r.first + 1);
      return h("tr", {class:"quiet"}, h("td", {colspan}, range(r.first, r.last), ` · ${int(r.blocks)} block${r.blocks === 1 ? "" : "s"} at the head, not in a range yet` + (pv ? ` · ${int(pv)} already in a block proof` : ""))); }
    if (r.kind === "gap") return h("tr", {class:"quiet"}, h("td", {colspan}, `${range(r.first, r.last)} · ${int(r.blocks)} block${r.blocks === 1 ? "" : "s"} not proved` + (r.reason ? ` · ${r.reason}` : "")));
    const key = `${r.first}-${r.last}`, st = r.settlement || {}, live = r.state === "proving" || r.state === "settling";
    const isOpen = fixed || open.has(key), t = timeOf(rTime(r), D.now);
    const tr = h("tr", {class:(fixed ? "" : "rg") + (isOpen ? " open" : "") + (live ? " inflight" : ""), tabindex:fixed ? null : "0", "aria-expanded":fixed ? null : String(isOpen), "data-key":key},
      h("td", null, h("span", {class:"rn"}, fixed ? null : h("span", {class:"chev", "aria-hidden":"true"}, icon(ICONS.chev)), h("span", null, r.first != null ? range(r.first, r.last) : "–", t ? h("span", {class:"rt"}, t.text) : null))),
      t ? h("td", {class:"tm", title:t.title}, t.text) : h("td", {class:"tm"}, dash()),
      proofsCell(r),
      h("td", {class:"num lowpri"}, mbar(r.proved_s)),
      settledCell(r),
      h("td", {class:"num lowpri"}, mbar(r.settle_s)),
      h("td", {class:"lowpri"}, st.tx ? (st.url ? ext(st.url, short(st.tx), "txl", st.tx) : h("span", {class:"txl", title:st.tx}, short(st.tx))) : dash()));
    if (fixed) return tr;
    const toggle = () => { if (open.has(key)) open.delete(key); else { open.set(key, cfg.detailNow ? r : null); if (!cfg.detailNow) loadDetail(key); } paint(); };
    tr.onclick = e => { if (!e.target.closest("a, button")) toggle(); };
    tr.onkeydown = e => { if (e.key === "Enter" || e.key === " "){ e.preventDefault(); toggle(); } };
    return tr;
  }
  const HEADS = () => [[WU], ["Time (UTC)", "tm", cfg.timeTitle], ["Proofs", null, "ZisK and Airbender proofs; hover a cell for what each is"], ["Proofs ready", "num lowpri", `from the ${W1}'s ${cfg.kind === "eez" ? "Finalize request" : "last block"} to both proofs being ready`], ["Settled", null, "settlement state on L1"], ["Settled in", "num lowpri", `from the ${W1}'s last block to its settlement transaction`], ["Transaction", "lowpri"]];
  function band(t){ return t == null ? null : Math.floor(t / 600) * 600; }
  function tableOf(items, hit){
    const body = h("tbody"), hs = HEADS(), cols = hs.length;
    const vs = items.flatMap(r => [r.proved_s, r.settle_s]).filter(v => v != null);
    scale = vs.length ? Math.max(30, nearest(vs, 95) * 1.1) : 60;
    let curBand;
    const counts = new Map(); for (const r of items) if (!r.kind){ const b = band(rTime(r)); counts.set(b, (counts.get(b) || 0) + 1); }
    for (const r of items){
      if (hit == null && !r.kind){ const b = band(rTime(r));
        if (b != null && b !== curBand){ curBand = b; const day = new Date(b*1000).toISOString().slice(0, 10) === new Date(D.now*1000).toISOString().slice(0, 10) ? "" : new Date(b*1000).toLocaleDateString("en-US", {month:"short", day:"numeric", timeZone:"UTC"}) + ", ";
          body.append(h("tr", {class:"band"}, h("td", {colspan:String(cols)}, `${day}${clock(b)} to ${clock(b + 600)} UTC`, h("span", null, `${counts.get(b)} ${counts.get(b) === 1 ? W1 : Wn}`)))); } }
      body.append(rangeRow(r, cols, hit != null));
      const key = `${r.first}-${r.last}`;
      if (hit != null) body.append(h("tr", {class:"detail"}, h("td", {colspan:String(cols)}, cfg.detail(r, hit, D))));
      else if (!r.kind && open.has(key)) body.append(h("tr", {class:"detail"}, h("td", {colspan:String(cols)}, cfg.detail(open.get(key), null, D))));
    }
    return h("table", {class:"rlist"}, h("thead", null, h("tr", null, hs.map(c => h("th", {class:c[1], title:c[2]}, c[0])))), body);
  }
  function paint(){
    let items = (D.items || []).concat(older);
    const client = cfg.pageSize && items.length > shown;
    if (cfg.pageSize) items = items.slice(0, shown);
    const host = clear($("ranges"));
    host.append(items.length ? tableOf(items) : h("div", {class:"empty"}, cfg.emptyText));
    host.setAttribute("aria-busy", "false");
    $("moreRow").classList.toggle("hidden", !(nextBefore || client));
  }
  async function loadDetail(key){
    try { const d = await cfg.loadDetail(key); if (open.has(key)){ open.set(key, d); paint(); } }
    catch (e) { if (open.has(key)){ open.set(key, {missing:true}); paint(); } }
  }

  // ---------- window control and data
  function paintWin(){
    const choices = cfg.windows(D);
    const seg = $("win");
    if (seg.dataset.k !== choices.map(c => c[0]).join("|")){ seg.dataset.k = choices.map(c => c[0]).join("|");
      clear(seg).append(...choices.map(([v, l]) => h("button", {type:"button", "data-w":v}, l))); }
    for (const b of seg.querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.dataset.w === W));
  }
  $("win").onclick = e => { const b = e.target.closest("button"); if (!b) return; W = b.dataset.w; cfg.saveWindow(W); open.clear(); older.length = 0; shown = cfg.pageSize || 0; paintWin(); tick(true); };
  $("pv").onclick = e => { const b = e.target.closest("button"); if (!b) return; PV = b.dataset.v; store.set("zdash.pview", PV); charts(); };
  $("older").onclick = async () => {
    if (cfg.pageSize){ shown += cfg.pageSize; paint(); return; }
    if (!nextBefore) return;
    try { const d = await cfg.older(nextBefore); older.push(...(d.items || [])); nextBefore = d.next_before; paint(); } catch (e) { UI.errors.push(String(e.message || e)); }
  };
  async function tick(force){
    const wantSer = force || !SER || SER.window !== W || Date.now() - serAt > 60000;
    try {
      const d = await cfg.fetch(W, wantSer);
      UI.network(d.network);
      if (!d.source || !d.source.ok) throw new Error((d.source && d.source.error) || "tracker");
      if (cfg.adapt) cfg.adapt(d);
      if (d.window && d.window.selected && cfg.kind === "eez") W = d.window.selected;
      D = d; lastOk = Date.now(); lastErr = null;
      if (d.series){ SER = d.series; serAt = Date.now(); }
      if (!older.length) nextBefore = d.next_before || null;
      paintWin(); pill(); heights(); flight(); chips(); paint();
      if (d.series) charts();
      if (cfg.onData) cfg.onData(D, SER, W);
      for (const [key, v] of open) if (!cfg.detailNow && v && v.state !== "settled" && !v.missing) loadDetail(key);
      UI.updated(lastOk, cfg.every, null);
    } catch (e) {
      lastErr = String(e.message || e); UI.errors.push("tick: " + lastErr); UI.updated(lastOk, cfg.every, lastErr);
      if (!D){ const p = clear($("pill")); p.className = "pill"; p.append(h("span", {class:"pulse"}), "No data"); clear($("ranges")).append(h("div", {class:"empty"}, "The tracker is not reachable.")); }
    }
  }
  UI.onTheme(() => { if (D){ chips(); charts(); } });
  paintWin(); tick(); setInterval(tick, cfg.every * 1000);
  setInterval(() => { UI.updated(lastOk, cfg.every, lastErr); flightAge(); }, 1000);
  let rt; addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(() => D && charts(), 120); });
  return {get D(){ return D; }, get SER(){ return SER; }, get W(){ return W; }, WL, tableOf, paint, open};
}

// expanded row: when each proof was ready, on one axis
function gantt(lanes, total, unitNote){
  const max = Math.max(total || 0, ...lanes.map(l => l.to || 0)) || 1;
  return h("div", {class:"gantt"}, h("div", {class:"gk"}, h("span", null, unitNote)),
    lanes.filter(l => l.to != null).map(l => h("div", {class:"glane"}, h("span", {class:"gl"}, l.label),
      h("span", {class:"gt", "aria-hidden":"true"}, h("i", {style:`left:${(100 * (l.from || 0) / max).toFixed(1)}%;width:${Math.max(1, 100 * (l.to - (l.from || 0)) / max).toFixed(1)}%;background:${l.color}`})),
      h("span", {class:"gv"}, l.text))));
}

UI.R = {rangePage, gantt, dur, secs, range, tail, size, big, SYS, g, dash, feet, nearest, NEAREST, timeOf};
})();
