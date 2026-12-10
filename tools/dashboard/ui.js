"use strict";
// Shared shell and helpers for Overview, Logs, Proofs, EEZ; everything sits under window.UI
(function(){
const NS = "http://www.w3.org/2000/svg";
const $ = id => document.getElementById(id);
const store = {get(k){try{return localStorage.getItem(k)}catch(e){return null}}, set(k,v){try{localStorage.setItem(k,v)}catch(e){}}};
function h(tag, attrs, ...kids){
  const e = document.createElement(tag);
  for (const k in (attrs||{})) { const v = attrs[k]; if (v == null || v === false) continue;
    if (k === "class") e.className = v; else if (k === "style") e.style.cssText = v; else if (k.startsWith("on") && typeof v === "function") e[k] = v; else e.setAttribute(k, v); }
  for (const c of kids.flat()) if (c != null && c !== false) e.append(c);
  return e;
}
function s(tag, attrs, parent){ const e = document.createElementNS(NS, tag); for (const k in (attrs||{})) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; }
function clear(e){ while (e.firstChild) e.removeChild(e.firstChild); return e; }
function icon(paths){ const e = s("svg", {viewBox:"0 0 16 16", "aria-hidden":"true"}); e.innerHTML = paths; return e; }
const ext = (href, text, cls, title) => h("a", {href, target:"_blank", rel:"noopener noreferrer", class:cls, title}, text);

const NAV = [
  ["overview", "/#overview", "Overview", '<rect x="1.5" y="1.5" width="5.5" height="5.5" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="9" y="1.5" width="5.5" height="5.5" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="1.5" y="9" width="5.5" height="5.5" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.4"/><rect x="9" y="9" width="5.5" height="5.5" rx="1.5" fill="none" stroke="currentColor" stroke-width="1.4"/>'],
  ["logs", "/#logs", "Logs", '<path d="M2 3.5h12M2 6.5h9M2 9.5h12M2 12.5h7" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>'],
  ["proofs", "/proofs", "Proofs", '<path d="M8 1.8l5 2v4c0 3-2.2 5.2-5 6.4C5.2 13 3 10.8 3 7.8v-4zM5.8 8l1.6 1.6 3-3.2" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>'],
  ["eez", "/eez", "EEZ", '<path d="M2 11l3-4 3 2 3-5 3 3M2 14h12" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round"/>']
];
const THEMES = ["auto", "light", "dark"];
const THEME_ICON = {
  dark: '<path d="M13 9.5A5.5 5.5 0 016.5 3a5.5 5.5 0 106.5 6.5z" fill="currentColor"/>',
  light: '<circle cx="8" cy="8" r="3" fill="currentColor"/><g stroke="currentColor" stroke-width="1.4" stroke-linecap="round"><path d="M8 1.5v1.6M8 12.9v1.6M1.5 8h1.6M12.9 8h1.6M3.4 3.4l1.1 1.1M11.5 11.5l1.1 1.1M3.4 12.6l1.1-1.1M11.5 4.5l1.1-1.1"/></g>',
  auto: '<circle cx="8" cy="8" r="6" fill="none" stroke="currentColor" stroke-width="1.4"/><path d="M8 2a6 6 0 010 12z" fill="currentColor"/>'
};
const themeHooks = [];
const urlq = new URLSearchParams(location.search);
let theme = THEMES.includes(urlq.get("theme")) ? urlq.get("theme") : store.get("zdash.theme") || "auto";

function applyTheme(t){
  theme = t;
  if (t === "auto") document.documentElement.removeAttribute("data-theme"); else document.documentElement.setAttribute("data-theme", t);
  const b = $("theme");
  if (b) { clear(b).append(icon(THEME_ICON[t]), t === "auto" ? "Auto" : t === "light" ? "Light" : "Dark"); b.title = "Theme: " + (t === "auto" ? "follows the system" : t); }
  for (const f of themeHooks) try { f(t); } catch (e) { console.error(e); }
}

// Top bar: brand left, nav island centred, updated age and theme right
function shell(){
  const top = $("top"); if (!top || top.dataset.done) return;
  const page = top.dataset.page || "overview";
  top.dataset.done = "1";
  top.append(
    h("a", {class:"brand", href:"/", "aria-label":"zilkworm-node overview"},
      h("img", {class:"logo-l", src:"/zilkworm-logo.svg", alt:"Zilkworm", width:"100", height:"28"}),
      h("img", {class:"logo-d", src:"/zilkworm-logo-white.svg", alt:"Zilkworm", width:"100", height:"28"}),
      h("span", {id:"network", class:"net"}), h("span", {id:"version", class:"ver"})),
    h("nav", {class:"island", "aria-label":"Pages"}, NAV.map(([id, href, label, p]) =>
      h("a", {href, "data-view":id, "aria-current":id === page ? "page" : null}, icon(p), label))),
    h("div", {class:"topend"}, h("span", {id:"updated", class:"updated", "aria-live":"polite"}), h("button", {id:"theme", class:"iconbtn", type:"button"})));
  $("theme").onclick = () => { const t = THEMES[(THEMES.indexOf(theme) + 1) % 3]; store.set("zdash.theme", t); applyTheme(t); };
  applyTheme(theme);
}
function current(view){ for (const a of document.querySelectorAll(".island a")) { if (a.dataset.view === view) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); } }

// "Updated N s ago"; turns into a "Stale" pill after three refresh intervals
function updated(lastOkMs, everyS, err){
  const e = $("updated"); if (!e) return;
  if (!lastOkMs) { e.textContent = err ? "Not reachable" : "Loading"; e.classList.toggle("stale", !!err); return; }
  const age = (Date.now() - lastOkMs) / 1000, stale = age > 3 * everyS;
  e.textContent = stale ? "Stale, " + ago(age).replace(" ago", "") : "Updated " + ago(age);
  e.classList.toggle("stale", stale);
  e.title = err ? "Last request failed: " + err : "";
}

const int = v => v == null ? "–" : Number(v).toLocaleString("en-US");
const fmt = (v, d=1) => v == null || isNaN(v) ? "–" : Number(v).toLocaleString("en-US", {minimumFractionDigits:d, maximumFractionDigits:d});
function ago(sec){ if (sec == null) return "–"; sec = Math.max(0, sec);
  return sec < 90 ? `${Math.round(sec)} s ago` : sec < 5400 ? `${Math.round(sec/60)} min ago` : sec < 172800 ? `${Math.round(sec/3600)} h ago` : `${Math.round(sec/86400)} d ago`; }
const short = (x, a=8, b=4) => !x ? "" : !b ? x.slice(0, a) : x.length > a + b + 1 ? `${x.slice(0, a)}…${x.slice(-b)}` : x;

// Hover note that also opens on focus and tap
let tipEl = null;
function tipShow(anchor, text){
  if (!tipEl) { tipEl = h("div", {class:"tooltip", role:"tooltip", id:"uitip"}); document.body.append(tipEl); }
  tipEl.textContent = text; tipEl.classList.add("on");
  const r = anchor.getBoundingClientRect(), w = Math.min(320, innerWidth - 16);
  tipEl.style.maxWidth = w + "px";
  const tw = tipEl.offsetWidth, th = tipEl.offsetHeight;
  let x = Math.min(Math.max(8, r.left + r.width / 2 - tw / 2), innerWidth - tw - 8), y = r.bottom + 6;
  if (y + th > innerHeight - 8) y = r.top - th - 6;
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

// Guest program and zkVMs reference, from the tracker's /api/sources
function refs(el, d, opts){
  clear(el);
  if (!d || d.error) { el.append(h("p", {class:"small", title:(d && d.error) || ""}, "Sources not available.")); return; }
  const dl = h("dl", {class:"refs"});
  const g = d.guest || {};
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

// Range table shared by Proofs and EEZ: same heads, words and cells
const DOT = {good:"dot ok", pending:"dot idle", idle:"dot", critical:null};
const mk = (kind, text, extra, title) => h("span", {class:"mk", title}, DOT[kind] ? h("i", {class:DOT[kind]}) : null, text, extra ? h("small", null, extra) : null);
const dash = () => h("span", {class:"muted"}, "–");
function dur(sec){ if (sec == null) return "–"; if (sec < 59.5) return fmt(sec, sec < 9.95 ? 1 : 0) + " s";
  const t = Math.round(sec), m = Math.floor(t/60), r = t%60; return m < 60 ? `${m} m ${String(r).padStart(2, "0")} s` : `${Math.floor(m/60)} h ${m%60} m`; }
function range(a, b){ if (a === b) return int(a); const A = int(a), B = int(b); let i = 0;
  while (i < A.length && A[i] === B[i]) i++; while (i > 0 && /\d/.test(B[i-1]) && i < B.length && /\d/.test(B[i])) i--;
  return A + "–" + (A.length === B.length && i > 0 ? B.slice(i) : B); }
const stamp = t => new Date(t*1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
const rt = {
  mk, dash, dur, stamp, range,
  LEG_WHAT: {zisk:"block proofs folded, SNARK wrap (pairing based)", airbender:"two 5-block batch proofs joined in-proof, hash-based wrap (post-quantum safe)"},
  TWO_NOTE: "The ZisK range proof and the Airbender range proof, both checked by the settlement contract in one transaction.",
  HEADS: [["Range"], ["Time (UTC)", null, "Time of the range's last block"], ["Proofs", null, "ZisK and Airbender range proofs; hover a cell for what each is"], ["Proofs ready", "num lowpri", "from the range's last block to both range proofs being ready"], ["Settled", null, "settlement state on L1"], ["Settled in", "num lowpri", "from the range's last block to its settlement transaction"], ["Transaction", "lowpri"]],
  // UTC clock; the date only when not today
  timeOf(t, now){
    if (t == null) return null;
    const iso = new Date(t*1000).toISOString(), today = new Date(now*1000).toISOString().slice(0, 10);
    const date = iso.slice(0, 10) === today ? "" : new Date(t*1000).toLocaleDateString("en-US", {month:"short", day:"numeric", timeZone:"UTC"}) + ", ";
    return {text:date + iso.slice(11, 19), title:`${ago(now - t)} · ${stamp(t)}`};
  },
  // the seven cells of one row; proofs and settled are {kind, text, extra, title} or null
  cells(o){
    const tm = rt.timeOf(o.t, o.now), px = o.proofs, sx = o.settled;
    return [h("td", null, o.label), tm ? h("td", {class:"tm", title:tm.title}, tm.text) : h("td", null, dash()),
      px.kind === "good" ? h("td", {class:"pr"}, h("span", {class:"mk"}, h("i", {class:"dot ok"}), note("2 of 2", px.note || rt.TWO_NOTE))) : h("td", {class:"pr", title:px.title}, mk(px.kind, px.text)),
      h("td", {class:"num lowpri", title:o.readyTitle}, o.ready_s != null ? dur(o.ready_s) : dash()),
      sx ? h("td", {class:"st", title:sx.title}, mk(sx.kind, sx.text, sx.extra)) : h("td", {class:"st", title:o.unsettledTitle || "settles after both range proofs"}, dash()),
      h("td", {class:"num lowpri", title:o.settleTitle}, o.settle_s != null ? dur(o.settle_s) : dash()),
      h("td", {class:"lowpri"}, o.tx ? (o.url ? ext(o.url, short(o.tx), "mono") : h("span", {class:"mono", title:o.tx}, short(o.tx))) : dash())];
  },
  // first renames the first column; titles maps a column index to its own hover
  head: (first, titles) => h("thead", null, h("tr", null, rt.HEADS.map((c, i) => h("th", {class:c[1], title:(titles && titles[i]) || c[2]}, i === 0 && first ? first : c[0]))))
};

const errors = [];
addEventListener("error", e => errors.push(String(e.message || e)));
addEventListener("unhandledrejection", e => errors.push(String((e.reason && e.reason.message) || e.reason)));
window.UI = {errors, NS, $, h, s, clear, icon, ext, store, shell, current, applyTheme, onTheme: f => themeHooks.push(f), get theme(){ return theme; },
  updated, int, fmt, ago, short, note, tipShow, tipHide, copyBtn, hash, refs, sources, rt};
shell();
})();
