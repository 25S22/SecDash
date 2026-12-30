"use strict";
/* Secdash front end. Places: Dashboard (hero, news, side rail), Explore (Graph, Exploits & repos, Threats, Packages), Globe, Search. Graph = d3-force with one zone per node type. */
(() => {
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const safe = u => (/^https?:\/\//i.test(u || "") ? u : "");
const sh = u => (/^https:\/\//i.test(u || "") && !/^https:\/\/[^/]*\.onion([:/]|$)/i.test(u) ? u : "");   // ransomware case file: https only, never an onion address
const ago = t => { const s = Math.max(0, Date.now() / 1e3 - t); return s < 90 ? "now" : s < 5400 ? Math.round(s / 60) + "m" : s < 172800 ? Math.round(s / 3600) + "h" : Math.round(s / 86400) + "d"; };
const fmt = n => (n >= 1e3 ? (n / 1e3).toFixed(n >= 1e4 ? 0 : 1) + "k" : String(n));
const pill = (c, t) => `<span class="pill ${c}">${esc(t)}</span>`;
const tagH = (c, t) => `<span class="tag ${esc(c)}">${esc(t)}</span>`;

/* ───────── types: colour + label per node kind (palette matches app.css; no blues) ───────── */
const TYPES = {
  itw: ["Exploited in the wild", "#ec7b8d"], public: ["Public exploit", "#e0956a"], poc: ["GitHub PoC", "#e4c98f"], adv: ["Advisory", "#d78bb6"],
  nvd: ["NVD record", "#cf9a78"], news: ["News", "#d9d3e2"], repo: ["GitHub repo", "#8fc9a1"], dep: ["My dependency", "#f0b79a"],
  ioc: ["IOC", "#ec7b8d"], ransom: ["Ransomware", "#ec7b8d"], breach: ["Breach", "#b3abc1"],
  cve: ["CVE", "#f4eefa"], tech: ["Technology", "#c3d37e"],
};
const ORDER = ["itw", "public", "poc", "adv", "nvd", "cve", "tech", "news", "repo", "dep", "ioc", "ransom", "breach"];
const ENTITY = new Set(["cve", "tech"]);
const KL = { itw: "EXPLOITED", public: "EXPLOIT", poc: "PoC", adv: "ADVISORY", cve: "NVD" };
const FL = { KEV: "KEV", MSF: "METASPLOIT", EDB: "EXPLOIT-DB", NUC: "NUCLEI", SIG: "SIGMA" };
function typeOf(i) {
  if (i.sec === "news") return "news";
  if (i.sec === "exploit") return i.kind === "cve" ? "nvd" : (["itw", "public", "poc", "adv"].includes(i.kind) ? i.kind : "adv");
  return ["repo", "dep", "ioc", "ransom", "breach"].includes(i.sec) ? i.sec : "news";
}

/* ───────── state ───────── */
const PAGES = ["overview", "globe", "graph", "intel", "threats", "packages", "search", "companies"], ALLP = [...PAGES, "entity", "rf"];
/* v3.18: the header has four places (Dashboard, Explore, Globe, Search). Explore holds the four deep views, which keep their own addresses (#graph, #intel, #threats, #packages) so links and the number keys still work. */
const EXPLORE = ["graph", "intel", "threats", "companies", "packages", "entity"];
const EXP_TABS = [
  ["graph", "Graph", "How stories, exploits and products connect", '<svg viewBox="0 0 24 24"><circle cx="6" cy="7" r="2.4"/><circle cx="18" cy="6" r="2.4"/><circle cx="12" cy="18" r="2.4"/><path d="M8 8l8-1.5M7.4 9l3.4 7M16.6 8.2l-3.6 7.8"/></svg>'],
  ["intel", "Exploits & repos", "Exploited vulnerabilities, public exploit code, advisories and GitHub security repos", '<svg viewBox="0 0 24 24"><path d="M13 3 5 14h6l-1 7 8-11h-6z"/></svg>'],
  ["threats", "Threats", "Live indicators, ransomware victims and breaches", '<svg viewBox="0 0 24 24"><path d="M12 3 4 6v6c0 4.5 3.2 7.6 8 9 4.8-1.4 8-4.5 8-9V6z"/><path d="M12 8v5M12 16v.5"/></svg>'],
  ["companies", "Companies", "Watch companies and research incidents about them", '<svg viewBox="0 0 24 24"><path d="M4 21V5l8-2v18M12 8l8 2v11M3 21h18M7 8h2M7 12h2M7 16h2M15 13h2M15 17h2"/></svg>'],
  ["packages", "Packages", "Check the packages you depend on against vulnerability databases", '<svg viewBox="0 0 24 24"><path d="m12 3 8 4.5v9L12 21l-8-4.5v-9z"/><path d="m4 7.5 8 4.5 8-4.5M12 12v9"/></svg>'],
];
const S = {
  data: null, ver: 0, page: "overview", q: "", mine: false, sort: "new", src: "all", maxNews: 120, maxRes: 80,
  tab: { ex: "itw", repo: "trending" }, open: new Set(), hidden: { ov: new Set(), se: new Set() },
  topic: { in: false, sec: new Set() }, unf: false, rs: { group: "all", india: false }, offIds: null, footShown: false,
  co: { sel: "", dossier: null, busy: false }, search: null, pk: { files: [], text: "", msg: "", running: false, stage: "", notes: [], sources: {}, results: null, summary: null, ms: 0, filter: "all", maxRows: 100, error: "", db: { st: null, rows: null, recent: null, q: "", err: "", wasBusy: false }, dbT: 0 }, last: 0, t0: Date.now(), graphAt: 0,
};
const saveTopic = () => { try { localStorage.setItem("sd_topic", JSON.stringify({ in: S.topic.in, sec: [...S.topic.sec] })); } catch (e) { /* storage blocked */ } };
try { const t = JSON.parse(localStorage.getItem("sd_topic") || "{}"); S.topic.in = !!t.in; S.topic.sec = new Set((Array.isArray(t.sec) ? t.sec : []).filter(x => typeof x === "string")); } catch (e) { /* ignore */ }
/* v3.5 view state: which tier is listed, read marks (kept per device), compact rows */
const ls = { get: k => { try { return localStorage.getItem(k); } catch (e) { return null; } }, set: (k, v) => { try { localStorage.setItem(k, v); } catch (e) { /* storage blocked */ } } };
S.view = ["focus", "act", "watch", "fyi", "all"].includes(ls.get("sd_view2")) ? ls.get("sd_view2") : "all";   // 3.11: the day's top stories are chosen by rank, so the tier filter starts at All (the old "sd_view" choice is not carried over)
S.unread = false; S.dense = ls.get("sd_dense") === "1"; S.gone = new Set(); S.cat = "all"; S.read = new Set();
try { const r = JSON.parse(ls.get("sd_read") || "[]"); if (Array.isArray(r)) r.filter(x => typeof x === "string").slice(-4000).forEach(x => S.read.add(x)); } catch (e) { /* ignore */ }
const visitBefore = +ls.get("sd_visit") || 0;
const markVisit = () => ls.set("sd_visit", String(Math.floor(Date.now() / 1e3)));
addEventListener("pagehide", markVisit);
document.addEventListener("visibilitychange", () => { if (document.visibilityState === "hidden") markVisit(); });
function markRead(ids) {
  let ch = false;
  for (const id of ids) if (id && !S.read.has(id)) { S.read.add(id); ch = true; }
  if (!ch) return;
  if (S.read.size > 4500) S.read = new Set([...S.read].slice(-4000));
  ls.set("sd_read", JSON.stringify([...S.read].slice(-4000)));
}
document.body.classList.toggle("dense", S.dense);
const H = { "X-Requested-With": "secdash", "Content-Type": "application/json" };
const fmtB = n => (n >= 1048576 ? (n / 1048576).toFixed(1) + " MB" : n >= 1024 ? Math.round(n / 1024) + " KB" : n + " B");
const dt = t => (t ? new Date(t * 1e3).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" }) : "never");
const secLabel = id => { const m = ((S.data && S.data.sectors) || []).find(x => x[0] === id); return m ? m[1] : id; };
const isIndia = i => /^(in|india)$/i.test(String((i.m && i.m.country) || "").trim()) || /\bindia\b/i.test(i.desc || "");
let mounted = null, ovGraph = null, seGraph = null, toastT = 0, graphTimer = 0;

/* ───────── graph data: items -> nodes (one zone per type) + shared CVE / technology entities ───────── */
function buildGraphData(items, o) {
  const rank = [...items].sort((a, b) => (b.p || 0) - (a.p || 0) || b.ts - a.ts);
  const per = {}, picked = [];
  for (const it of rank) {
    const t = typeOf(it);
    if (o.hidden.has(t)) continue;
    per[t] = (per[t] || 0) + 1;
    if (per[t] <= (o.caps[t] || o.caps.default)) picked.push(it);
  }
  const ent = new Map();
  const add = (type, label, it) => {
    if (o.hidden.has(type) || (o.skip && o.skip.has(label.toLowerCase()))) return;
    const k = type + ":" + label;
    let e = ent.get(k);
    if (!e) ent.set(k, e = { id: k, type, label, items: [] });
    e.items.push(it);
  };
  for (const it of picked) {
    it.cves.slice(0, 4).forEach(c => add("cve", c, it));
    (it.techs || []).forEach(t => add("tech", t, it));
  }
  const kept = [], pe = {};
  for (const e of [...ent.values()].sort((a, b) => b.items.length - a.items.length)) {
    if (e.items.length < o.minShare) continue;
    pe[e.type] = (pe[e.type] || 0) + 1;
    if (pe[e.type] <= (o.caps[e.type] || 12)) kept.push(e);
  }
  const linked = new Set(kept.flatMap(e => e.items.map(i => i.id)));
  let iso = 0;
  const nodes = [], links = [];
  for (const it of picked) {
    if (!linked.has(it.id)) { if (iso >= o.maxIso) continue; iso++; }
    nodes.push({ id: "i:" + it.id, type: typeOf(it), label: it.title, item: it, r: 5 + Math.min(5, (it.p || 0) / 20) });
  }
  const have = new Set(nodes.map(n => n.id));
  for (const e of kept) {
    const n = { id: e.id, type: e.type, label: e.label, items: e.items, r: 8 + Math.min(12, e.items.length * 1.1) };
    nodes.push(n);
    for (const it of e.items) if (have.has("i:" + it.id)) links.push({ key: "i:" + it.id + "|" + e.id, source: "i:" + it.id, target: e.id });
  }
  return { nodes, links };
}

/* ───────── graph widget ───────── */
function Graph(host, cb) {
  const free = cb.mode === "free", labeled = n => free || ENTITY.has(n.type);   // free = investigation layout: no zones, every node labelled, double-click expands
  host.innerHTML = '<svg class="gsvg" role="img" aria-label="Threat knowledge graph"></svg><div class="gtip"></div><div class="gempty" hidden></div><div class="ghint">' + (free ? "click to inspect · double-click a node to expand its links · numbered badges count links not yet shown · drag to move · scroll to zoom" : "drag a node and its neighbours follow · scroll to zoom · click to inspect · double-click a CVE or technology to search it") + "</div>";
  const svgEl = host.querySelector("svg"), tip = host.querySelector(".gtip"), emptyEl = host.querySelector(".gempty");
  const svg = d3.select(svgEl), root = svg.append("g");
  const gZ = root.append("g"), gL = root.append("g"), gR = root.append("g"), gN = root.append("g"), gB = root.append("g"), gT = root.append("g");
  let W = 900, H = 560, nodes = [], links = [], A = {}, sim = null, touched = false, sel = null, hov = null, mark = null, fitT = 0, ro = null, drag = null, pinMode = false, inside = false, T = 0;
  const WARM = 0.012, clampV = v => Math.max(-28, Math.min(28, v));
  const pos = new Map(), nb = new Map(), zoom = d3.zoom().scaleExtent([0.3, 4]).on("zoom", e => { root.attr("transform", e.transform); if (e.sourceEvent) touched = true; });
  svg.call(zoom).on("dblclick.zoom", null);

  const size = () => { W = host.clientWidth || 900; H = host.clientHeight || 560; svg.attr("viewBox", `0 0 ${W} ${H}`); };
  const zr = n => 30 + Math.sqrt(n) * 13;

  function anchors(counts) {   // zones sit on an ellipse around the centre: the middle stays empty, nothing piles up there
    const types = ORDER.filter(t => counts[t]), n = types.length, maxR = Math.max(40, ...types.map(t => zr(counts[t])));
    const rx = Math.max(60, W / 2 - maxR - 24), ry = Math.max(50, H / 2 - maxR - 24), a0 = -Math.PI / 2 + Math.PI / Math.max(n, 2), out = {};
    types.forEach((t, i) => { const a = a0 + 2 * Math.PI * i / n; out[t] = { x: W / 2 + (n === 1 ? 0 : rx * Math.cos(a)), y: H / 2 + (n === 1 ? 0 : ry * Math.sin(a)), n: counts[t] }; });
    return out;
  }
  function focus() {
    const f = sel || hov, set = f ? nb.get(f.id) : mark;
    gN.selectAll("circle").attr("opacity", d => (!set || set.has(d.id) ? 1 : 0.14)).classed("sel", d => d === sel);
    const adj = f && free ? links.filter(l => (l.source === f || l.target === f) && l.rel).slice(0, 14) : [];   // name the relationship on every link of the node you are looking at
    gR.selectAll("text").data(adj, d => d.key).join("text").attr("class", "rl").text(d => d.rel);
    if (adj.length) ticked();
    gL.selectAll("line").attr("stroke-opacity", d => (!f ? 0.2 : d.source === f || d.target === f ? 0.9 : 0.04)).attr("stroke", d => (f && (d.source === f || d.target === f) ? cssv("--amber") : cssv("--edge")));
    gT.selectAll("text").attr("opacity", d => (!set || set.has(d.id) ? 1 : 0.14));
    gB.selectAll("g.bd").attr("opacity", d => (!set || set.has(d.id) ? 1 : 0.14));
  }
  function ticked() {
    gL.selectAll("line").attr("x1", d => d.source.x).attr("y1", d => d.source.y).attr("x2", d => d.target.x).attr("y2", d => d.target.y);
    gN.selectAll("circle").attr("cx", d => d.x).attr("cy", d => d.y);
    gT.selectAll("text").attr("x", d => d.x + d.r + 4).attr("y", d => d.y + 4);
    gR.selectAll("text").attr("x", d => (d.source.x + d.target.x) / 2).attr("y", d => (d.source.y + d.target.y) / 2 - 3);
    gB.selectAll("g.bd").attr("transform", d => `translate(${d.x + d.r * 0.85},${d.y - d.r * 0.85})`);
    gZ.selectAll("g.zone").each(function (z) {
      const q = zoneGeom(z.type);
      if (!q) return;
      const g = d3.select(this);
      g.select("circle").attr("cx", q.cx).attr("cy", q.cy).attr("r", q.r);
      g.select("text").attr("x", q.cx).attr("y", q.cy - q.r - 7);
    });
  }
  function zoneGeom(type) {
    const ns = nodes.filter(n => n.type === type);
    if (!ns.length) return null;
    const cx = d3.mean(ns, n => n.x), cy = d3.mean(ns, n => n.y);
    return { cx, cy, r: Math.max(26, d3.max(ns, n => Math.hypot(n.x - cx, n.y - cy) + n.r) + 16) };
  }
  function fit(now) {
    if (!nodes.length) return;
    let x0 = 1e9, x1 = -1e9, y0 = 1e9, y1 = -1e9;
    for (const n of nodes) { x0 = Math.min(x0, n.x - n.r - 18); x1 = Math.max(x1, n.x + n.r + 18 + (labeled(n) ? Math.min(28, n.label.length) * 6.6 : 0)); y0 = Math.min(y0, n.y - n.r - 34); y1 = Math.max(y1, n.y + n.r + 18); }
    for (const t of Object.keys(A)) {   // zone titles must stay inside the picture too
      const q = zoneGeom(t);
      if (!q) continue;
      const half = (TYPES[t][0].length + 3 + String(A[t].n).length) * 3.9 + 6;
      x0 = Math.min(x0, q.cx - half); x1 = Math.max(x1, q.cx + half); y0 = Math.min(y0, q.cy - q.r - 24);
    }
    const k = Math.max(0.35, Math.min(1.5, (W - 40) / Math.max(80, x1 - x0), (H - 30) / Math.max(80, y1 - y0)));
    const t = d3.zoomIdentity.translate(W / 2 - (x0 + x1) / 2 * k, H / 2 - (y0 + y1) / 2 * k).scale(k);
    (now ? svg : svg.transition().duration(450)).call(zoom.transform, t);
  }
  function showTip(e, d) {
    tip.textContent = (TYPES[d.type] ? TYPES[d.type][0] : d.type) + " · " + d.label.slice(0, 120);
    const r = host.getBoundingClientRect();
    tip.style.cssText = `display:block;left:${Math.min(e.clientX - r.left + 14, W - 330)}px;top:${e.clientY - r.top + 14}px`;
  }

  // Elastic physics: zones hold things apart, links are loose. While a node is dragged its own links turn stiff and its neighbours let go of
  // their zones, so they follow it like rubber bands; on release everything springs back, with a little throw momentum.
  const kAnchor = d => (free ? 0.03 : drag && d !== drag.node && drag.nb.has(d.id) ? 0.02 : ENTITY.has(d.type) ? 0.07 : 0.11);
  const kLink = l => (drag && (l.source === drag.node || l.target === drag.node) ? 0.45 : free ? 0.2 : 0.015);
  function stiffen() { if (sim) { sim.force("x").strength(kAnchor); sim.force("y").strength(kAnchor); sim.force("link").strength(kLink); } }
  host.addEventListener("pointerenter", () => { inside = true; if (sim && !drag) sim.alphaTarget(WARM).restart(); });
  host.addEventListener("pointerleave", () => { inside = false; if (sim && !drag) sim.alphaTarget(0); });

  let lab = [];   // nodes that carry a text label
  function declutter() {   // labels sit to the right of their node: nudge nodes apart vertically when two labels (or a label and a node) would overlap
    for (let i = 0; i < lab.length; i++) for (let j = i + 1; j < lab.length; j++) {
      const p = lab[i], q = lab[j], dy = q.y - p.y, ady = Math.abs(dy);
      if (ady >= 14 || p.x - p.r > q.x + q.fw || q.x - q.r > p.x + p.fw) continue;
      const m = (14 - ady) * 0.25, s = dy >= 0 ? 1 : -1;
      if (p.fx == null) p.y -= s * m;
      if (q.fx == null) q.y += s * m;
    }
  }
  function setData(data, hiddenSet) {
    size();
    const old = new Map(nodes.map(n => [n.id, n]));
    for (const n of nodes) pos.set(n.id, { x: n.x, y: n.y });
    nodes = data.nodes; links = data.links;
    const counts = {}; nodes.forEach(n => { counts[n.type] = (counts[n.type] || 0) + 1; });
    A = anchors(counts);
    if (free) for (const t of Object.keys(A)) A[t] = { x: W / 2, y: H / 2, n: counts[t] };
    nodes.forEach(n => { const p = pos.get(n.id), a = A[n.type]; n.x = p ? p.x : a.x + (Math.random() - 0.5) * 50; n.y = p ? p.y : a.y + (Math.random() - 0.5) * 50; n.ph = Math.random() * 6.283; });
    const byId = new Map(nodes.map(n => [n.id, n]));
    sel = sel && byId.get(sel.id) || null;
    emptyEl.hidden = nodes.length > 0;
    lab = nodes.filter(labeled); lab.forEach(n => { n.fw = n.r + 4 + Math.min(28, n.label.length) * 6.6; });
    nb.clear(); nodes.forEach(n => nb.set(n.id, new Set([n.id])));
    links.forEach(l => { nb.get(l.source).add(l.target); nb.get(l.target).add(l.source); });

    gZ.selectAll("g.zone").data(free ? [] : Object.keys(A).map(t => ({ type: t, n: A[t].n })), d => d.type).join(en => {
      const g = en.append("g").attr("class", "zone"); g.append("circle").attr("class", "zone-c"); g.append("text").attr("class", "zlabel"); return g;
    }).each(function (d) { d3.select(this).select("text").attr("fill", TYPES[d.type][1]).text(`${TYPES[d.type][0].toUpperCase()} · ${d.n}`); });

    gL.selectAll("line").data(links, d => d.key).join("line").attr("class", "edge");
    const ring = d => { const l = d.item ? [d.item] : d.items || []; return l.some(i => i.tier === "act") ? " t-act" : l.some(i => i.tier === "watch") ? " t-watch" : ""; };
    gN.selectAll("circle").data(nodes, d => d.id).join("circle").attr("class", d => "node" + ring(d)).attr("r", d => d.r).attr("fill", d => TYPES[d.type][1])
      .on("mouseenter", function (e, d) { hov = d; focus(); showTip(e, d); d3.select(this).transition().duration(140).attr("r", d.r * 1.3); })
      .on("mousemove", (e, d) => showTip(e, d))
      .on("mouseleave", function (e, d) { hov = null; tip.style.display = "none"; focus(); d3.select(this).transition().duration(180).attr("r", d.r); })
      .on("click", (e, d) => { sel = sel === d ? null : d; focus(); cb.select && cb.select(sel); })
      .on("dblclick", (e, d) => { if (cb.dbl) cb.dbl(d); else if (ENTITY.has(d.type) && cb.search) cb.search(d.label); })
      .call(d3.drag()
        .on("start", (e, d) => { drag = { node: d, nb: nb.get(d.id) || new Set() }; stiffen(); sim.alphaTarget(0.3).restart(); d.fx = d.x; d.fy = d.y; d._dx = d._dy = 0; touched = true; tip.style.display = "none"; })
        .on("drag", (e, d) => { d.fx = e.x; d.fy = e.y; d._dx = e.dx; d._dy = e.dy; })
        .on("end", (e, d) => {
          drag = null; stiffen(); sim.alphaTarget(inside ? WARM : 0);
          if (!pinMode) { d.fx = d.fy = null; d.vx = clampV(d._dx * 2.5); d.vy = clampV(d._dy * 2.5); }   // let go with a little throw
          gN.selectAll("circle").classed("pinned", n => n.fx != null);
        }));
    gT.selectAll("text").data(nodes.filter(labeled), d => d.id).join("text").attr("class", "nlabel").text(d => d.label.slice(0, free ? 34 : 28));
    gB.selectAll("g.bd").data(nodes.filter(n => n.more > 0), d => d.id).join(en => { const g = en.append("g").attr("class", "bd"); g.append("circle").attr("r", 8); g.append("text").attr("dy", "0.34em"); return g; }).each(function (d) { d3.select(this).select("text").text(d.more > 99 ? "99+" : d.more); });

    if (sim) sim.stop();
    sim = d3.forceSimulation(nodes).velocityDecay(0.28)
      .force("x", d3.forceX(d => A[d.type].x).strength(kAnchor)).force("y", d3.forceY(d => A[d.type].y).strength(kAnchor))
      .force("charge", d3.forceManyBody().strength(d => (free ? (ENTITY.has(d.type) ? -220 : -140) : ENTITY.has(d.type) ? -60 : -22)).distanceMax(free ? 320 : 180))
      .force("collide", d3.forceCollide(d => d.r + (free ? 14 : ENTITY.has(d.type) ? 22 : 2.5)).iterations(2))
      .force("link", d3.forceLink(links).id(d => d.id).distance(free ? 78 : 90).strength(kLink))
      .force("labels", declutter)
      .force("drift", () => { T += 0.016; for (const n of nodes) if (n.fx == null) { n.vx += Math.cos(T * 0.8 + n.ph) * 0.045; n.vy += Math.sin(T * 0.7 + n.ph * 1.7) * 0.045; } })   // gentle idle wobble
      .alphaDecay(0.028).on("tick", ticked).on("end", () => { if (!touched) fit(); });
    sim.alpha(old.size ? 0.35 : 1).alphaTarget(inside ? WARM : 0).restart();
    clearTimeout(fitT); fitT = setTimeout(() => { if (!touched) fit(); }, 1400);
    focus();
    if (sel && cb.select) cb.select(sel);
    return counts;
  }
  if (typeof ResizeObserver !== "undefined") {
    ro = new ResizeObserver(() => { const w = host.clientWidth, h = host.clientHeight; if (w && h && (Math.abs(w - W) > 40 || Math.abs(h - H) > 40) && nodes.length) { size(); const c = {}; nodes.forEach(n => { c[n.type] = (c[n.type] || 0) + 1; }); A = anchors(c); sim.force("x").x(d => A[d.type].x); sim.force("y").y(d => A[d.type].y); sim.alpha(0.3).restart(); if (!touched) fit(true); } });
    ro.observe(host);
  }
  return {
    setData,
    fit: () => { touched = false; fit(); },
    shake: () => { if (!sim) return; for (const n of nodes) if (n.fx == null) { n.vx += (Math.random() - 0.5) * 70; n.vy += (Math.random() - 0.5) * 70; } sim.alpha(0.8).restart(); },
    togglePin: () => { pinMode = !pinMode; if (!pinMode) { nodes.forEach(n => { n.fx = n.fy = null; }); gN.selectAll("circle").classed("pinned", false); if (sim) sim.alpha(0.4).restart(); } return pinMode; },
    relayout: () => { pos.clear(); touched = false; setData({ nodes: nodes.map(n => ({ ...n })), links: links.map(l => ({ key: l.key, source: l.source.id || l.source, target: l.target.id || l.target })) }); },
    select: id => { sel = nodes.find(n => n.id === id) || null; focus(); cb.select && cb.select(sel); },
    nodes: () => nodes,
    highlight: ids => { mark = ids && ids.size ? new Set([...ids].flatMap(id => [...(nb.get(id) || [id])])) : null; focus(); },   // matches and their direct neighbours stay bright, the rest fades
    svgText() {   // a standalone SVG: the page's styles are copied onto each element so it looks the same anywhere
      const clone = svgEl.cloneNode(true), src = svgEl.querySelectorAll("*"), dst = clone.querySelectorAll("*");
      const props = ["fill", "stroke", "stroke-width", "stroke-opacity", "fill-opacity", "opacity", "font-family", "font-size", "font-weight", "letter-spacing", "text-anchor", "stroke-dasharray", "stroke-linejoin", "paint-order", "display"];
      src.forEach((el, i) => { const cs = getComputedStyle(el); props.forEach(p => dst[i].style.setProperty(p, cs.getPropertyValue(p))); });
      clone.setAttribute("xmlns", "http://www.w3.org/2000/svg"); clone.setAttribute("width", W); clone.setAttribute("height", H);
      const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect"); bg.setAttribute("width", W); bg.setAttribute("height", H); bg.setAttribute("fill", cssv("--bg")); clone.insertBefore(bg, clone.firstChild);
      return new XMLSerializer().serializeToString(clone);
    },
    png(done) {
      const img = new Image();   // a data: URL (the page's security policy allows img-src data:, not blob:)
      img.onload = () => { try { const c = document.createElement("canvas"); c.width = W * 2; c.height = H * 2; const x = c.getContext("2d"); x.scale(2, 2); x.drawImage(img, 0, 0, W, H); c.toBlob(b => done(b), "image/png"); } catch (e) { done(null); } };
      img.onerror = () => done(null);
      img.src = "data:image/svg+xml;charset=utf-8," + encodeURIComponent(this.svgText());
    },
    destroy: () => { clearTimeout(fitT); if (sim) sim.stop(); if (ro) ro.disconnect(); host.innerHTML = ""; },
    stats: () => ({ nodes: nodes.length, links: links.length }),
  };
}

/* ───────── shared renderers ───────── */
const triage = i => (S.data && S.data.triage[i.tk]) || {};
const hl = p => (p >= 75 ? 4 : p >= 50 ? 3 : 0);
const chipsOf = i => [
  ...i.cves.slice(0, 4).map(c => `<button class="chip" data-ent="cve:${esc(c)}" title="Open the page for ${esc(c)}">${esc(c)}</button>`),
  ...(i.techs || []).map(t => `<button class="chip t" data-ent="tech:${esc(t)}" title="Open the page for ${esc(t)}">${esc(t)}</button>`),
].join("");
function badges(i) {
  let h = "";
  if (i.tier === "act") h += pill("hot", "ACT NOW");
  if (i.new) h += pill("new", "NEW");
  if (i.mine) h += pill("mine", "MY STACK");
  if (i.sec === "news") {
    const tp = i.tp || [];
    if (tp.includes("in")) h += pill("src", "INDIA");
    if ((i.m.also || []).length) h += `<span class="pill arm" title="${esc((i.sec === "exploit" ? "Also listed by " : "Also reported by ") + i.m.also.map(a => a.src).join(", "))}">+${i.m.also.length} ${i.sec === "exploit" ? "feed" : "outlet"}${i.m.also.length > 1 ? "s" : ""}</span>`;
    h += tp.filter(t => t !== "in").slice(0, 2).map(t => pill("arm", secLabel(t))).join("");
    if (i.hide) h += pill("src", "AI: HIDDEN");
    else if (i.sx === false) h += pill("src", "BACKGROUND");
  }
  if (i.sec === "ransom" && isIndia(i)) h += pill("hot", "INDIA");
  if (i.sec === "ransom" && i.m.grp) h += pill("arm", i.m.grp);
  if (i.m.ransom) h += pill("hot", "RANSOMWARE");
  if (i.flags.includes("KEV") && i.kind !== "itw") h += pill("hot", "EXPLOITED");
  h += i.flags.filter(f => !(i.kind === "itw" && f === "KEV")).map(f => pill("arm", FL[f] || f)).join("");
  if (i.m.epss != null) h += `<span class="mut">EPSS ${esc(i.m.epss)}%</span>`;
  if (i.m.cvss != null) h += pill("pri", "CVSS " + i.m.cvss);
  if (i.p) h += pill("pri", "P" + i.p);
  return h;
}
const TIERL = { act: "Act now", watch: "Watch", fyi: "FYI" };
const EVL = { kev: ["Confirmed exploited", "hot"], code: ["Exploit code public", "hot"], multi: ["Corroborated", "up"], primary: ["Primary source", "up"], single: ["Single source", "src"] };
const evH = i => (i.ev && EVL[i.ev] ? `<span class="pill ${EVL[i.ev][1]}" title="How well supported this story is">${EVL[i.ev][0]}</span> <span class="pill src" title="Reliability of ${esc(i.src)}: A primary or authoritative, B established press, C unrated, D unreliable. It rates the source, not the story.">Source ${esc(i.gr || "C")}</span>` : "");
const whyH = i => (i.why && i.why.length ? `<div class="why"><b>${esc(TIERL[i.tier] || "")}</b>${esc(i.why.join(" · "))}</div>` : "") + (i.ev ? `<div class="dmeta" style="margin:0 0 6px">${evH(i)}</div>` : "");
const STOP = new Set("about after again against also another because been before being between both could does doing during each from have here into just like more most much need only other over same should some such than that their them then there these they this those through under until very want were what when where which while will with within without would your you the and ways tips best top things year years week day days for are not new via how why can has had its our out who".split(" "));
function wordIdeas(i) {   // words from the headline worth offering as 'mute this word'
  if (i.mine || (i.flags || []).includes("KEV")) return [];   // these are never muted, so do not offer it
  const skip = new Set([...(i.cves || []), ...(i.techs || [])].map(x => String(x).toLowerCase())), seen = new Set(), out = [];
  for (const w of (i.title.toLowerCase().match(/[a-z][a-z'-]{3,}/g) || [])) { const x = w.replace(/'s$/, ""); if (STOP.has(x) || skip.has(x) || seen.has(x) || x.length < 4) continue; seen.add(x); out.push(x); }
  return out.slice(0, 4);
}
const nrH = i => `<div class="nr"><span class="mut">Not relevant?</span><button class="btn sm" data-hide="${esc(i.id)}">Hide this story</button>${wordIdeas(i).map(w => `<button class="chip" data-mute="${esc(w)}" title="Hide every headline with the word “${esc(w)}”">mute “${esc(w)}”</button>`).join("")}<input class="mwi" id="mw-${esc(i.id)}" maxlength="40" placeholder="mute a word" aria-label="Word to mute"><button class="btn sm" data-mute-in="${esc(i.id)}">Mute</button><button class="btn sm" data-fm="${esc(i.src)}" title="Edit, re-weight or switch off this feed">Edit feed “${esc(i.src.slice(0, 22))}”</button></div>`;
function vetH(i) {
  const v = i.vet || {}, mm = /github\.com\/([\w.-]+\/[\w.-]+)/i.exec(i.url || ""), repo = mm ? mm[1] : "", cats = (i.cat || []).map(c => ((S.data.repo_cats || []).find(x => x[0] === c) || [c, c])[1]);
  const bits = [v.age != null ? (v.young ? `<span class="pill hot">NEW REPO · ${v.age}d</span>` : `<span class="mut">created ${v.age >= 365 ? Math.round(v.age / 365 * 10) / 10 + " y" : v.age + " d"} ago</span>`) : "", v.hype ? '<span class="pill arm" title="A very young repo with a lot of stars. Stars can be bought: read the code first.">HYPE?</span>' : "", ...cats.map(c => `<span class="tag cat">${esc(c)}</span>`)].filter(Boolean).join(" ");
  const links = repo ? `<a class="btn sm" href="https://scorecard.dev/viewer/?uri=github.com/${esc(repo)}" target="_blank" rel="noopener noreferrer" title="OpenSSF Scorecard: automated checks of how the project is maintained">Scorecard ↗</a><a class="btn sm" href="https://github.com/${esc(repo)}/security" target="_blank" rel="noopener noreferrer">Security tab ↗</a><a class="btn sm" href="https://github.com/${esc(repo)}/issues" target="_blank" rel="noopener noreferrer">Issues ↗</a>` : "";
  return `<div class="vet"><b>Before you use it</b>${bits}${links}<span class="mut">Very new repos and sudden star spikes are where fake tools and malware hide. Read the code and the issues first, and run it in a lab.</span></div>`;
}
const rowH = i => (i.tier === "act" ? 4 : i.tier === "watch" ? 3 : i.tier ? 0 : hl(i.p || 0));
function detailH(i) {
  const t = triage(i), st = t.status || "New";
  const sel = `<select data-tri="${esc(i.tk)}" class="st-${esc(st)}" aria-label="Triage status">${S.data.statuses.map(x => `<option${x === st ? " selected" : ""}>${esc(x)}</option>`).join("")}</select>`;
  const meta = [`<span>${esc(i.src)} · ${ago(i.ts)} ago</span>`, i.ai && i.ai.w ? `<span title="Gemini's note on this headline">AI: ${esc(i.ai.w)} · importance ${esc(i.ai.s)}</span>` : "", i.m.due ? `<span>patch by ${esc(i.m.due)}</span>` : "", i.m.verified ? "<span>verified</span>" : "", i.m.module ? `<span class="mono">${esc(i.m.module)}</span>` : ""].join("");
  const also = (i.m.also || []).length ? `<div class="dmeta">${i.sec === "exploit" ? "Also listed by" : "Also reported by"} ${i.m.also.map(a => safe(a.url) ? `<a href="${esc(safe(a.url))}" target="_blank" rel="noopener noreferrer" title="${esc(a.title)}">${esc(a.src)}</a>` : esc(a.src)).join(" · ")}</div>` : "";
  const rcase = i.sec === "ransom" ? `${i.m.vdesc ? `<p>${esc(i.m.vdesc)}</p>` : ""}<div class="dmeta">${i.m.site ? `<span>site: ${esc(i.m.site)}</span>` : ""}${i.m.sector ? `<span>sector: ${esc(i.m.sector)}</span>` : ""}${i.m.info ? "<span>infostealer data exists</span>" : ""}${i.m.trackers ? `<span>seen by: ${esc(i.m.trackers.join(", "))}</span>` : ""}${sh(i.m.press) ? `<a href="${esc(sh(i.m.press))}" target="_blank" rel="noopener noreferrer">press report ↗</a>` : ""}${sh(i.m.plink) ? `<a href="${esc(sh(i.m.plink))}" target="_blank" rel="noopener noreferrer">ransomware.live ↗</a>` : ""}</div><div class="tri"><button class="btn" data-case="${esc(i.id)}">Open case file: summary and group profile</button></div>` : "";
  return `<div class="detail">${whyH(i)}<p>${esc(i.desc) || '<span class="mut">No description.</span>'}</p>${rcase}${also}<div class="dmeta">${meta}${chipsOf(i)}</div>
    <div class="tri">${sel}<button data-pin="${esc(i.tk)}">${t.pinned ? "📌 Pinned" : "📌 Pin"}</button><button data-note="${esc(i.tk)}">✎ Note</button>${t.owner ? `<span class="mut">${esc(t.owner)} · ${ago(t.ts)} ago</span>` : ""}</div>${t.note ? `<div class="tn">${esc(t.note)}</div>` : ""}${i.sec === "news" && mounted !== "search" ? nrH(i) : ""}${i.sec === "repo" ? vetH(i) : ""}</div>`;
}
/* The Overview news row is a two-line card: the headline (up to two lines), then who reported it, when, and the ONE reason it matters. Scores, flags and EPSS live in the details. */
function nmetaH(i) {
  const tp = i.tp || [], also = (i.m.also || []).length;
  const p = [`<b class="ns" title="Source grade ${esc(i.gr || "C")}">${esc(i.src)}</b>`, `<span>${ago(i.ts)} ago</span>`];
  if (tp.includes("in")) p.push('<span class="nk">India</span>');
  tp.filter(t => t !== "in").slice(0, 1).forEach(t => p.push(`<span class="nk">${esc(secLabel(t))}</span>`));
  if (also) p.push(`<span class="nk" title="${esc((i.sec === "exploit" ? "Also listed by " : "Also reported by ") + i.m.also.map(a => a.src).join(", "))}">+${also} ${i.sec === "exploit" ? "feed" : "outlet"}${also > 1 ? "s" : ""}</span>`);
  if (i.skip) p.push('<span class="nwhy off" title="Older than the window Gemini scores, so it was never ranked">Not scored: older than Gemini\'s window</span>');
  else if (i.hide) p.push(`<span class="nwhy off" title="Gemini rated this as not worth the team\'s time">Held back${i.ai && i.ai.w ? ": " + esc(i.ai.w) : ""}${i.ai ? " · " + esc(i.ai.s) + "/100" : ""}</span>`);
  else if (i.tier !== "fyi" && i.why && i.why.length) p.push(`<span class="nwhy" title="${esc(i.why.join(" · "))}">${esc(i.why[0])}</span>`);
  else if (i.ai && i.ai.w) p.push(`<span class="nwhy ai" title="Gemini: ${esc(i.ai.w)} (importance ${esc(i.ai.s)}/100)">✦ ${esc(i.ai.w)}</span>`);
  else if (i.sx === false) p.push('<span class="nwhy">Background: regulator or general news</span>');
  return p.join("");
}
const nbadgesH = i => (i.tier === "act" ? pill("hot", "ACT NOW") : "") + (i.mine ? pill("mine", "MY STACK") : "") + (i.new ? pill("new", "NEW") : "");
function itemH(i, c) {   // c = { time, tag, title (html), badges }
  const t = triage(i), open = S.open.has(i.id), nw = i.sec === "news" && mounted !== "search";
  const cls = ["item", open && "open", S.sel === i.id && "sel", t.pinned && "pin", !open && S.read.has(i.id) && "read", (["Ignored", "Mitigated"].includes(t.status) || i.hide || (S.offIds && S.offIds.has(i.id))) && "dim"].filter(Boolean).join(" ");
  const tip = i.why && i.why.length && i.tier !== "fyi" ? ` title="${esc((TIERL[i.tier] || "") + ": " + i.why.join(" · "))}"` : "";
  const lead = nw ? `<div class="nmain">${c.title}<div class="nmeta">${nmetaH(i)}</div></div><span class="c-badges">${nbadgesH(i)}</span>` : `<span class="c-time">${c.time}</span><span class="c-tag">${c.tag}</span>${c.title}<span class="c-badges">${c.badges}</span>`;
  return `<div class="${cls}"><div class="row${nw ? " nw" : ""} h${rowH(i)}" data-toggle="${esc(i.id)}"${tip}>${lead}<button class="chev" aria-label="Details" aria-expanded="${open}">▾</button>${nw ? `<button class="rm" data-hide="${esc(i.id)}" title="Not relevant: hide this story" aria-label="Hide this story">✕</button>` : ""}</div>${open ? detailH(i) : ""}</div>`;
}
const titleH = (i, extra = "") => {
  const u = safe(i.url), inner = esc(i.title) + (extra ? `<span class="sub"> — ${esc(extra)}</span>` : "");
  return u ? `<a class="c-title" href="${esc(u)}" target="_blank" rel="noopener noreferrer" title="${esc(i.title)}">${inner}</a>` : `<span class="c-title" title="${esc(i.title)}">${inner}</span>`;
};
const newsRow = i => itemH(i, { time: ago(i.ts), tag: tagH("news", i.src.length > 14 ? i.src.slice(0, 13) + "…" : i.src), title: titleH(i), badges: badges(i) });
const exploitRow = i => itemH(i, { time: ago(i.ts), tag: tagH(i.kind, KL[i.kind] || i.kind.toUpperCase()), title: titleH(i), badges: badges(i) + `<span class="mut">${esc(i.src)}</span>` });
const repoRow = i => {
  const m = i.m;
  return itemH(i, { time: "★ " + fmt(m.stars || 0), tag: m.lang ? tagH("lang", m.lang) : "", title: titleH(i, i.desc),
    badges: (i.new ? pill("new", "NEW") : "") + (i.mine ? pill("mine", "MY STACK") : "") + (m.today ? pill("up", "+" + fmt(m.today) + " " + m.window) : "") + (m.gained > 0 ? pill("up", "▲ +" + fmt(m.gained)) : "") + (m.per_day ? `<span class="mut">${esc(m.per_day)}/day</span>` : "") + (i.vet && i.vet.young ? pill("hot", "NEW REPO · " + i.vet.age + "d") : "") + (i.vet && i.vet.hype ? pill("arm", "HYPE?") : "") + (m.kinds || [i.kind]).map(k => tagH(k, k)).join("") });
};
const iocRow = i => itemH(i, { time: ago(i.ts), tag: tagH(i.kind, i.kind.toUpperCase()), title: `<span class="c-title mono" title="${esc(i.title)}">${esc(i.title)}<span class="sub"> — ${esc(i.desc)}</span></span>`, badges: badges(i) + `<span class="mut">${esc(i.src)}</span>` });
const relLv = i => (i.m && i.m.rel) || 3;
function joinDups(items) {
  const seen = new Map(), out = [];
  for (const i of items) {
    let k = "";
    if (i.sec === "exploit" && i.cves.length === 1) k = "x|" + i.kind + "|" + i.cves[0];
    else if (i.sec === "news") {
      const t = (i.m && i.m.via === "Google News" ? i.title.replace(/ - [^-]{2,40}$/, "") : i.title).toLowerCase().replace(/[^\p{L}\p{N}]+/gu, " ").trim();
      if (t.length >= 20) k = "n|" + t.slice(0, 90);
    }
    const o = k && seen.get(k);
    if (!o) { const c = k ? Object.assign({}, i, { m: Object.assign({}, i.m, { also: [...((i.m && i.m.also) || [])] }) }) : i; if (k) seen.set(k, c); out.push(c); continue; }
    if (o.src === i.src) { if (i.sec === "exploit") out.push(i); continue; }
    if (!o.m.also.some(x => x.src === i.src)) o.m.also.push({ src: i.src, url: i.url, title: i.title });
    if (o.m.rel) o.m.rel = Math.max(o.m.rel, relLv(i));
  }
  return out;
}
const rows = (l, fn, e) => (l.length ? l.map(fn).join("") : `<div class="empty sm">${e}</div>`);
const rowFor = i => (i.sec === "news" ? newsRow : i.sec === "repo" ? repoRow : ["ioc", "ransom", "breach"].includes(i.sec) ? iocRow : exploitRow)(i);
const srt = l => [...l].sort((a, b) => ((triage(b).pinned ? 1 : 0) - (triage(a).pinned ? 1 : 0)) || (S.sort === "pri" ? (b.p || 0) - (a.p || 0) : 0) || b.ts - a.ts);
const okItem = i => !S.gone.has(i.id) && (!S.q || i.q.includes(S.q)) && (!S.mine || i.mine);
/* The tier filter. Focus = Act now + Watch. A search, a pinned item or one you are investigating always shows, whatever the filter says. */
const okView = i => {
  if (S.unread && S.read.has(i.id)) return false;
  if (i.hide) return true;
  if (S.q || S.view === "all") return true;
  const t = triage(i);
  if (t.pinned || t.status === "Investigating" || t.status === "Escalated") return true;
  const tr = i.tier || "fyi";
  return S.view === "focus" ? tr !== "fyi" : tr === S.view;
};
/* News only: India toggle + sector chips (several can be on: a headline passes if it is in ANY chosen sector). With neither chosen, the list is the global security
   feeds only: items from India / finance / general feeds (rg) appear once India or a sector is chosen. Headlines that are not about security (regulator circulars) are
   'background': they appear only when a sector they belong to is chosen. Headlines Gemini held back are listed only under the Unfiltered button. */
const okTopic = i => {
  const tp = i.tp || [], sec = S.topic.sec, inSec = sec.size && tp.some(t => sec.has(t));
  if (!i.hide && i.sx === false && !inSec) return false;
  if (S.topic.in && !tp.includes("in")) return false;
  if (!S.topic.in && !sec.size && i.rg && !i.mine && !(i.flags || []).length) return false;   // India / finance / general feeds stay out of the main list until India or a sector is chosen (a stack match or a known exploit always shows)
  return !sec.size || inSec;
};
const dayLbl = t => { const d = new Date(t * 1e3), n = new Date(), s = x => x.toDateString(); return s(d) === s(n) ? "Today" : s(d) === s(new Date(n - 864e5)) ? "Yesterday" : d.toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" }); };
const keepScroll = (el, fn) => { const y = el ? el.scrollTop : 0; fn(); if (el) el.scrollTop = y; };

function legendH(counts, hidden, ns) {
  return ORDER.filter(t => counts[t] || hidden.has(t)).map(t => `<button class="lg ${hidden.has(t) ? "off" : ""}" data-leg="${ns}:${t}" title="Show / hide"><span class="dot" style="background:${TYPES[t][1]}"></span>${esc(TYPES[t][0])} <b>${counts[t] || 0}</b></button>`).join("");
}
function inspectH(n) {
  if (!n) return `<h3>Nothing selected</h3><p class="mut">Click any node to see what it is and what it is linked to. Each zone groups one kind of thing; lines connect items that share a CVE or technology.</p>`;
  const li = i => `<div class="gi">${tagH(typeOf(i), (TYPES[typeOf(i)] || [i.kind])[0].toUpperCase())} ${safe(i.url) ? `<a href="${esc(safe(i.url))}" target="_blank" rel="noopener noreferrer">${esc(i.title)}</a>` : esc(i.title)}<div class="dmeta">${esc(i.src)} · ${ago(i.ts)} ago ${badges(i)}</div></div>`;
  if (n.item) {
    const i = n.item;
    return `<h3>${safe(i.url) ? `<a href="${esc(safe(i.url))}" target="_blank" rel="noopener noreferrer">${esc(i.title)} ↗</a>` : esc(i.title)}</h3><div class="dmeta">${tagH(typeOf(i), TYPES[typeOf(i)][0])} ${esc(i.src)} · ${ago(i.ts)} ago ${badges(i)}</div><p>${esc(i.desc)}</p>${chipsOf(i) ? `<h4>Search related</h4><div class="dmeta">${chipsOf(i)}</div>` : ""}`;
  }
  const extra = n.type === "cve" ? "https://nvd.nist.gov/vuln/detail/" + n.label : "";
  return `<h3>${esc(n.label)}</h3><div class="dmeta">${tagH(n.type, TYPES[n.type][0])} ${n.items.length} linked items ${n.type === "cve" ? [...new Set(n.items.flatMap(i => i.flags))].map(f => pill("arm", FL[f] || f)).join("") : ""}</div>
    <div class="tri"><button class="btn primary sm" data-search="${esc(n.label)}">Search “${esc(n.label.slice(0, 24))}”</button>${safe(extra) ? `<a class="btn sm" href="${esc(safe(extra))}" target="_blank" rel="noopener noreferrer">Reference ↗</a>` : ""}</div><h4>Linked items</h4>${n.items.slice(0, 40).map(li).join("")}`;
}
const refreshHot = () => {
  const el = $("#hot");
  if (el) el.innerHTML = S.data.hot.length ? `<h3>HOT CVEs</h3>${S.data.hot.map(h => `<button class="chip" data-ent="cve:${esc(h.cve)}" title="${esc(h.t)}">${esc(h.cve)} · ${h.n}${h.kev ? " · KEV" : ""}${h.msf ? " · MSF" : ""}${h.nuc ? " · NUC" : ""}${h.sig ? " · SIG" : ""}</button>`).join("")}` : "";
};

/* ───────── page: Overview (graph first, then news line by line) ───────── */
const OV_CAPS = { default: 12, itw: 14, public: 10, poc: 8, adv: 8, news: 28, repo: 14, dep: 10, cve: 22, tech: 14 };
const Overview = {
  html: () => `<div class="dgrid"><div class="panel"><div class="ph"><h2>Latest news</h2><span class="sub" id="nc"></span><span class="sub new" id="bnew"></span><span class="grow"></span>
    <input type="search" id="flt" placeholder="Filter news and graph  ( / )" aria-label="Filter"><button class="btn sm" id="sort">Sort: Newest</button><a class="btn sm" href="#graph" title="Open the knowledge graph">Graph →</a></div>
    <div class="ngate" id="ngate"></div><div class="tiers" id="ntiers"></div><div class="nbar2"><div class="topics" id="ntopics"></div><div class="srcsel" id="nchips"></div></div><div class="scroll nscroll" id="news"></div></div><aside class="rail" id="rail" aria-label="Highlights"></aside></div><section class="hero" id="hero" aria-label="Today at a glance"></section>`,
  mount() {
    this._sh = this._gh = this._hg = this._rg = null;   // the markup was just rebuilt: force the strip and the source menu to be written again
    $("#flt").value = S.q;
    $("#sort").textContent = "Sort: " + (S.sort === "new" ? "Newest" : "Priority");
    $("#hero").addEventListener("click", e => { if (e.target.closest("[data-view]")) window.scrollTo({ top: 0, behavior: "smooth" }); });   // the list it filters is at the top
  },
  update() { this.hero(); this.lists(); },
  cur: [],
  hero() {   // the top of the dashboard: today's pulse in numbers. Everything is counted from the items already loaded; nothing is estimated.
    const s = S.data, base = s.news.filter(i => !i.hide), N = s.news_days || 7;
    const act = base.filter(i => i.tier === "act").length, watch = base.filter(i => i.tier === "watch").length, mine = base.filter(i => i.mine).length;
    const itw = s.exploits.filter(i => i.kind === "itw"), grp = {};
    const rw = s.ransom.filter(i => i.ts >= Date.now() / 1e3 - N * 86400);
    rw.forEach(i => { const g = (i.m && i.m.grp) || "?"; grp[g] = (grp[g] || 0) + 1; });
    const tg = Object.entries(grp).sort((a, b) => b[1] - a[1]);
    const days = [];
    for (let k = 6; k >= 0; k--) { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - k); days.push({ t0: d.getTime() / 1e3, l: d.toLocaleDateString(undefined, { weekday: "narrow" }), full: d.toLocaleDateString(undefined, { weekday: "long" }), n: 0, a: 0 }); }
    base.forEach(i => { for (let j = 6; j >= 0; j--) if (i.ts >= days[j].t0) { days[j].n++; if (i.tier === "act") days[j].a++; break; } });
    const mx = Math.max(1, ...days.map(d => d.n));
    const bars = days.map(d => `<span class="dbar" title="${esc(d.full)}: ${d.n} stor${d.n === 1 ? "y" : "ies"}, ${d.a} act now"><span class="bt"><i style="height:${Math.round(d.n / mx * 100)}%"><b style="height:${d.n ? Math.round(d.a / d.n * 100) : 0}%"></b></i></span><em>${esc(d.l)}</em></span>`).join("");
    const kpi = (cls, attr, v, l, sub) => `<button type="button" class="kpi ${cls}" ${attr}><span class="kl">${l}</span><span class="kval">${fmt(v)}</span><span class="ks">${sub}</span></button>`;
    const h = `<div class="hmain"><div class="eyb"><span class="pulse"></span>Threat pulse<i>last ${N} days</i></div>
      <div class="hbig"><span class="hn">${fmt(act)}</span><span class="ht">${act === 1 ? "story needs" : "stories need"}<br>action now</span></div>
      <p class="hsub">${watch} more to watch · ${base.length} stories read from ${Object.keys(s.feeds || {}).length || "your"} feeds${mine ? ` · <b>${mine}</b> match your stack` : ""}</p>
      <div class="hcta"><button type="button" class="btn primary" data-view="act">Show act-now stories</button><a class="btn" href="#globe">Open the globe</a></div></div>
      <div class="hchart"><div class="eyb">Stories per day<i><span class="lgd a"></span>act now <span class="lgd"></span>other</i></div><div class="bars">${bars}</div></div>
      <div class="hkpis">${kpi("k1", 'data-page="intel"', itw.length, "In the wild", "exploited vulnerabilities")}${kpi("k2", 'data-page="threats"', rw.length, "Ransomware", tg.length ? esc(tg[0][0]) + " leads with " + tg[0][1] : "no claims")}${kpi("k3", 'data-page="threats"', s.ioc.length, "Indicators", "live C2 and malware")}${kpi("k4", 'data-page="threats"', s.breach.length, "Breaches", "reported lately")}${kpi("k5", 'data-kpi="mine"', mine, "My stack", mine ? "stories match your keywords" : "no matches right now")}</div>`;
    if (this._hg !== h) { this._hg = h; $("#hero").innerHTML = h; }
    const hot = (s.hot || []).slice(0, 6), top = tg.slice(0, 6), tmax = top.length ? top[0][1] : 1, wild = itw.slice().sort((a, b) => b.ts - a.ts).slice(0, 4);
    const wa = s.watch || { companies: [], hits: [] };
    const watchBox = `<section class="panel rp"><div class="ph"><h2>Watchlist</h2><span class="sub">${wa.companies.length ? "latest on your companies" : "companies you follow"}</span></div><div class="rlist">${wa.hits.slice(0, 5).map(x => `<a class="wmini" href="#companies"><b>${esc(x.company)}</b><span>${esc(x.title)}</span><i>${(KINDW[x.kind] || KINDW.news)[0].toLowerCase()} · ${ago(x.ts)}</i></a>`).join("") || `<a class="wmini" href="#companies"><span>${wa.companies.length ? "Nothing found yet." : "Add companies and SecDash checks them for you →"}</span></a>`}</div></section>`;
    const r = watchBox + (hot.length ? `<section class="panel rp"><div class="ph"><h2>Hot CVEs</h2><span class="sub">named by several sources</span></div><div class="rlist">${hot.map(x => `<button type="button" class="rrow" data-ent="cve:${esc(x.cve)}" title="${esc(x.t || "")}"><b>${esc(x.cve)}</b><span class="rb">${x.kev ? '<i class="kv2">KEV</i>' : ""}${x.msf ? "<i>MSF</i>" : ""}${x.nuc ? "<i>Nuclei</i>" : ""}</span><em>${x.n} src</em></button>`).join("")}</div></section>` : "")
      + (top.length ? `<section class="panel rp"><div class="ph"><h2>Ransomware leaders</h2><span class="sub">claims in the window</span></div><div class="rlist">${top.map(([g, n]) => `<a class="rbar" href="#threats" title="${esc(g)}: ${n} claim${n > 1 ? "s" : ""}"><span class="rn">${esc(g)}</span><span class="rt"><i style="width:${Math.max(6, Math.round(n / tmax * 100))}%"></i></span><em>${n}</em></a>`).join("")}</div></section>` : "")
      + (wild.length ? `<section class="panel rp"><div class="ph"><h2>Newest in the wild</h2><span class="sub">confirmed exploited</span></div><div class="rlist">${wild.map(x => { const c = (x.cves || [])[0]; return c ? `<button type="button" class="rrow wide" data-ent="cve:${esc(c)}"><b>${esc(c)}</b><span class="rt2">${esc((x.title || "").replace(c + ":", "").trim().slice(0, 90))}</span><em>${ago(x.ts)}</em></button>` : `<a class="rrow wide" href="${esc(safe(x.url) || "#intel")}" target="_blank" rel="noopener noreferrer"><b>${esc(x.src || "")}</b><span class="rt2">${esc((x.title || "").slice(0, 90))}</span><em>${ago(x.ts)}</em></a>`; }).join("")}</div></section>` : "");
    if (this._rg !== r) { this._rg = r; $("#rail").innerHTML = r; }
  },
  graphSoon() {},   // the graph has its own tab now
  topics() {
    const s = S.data, cnt = {}, sec = S.topic.sec;
    let nin = 0, bg = 0, held = 0;
    for (const i of s.news) {
      if (i.hide) continue;
      if (i.rg && i.sx !== false && !i.mine && !(i.flags || []).length) held++;
      const tp = i.tp || [];
      if (tp.includes("in") && i.sx !== false) nin++;   // the count is what the chip will show
      for (const t of tp) if (t !== "in") cnt[t] = (cnt[t] || 0) + 1;
      if (i.sx === false && sec.size && tp.some(t => sec.has(t))) bg++;
    }
    const on = S.topic.in || sec.size;
    $("#ntopics").innerHTML = `<span class="tl">Region</span><button data-topic="in" class="${S.topic.in ? "on" : ""}" title="Only India-related headlines">India <i>${nin}</i></button><span class="tl">Sector</span>`
      + (s.sectors || []).filter(([id]) => cnt[id] || sec.has(id)).map(([id, l]) => `<button data-topic="s:${esc(id)}" class="${sec.has(id) ? "on" : ""}" title="Pick one or several sectors">${esc(l)} <i>${cnt[id] || 0}</i></button>`).join("")
      + (on ? '<button data-topic="clear" class="clr">Clear</button>' : "")
      + (bg ? `<span class="note">Includes ${bg} general headline${bg > 1 ? "s" : ""} from the chosen sector${sec.size > 1 ? "s" : ""} that are not about security.</span>` : "")
      + (!on && held ? `<span class="note">Global security news. ${held} India / finance-feed headline${held > 1 ? "s are" : " is"} kept out of this list: choose India or a sector to see ${held > 1 ? "them" : "it"}.</span>` : "");
  },
  gate() {   // the Gemini strip: how the day is ranked, what is still being read, and who is never held back
    const a = (S.data.ai || {}), el = $("#ngate"), N = S.data.top_n == null ? 15 : S.data.top_n;
    if (!el) return;
    let h;
    if (!a.on) h = `<span><span class="gdot off"></span>Gemini is not set up, so stories are ranked by the built-in rules only. Set <code>GEMINI_API_KEY</code> to have Gemini score and rank every story.</span>`;
    else {
      const parts = [];
      parts.push(`<span><span class="gdot"></span>Gemini ranks the news: ${N ? `the best <b>${N}</b> of each day are listed, the rest are under <b>Unfiltered</b>` : "every story is listed, best first"} · <b>${a.scored || 0}</b> scored</span>`);
      if (a.gate && a.trusted_n) parts.push(`<span class="gtr" title="${esc("Never held back: " + a.trusted.join(", "))}">+ <b>${a.trusted_n}</b> from ${a.trusted.length} trusted outlet${a.trusted.length === 1 ? "" : "s"}, never held back</span>`);
      if (a.gate && a.waiting) parts.push(`<span class="gwait">${a.waiting} being scored</span>`);
      if (a.unjudged) parts.push(`<span class="gwait" title="Older than the window Gemini scores (${a.hours} h): listed under Unfiltered, never ranked">${a.unjudged} too old to score</span>`);
      if (a.error) parts.push(`<span class="gerr" title="${esc(a.error)}">${esc(a.error.slice(0, 70))}</span>`);
      h = parts.join("");
    }
    if (this._gh !== h) { this._gh = h; el.innerHTML = h; }
  },
  lists() {
    const s = S.data, cn = {}, N = s.top_n == null ? 15 : s.top_n;
    for (const id of [...S.topic.sec]) if (!(s.sectors || []).some(x => x[0] === id)) S.topic.sec.delete(id);   // a sector that no longer exists
    const pool = s.news.filter(i => okItem(i) && okTopic(i)), base = pool.filter(i => !i.hide), tc = { act: 0, watch: 0, fyi: 0 };
    base.forEach(i => { tc[i.tier || "fyi"]++; });
    const vis = base.filter(okView);
    vis.forEach(i => { cn[i.src] = (cn[i.src] || 0) + 1; });
    if (S.src !== "all" && !cn[S.src]) S.src = "all";
    this.topics();
    /* The day's top N: per local day, best rank first (Gemini's score, nudged by the local rules). A search, or N = 0, lists everything; a story you pinned or are investigating always stays in the list.
       Unfiltered = everything else that the topic / source filters let through, including the stories Gemini held back. */
    const cand = vis.filter(i => S.src === "all" || i.src === S.src), top = new Set();
    if (!N || S.q) cand.forEach(i => top.add(i.id));
    else {
      const days = {};
      cand.forEach(i => { (days[dayLbl(i.ts)] = days[dayLbl(i.ts)] || []).push(i); });
      Object.values(days).forEach(l => l.sort((a, b) => (b.rk || 0) - (a.rk || 0) || b.ts - a.ts).slice(0, N).forEach(i => top.add(i.id)));
      cand.forEach(i => { const t = triage(i); if (t.pinned || t.status === "Investigating" || t.status === "Escalated") top.add(i.id); });
    }
    const rest = pool.filter(i => (S.src === "all" || i.src === S.src) && !top.has(i.id) && !(S.unread && S.read.has(i.id)));
    const nr = srt(S.unf ? rest : cand.filter(i => top.has(i.id)));
    this.cur = nr;
    $("#nc").textContent = S.unf ? `${nr.length} unfiltered stories · last ${s.news_days || 7} days` : `${nr.length} stories · ${N && !S.q ? "top " + N + " per day · " : ""}last ${s.news_days || 7} days`;
    this.gate();
    const nwn = visitBefore ? base.filter(i => i.ts > visitBefore).length : 0;
    $("#bnew").textContent = nwn ? `${nwn} new since you were last here (${ago(visitBefore)} ago)` : "";
    const tb = (v, l, n, dot, tip) => `<button data-view="${v}" class="${S.view === v ? "on" : ""}" title="${esc(tip)}">${dot ? `<span class="tdot ${dot}"></span>` : ""}${l} <i>${n}</i></button>`;
    const hid = S.view === "focus" && !S.q ? tc.fyi : 0;
    const unfB = `<button class="unf${S.unf ? " on" : ""}" data-unf="1" title="Everything outside each day's top ${N || "stories"}, and what Gemini held back, with its reason">${S.unf ? "← Back to top stories" : "Unfiltered <i>" + rest.length + "</i>"}</button>`;
    $("#ntiers").innerHTML = S.unf ? `<span class="tl">Unfiltered</span><span class="note">Everything outside each day's top ${N || "list"}, plus what Gemini held back (with its reason).</span>${unfB}`
      : `<span class="tl">Show</span>` + tb("focus", "Focus", tc.act + tc.watch, "", "Act now + Watch: what is worth reading")
      + tb("act", "Act now", tc.act, "act", "Known exploited, hits a dependency of yours, or hits your stack with a CVE or ransomware") + tb("watch", "Watch", tc.watch, "watch", "A public exploit, high EPSS, your stack, several outlets, a trusted source with a CVE, or rated important by the AI")
      + tb("fyi", "FYI", tc.fyi, "fyi", "Everything else") + tb("all", "All", base.length, "", "Every headline")
      + `<button class="ghost ${S.unread ? "on" : ""}" data-act="unread" title="Hide what you have already opened (kept on this device)">Unread only</button><button class="ghost" data-act="allread" title="Mark everything listed as read">Mark all read</button><button class="ghost ${S.dense ? "on" : ""}" data-act="dense">Compact</button>`
      + (hid ? `<span class="note">Focus is hiding ${hid} lower-priority headline${hid > 1 ? "s" : ""}. <button data-view="all">Show all</button></span>` : "") + unfB;
    const srcs = Object.entries(cn).sort((x, y) => y[1] - x[1]), sh = `<label><span class="tl">Source</span><select id="nsrc" aria-label="Show one source only"><option value="all">All sources (${vis.length})</option>${srcs.map(([k, v]) => `<option value="${esc(k)}"${S.src === k ? " selected" : ""}>${esc(k)} (${v})</option>`).join("")}</select></label>`;
    if (this._sh !== sh) { this._sh = sh; $("#nchips").innerHTML = srcs.length > 1 ? sh : ""; }
    let last = "", out = "";
    const dc = {}; if (S.sort === "new") nr.forEach(i => { const d = dayLbl(i.ts); dc[d] = (dc[d] || 0) + 1; });
    nr.slice(0, S.maxNews).forEach(i => { const d = S.sort === "new" ? dayLbl(i.ts) : ""; if (d && d !== last) { last = d; out += `<div class="day">${esc(d)} <i>${dc[d]}</i></div>`; } out += newsRow(i); });
    if (nr.length > S.maxNews) out += `<button class="btn more" data-more="1">Show more (${nr.length - S.maxNews})</button>`;
    const ga = s.ai || {}, none = S.unf ? `<div class="empty">Nothing outside the top stories.<br><button class="btn sm" data-unf="1" style="margin-top:10px">Back to top stories</button></div>` : ga.gate && ga.waiting && !base.length ? `<div class="empty">Gemini is reading ${ga.waiting} new ${ga.waiting > 1 ? "stories" : "story"}. They appear here as soon as it has judged them.</div>` : S.unread ? `<div class="empty">You are all caught up in this view.</div>` : base.length ? `<div class="empty">Nothing needs attention in this view.<br><button class="btn sm" data-view="all" style="margin-top:10px">Show all ${base.length}</button></div>` : '<div class="empty">No matching articles yet.</div>';
    keepScroll($("#news"), () => { $("#news").innerHTML = out || none; });
  },
};

/* ───────── v3.6: knowledge index, Graph tab (Landscape + Investigate) and entity pages ───────── */
const GI = { src: null, ents: new Map(), byItem: new Map(), items: new Map() };
function gIndex() {   // every story / exploit / repo / dependency, and each CVE or technology it names; rebuilt whenever new data arrives
  if (GI.src === S.data) return GI;
  GI.src = S.data; GI.ents = new Map(); GI.byItem = new Map(); GI.items = new Map();
  const s = S.data;
  for (const i of [...s.news.filter(x => !x.hide && x.sx !== false), ...s.exploits, ...s.repos, ...s.deps]) {
    GI.items.set(i.id, i);
    const ids = [];
    for (const [type, label] of [...i.cves.slice(0, 6).map(c => ["cve", c]), ...(i.techs || []).map(t => ["tech", t])]) {
      const k = type + ":" + label; let e = GI.ents.get(k);
      if (!e) GI.ents.set(k, e = { id: k, type, label, items: [] });
      e.items.push(i); ids.push(k);
    }
    GI.byItem.set(i.id, ids);
  }
  return GI;
}
const REL = { itw: "exploited in the wild", public: "has public exploit", poc: "PoC for", adv: "advisory for", nvd: "describes", news: "mentions", repo: "tool or PoC for", dep: "affects your dependency", ioc: "indicator for", ransom: "mentions", breach: "mentions" };
const relOf = (it, k) => (k.startsWith("tech:") ? (it.sec === "news" ? "about" : "concerns") : REL[typeOf(it)] || "mentions");
const liveItems = e => e.items.filter(i => !S.gone.has(i.id));
const nbrIds = id => { const g = gIndex(); return id.startsWith("i:") ? (g.byItem.get(id.slice(2)) || []) : (g.ents.has(id) ? liveItems(g.ents.get(id)).map(i => "i:" + i.id) : []); };
function score(id) {
  const g = gIndex();
  if (id.startsWith("i:")) { const i = g.items.get(id.slice(2)); return i ? (i.tier === "act" ? 1e6 : i.tier === "watch" ? 5e5 : 0) + (i.p || 0) * 1e3 + i.ts / 1e7 : 0; }
  const e = g.ents.get(id); return e ? e.items.length : 0;
}
function bridges(V) {   // a second ring: the CVEs / technologies that tie two or more of the stories already shown together
  const g = gIndex(), cnt = new Map();
  for (const id of V) if (id.startsWith("i:")) for (const k of g.byItem.get(id.slice(2)) || []) if (!V.has(k)) cnt.set(k, (cnt.get(k) || 0) + 1);
  [...cnt].filter(([, c]) => c >= 2).sort((a, b) => b[1] - a[1]).slice(0, 6).forEach(([k]) => V.add(k));
}
function ring(id, n = 14) {
  const V = new Set([id]);
  nbrIds(id).sort((a, b) => score(b) - score(a)).slice(0, n).forEach(x => V.add(x));
  bridges(V); return V;
}
function resolveKey(k) {   // "tech:Fortinet" finds "tech:fortinet"; unknown keys are returned unchanged
  const g = gIndex(); if (!k || g.ents.has(k) || k.startsWith("i:")) return k;
  const l = k.toLowerCase(); for (const id of g.ents.keys()) if (id.toLowerCase() === l) return id;
  return k;
}
const knownId = id => { const g = gIndex(); return g.ents.has(id) || (id.startsWith("i:") && g.items.has(id.slice(2))); };
function invData(V, hidden) {
  const g = gIndex(), nodes = [], links = [], have = new Set();
  for (const id of V) {
    if (id.startsWith("i:")) {
      const it = g.items.get(id.slice(2)); if (!it || S.gone.has(it.id) || hidden.has(typeOf(it))) continue;
      nodes.push({ id, type: typeOf(it), label: it.title, item: it, r: 6 + Math.min(6, (it.p || 0) / 18) });
    } else {
      const e = g.ents.get(id); if (!e || hidden.has(e.type)) continue;
      nodes.push({ id, type: e.type, label: e.label, items: liveItems(e), r: 9 + Math.min(12, e.items.length * 1.1) });
    }
    have.add(id);
  }
  for (const n of nodes) {
    if (n.item) for (const k of g.byItem.get(n.item.id) || []) if (have.has(k)) links.push({ key: n.id + "|" + k, source: n.id, target: k, rel: relOf(n.item, k) });
    n.more = nbrIds(n.id).filter(x => !have.has(x)).length;
  }
  return { nodes, links };
}
const GS = { mode: ls.get("sd_gmode") === "inv" ? "inv" : "land", tier: ["all", "focus", "act"].includes(ls.get("sd_gtier")) ? ls.get("sd_gtier") : "focus", win: [0, 1, 7, 30].includes(+ls.get("sd_gwin")) && ls.get("sd_gwin") !== null ? +ls.get("sd_gwin") : 7, hidden: new Set(), V: new Set(), stack: [], sel: null, find: "" };
S.hidden.gr = GS.hidden;
function hubTechs(items) {   // a technology named by a large share of the stories (windows, linux…) ties everything to everything: leave it out of the Landscape and the Rising chips
  const c = new Map(); for (const i of items) for (const t of new Set(i.techs || [])) c.set(t, (c.get(t) || 0) + 1);
  const lim = Math.max(6, items.length * 0.3); return new Set([...c].filter(([, n]) => n > lim).map(([t]) => t));
}
function landData() {
  const s = S.data, cut = GS.win ? Date.now() / 1e3 - GS.win * 86400 : 0;
  const repos = s.repos.filter(i => (i.m.kinds || []).some(k => k === "trending" || k === "rising"));
  let pool = [...s.exploits, ...s.news.filter(i => !i.hide && i.sx !== false), ...repos, ...s.deps].filter(i => !S.gone.has(i.id) && i.ts >= cut && (!S.mine || i.mine));
  if (GS.tier === "focus") pool = pool.filter(i => i.tier && i.tier !== "fyi"); else if (GS.tier === "act") pool = pool.filter(i => i.tier === "act");
  const hubs = hubTechs(pool), o = { caps: OV_CAPS, minShare: pool.length < 40 ? 1 : 2, maxIso: 24, skip: hubs };
  const d = buildGraphData(pool, { ...o, hidden: GS.hidden }), full = buildGraphData(pool, { ...o, hidden: new Set() }), counts = {};
  full.nodes.forEach(n => { counts[n.type] = (counts[n.type] || 0) + 1; });
  return { d, counts, total: pool.length, hubs: [...hubs] };
}
function entSum(items) {
  const num = k => Math.max(-1, ...items.map(i => (i.m && i.m[k] != null && !isNaN(+i.m[k]) ? +i.m[k] : -1)));
  const outlets = new Set(items.filter(i => i.sec === "news").flatMap(i => [i.src, ...((i.m.also || []).map(a => a.src))])), ts = items.map(i => i.ts);
  return { flags: [...new Set(items.flatMap(i => i.flags || []))], epss: num("epss"), cvss: num("cvss"), mine: items.some(i => i.mine), outlets: outlets.size, first: ts.length ? Math.min(...ts) : 0, last: ts.length ? Math.max(...ts) : 0 };
}
const sumPills = s => [s.flags.includes("KEV") ? pill("hot", "IN CISA KEV") : "", ...s.flags.filter(f => f !== "KEV").map(f => pill("arm", FL[f] || f)), s.epss >= 0 ? `<span class="mut">EPSS ${s.epss}%</span>` : "", s.cvss >= 0 ? pill("pri", "CVSS " + s.cvss) : "", s.mine ? pill("mine", "MY STACK") : ""].filter(Boolean).join(" ");
const stixHref = q => "/api/export?fmt=stix&dl=1" + (q ? "&q=" + encodeURIComponent(q) : "");
function download(blob, name) { const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = name; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 4000); }
const entOf = k => ({ type: k.split(":")[0], label: k.slice(k.indexOf(":") + 1) });
const liG = i => `<div class="gi">${tagH(typeOf(i), (TYPES[typeOf(i)] || [i.kind])[0].toUpperCase())} ${safe(i.url) ? `<a href="${esc(safe(i.url))}" target="_blank" rel="noopener noreferrer">${esc(i.title)}</a>` : esc(i.title)}<div class="dmeta">${esc(i.src)} · ${ago(i.ts)} ago ${evH(i)}</div></div>`;
function ginspectH(n) {
  const inv = GS.mode === "inv";
  if (!n) return `<h3>${inv ? "Investigate" : "Landscape"}</h3><p class="mut">${inv ? "Each double-click on a node adds the things it is linked to. A numbered badge says how many links are not shown yet. Use Back to undo (the last 10 steps are kept)." : "Everything recent, grouped by kind. Click a node to inspect it, double-click to start investigating from it. Lines connect stories that share a CVE or technology."}</p><p class="mut">Tip: type a CVE or product in the box above to find it, or press Enter to pivot on it.</p>`;
  const acts = id => `<div class="tri"><button class="btn primary sm" data-gpivot="${esc(id)}">${inv ? "Pivot here" : "Investigate"}</button>${inv ? `<button class="btn sm" data-gexp="${esc(id)}">Expand links</button><button class="btn sm" data-grm="${esc(id)}">Remove</button>` : ""}</div>`;
  if (n.item) {
    const i = n.item, ks = (nbrIds(n.id)), ch = ks.map(k => { const e = entOf(k); return `<button class="chip${e.type === "tech" ? " t" : ""}" data-ent="${esc(k)}" title="Open the page for ${esc(e.label)}">${esc(e.label)}</button>`; }).join("");
    return `<h3>${safe(i.url) ? `<a href="${esc(safe(i.url))}" target="_blank" rel="noopener noreferrer">${esc(i.title)} ↗</a>` : esc(i.title)}</h3><div class="dmeta">${tagH(typeOf(i), TYPES[typeOf(i)][0])} ${esc(i.src)} · ${ago(i.ts)} ago ${badges(i)}</div>${whyH(i)}<p>${esc(i.desc)}</p>${acts(n.id)}${ch ? `<h4>Entities in this story</h4><div class="dmeta">${ch}</div>` : ""}`;
  }
  const items = [...n.items].sort((a, b) => b.ts - a.ts), sm = entSum(items), ref = n.type === "cve" ? "https://nvd.nist.gov/vuln/detail/" + n.label : "";
  return `<h3>${esc(n.label)}</h3><div class="dmeta">${tagH(n.type, TYPES[n.type][0])} ${items.length} linked item${items.length === 1 ? "" : "s"} ${sumPills(sm)}</div>
    <div class="tri"><button class="btn primary sm" data-ent="${esc(n.id)}">Open page</button><button class="btn sm" data-gpivot="${esc(n.id)}">${inv ? "Pivot here" : "Investigate"}</button>${inv ? `<button class="btn sm" data-gexp="${esc(n.id)}">Expand links</button><button class="btn sm" data-grm="${esc(n.id)}">Remove</button>` : ""}</div>
    <div class="tri"><button class="btn sm" data-search="${esc(n.label)}">Search live</button>${safe(ref) ? `<a class="btn sm" href="${esc(safe(ref))}" target="_blank" rel="noopener noreferrer">NVD ↗</a>` : ""}<a class="btn sm" href="${esc(stixHref(n.label))}">STIX</a></div>
    <h4>Timeline</h4>${items.slice(0, 40).map(liG).join("")}`;
}
let grGraph = null, entGraph = null;
const Gph = {
  html: () => `<div class="panel"><div class="ph wrapph"><h2>Knowledge graph</h2><span class="seg" id="gr-mode" role="group" aria-label="Mode"><button data-gmode="land" title="Everything recent, grouped by kind">Landscape</button><button data-gmode="inv" title="Start from one CVE, product or story and expand outwards">Investigate</button></span><span class="grow"></span>
      <input type="search" id="gr-find" list="gr-ents" placeholder="Find or pivot: a CVE, product, repo…" autocomplete="off" aria-label="Find in the graph"><datalist id="gr-ents"></datalist></div>
    <div class="tiers" id="gr-bar"></div><div class="hotbar" id="hot"></div><div class="legend" id="gr-leg"></div>
    <div class="gwrap"><div class="gbox" id="gr-g"></div><aside class="inspector" id="gr-i"></aside></div></div>`,
  mount() { $("#gr-find").value = GS.find; this.build(); },
  unmount() { if (grGraph) grGraph.destroy(); grGraph = null; clearTimeout(this.t); },
  build() {
    if (grGraph) grGraph.destroy();
    const inv = GS.mode === "inv";
    grGraph = Graph($("#gr-g"), { mode: inv ? "free" : "zoned", select: n => { GS.sel = n; Gph.inspect(n); }, dbl: n => (inv ? Gph.expand(n.id) : Gph.pivot(n.id)), search: goSearch });
    GS.sel = null; $("#gr-i").innerHTML = ginspectH(null);
    this.update();
  },
  update() {
    if (!grGraph || !S.data) return;
    if (S.pendingPivot) { const k = S.pendingPivot; S.pendingPivot = ""; if (this.pivot(k, true)) return; }
    gIndex(); this.chrome(); this.ents(); this.soon(true);
  },
  soon(now) { clearTimeout(this.t); this.t = setTimeout(() => mounted === "graph" && this.draw(), now ? 0 : Math.max(0, 8000 - (Date.now() - (this.at || 0)))); },
  ents() {
    const dl = $("#gr-ents"); if (!dl || dl.dataset.src === String(S.data.now)) return; dl.dataset.src = String(S.data.now);
    dl.innerHTML = [...gIndex().ents.values()].sort((a, b) => b.items.length - a.items.length).slice(0, 120).map(e => `<option value="${esc(e.label)}">${esc(TYPES[e.type][0])} · ${e.items.length}</option>`).join("");
  },
  chrome() {
    const inv = GS.mode === "inv", b = (a, v, l, on, tip) => `<button data-${a}="${v}" class="${on ? "on" : ""}" title="${esc(tip || "")}">${l}</button>`;
    $$("#gr-mode button").forEach(x => x.classList.toggle("on", x.dataset.gmode === GS.mode));
    const tools = `<span class="grow"></span><button data-act="gr-fit">Fit</button><button data-act="gr-layout">Re-layout</button><button data-act="gr-shake">Shake</button><button data-act="gr-pin" class="${pinOn ? "on" : ""}">Pin: ${pinOn ? "on" : "off"}</button><button data-act="gr-png" title="Save the picture as a PNG">PNG</button><button data-act="gr-svg" title="Save as a scalable SVG">SVG</button><a class="ghostbtn" id="gr-stix" href="${esc(stixHref(GS.sel && GS.sel.label && !GS.sel.item ? GS.sel.label : ""))}" title="STIX 2.1 bundle for OpenCTI, MISP and others: the selected CVE or technology, or all Act now and Watch stories">STIX${GS.sel && !GS.sel.item ? ": " + esc(GS.sel.label.slice(0, 18)) : ""}</a>`;
    $("#gr-bar").innerHTML = inv
      ? `<span class="tl">Steps</span><button data-act="gr-undo" ${GS.stack.length ? "" : "disabled"} title="Undo the last pivot, expand or removal">← Back <i>${GS.stack.length}</i></button><button data-act="gr-clear" ${GS.V.size ? "" : "disabled"}>Clear</button>` + tools
      : `<span class="tl">Show</span>${b("gtier", "focus", "Focus", GS.tier === "focus", "Act now + Watch stories (and what they link to)")}${b("gtier", "act", "Act now", GS.tier === "act")}${b("gtier", "all", "Everything", GS.tier === "all")}<span class="tl">Window</span>${[[1, "24 h"], [7, "7 d"], [30, "30 d"], [0, "All"]].map(([v, l]) => b("gwin", v, l, GS.win === v)).join("")}` + tools;
  },
  draw() {
    if (!grGraph || !S.data) return;
    const inv = GS.mode === "inv"; let d, counts = {}, note = "";
    if (inv) { d = invData(GS.V, GS.hidden); d.nodes.forEach(n => { counts[n.type] = (counts[n.type] || 0) + 1; }); note = `<span class="mut">${d.nodes.length} nodes · ${d.links.length} links</span>`; }
    else { const r = landData(); d = r.d; counts = r.counts; note = `<span class="mut">${r.total} stories · lines = shared CVE / technology${r.hubs.length ? " · broad terms left out: " + esc(r.hubs.slice(0, 4).join(", ")) : ""}${GS.tier !== "all" ? " · repos appear under “Everything”" : ""}</span>`; }
    grGraph.setData(d); this.at = Date.now();
    const em = $("#gr-g .gempty"); if (em) em.textContent = inv ? "Nothing here yet. Find a CVE or product in the box above, or double-click a node in Landscape." : "Nothing matches these filters.";
    $("#gr-leg").innerHTML = legendH(counts, GS.hidden, "gr") + note;
    refreshHot(); this.chrome(); this.applyFind();
  },
  inspect(n) { $("#gr-i").innerHTML = ginspectH(n); this.chrome(); },
  push() { GS.stack.push(new Set(GS.V)); if (GS.stack.length > 10) GS.stack.shift(); },
  switchTo(inv) { if ((GS.mode === "inv") !== inv) { GS.mode = inv ? "inv" : "land"; ls.set("sd_gmode", GS.mode); this.build(); return true; } return false; },
  pivot(id, quiet) {
    id = resolveKey(id);
    if (!knownId(id)) { if (!quiet) toastUndo("That is not in the current data.", null); return false; }
    this.push(); GS.V = ring(id); GS.find = ""; const f = $("#gr-find"); if (f) f.value = "";
    if (!this.switchTo(true)) { this.chrome(); this.draw(); }
    if (grGraph) setTimeout(() => grGraph && grGraph.select(id), 600);
    return true;
  },
  expand(id) {
    const add = nbrIds(id).filter(x => !GS.V.has(x)).sort((a, b) => score(b) - score(a)).slice(0, 16);
    if (!add.length) return toastUndo("Nothing more linked to this.", null);
    this.push(); add.forEach(x => GS.V.add(x)); bridges(GS.V); this.draw();
  },
  remove(id) { this.push(); GS.V.delete(id); if (GS.sel && GS.sel.id === id) { GS.sel = null; $("#gr-i").innerHTML = ginspectH(null); } this.draw(); },
  undo() { const p = GS.stack.pop(); if (p) { GS.V = p; this.draw(); } },
  find(text, go) {   // typing highlights matches and their neighbours; Enter pivots on the best match
    GS.find = text.trim(); const t = GS.find.toLowerCase(); if (!S.data) return;
    if (!go) return this.applyFind();
    if (t.length < 2) return;
    const g = gIndex(), ents = [...g.ents.values()];
    let hit = ents.find(e => e.label.toLowerCase() === t) || ents.filter(e => e.label.toLowerCase().includes(t)).sort((a, b) => b.items.length - a.items.length)[0];
    if (!hit) { const it = [...g.items.values()].filter(i => i.title.toLowerCase().includes(t)).sort((a, b) => score("i:" + b.id) - score("i:" + a.id))[0]; if (it) hit = { id: "i:" + it.id }; }
    if (!hit) return toastUndo("Nothing matches “" + GS.find + "”. Try a CVE id or a product name.", null);
    this.pivot(hit.id);
  },
  applyFind() {
    if (!grGraph) return; const t = GS.find.toLowerCase();
    grGraph.highlight(t.length >= 2 ? new Set(grGraph.nodes().filter(n => n.label.toLowerCase().includes(t)).map(n => n.id)) : null);
  },
};
let pinOn = false;

const EXT = c => [["NVD", "https://nvd.nist.gov/vuln/detail/" + c], ["CVE.org", "https://www.cve.org/CVERecord?id=" + c], ["CISA KEV catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + c], ["EPSS (FIRST)", "https://api.first.org/data/v1/epss?cve=" + c], ["Exploit-DB", "https://www.exploit-db.com/search?cve=" + c.replace(/^CVE-/i, "")], ["GitHub advisories", "https://github.com/advisories?query=" + c]];
const Ent = {
  key: "",
  html: () => `<div id="ent-body"></div>`,
  mount() { this.key = S.ent; },
  unmount() { if (entGraph) entGraph.destroy(); entGraph = null; },
  update() {
    const g = gIndex(), key = resolveKey(S.ent), { type, label } = entOf(key), e = g.ents.get(key), items = e ? liveItems(e).sort((a, b) => b.ts - a.ts) : [], sm = entSum(items);
    const by = k => items.filter(i => i.sec === k), ex = by("exploit"), nw = by("news"), rp = by("repo"), dp = by("dep");
    const rel = new Map(); for (const i of items) for (const k of g.byItem.get(i.id) || []) if (k !== key) rel.set(k, (rel.get(k) || 0) + 1);
    const relH = [...rel].sort((a, b) => b[1] - a[1]).slice(0, 14).map(([k, n]) => { const o = entOf(k); return `<button class="chip${o.type === "tech" ? " t" : ""}" data-ent="${esc(k)}" title="Open the page for ${esc(o.label)}">${esc(o.label)} ×${n}</button>`; }).join("");
    const days = 14, now = Date.now() / 1e3, bins = Array(days).fill(0); items.forEach(i => { const d = Math.floor((now - i.ts) / 86400); if (d >= 0 && d < days) bins[days - 1 - d]++; });
    const mx = Math.max(1, ...bins), spark = `<svg class="spark" viewBox="0 0 ${days * 12} 36" role="img" aria-label="Mentions per day, last 14 days">${bins.map((n, k) => `<rect x="${k * 12 + 1}" y="${36 - Math.max(n ? 3 : 1, n / mx * 34)}" width="10" height="${Math.max(n ? 3 : 1, n / mx * 34)}" rx="2"><title>${n} on ${dayLbl(now - (days - 1 - k) * 86400)}</title></rect>`).join("")}</svg>`;
    const best = items.length ? [...items].sort((a, b) => "ABCD".indexOf(a.gr || "C") - "ABCD".indexOf(b.gr || "C"))[0] : null, firstSrc = nw.length ? [...nw].sort((a, b) => a.ts - b.ts)[0] : items.length ? [...items].sort((a, b) => a.ts - b.ts)[0] : null;
    const evs = [sm.flags.includes("KEV") ? "Listed in CISA KEV: exploitation is confirmed." : "", sm.flags.some(f => ["MSF", "EDB", "NUC"].includes(f)) ? "Public exploit or scanner code exists." : "", sm.outlets >= 2 ? `${sm.outlets} outlets report it.` : "", sm.epss >= 30 ? `EPSS ${sm.epss}%: likely to be exploited.` : ""].filter(Boolean);
    const sec = (t, n, h) => `<div class="panel"><div class="ph"><h2>${t}</h2><span class="sub">${n}</span></div>${h}</div>`;
    $("#ent-body").innerHTML = `<div class="ent-head"><div><button class="btn sm" data-act="back">← Back</button></div><h1>${esc(label)}</h1><div class="dmeta">${tagH(type, (TYPES[type] || [type])[0])} ${sumPills(sm)}</div>
      <div class="tri"><button class="btn primary sm" data-search="${esc(label)}" title="Search every live source for this">Search everywhere</button><button class="btn sm" data-gpivot="${esc(key)}">Open in graph</button><a class="btn sm" href="${esc(stixHref(label))}" title="STIX 2.1 bundle for OpenCTI, MISP and others">Export STIX</a><button class="btn sm" data-act="ent-copy">Copy summary</button></div></div>
      ${e ? "" : `<div class="warn">This ${type === "cve" ? "CVE" : "item"} is not in the live feeds right now. “Search everywhere” checks NVD, Exploit-DB, KEV, GitHub and more.</div>`}
      <div class="entgrid"><div class="panel"><div class="ph"><h2>Evidence</h2></div><dl class="kv"><dt>Confirmed exploited</dt><dd>${sm.flags.includes("KEV") ? "Yes, CISA KEV" : "Not in KEV"}</dd><dt>Exploit code</dt><dd>${[...new Set(sm.flags.filter(f => f !== "KEV").map(f => FL[f] || f))].join(", ") || "None known"}</dd><dt>Outlets</dt><dd>${sm.outlets || 0}</dd><dt>Best source</dt><dd>${best ? `${esc(best.src)} (grade ${esc(best.gr || "C")})` : "none"}</dd><dt>First reported</dt><dd>${firstSrc ? `${esc(firstSrc.src)}, ${ago(firstSrc.ts)} ago` : "—"}</dd><dt>Last activity</dt><dd>${sm.last ? ago(sm.last) + " ago" : "—"}</dd><dt>Scores</dt><dd>${sm.epss >= 0 ? "EPSS " + sm.epss + "%" : "EPSS n/a"} · ${sm.cvss >= 0 ? "CVSS " + sm.cvss : "CVSS n/a"}</dd></dl>${evs.length ? `<div class="why" style="margin:0 18px 14px"><b>Summary</b>${esc(evs.join(" "))}</div>` : ""}</div>
      <div class="panel"><div class="ph"><h2>Mentions</h2><span class="sub">last 14 days</span></div><div class="sparkw">${spark}</div><div class="ph" style="border-top:1px solid var(--line)"><h2>References</h2></div><div class="dmeta" style="padding:12px 18px">${type === "cve" ? EXT(label).map(([n, u]) => `<a class="btn sm" href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(n)} ↗</a>`).join(" ") : '<span class="mut">Use “Search everywhere” for live sources.</span>'}</div></div></div>
      ${relH ? `<div class="panel"><div class="ph"><h2>Related</h2><span class="sub">appear in the same stories</span></div><div class="dmeta" style="padding:12px 18px">${relH}</div></div>` : ""}
      <div class="panel"><div class="ph"><h2>Relationship map</h2><span class="sub">double-click a CVE or product to open its page</span></div><div class="gbox entmap" id="ent-g"></div></div>
      ${ex.length ? sec("Exploits &amp; advisories", ex.length, rows(ex, rowFor, "")) : ""}${dp.length ? sec("Your dependencies", dp.length, rows(dp, rowFor, "")) : ""}${rp.length ? sec("GitHub repos &amp; PoCs", rp.length, rows(rp, rowFor, "")) : ""}${nw.length ? sec("Coverage timeline", nw.length, rows(nw, rowFor, "")) : ""}`;
    if (entGraph) entGraph.destroy();
    entGraph = Graph($("#ent-g"), { mode: "free", select: () => {}, dbl: n => { if (n.id === key) return; if (n.item) { const u = safe(n.item.url); if (u) window.open(u, "_blank", "noopener"); } else location.hash = "entity/" + encodeURIComponent(n.id); } });
    entGraph.setData(e ? invData(ring(key, 12), new Set()) : { nodes: [], links: [] });
    S.entText = [`${label} (${type === "cve" ? "CVE" : "technology"})`, evs.join(" ") || "No strong signals yet.", `Stories: ${items.length}; outlets: ${sm.outlets}; first reported ${firstSrc ? firstSrc.src + ", " + ago(firstSrc.ts) + " ago" : "n/a"}.`, ...nw.slice(0, 5).map(i => `- ${i.title} (${i.src})`), type === "cve" ? "https://nvd.nist.gov/vuln/detail/" + label : ""].filter(Boolean).join("\n");
  },
};

/* ───────── page: Repos & Exploits ───────── */
const EX_TABS = [["itw", "In the wild"], ["public", "Public exploits"], ["poc", "GitHub PoCs"], ["adv", "Advisories"]];
const RP_TABS = [["trending", "Trending"], ["rising", "Rising"], ["active", "Active"]];
const TH_EMPTY = { ioc: "Feodo needs no key. ThreatFox and URLhaus need a free abuse.ch key (config.py).", ransom: "Nothing yet. ransomware.live answers without a key; a PRO key (config.py) raises the limits.", breach: "Waiting for Have I Been Pwned." };
const tabsH = (g, list, count) => list.map(([k, n]) => `<button data-tab="${g}:${k}" class="${S.tab[g] === k ? "on" : ""}">${n} <i>${count(k)}</i></button>`).join("");
const Intel = {
  html: () => `<div class="hotbar" id="hot"></div><div class="ph" style="border:0;padding:0 0 14px"><input type="search" id="flt" placeholder="Filter exploits and repos  ( / )" aria-label="Filter"><span class="grow"></span><button class="btn sm" id="sort">Sort: Newest</button></div>
    <div class="cols"><section class="panel"><div class="ph"><h2>Exploits &amp; advisories</h2><span class="tabs" id="ex-t"></span></div><div id="ex-w"></div><div class="scroll" id="ex-l"></div></section>
    <section class="panel"><div class="ph"><h2>GitHub security repos</h2><span class="tabs" id="rp-t"></span></div><div class="chips" id="rp-c"></div><div class="scroll" id="rp-l"></div></section></div>
`,
  mount() { $("#flt").value = S.q; $("#sort").textContent = "Sort: " + (S.sort === "new" ? "Newest" : "Priority"); },
  update() {
    const s = S.data, exTabs = EX_TABS;
    const exList = k => s.exploits.filter(i => i.kind === k).filter(okItem);
    const rpList = (k, cat = S.cat) => s.repos.filter(i => (i.m.kinds || []).includes(k) && okItem(i) && (cat === "all" || (i.cat || []).includes(cat)));
    if (!exTabs.some(t => t[0] === S.tab.ex)) S.tab.ex = "itw";
    $("#ex-t").innerHTML = tabsH("ex", exTabs, k => exList(k).length);
    const cats = s.repo_cats || [];
    if (S.cat !== "all" && !cats.some(c => c[0] === S.cat)) S.cat = "all";
    $("#rp-t").innerHTML = tabsH("repo", RP_TABS, k => rpList(k).length);
    const cc = Object.fromEntries(cats.map(([id]) => [id, rpList(S.tab.repo, id).length])), tot = rpList(S.tab.repo, "all").length;
    $("#rp-c").innerHTML = cats.some(([id]) => cc[id]) ? `<button data-cat="all" class="${S.cat === "all" ? "on" : ""}">All <i>${tot}</i></button>` + cats.filter(([id]) => cc[id] || S.cat === id).map(([id, l]) => `<button data-cat="${esc(id)}" class="${S.cat === id ? "on" : ""}" title="Guessed from the repo's name, description and topics">${esc(l)} <i>${cc[id]}</i></button>`).join("") : "";
    $("#ex-w").innerHTML = S.tab.ex === "poc" ? '<div class="warn">⚠ Unvetted code. Fake PoCs on GitHub often carry malware: read first, run only in an isolated lab.</div>' : "";
    const rk = { rising: i => i.m.per_day || 0, trending: i => i.m.today || 0, active: i => (i.m.gained || 0) * 1e6 + (i.m.stars || 0) }[S.tab.repo];
    keepScroll($("#ex-l"), () => { $("#ex-l").innerHTML = rows(srt(exList(S.tab.ex)), rowFor, "Nothing yet for this view."); });
    keepScroll($("#rp-l"), () => { $("#rp-l").innerHTML = rows(rpList(S.tab.repo).sort((a, b) => rk(b) - rk(a)), repoRow, "Nothing yet for this view."); });
    refreshHot();
  },
};

/* ───────── page: Threats (what is being attacked right now: indicators, ransomware victims, breaches) ───────── */
const Threats = {
  html: () => `<div class="ph" style="border:0;padding:0 0 14px"><input type="search" id="flt" placeholder="Filter threats  ( / )" aria-label="Filter"><span class="sub">Live indicators, ransomware victims and breaches</span><span class="grow"></span></div>
    <div class="cols3"><section class="panel"><div class="ph"><h2>IOCs &amp; C2</h2><span class="sub" id="th-ic"></span></div><div class="scroll" id="th-ioc"></div></section>
    <section class="panel"><div class="ph"><h2>Ransomware</h2><span class="sub" id="th-rc"></span></div><div class="chips" id="th-rchips"></div><div class="scroll" id="th-ransom"></div></section>
    <section class="panel"><div class="ph"><h2>Breaches</h2><span class="sub" id="th-bc"></span></div><div class="scroll" id="th-breach"></div></section></div>`,
  mount() { $("#flt").value = S.q; $("#th-ransom").addEventListener("click", e => { if (e.target.id === "rs-more") { S.rs.n = (S.rs.n || 200) + 200; this.update(); } }); },
  update() {
    const s = S.data, ioc = s.ioc.filter(okItem), br = s.breach.filter(okItem), all = s.ransom.filter(okItem), groups = {};
    all.forEach(i => { const g = i.m.grp || "?"; groups[g] = (groups[g] || 0) + 1; });
    if (S.rs.group !== "all" && !groups[S.rs.group]) S.rs.group = "all";
    let rs = all;
    if (S.rs.india) rs = rs.filter(isIndia);
    if (S.rs.group !== "all") rs = rs.filter(i => (i.m.grp || "?") === S.rs.group);
    const top = Object.entries(groups).sort((a, b) => b[1] - a[1]).slice(0, 8);
    $("#th-ic").textContent = ioc.length + " indicators"; $("#th-rc").textContent = rs.length + " victims"; $("#th-bc").textContent = br.length + " breaches";
    $("#th-rchips").innerHTML = all.length ? [`<button data-rs="all" class="${!S.rs.india && S.rs.group === "all" ? "on" : ""}">All <i>${all.length}</i></button>`, `<button data-rs="in" class="${S.rs.india ? "on" : ""}" title="Victims located in India">India <i>${all.filter(isIndia).length}</i></button>`,
      ...top.map(([g, n]) => `<button data-rs="g:${esc(g)}" class="${S.rs.group === g ? "on" : ""}" title="Only victims of ${esc(g)}">${esc(g)} <i>${n}</i></button>`)].join("") : "";
    keepScroll($("#th-ioc"), () => { $("#th-ioc").innerHTML = rows(ioc, rowFor, TH_EMPTY.ioc); });
    keepScroll($("#th-ransom"), () => { $("#th-ransom").innerHTML = rows(rs.slice(0, S.rs.n || 200), rowFor, all.length ? "No victims match this filter." : TH_EMPTY.ransom) + (rs.length > (S.rs.n || 200) ? `<button type="button" class="btn sm more" id="rs-more">Show more (${rs.length - (S.rs.n || 200)} left)</button>` : ""); });
    keepScroll($("#th-breach"), () => { $("#th-breach").innerHTML = rows(br, rowFor, TH_EMPTY.breach); });
  },
};

/* ───────── page: Packages (upload what you use, check it against OSV, Aikido's malware lists, Socket and OpenSourceMalware) ───────── */
const PKV = { malware: "MALWARE", high: "HIGH", medium: "MEDIUM", low: "LOW", unknown: "UNKNOWN", clean: "CLEAN" };
const PKL = { malware: ["MALWARE", "hot"], high: ["HIGH", "arm"], medium: ["MEDIUM", "pri"], low: ["LOW", "src"], info: ["INFO", "src"] };
const PKE = { npm: "npm", PyPI: "PyPI", Maven: "Maven", Go: "Go", NuGet: "NuGet", RubyGems: "Gem", "crates.io": "Cargo" };
const PKS = ["Local DB", "Aikido", "OSV", "Socket", "OpenSourceMalware"];
const pkCell = v => { v = String(v == null ? "" : v); return /^[=+\-@\t\r]/.test(v) ? "'" + v : v; };   // spreadsheet-formula safe
function pkCsv(res) {
  const q = v => '"' + pkCell(v).replace(/"/g, '""') + '"';
  const head = ["ecosystem", "package", "version", "version_is_range", "verdict", "flagged_by", "top_finding", "finding_ids", "fixed_in", "file"];
  return [head.join(","), ...res.map(r => { const f = r.findings.filter(x => x.level !== "info"); return [r.eco, r.name, r.ver || "", r.inferred ? "yes" : "", r.verdict, [...new Set(f.map(x => x.src))].join(" "), f[0] ? f[0].title : "", f.map(x => x.id).join(" "), (f.find(x => x.fixed) || {}).fixed || "", r.file].map(q).join(","); })].join("\n");
}
function pkDownload() {
  const st = S.pk;
  if (!st.results) return;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([pkCsv(st.results)], { type: "text/csv" }));
  a.download = "package-check-" + new Date().toISOString().slice(0, 10) + ".csv";
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 4000);
}
const pkFinding = f => `<div class="evr"><span class="pill ${(PKL[f.level] || PKL.info)[1]}">${(PKL[f.level] || PKL.info)[0]}</span><div><b>${esc(f.src)}</b> · ${safe(f.url) ? `<a href="${esc(safe(f.url))}" target="_blank" rel="noopener noreferrer">${esc(f.id)} ↗</a>` : esc(f.id)}${f.score != null ? ` <span class="mut">· CVSS ${esc(f.score)}</span>` : ""}${f.fixed ? ` <span class="mut">· fixed in ${esc(f.fixed)}</span>` : ""}<div class="mut">${esc(f.title)}${(f.aliases || []).length ? " · " + esc(f.aliases.join(", ")) : ""}</div></div></div>`;
function pkRowH(r, i) {
  const key = "pk:" + i, open = S.open.has(key), real = r.findings.filter(f => f.level !== "info"), by = {};
  real.forEach(f => { by[f.src] = (by[f.src] || 0) + 1; });
  const fix = (real.find(f => f.fixed) || {}).fixed;
  const badges = Object.entries(by).map(([k, n]) => pill(real.some(f => f.src === k && f.level === "malware") ? "hot" : "arm", k + (n > 1 ? " " + n : ""))).join("") + (fix ? pill("up", "fix " + fix) : "") + (r.inferred ? pill("src", "RANGE") : "");
  const detail = open ? `<div class="detail"><div class="dmeta"><span>checked by: ${r.checked.length ? esc(r.checked.join(", ")) : "nothing (no version and no name-list match)"}</span><span>from ${esc(r.file)}</span>${r.inferred ? "<span>version is the lowest a range allows</span>" : ""}</div>${r.findings.length ? `<div class="ev">${r.findings.map(pkFinding).join("")}</div>` : '<p class="mut">No findings.</p>'}${(r.notes || []).map(n => `<p class="mut">${esc(n)}</p>`).join("")}</div>` : "";
  return `<div class="item${open ? " open" : ""}"><div class="row h${r.verdict === "malware" ? 4 : r.verdict === "high" ? 3 : 0}" data-toggle="${esc(key)}"><span class="c-time">${esc(PKE[r.eco] || r.eco)}</span><span class="c-tag"><span class="tag v-${esc(r.verdict)}">${PKV[r.verdict]}</span></span><span class="c-title" title="${esc(r.name)}">${esc(r.name)}<span class="sub"> ${r.ver ? "@" + esc(r.ver) : "(no version)"}</span></span><span class="c-badges">${badges}</span><button class="chev" type="button" aria-label="Details" aria-expanded="${open}">▾</button></div>${detail}</div>`;
}
const readFile = f => new Promise((res, rej) => { const r = new FileReader(); r.onload = () => res({ name: f.name, text: String(r.result) }); r.onerror = () => rej(r.error); r.readAsText(f); });
async function addFiles(list) {
  const st = S.pk;
  let size = st.files.reduce((a, f) => a + f.text.length, 0);
  st.msg = "";
  for (const f of Array.from(list || [])) {
    if (st.files.length >= 12) { st.msg = "At most 12 files at once."; break; }
    if (size + f.size > 2.5e6) { st.msg = `${f.name} skipped: 2.5 MB limit in total.`; continue; }
    try { const x = await readFile(f); size += x.text.length; st.files = st.files.filter(y => y.name !== x.name).concat(x); } catch (e) { st.msg = `${f.name} could not be read.`; }
  }
  if (mounted === "packages") PkPage.draw();
}
const PkPage = {
  html: () => `<div class="panel" id="pkdbp"><div class="ph"><h2>Malicious package database</h2><span class="sub">every known malicious npm and PyPI package, kept on this server and checked first (no slow per-package lookups)</span><span class="grow"></span><span class="dbact" id="pkdb-act"></span></div>
    <div class="dbstat" id="pkdb-st"></div>
    <div class="pkfind pad"><input type="search" id="pkdbq" placeholder="Look a package up in the local database  (lodash · requests · colourama)" aria-label="Look up a package name" autocomplete="off"><select id="pkdbeco" aria-label="Ecosystem"><option value="">All</option><option>npm</option><option>PyPI</option></select></div>
    <div id="pkdb-rows"></div></div>
    <form id="pkform"><div class="panel"><div class="ph"><h2>Package check</h2><span class="sub">Upload what you use and check it for malware and known vulnerabilities: the local database, OSV, Aikido's lists, Socket and OpenSourceMalware</span></div>
    <div class="pkin pad"><label class="drop" id="pkdrop"><input type="file" id="pkfile" multiple hidden><b>Drop files here</b><span>or click to choose</span><small class="mut">package.json · package-lock.json · requirements.txt · Pipfile.lock · poetry.lock · .txt / .csv</small></label>
    <div class="pkside"><textarea id="pktext" spellcheck="false" aria-label="Pasted package list" placeholder="…or paste a list, one per line:&#10;npm:lodash@4.17.20&#10;pypi:requests==2.31.0&#10;pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"></textarea>
    <div class="pkfiles" id="pkfiles"></div>
    <div class="pkrow"><label class="mut">Plain name@version lists are <select id="pkeco" aria-label="Ecosystem for plain lists"><option>npm</option><option>PyPI</option><option>Maven</option><option>Go</option><option>NuGet</option><option>RubyGems</option><option>crates.io</option></select></label><span class="grow"></span><button class="btn primary" id="pkgo">Check packages</button></div></div></div>
    <div class="srcs pad" id="pksrc"></div><div id="pkinfo"></div></div></form><div id="pkres"></div><div id="pkdeps"></div>`,
  mount() {
    $("#pktext").value = S.pk.text;
    try { $("#pkeco").value = localStorage.getItem("sd_pkeco") || "npm"; } catch (e) { /* storage blocked */ }
    S.pk.db.q = ""; S.pk.db.rows = null;
    this.draw(); this.dbDraw(); this.dbLoad(true);
  },
  unmount() { clearTimeout(S.pk.dbT); },
  update() { this.draw(); },
  async dbLoad(recent) {
    const d = S.pk.db;
    try {
      const r = await fetch("/api/pkgdb", { cache: "no-store" });
      if (r.status === 401) return location.reload();
      const st = await r.json();
      d.st = st; d.err = "";
      const busy = !!(st.enabled && st.state !== "idle");
      if (st.enabled && st.ready && (recent || !d.recent || (d.wasBusy && !busy))) {
        const rr = await fetch("/api/pkgdb/recent?n=15", { cache: "no-store" });
        if (rr.ok) d.recent = (await rr.json()).rows;
      }
      d.wasBusy = busy;
    } catch (e) { d.err = "Could not read the database status."; }
    clearTimeout(S.pk.dbT);
    if (mounted !== "packages") return;
    this.dbDraw();
    const st = d.st;
    if (st && st.enabled && (st.state !== "idle" || (!st.ready && !st.error))) S.pk.dbT = setTimeout(() => mounted === "packages" && this.dbLoad(false), 3000);
  },
  async dbSearch() {
    const d = S.pk.db, q = d.q.trim(), eco = ($("#pkdbeco") || {}).value || "";
    if (q.length < 2) { d.rows = null; d.msg = ""; return this.dbDraw(); }
    try {
      const r = await fetch("/api/pkgdb/search?q=" + encodeURIComponent(q) + (eco ? "&eco=" + encodeURIComponent(eco) : ""), { cache: "no-store" });
      const j = await r.json().catch(() => ({}));
      if (r.status === 401) return location.reload();
      if (d.q.trim() !== q) return;   // a newer search was typed meanwhile
      if (!r.ok) { d.rows = null; d.msg = j.error || "HTTP " + r.status; } else { d.rows = j.rows; d.msg = ""; }
    } catch (e) { d.rows = null; d.msg = "Lookup failed."; }
    if (mounted === "packages") this.dbDraw();
  },
  async dbSync() {
    try { await fetch("/api/pkgdb/sync", { method: "POST", headers: { "X-Requested-With": "secdash" } }); } catch (e) { /* the status poll shows what happened */ }
    this.dbLoad(false); setTimeout(() => this.dbLoad(false), 1500);
  },
  dbDraw() {
    if (!$("#pkdb-st")) return;
    const d = S.pk.db, st = d.st, row = r => `<div class="dbrow"><span><span class="tag">${esc(PKE[r.eco] || r.eco)}</span></span><b>${esc(r.name)}</b><span class="mut">${r.versions === "all" ? "all versions" : r.versions === "range" ? "a version range" : r.versions + " version" + (r.versions === 1 ? "" : "s")}</span><span>${pill(r.src === "Aikido" ? "src" : "hot", r.src || "OSV")}</span><span class="mut" title="${esc(r.summary)}">${safe("https://osv.dev/vulnerability/" + r.id) && /^MAL-/.test(r.id || "") ? `<a href="https://osv.dev/vulnerability/${esc(r.id)}" target="_blank" rel="noopener noreferrer">${esc(r.id)} ↗</a> ` : ""}${esc(r.summary)}</span></div>`;
    if (!st) { $("#pkdb-st").innerHTML = `<span class="mut">${esc(d.err || "Loading…")}</span>`; $("#pkdb-act").innerHTML = ""; $("#pkdb-rows").innerHTML = ""; return; }
    if (!st.enabled) {
      $("#pkdb-st").innerHTML = '<span class="mut">Turned off on this server (SECDASH_PKGDB=0). Package checks use the live OSV and Aikido lookups instead.</span>';
      $("#pkdb-act").innerHTML = ""; $("#pkdb-rows").innerHTML = ""; $(".pkfind", $("#pkdbp")).hidden = true; return;
    }
    const busy = st.state !== "idle", pct = st.total ? Math.min(100, Math.round(100 * st.done / st.total)) : 0;
    let h = "";
    if (busy || (!st.ready && !st.error)) h += `<div class="mut">${st.ready ? "Updating" : "Building the database"}${st.stage ? ": " + esc(st.stage) : ""}${st.total ? ` · ${st.done} of ${st.total}` : ""}</div><div class="pkbar"><i style="width:${pct || 6}%"></i></div>`;
    if (st.error) h += `<div class="warn err" style="margin:0 0 8px">${esc(st.error)}</div>`;
    if (st.ready) {
      const rows = Object.entries(st.stats || {}).sort();
      h += `<table class="dbtab"><tr><th>Ecosystem</th><th>Malicious packages</th><th>OSV / OpenSSF entries</th><th>Aikido entries</th></tr>${rows.map(([e, v]) => `<tr><td>${esc(PKE[e] || e)}</td><td>${fmt(v.packages || 0)}</td><td>${fmt(v.osv_advisories || 0)}</td><td>${fmt(v.aikido_entries || 0)}</td></tr>`).join("") || '<tr><td colspan="4" class="mut">empty</td></tr>'}</table>
        <div class="mut">Last full build ${esc(dt(st.last_full))} · last check for changes ${esc(dt(st.last_check))}${st.next_check ? " · next about " + esc(dt(st.next_check)) : ""} · ${fmtB(st.size)} on disk${st.bad ? ` · ${st.bad} unreadable entries skipped` : ""}</div>
        <details class="raw"><summary>Use the download offline</summary><pre>python pkgdb.py check secdash-pkgdb-YYYYMMDD.sqlite.gz npm:lodash@4.17.20 pypi:requests==2.31.0 package-lock.json requirements.txt
python pkgdb.py info secdash-pkgdb-YYYYMMDD.sqlite.gz</pre><p class="mut">Or open the file with any SQLite tool: tables <code>mal</code> (OSV / OpenSSF) and <code>aik</code> (Aikido). pkgdb.py is in the Secdash folder and needs only Python.</p></details>
        <div class="mut" style="margin-top:6px">The database lives on this server's disk. On a host without persistent storage (for example Render's free plan) it is rebuilt after every restart.</div>`;
    }
    $("#pkdb-st").innerHTML = h;
    $("#pkdb-act").innerHTML = (st.ready ? `<a class="btn sm primary" href="/api/pkgdb/download?fmt=sqlite" download>Download SQLite (.gz${st.snapshot && st.snapshot.size ? ", " + fmtB(st.snapshot.size) : ""})</a><a class="btn sm" href="/api/pkgdb/download?fmt=csv" download>CSV</a>` : "") + `<button class="btn sm" data-act="pkdb-sync" ${busy ? "disabled" : ""}>${busy ? "Syncing…" : "Sync now"}</button>`;
    $(".pkfind", $("#pkdbp")).hidden = !st.ready;
    let out = "";
    if (d.q.trim().length >= 2) out = d.msg ? `<div class="empty sm">${esc(d.msg)}</div>` : d.rows ? (d.rows.length ? `<div class="dbhead">${d.rows.length}${d.rows.length >= 50 ? "+" : ""} match${d.rows.length === 1 ? "" : "es"}</div>${d.rows.map(row).join("")}` : '<div class="empty sm">Not in the database. That is no guarantee a package is safe: it only means it is not listed as malicious.</div>') : "";
    else if (st.ready && d.recent && d.recent.length) out = `<div class="dbhead">Recently added</div>${d.recent.map(row).join("")}`;
    $("#pkdb-rows").innerHTML = out;
  },
  deps() {
    const el = $("#pkdeps");
    if (!el) return;
    const l = S.data.deps.filter(okItem);
    el.innerHTML = S.data.deps.length ? `<div class="panel" style="margin-top:22px"><div class="ph"><h2>My dependencies</h2><span class="sub">packages from PACKAGES in config.py that have a known vulnerability</span></div><div class="scroll">${rows(l, rowFor, "Nothing matches the filter.")}</div></div>` : "";
  },
  draw() {
    const st = S.pk;
    if (!$("#pkinfo")) return;
    this.deps();
    $("#pkfiles").innerHTML = st.files.map((f, i) => `<span class="fchip">${esc(f.name)} <i>${Math.max(1, Math.round(f.text.length / 1024))} KB</i><button type="button" data-pkrm="${i}" aria-label="Remove ${esc(f.name)}">×</button></span>`).join("");
    $("#pkgo").disabled = st.running; $("#pkgo").textContent = st.running ? "Checking…" : "Check packages";
    $("#pksrc").innerHTML = PKS.map(n => { const p = st.sources[n]; return p ? `<span class="${["fail", "ok", "skip"][p.ok]}" title="${esc(p.msg)}">${esc(n)} <b>${esc(String(p.msg).slice(0, 90))}</b></span>` : st.running ? `<span class="wait">${esc(n)}</span>` : ""; }).join("");
    $("#pkinfo").innerHTML = (st.running ? `<div class="empty sm">${esc(st.stage)}…</div>` : "") + (st.error ? `<div class="warn err">${esc(st.error)}</div>` : "") + (st.msg ? `<div class="warn">${esc(st.msg)}</div>` : "")
      + (st.notes.length ? `<ul class="pknotes">${st.notes.map(n => `<li>${esc(n)}</li>`).join("")}</ul>` : "");
    const el = $("#pkres");
    if (!st.results) { el.innerHTML = ""; return; }
    const all = st.results, cnt = st.summary || {};
    const chips = [["all", "All", all.length], ...Object.keys(PKV).map(k => [k, PKV[k], cnt[k] || 0])].filter(([k, , n]) => k === "all" || n);
    const idx = all.map((r, i) => i).filter(i => st.filter === "all" || all[i].verdict === st.filter);
    el.innerHTML = `<div class="panel"><div class="ph"><h2>Results</h2><span class="sub">${all.length} package${all.length === 1 ? "" : "s"}${st.ms ? " · " + (st.ms / 1000).toFixed(1) + " s" : ""}</span><span class="grow"></span><button class="btn sm" type="button" data-act="pk-csv">Export CSV</button></div>
      <div class="chips">${chips.map(([k, n, c]) => `<button type="button" data-pkf="${k}" class="${st.filter === k ? "on" : ""}">${esc(n)} <i>${c}</i></button>`).join("")}</div>
      <div id="pkl">${idx.length ? idx.slice(0, st.maxRows).map(i => pkRowH(all[i], i)).join("") : '<div class="empty">No packages found in the input.</div>'}${idx.length > st.maxRows ? `<button type="button" class="btn more" data-more="pk">Show more (${idx.length - st.maxRows})</button>` : ""}</div></div>`;
  },
  async run() {
    const st = S.pk, text = $("#pktext").value.trim();
    st.text = $("#pktext").value;
    const files = [...st.files, ...(text ? [{ name: "pasted list", text }] : [])];
    if (!files.length) { st.error = "Add a file or paste a list first."; this.draw(); return; }
    for (const k of [...S.open]) if (k.startsWith("pk:")) S.open.delete(k);
    Object.assign(st, { running: true, error: "", msg: "", stage: "Uploading", notes: [], sources: {}, results: null, summary: null, ms: 0, filter: "all", maxRows: 100 });
    const eco = $("#pkeco").value || "npm";
    try { localStorage.setItem("sd_pkeco", eco); } catch (e) { /* storage blocked */ }
    this.draw();
    try {
      const r = await fetch("/api/packages/scan", { method: "POST", headers: { "X-Requested-With": "secdash", "Content-Type": "application/json" }, body: JSON.stringify({ files, ecosystem: eco }) });
      if (r.status === 401) return location.reload();
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || "HTTP " + r.status);
      const rd = r.body.getReader(), dec = new TextDecoder();
      let buf = "";
      for (;;) {
        const { value, done } = await rd.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let k;
        while ((k = buf.indexOf("\n")) >= 0) { const line = buf.slice(0, k).trim(); buf = buf.slice(k + 1); if (line) this.event(JSON.parse(line)); }
      }
    } catch (e) { st.error = String(e.message || e); }
    st.running = false;
    if (mounted === "packages") this.draw();
  },
  event(ev) {
    const st = S.pk;
    if (ev.stage) st.stage = ev.stage;
    if (ev.progress) st.stage = `${ev.progress.source}: ${ev.progress.done} of ${ev.progress.total} looked up`;
    if (ev.error) st.error = ev.error;
    if (ev.parsed) st.notes = ev.parsed.notes;
    if (ev.source) st.sources[ev.source] = { ok: ev.ok, msg: ev.msg };
    if (ev.done) { st.results = ev.results; st.summary = ev.summary; st.ms = ev.ms; st.sources = ev.sources; }
    if (mounted === "packages") this.draw();
  },
};

/* ───────── page: Search (GitHub, NVD, Exploit-DB, KEV, advisories, OSV, HN... streamed in) ───────── */
const SE_CAPS = { default: 14, news: 24, nvd: 26, repo: 18, public: 14, itw: 14, cve: 30, tech: 12 };
const getHist = () => { try { return JSON.parse(localStorage.getItem("sd_hist") || "[]"); } catch (e) { return []; } };
const pushHist = q => { try { localStorage.setItem("sd_hist", JSON.stringify([q, ...getHist().filter(x => x.toLowerCase() !== q.toLowerCase())].slice(0, 10))); } catch (e) { /* storage blocked */ } };
const Search = {
  html: () => `<form class="sbar" id="sform"><input type="search" id="sq" placeholder="Search a vendor, CVE or IP, or ask a security question:  fortinet · CVE-2024-3400 · how does kerberoasting work?" autocomplete="off" maxlength="300" aria-label="Search"><button class="btn primary">Search</button></form>
    <div class="sugg" id="sugg"></div><div id="sres"></div>`,
  mount() {
    $("#sq").value = (S.search && S.search.q) || "";
    const h = getHist(), kw = (S.data ? S.data.keywords : []).slice(0, 5);
    $("#sugg").innerHTML = S.search ? "" : (h.length ? `<span>Recent:</span>${h.slice(0, 4).map(x => `<button data-search="${esc(x)}">${esc(x)}</button>`).join("")}` : "") + (kw.length ? `<span>Your stack:</span>${kw.map(x => `<button data-search="${esc(x)}">${esc(x)}</button>`).join("")}` : "");
    this.draw(true);
  },
  unmount() { if (seGraph) seGraph.destroy(); seGraph = null; S.offIds = null; },
  update() { /* search results do not follow the live feed */ },
  start(q) {
    if (S.search && S.search.ctl) S.search.ctl.abort();
    const st = S.search = { q, items: new Map(), sources: new Map(), plan: [], loading: true, ctl: new AbortController(), type: "all", enrich: null, error: "", srcOpen: false, ai: null };
    S.offIds = null;
    pushHist(q);
    if (mounted === "search") { $("#sq").value = q; $("#sugg").innerHTML = ""; this.draw(true); }
    (async () => {
      try {
        const r = await fetch("/api/search?q=" + encodeURIComponent(q), { signal: st.ctl.signal, cache: "no-store" });
        if (r.status === 401) return location.reload();
        if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || "HTTP " + r.status);
        const rd = r.body.getReader(), dec = new TextDecoder();
        let buf = "";
        for (;;) {
          const { value, done } = await rd.read();
          if (done) break;
          buf += dec.decode(value, { stream: true });
          let k;
          while ((k = buf.indexOf("\n")) >= 0) { const line = buf.slice(0, k).trim(); buf = buf.slice(k + 1); if (line) this.part(st, JSON.parse(line)); }
        }
      } catch (e) { if (e.name !== "AbortError") st.error = String(e.message || e); }
      if (S.search === st) { st.loading = false; this.paint(); if (st.question && !st.error && !st.ai) this.ai(false, "expert"); }
    })();
  },
  part(st, p) {
    if (S.search !== st) return;
    if (p.plan) st.plan = p.plan;
    if (p.question && !st.question) { st.question = true; if (mounted === "search") this.draw(true); }   // a general question: no feeds are searched, Gemini answers it
    if (p.error) st.error = p.error;
    if (p.source) {
      st.sources.set(p.source, p);
      if (p.enrich) st.enrich = p.enrich;
      if (p.intel) { st.intel = p.intel; if (!st.imap) st.imap = { view: p.intel.cve_chain ? "flow" : "matrix", layers: { direct: true, tool: true, cve: false }, low: false, full: false, itype: "all", isrc: "all", fullData: null }; }
      for (const it of p.items) {
        it.q = (it.title + " " + it.desc + " " + it.cves.join(" ") + " " + it.src).toLowerCase();
        const o = st.items.get(it.id);
        if (o) { o.m.kinds = [...new Set([...(o.m.kinds || []), ...(it.m.kinds || [it.kind])])]; } else st.items.set(it.id, it);
      }
    }
    clearTimeout(st.paintT); st.paintT = setTimeout(() => this.paint(), 220);   // batch bursts of parts
  },
  draw(full) {
    const el = $("#sres"), st = S.search;
    if (!el) return;
    if (!st) { el.innerHTML = `<div class="panel"><div class="empty">Search any keyword. One query asks GitHub, NVD, Exploit-DB, CISA KEV, GitHub advisories, OSV and Hacker News at the same time, then links everything it finds into a graph you can navigate: double-click a CVE or technology to search it next.</div></div>`; return; }
    if (full) {
      if (seGraph) seGraph.destroy();
      if (st.question) { el.innerHTML = `<div id="ssrc"></div><div id="sip"></div><div id="sai"></div>`; this.paint(); return; }
      el.innerHTML = `<div id="ssrc"></div><div id="sip"></div><div id="sai"></div><div id="scamp"></div><div id="sintel"></div>
        <div class="panel"><div class="ph"><h2>Result graph</h2><span class="sub" id="sgs"></span><span class="grow"></span><button class="btn sm" data-act="se-shake" title="Kick every node and watch it settle">Shake</button><button class="btn sm" data-act="se-pin" title="Dragged nodes stay where you drop them">Pin: off</button><button class="btn sm" data-act="se-fit">Fit</button><button class="btn sm" data-act="se-layout">Re-layout</button></div>
        <div class="legend" id="se-leg"></div><div class="gwrap"><div class="gbox" id="se-g"></div><aside class="inspector" id="se-i"></aside></div></div>
        <div class="panel"><div class="ph"><h2>Results</h2><span class="sub" id="src"></span></div><div class="chips" id="sch"></div><div id="sloose"></div><div id="sl"></div></div>`;
      seGraph = Graph($("#se-g"), { select: n => { $("#se-i").innerHTML = inspectH(n); }, search: goSearch });
      $("#se-i").innerHTML = inspectH(null);
    }
    this.paint();
  },
  paint() {
    const st = S.search;
    if (!st || mounted !== "search" || !$("#ssrc")) return;
    if (st.question) { $("#ssrc").innerHTML = st.error ? `<div class="warn err" style="margin:0 0 12px">${esc(st.error)}</div>` : ""; this.aiDraw(); return; }
    const names = st.plan.length ? st.plan : [...st.sources.keys()];
    let ok = 0, fail = 0, na = 0, wait = 0;
    names.forEach(n => { const p = st.sources.get(n); if (!p) wait++; else if (p.ok === 1) ok++; else if (p.ok === 0) fail++; else na++; });
    const line = `<b>${ok}</b> of ${names.length} sources answered` + (wait && st.loading ? ` · ${wait} still searching` : "") + (na ? ` · ${na} not applicable` : "") + (fail ? ` · <b>${fail} failed</b>` : "");
    $("#ssrc").innerHTML = `<button type="button" class="srcline${fail ? " bad" : ""}" data-act="se-srcs" aria-expanded="${st.srcOpen}">${line} <span>${st.srcOpen ? "▴" : "▾"}</span></button>`
      + (st.srcOpen ? `<div class="srcs">${names.map(n => { const p = st.sources.get(n); return p ? `<span class="${["fail", "ok", "skip"][p.ok]}" title="${esc(p.msg)}">${esc(n)}${p.ok === 1 ? ` <b>${p.enrich ? p.enrich.providers.filter(x => x.ok && x.key !== "local").length : p.intel ? (p.intel.techniques.length + p.intel.iocs.length) : p.items.length}</b>` : ` <b>${esc(String(p.msg).slice(0, 60))}</b>`}</span>` : `<span class="wait">${esc(n)}</span>`; }).join("")}</div>` : "")
      + (st.error ? `<div class="warn err" style="margin:0 0 12px">${esc(st.error)}</div>` : "");
    this.aiDraw();
    $("#sip").innerHTML = st.enrich ? enrichCard(st.enrich) : "";
    if ($("#sintel")) $("#sintel").innerHTML = st.intel ? IntelUI.panel(st.intel, st.imap) : "";
    this.campDraw();
    // results probably not about the search ("loose") stay out of the list, counts and graph until asked for; if there is nothing else, they are shown
    const joined = joinDups([...st.items.values()]), nLoose = joined.filter(i => relLv(i) === 1).length;
    const showLoose = st.loose != null ? st.loose : nLoose === joined.length;
    const all = showLoose ? joined : joined.filter(i => relLv(i) > 1), counts = {};
    $("#sloose").innerHTML = nLoose && nLoose < joined.length ? `<div class="loosebar"><span>${nLoose} loose match${nLoose === 1 ? "" : "es"} ${showLoose ? "shown at the bottom" : "hidden"}: the words appear, but it is probably not about “${esc(st.q)}”. Use "quotes" for a phrase and -word to leave something out.</span><button class="btn sm" data-act="se-loose" data-v="${showLoose ? "0" : "1"}">${showLoose ? "Hide them" : "Show them"}</button></div>` : "";
    all.forEach(i => { const t = typeOf(i); counts[t] = (counts[t] || 0) + 1; });
    const skip = new Set([st.q.toLowerCase(), ...st.q.toLowerCase().split(/\s+/)]);   // the search words would link to everything: leave them out of the graph
    const d = buildGraphData(all.filter(i => !S.mine || i.mine), { caps: SE_CAPS, minShare: 2, maxIso: 30, hidden: S.hidden.se, skip });
    const full = buildGraphData(all, { caps: SE_CAPS, minShare: 2, maxIso: 30, hidden: new Set(), skip }), gc = {};
    full.nodes.forEach(n => { gc[n.type] = (gc[n.type] || 0) + 1; });
    if (seGraph) seGraph.setData(d);
    $("#se-leg").innerHTML = legendH(gc, S.hidden.se, "se");
    $("#sgs").textContent = st.loading ? "searching…" : `${d.nodes.length} nodes · ${d.links.length} links`;
    $(".gempty", $("#se-g")).textContent = st.loading ? "Searching every source…" : "Nothing found. Try a broader keyword, a vendor or product name, or a CVE id.";
    const types = ORDER.filter(t => counts[t] && !ENTITY.has(t));
    $("#sch").innerHTML = [["all", "All", all.length], ...types.map(t => [t, TYPES[t][0], counts[t]])].map(([k, n, c]) => `<button data-stype="${k}" class="${st.type === k ? "on" : ""}">${esc(n)} <i>${c}</i></button>`).join("");
    S.offIds = st.ai && st.ai.off && st.ai.off.size ? st.ai.off : null;
    const list = srt(all.filter(i => (st.type === "all" || typeOf(i) === st.type) && (!S.mine || i.mine) && !(st.ai && st.ai.hideOff && S.offIds && S.offIds.has(i.id)))).sort((a, b) => (!!triage(b).pinned - !!triage(a).pinned) || relLv(b) - relLv(a) || (b.p || 0) - (a.p || 0) || b.ts - a.ts);
    $("#src").textContent = `${list.length} items for “${st.q}”`;
    keepScroll(null, () => { $("#sl").innerHTML = rows(list.slice(0, S.maxRes), rowFor, st.loading ? "Searching…" : "No results.") + (list.length > S.maxRes ? `<button class="btn more" data-more="res">Show more (${list.length - S.maxRes})</button>` : ""); });
  },
};
Search.campDraw = function () {
  const el = $("#scamp"), st = S.search;
  if (!el || !st) return;
  const h = CampaignUI.html(st);
  if (h === el._h) return;   // only when this panel itself changed, so a result arriving never moves the cursor out of a box
  const y = [".cp-tbl", ".cp-code"].map(s => { const x = $(s, el); return x ? x.scrollTop : 0; });
  el.innerHTML = h; el._h = h;
  [".cp-tbl", ".cp-code"].forEach((s, n) => { const x = $(s, el); if (x) x.scrollTop = y[n]; });
  for (const [id, key] of [["#cp-urls", "urls"], ["#cp-text", "paste"]]) { const x = $(id, el); if (x && st.camp) x.value = st.camp[key]; }
};
Search.intelAct = function (d, t) {
  const st = S.search, m = st.imap, I = st.intel;
  if (d.act === "im-view") m.view = t.dataset.v;
  else if (d.act === "im-layer") m.layers[t.dataset.k] = !m.layers[t.dataset.k];
  else if (d.act === "im-low") m.low = !m.low;
  else if (d.act === "im-f") m[t.dataset.k] = t.dataset.v;
  else if (d.act === "im-full") {
    m.full = !m.full;
    if (m.full && !m.fullData) {   // the whole matrix is a static file, fetched only when asked for
      fetch("/static/vendor/attack/attack.json", { cache: "force-cache" }).then(r => r.json()).then(j => { m.fullData = j; this.paint(); }).catch(() => { m.full = false; this.paint(); });
    }
  } else if (d.act === "im-hfmt") m.hfmt = t.dataset.v;
  else if (d.act === "im-hcopy" || d.act === "im-hdl") {
    const txt = IntelUI.hunt.text(I, m);
    if (d.act === "im-hcopy") { (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject()).then(() => toastUndo && toastUndo("Copied the hunt text"), () => {}); return; }
    const ext = m.hfmt === "stix" ? "json" : m.hfmt === "lists" ? "txt" : m.hfmt === "spl" ? "spl" : m.hfmt === "cql" ? "cql" : "kql";
    const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([txt], { type: "text/plain" })); a.download = "hunt-" + I.q.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 40) + "-" + (m.hfmt || "kql") + "." + ext; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    return;
  } else if (d.act === "im-copy") {
    const rows = IntelUI.rows(I, m), txt = rows.map(r => (t.dataset.d ? r.d : r.v)).join("\n");
    (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject()).then(() => toastUndo && toastUndo(`Copied ${rows.length} ${t.dataset.d ? "defanged " : ""}indicators`), () => {});
    return;
  } else if (d.act === "im-csv") {
    const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([IntelUI.csv(I, m)], { type: "text/csv" })); a.download = "indicators-" + I.q.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 40) + ".csv"; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    return;
  }
  this.paint();
};
Search.aiDraw = function () {
  const el = $("#sai"), st = S.search;
  if (!el || !st) return;
  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(st.q) || (/^[0-9a-f:]+$/i.test(st.q) && (st.q.match(/:/g) || []).length >= 2);
  if (!(S.data.ai && S.data.ai.on) || isIp) { el.innerHTML = ""; return; }   // AI not set up (the Status button explains), or an IP address (never sent to the AI)
  const a = st.ai, ready = !st.loading, busy = !!(a && a.loading);   // no results needed: with nothing found locally the AI goes to the open web
  let body = "";
  if (busy) body = `<div class="empty sm">${a.mode === "expert" ? "Gemini is thinking about your question" : "Asking Gemini"}${a.deep ? " (deeper)" : ""}… up to half a minute when it searches the web as well.</div>`;
  else if (a && a.error) body = `<div class="warn err" style="margin:12px 18px">${esc(a.error)}<div class="mut">The search results below are not affected.</div></div>`;
  else if (a && a.res && a.res.mode === "expert") {
    const r = a.res, m = r.model || {}, chips = l => l.map(x => `<button class="chip t" data-search="${esc(x)}">${esc(x)}</button>`).join(" "), li = l => `<ul>${l.map(p => `<li>${esc(p)}</li>`).join("")}</ul>`;
    body = `<div class="aibody">${r.note ? `<div class="warn" style="margin:0 0 12px">${esc(r.note)}</div>` : ""}<h3>${esc(r.headline)}</h3>${(r.answer || "").split(/\n+/).filter(Boolean).map(p => `<p>${esc(p)}</p>`).join("") || ""}
      ${(r.latest || []).length ? `<h4>Latest from the web</h4>${li(r.latest)}` : ""}
      ${r.points.length ? `<h4>Key points</h4>${li(r.points)}` : ""}
      ${r.steps.length ? `<h4>What to do</h4>${li(r.steps)}` : ""}
      ${r.pitfalls.length ? `<h4>Common mistakes</h4>${li(r.pitfalls)}` : ""}
      ${r.terms.length ? `<h4>Worth looking up</h4><div class="dmeta">${r.terms.map(x => `<span class="chip t">${esc(x)}</span>`).join(" ")}</div>` : ""}
      ${(r.web_sources || []).length ? `<h4>Web sources</h4><div class="dmeta">${r.web_sources.map(w => safe(w.url) ? `<a class="chip t" href="${esc(safe(w.url))}" target="_blank" rel="noopener noreferrer">${esc(w.title || "web page")} ↗</a>` : "").join(" ")}</div>` : ""}
      ${(r.web_queries || []).length ? `<h4>Google Search suggestions</h4><div class="dmeta">${r.web_queries.map(w => `<a class="chip t" href="https://www.google.com/search?q=${encodeURIComponent(w)}" target="_blank" rel="noopener noreferrer">${esc(w)} ↗</a>`).join(" ")}</div>` : ""}
      ${r.follow_ups.length ? `<h4>Ask next</h4><div class="dmeta">${chips(r.follow_ups)}</div>` : ""}
      <div class="aimeta"><span>${esc(m.tier === "pro" ? "Gemini Pro" : m.tier === "lite" ? "Gemini Flash-Lite" : "Gemini Flash")} · ${esc(m.model || "")}${m.ms ? " · " + (m.ms / 1000).toFixed(1) + " s" : ""}${r.cached ? " · saved answer" : ""}</span><span>${r.grounded ? "searched the live web" : "from Gemini's own knowledge, not live news" + (r.web_note ? ": " + esc(r.web_note) : "") + (r.freshness === "may be outdated" ? " · may be outdated" : "")}</span><span>confidence: ${esc(r.confidence)}</span></div></div>`;
  }
  else if (a && a.res) {
    const r = a.res, cite = t => esc(t).replace(/\[(\d{1,2})\]/g, (m, n) => { const it = r.items[+n - 1]; return it && safe(it.url) ? `<a class="cite" href="${esc(safe(it.url))}" target="_blank" rel="noopener noreferrer" title="${esc(it.src + ": " + it.title)}">[${n}]</a>` : m; });
    const chips = l => l.map(x => `<button class="chip t" data-search="${esc(x)}">${esc(x)}</button>`).join(" ");
    const m = r.model || {}, nOff = a.off ? a.off.size : 0;
    body = `<div class="aibody"><h3>${esc(r.headline)} ${r.exploited === "yes" ? pill("hot", "EXPLOITED IN THE WILD") : r.exploited === "no" ? pill("src", "NO EXPLOITATION SEEN") : ""}</h3><p>${cite(r.summary)}</p>
      ${r.points.length ? `<ul>${r.points.map(p => `<li>${cite(p)}</li>`).join("")}</ul>` : ""}
      ${(r.web || []).length ? `<h4>From the open web</h4><ul>${r.web.map(p => `<li>${esc(p)}</li>`).join("")}</ul>` : ""}
      ${(r.web_sources || []).length ? `<h4>Web sources</h4><div class="dmeta">${r.web_sources.map(w => safe(w.url) ? `<a class="chip t" href="${esc(safe(w.url))}" target="_blank" rel="noopener noreferrer">${esc(w.title || "web page")} ↗</a>` : "").join(" ")}</div>` : ""}
      ${(r.web_queries || []).length ? `<h4>Google Search suggestions</h4><div class="dmeta">${r.web_queries.map(w => `<a class="chip t" href="https://www.google.com/search?q=${encodeURIComponent(w)}" target="_blank" rel="noopener noreferrer">${esc(w)} ↗</a>`).join(" ")}</div>` : ""}
      ${r.products.length ? `<h4>Affected</h4><div class="dmeta">${chips(r.products)}</div>` : ""}
      ${r.actions.length ? `<h4>What to do</h4><ul>${r.actions.map(p => `<li>${esc(p)}</li>`).join("")}</ul>` : ""}
      ${r.related.length ? `<h4>Related searches</h4><div class="dmeta">${chips(r.related)}</div>` : ""}
      <div class="aimeta"><span>${esc(m.tier === "pro" ? "Gemini Pro" : m.tier === "lite" ? "Gemini Flash-Lite" : "Gemini Flash")} · ${esc(m.model || "")}${m.ms ? " · " + (m.ms / 1000).toFixed(1) + " s" : ""}${r.cached ? " · saved answer" : ""}</span><span>confidence: ${esc(r.confidence)}</span><span>${r.items.length} result${r.items.length === 1 ? "" : "s"} read</span><span>${r.grounded ? "searched the web" : "no web search" + (r.web_note ? ": " + esc(r.web_note) : "")}</span>${(m.skipped || []).filter(x => x.tier === "pro" && a.deep).map(x => `<span title="${esc(x.why)}">Pro was not available: Flash answered</span>`).join("")}<span>AI-written: check the linked sources</span>
      ${nOff ? `<button class="btn sm" data-act="ai-off">${a.hideOff ? "Show" : "Hide"} the ${nOff} result${nOff > 1 ? "s" : ""} it judged off-topic</button>` : ""}</div></div>`;
  }
  const exp = !!(st.question || (a && ((a.res && a.res.mode === "expert") || a.mode === "expert"))), dis = ready && !busy ? "" : "disabled";
  el.innerHTML = `<div class="panel aip"><div class="ph"><h2>${exp ? "Expert answer" : "AI summary"}</h2><span class="sub">${exp ? "Gemini answers as a security expert and, where your key allows it, searches the live web for the latest. Only your question is sent to Google." : "Gemini reads the results (if any) and, where your key allows it, searches the web itself. Only the search words and public result text are sent to Google. Never news older than " + (S.data.search_news_days || 30) + " days."}</span><span class="grow"></span>
    <button class="btn sm primary" data-act="ai-go" ${dis}>${a && a.res ? (exp ? "Ask again" : "Summarise again") : (exp ? "Ask Gemini" : "AI summary")}</button>${exp ? "" : `<button class="btn sm" data-act="ai-expert" ${busy ? "disabled" : ""} title="Skip the feeds: Gemini answers as a security expert and checks the live web">Ask as expert</button>`}<button class="btn sm" data-act="ai-deep" ${dis} title="Uses the Pro model when your key can use it (Pro needs a billing-enabled key); otherwise Flash answers">Deeper (Pro)</button></div>${body}</div>`;
};
Search.ai = async function (deep, mode) {
  const st = S.search;
  if (!st || (st.ai && st.ai.loading)) return;
  st.ai = { loading: true, deep, mode: mode === "expert" || st.question ? "expert" : "" }; this.aiDraw();
  try {
    const r = await fetch("/api/ai/search", { method: "POST", headers: { "X-Requested-With": "secdash", "Content-Type": "application/json" }, body: JSON.stringify({ q: st.q, deep, mode: mode || "auto" }) });
    if (r.status === 401) return location.reload();
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || "HTTP " + r.status);
    st.ai = { res: j, off: new Set((j.items || []).filter(x => (j.off_topic || []).includes(x.n)).map(x => x.id)), hideOff: false };
  } catch (e) { st.ai = { error: String(e.message || e) }; }
  if (S.search === st && mounted === "search") { this.aiDraw(); this.paint(); }
};
/* The combined view of an IP / domain / hash / URL / CVE across every platform that answered (Recorded Future, VirusTotal, GreyNoise, Shodan, the local IOC feeds). */
const VCH = { malicious: "Malicious", suspicious: "Suspicious", low: "Low risk", clean: "No detections", unknown: "No record", error: "Not available" };
const KINDN = { ip: "IP address", domain: "Domain", hash: "File hash", url: "URL", cve: "Vulnerability" };
function enrichCard(E) {
  const sm = E.summary || {}, kv = f => (f || []).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("");
  const prov = p => `<details class="prov v-${esc(p.verdict)}"${p.ok && (p.verdict === "malicious" || p.verdict === "suspicious") ? " open" : ""}><summary><b>${esc(p.name)}</b><span class="vchip">${esc(VCH[p.verdict] || p.verdict)}</span><span class="hl">${esc(p.headline)}</span></summary>
    ${p.facts && p.facts.length ? `<dl class="kv">${kv(p.facts)}</dl>` : ""}${p.evidence && p.evidence.length ? `<ul class="pev">${p.evidence.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
    ${p.note ? `<p class="mut pn">${esc(p.note)}</p>` : ""}${safe(p.link) ? `<p class="pn"><a class="chip t" href="${esc(safe(p.link))}" target="_blank" rel="noopener noreferrer">Open in ${esc(p.name)} ↗</a></p>` : ""}</details>`;
  return `<div class="panel enr v-${esc(sm.verdict)}"><div class="enr-head"><span class="enr-v">${esc(sm.label || "")}</span><span class="enr-k">${esc(KINDN[E.kind] || E.kind)} · <code>${esc(E.value)}</code></span></div>
    <p class="enr-line">${esc(sm.line || "")}</p><div class="provs">${(E.providers || []).map(prov).join("")}</div>
    <p class="enr-foot">Platform answers are shown as received: one platform's opinion is a lead, not a verdict. Nothing on this card is sent to any AI.</p></div>`;
}
const goSearch = q => { location.hash = "search/" + encodeURIComponent(q); };

/* ───────── routing, polling, events ───────── */
const Globe = window.makeGlobe({ $, esc, S, ls, newsRow, rows, rowFor, srt, ago, safe, mounted: () => mounted });   // static/globe.js
/* ───────── page: Recorded Future (only when RF_API_KEY is set on the server) ───────── */
const RFP = {
  d: null, at: -1, timer: 0, f: { status: "new", rule: "" },
  html: () => `<div class="ph" style="border:0;padding:0 0 14px"><input type="search" id="flt" placeholder="Filter alerts and documents  ( / )" aria-label="Filter"><span class="sub" id="rf-sub"></span><span class="grow"></span><button class="btn sm" data-act="rf-refresh" title="Ask Recorded Future for new alerts now">Refresh</button></div>
    <div id="rf-err"></div>
    <div class="cols2"><section class="panel"><div class="ph"><h2>Alerts</h2><span class="sub" id="rf-ac"></span></div><div class="chips" id="rf-chips"></div><div class="scroll" id="rf-alerts"></div></section>
    <section class="panel"><div class="ph"><h2>Intelligence behind your alerts</h2><span class="sub" id="rf-nc">the documents Recorded Future matched</span></div><div class="scroll" id="rf-news"></div></section></div>
    <p class="mut" style="font-size:12.5px;margin:14px 2px">Pulled straight from Recorded Future with your API token and kept on this computer. It is never sent to Gemini or any other service.</p>`,
  mount() { $("#flt").value = S.q; this.load(); this.timer = setInterval(() => this.load(), 60000); },
  unmount() { clearInterval(this.timer); },
  async load() {
    try {
      const r = await fetch("/api/rf", { headers: { "X-Requested-With": "secdash" } });
      if (r.status === 401) return location.reload();
      if (!r.ok) throw new Error("HTTP " + r.status);
      this.d = await r.json(); this.at = this.d.at;
    } catch (e) { if (!this.d) this.d = { alerts: [], news: [], error: "Could not load Recorded Future data from this server (" + e.message + ")." }; }
    if (mounted === "rf") this.update();
  },
  update() {
    const rf = (S.data && S.data.rf) || {};
    if (rf.at !== this.at && this.d && !this._busy) { this._busy = true; this.load().finally(() => { this._busy = false; }); }
    const d = this.d; if (!d || !$("#rf-alerts")) return;
    const q = S.q.toLowerCase(), A = d.alerts || [], N = d.news || [];
    $("#rf-err").innerHTML = d.error ? `<div class="warn err" style="margin:0 0 12px">${esc(d.error)}${A.length ? " Showing the last list that loaded." : ""}</div>` : "";
    $("#rf-sub").textContent = d.at ? `Updated ${ago(d.at)} ago · last ${Math.round((d.hours || 168) / 24)} days · ${d.total || A.length} alerts` : "Loading…";
    const rules = {}; A.forEach(a => { if (a.rule) rules[a.rule] = (rules[a.rule] || 0) + 1; });
    if (this.f.rule && !rules[this.f.rule]) this.f.rule = "";
    const nNew = A.filter(a => a.status.toLowerCase() === "new").length;
    $("#rf-chips").innerHTML = `<button data-rff="st:new" class="${this.f.status === "new" ? "on" : ""}">New <i>${nNew}</i></button><button data-rff="st:all" class="${this.f.status === "all" ? "on" : ""}">All <i>${A.length}</i></button>`
      + Object.entries(rules).sort((a, b) => b[1] - a[1]).slice(0, 6).map(([r, n]) => `<button data-rff="r:${esc(r)}" class="${this.f.rule === r ? "on" : ""}" title="Only alerts of this rule">${esc(r)} <i>${n}</i></button>`).join("");
    const al = A.filter(a => (this.f.status === "all" || a.status.toLowerCase() === "new") && (!this.f.rule || a.rule === this.f.rule) && (!q || (a.title + " " + a.rule + " " + a.ai + " " + a.ents.join(" ")).toLowerCase().includes(q)));
    $("#rf-ac").textContent = al.length + " shown";
    const when = t => t ? new Date(t * 1e3).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "";
    const ent = e => `<a class="chip t" href="#search/${encodeURIComponent(e)}" title="Search everywhere">${esc(e)}</a>`;
    keepScroll($("#rf-alerts"), () => {
      $("#rf-alerts").innerHTML = al.length ? al.map(a => `<article class="rfa${a.status.toLowerCase() === "new" ? " isnew" : ""}"><div class="rfa-t">${safe(a.url) ? `<a href="${esc(safe(a.url))}" target="_blank" rel="noopener noreferrer">${esc(a.title)} ↗</a>` : esc(a.title)}</div>
        <div class="rfa-m"><span class="rfst">${esc(a.status)}</span>${a.rule ? `<span>${esc(a.rule)}</span>` : ""}<span>${esc(when(a.ts))}${a.ts ? ` · ${esc(ago(a.ts))} ago` : ""}</span>${a.assignee ? `<span>${esc(a.assignee)}</span>` : ""}</div>
        ${a.ai ? `<p class="rfa-ai"><b>Recorded Future AI</b> ${esc(a.ai)}</p>` : ""}${a.ents.length ? `<div class="chips">${a.ents.map(ent).join("")}</div>` : ""}
        ${a.hits ? `<p class="mut rfa-h">${a.hits} matching document${a.hits > 1 ? "s" : ""} in the column on the right</p>` : ""}</article>`).join("")
        : `<div class="empty">${A.length ? (this.f.status === "new" ? "No new alerts. Choose All to see reviewed ones." : "No alerts match.") : (d.error ? "" : "No alerts in the last " + Math.round((d.hours || 168) / 24) + " days.")}</div>`;
    });
    const nw = N.filter(n => (!this.f.rule || n.rule === this.f.rule) && (!q || (n.title + " " + n.src + " " + n.frag + " " + n.alert).toLowerCase().includes(q)));
    keepScroll($("#rf-news"), () => {
      $("#rf-news").innerHTML = nw.length ? nw.slice(0, 120).map(n => `<article class="rfn"><div class="rfa-t">${safe(n.url) ? `<a href="${esc(safe(n.url))}" target="_blank" rel="noopener noreferrer">${esc(n.title)} ↗</a>` : esc(n.title)}</div>
        <div class="rfa-m">${n.src ? `<span>${esc(n.src)}</span>` : ""}${n.ts ? `<span>${esc(ago(n.ts))} ago</span>` : ""}<span title="The alert this came from">${esc(n.rule || n.alert)}</span></div>${n.frag ? `<p class="rfa-ai">${esc(n.frag)}</p>` : ""}</article>`).join("")
        : `<div class="empty">${A.length ? "No documents came back with these alerts." : ""}</div>`;
    });
  },
};
/* ───────── page: Companies (a watchlist the server checks on a timer, plus one-off research) ───────── */
const KINDW = { claim: ["RANSOM CLAIM", "hot"], breach: ["BREACH", "hot"], incident: ["ATTACK", "hot"], news: ["NEWS", "src"] };
const hitRow = h => {
  const [l, c] = KINDW[h.kind] || KINDW.news, u = sh(h.url);
  return `<div class="whit"><span class="wk ${c}">${l}</span><div><${u ? `a href="${esc(u)}" target="_blank" rel="noopener noreferrer"` : "span"} class="wt">${esc(h.title)}</${u ? "a" : "span"}>
    <i><b>${esc(h.company)}</b> · ${esc(h.src)}${h.note ? " · " + esc(h.note) : ""}</i></div><span class="when">${h.ts ? ago(h.ts) : ""}</span></div>`;
};
const Companies = {
  html: () => `<div class="ph" style="border:0;padding:0 0 14px"><span class="sub">Companies you watch are checked for you. You can also research one without adding it.</span></div>
    <section class="panel"><div class="ph"><h2>Watch or research a company</h2></div>
      <form class="cform" id="co-form"><input type="search" id="co-name" placeholder="Company name" aria-label="Company name" maxlength="80" autocomplete="off">
      <input type="search" id="co-dom" placeholder="Website (optional), e.g. example.com" aria-label="Company website" maxlength="120" autocomplete="off">
      <button class="btn primary" type="submit">Watch</button><button class="btn" type="button" id="co-look">Research once</button></form>
      <p class="cnote" id="co-msg">The names you type are sent to Google News, RansomLook and ransomware.live to search for them.</p>
      <div class="chips" id="co-list"></div></section>
    <div class="cogrid"><section class="panel"><div class="ph"><h2 id="co-title">Latest</h2><span class="sub" id="co-sub"></span></div><div class="scroll nscroll" id="co-hits"></div></section>
      <aside id="co-side"></aside></div>`,
  mount() {
    this.h = {};
    $("#co-form").addEventListener("submit", e => { e.preventDefault(); this.change("add", $("#co-name").value, $("#co-dom").value); });
    $("#co-look").addEventListener("click", () => this.research($("#co-name").value, $("#co-dom").value));
    $("#co-list").addEventListener("click", e => {
      const b = e.target.closest("button"); if (!b) return;
      const c = (S.data.watch.companies || []).find(x => x.name === b.dataset.name);
      if (b.dataset.act === "rm") this.change("remove", b.dataset.name);
      else if (b.dataset.act === "all") { S.co.sel = ""; S.co.dossier = null; this.update(); }
      else if (c) this.research(c.name, c.domain);
    });
  },
  say(t) { const el = $("#co-msg"); if (el) el.textContent = t; },
  async change(op, name, domain) {
    if (!name.trim()) return this.say("Type a company name first.");
    try {
      const r = await fetch("/api/watch", { method: "POST", headers: H, body: JSON.stringify({ op, name, domain }) }), j = await r.json();
      if (!r.ok) return this.say(j.error || "That did not work.");
      if (op === "add") { $("#co-name").value = $("#co-dom").value = ""; this.say("Added. Checking the public sources now; results appear here within a minute."); }
      else { if (S.co.sel === name) { S.co.sel = ""; S.co.dossier = null; } this.say("Removed."); }
      pull();
    } catch (e) { this.say("The server did not answer."); }
  },
  async research(name, domain) {
    name = name.trim();
    if (name.length < 3) return this.say("Type at least 3 characters of the company name.");
    S.co = { sel: name, dossier: null, busy: true }; this.update();
    try {
      const r = await fetch("/api/company?name=" + encodeURIComponent(name) + "&domain=" + encodeURIComponent(domain || ""), { headers: H }), j = await r.json();
      if (S.co.sel !== name) return;
      if (!r.ok) throw new Error(j.error);
      S.co = { sel: name, dossier: j, busy: false };
    } catch (e) { S.co = { sel: "", dossier: null, busy: false }; this.say(e.message || "The server did not answer."); }
    if (mounted === "companies") this.update();
  },
  put(id, h) { if (this.h[id] !== h) { this.h[id] = h; $("#" + id).innerHTML = h; } },
  update() {
    const w = S.data.watch || { companies: [], hits: [] }, d = S.co.dossier, sel = S.co.sel;
    this.put("co-list", w.companies.length ? `<button type="button" data-act="all" class="${sel ? "" : "on"}">All watched</button>` + w.companies.map(c => {
      const n = c.claims + c.breaches + c.incidents;
      return `<span class="cchip"><button type="button" data-name="${esc(c.name)}" class="${sel === c.name ? "on" : ""}" title="Research ${esc(c.name)}">${esc(c.name)} <i>${n ? n + " incident" + (n > 1 ? "s" : "") : c.checked ? "no incidents found" : "not checked yet"}</i></button><button type="button" data-act="rm" data-name="${esc(c.name)}" aria-label="Stop watching ${esc(c.name)}" title="Stop watching">×</button></span>`;
    }).join("") : "");
    const hits = d ? d.hits : sel ? [] : w.hits;
    $("#co-title").textContent = sel ? sel : "Latest about your companies";
    $("#co-sub").textContent = S.co.busy ? "searching public sources…" : hits.length + " items";
    this.put("co-hits", hits.length ? hits.map(hitRow).join("") : `<div class="empty sm">${S.co.busy ? "Searching. This takes a few seconds." : sel || w.companies.length ? "Nothing found in the sources searched. That is not proof nothing happened." : "Add a company above. SecDash then checks it on its own and lists anything new here and on the Dashboard."}</div>`);
    const links = d ? d.pivots : [];
    this.put("co-side", (d && d.problems.length ? `<section class="panel rp"><div class="ph"><h2>Not reached</h2></div><div class="rlist">${d.problems.map(p => `<p class="cnote">${esc(p)}</p>`).join("")}</div></section>` : "")
      + (links.length ? `<section class="panel rp"><div class="ph"><h2>Dig deeper</h2><span class="sub">opens in your browser</span></div><div class="rlist plinks">${links.map(l => `<a href="${esc(sh(l.url))}" target="_blank" rel="noopener noreferrer">${esc(l.label)} ↗</a>`).join("")}</div></section>` : ""));
  },
};

const Pg = { companies: Companies, rf: RFP, overview: Overview, globe: Globe, graph: Gph, entity: Ent, intel: Intel, threats: Threats, packages: PkPage, search: Search };
function route() {
  const [p, ...rest] = location.hash.replace(/^#\/?/, "").split("/");
  S.page = ALLP.includes(p) ? p : "overview";
  if (EXPLORE.includes(S.page) && S.page !== "entity") S.exp = S.page;
  if (S.page === "rf" && S.data && !(S.data.rf && S.data.rf.on)) { S.page = "overview"; try { history.replaceState(null, "", "#overview"); } catch (e) {} }   // no Recorded Future key on this server: there is no such page
  if (S.page === "graph" || S.page === "entity") {
    let k = ""; try { k = decodeURIComponent(rest.join("/")); } catch (e) { k = rest.join("/"); }
    k = k.trim(); if (/^CVE-\d{4}-\d{4,}$/i.test(k)) k = "cve:" + k.toUpperCase(); else if (k && !/^(cve|tech|i):/.test(k)) k = "tech:" + k;
    if (S.page === "entity") S.ent = k || S.ent || "";
    else if (k) S.pendingPivot = k;
  }
  if (S.page === "entity" && !S.ent) S.page = "overview";
  if (S.page === "globe" && rest.join("/")) S.globePending = rest.join("/");   // #globe/IN,US opens the globe with those countries chosen
  if (S.page === "search") {
    let q = ""; try { q = decodeURIComponent(rest.join("/")); } catch (e) { q = rest.join("/"); }
    q = q.trim();
    if (q.length >= 2 && (!S.search || S.search.q !== q)) { S.pendingSearch = q; }
  }
}
function subnav() {
  const el = $("#subnav"); if (!el) return;
  const d = S.data, n = { intel: d.exploits.length + d.repos.length, threats: d.ioc.length + d.ransom.length + d.breach.length, companies: ((d.watch || {}).companies || []).length };
  const h = EXP_TABS.map(([p, l, t, ic]) => `<button type="button" data-page="${p}" class="${S.page === p ? "on" : ""}" title="${esc(t)}">${ic}<span>${esc(l)}</span>${n[p] ? ` <i>${n[p]}</i>` : ""}</button>`).join("");
  if (el.dataset.h !== h) { el.dataset.h = h; el.innerHTML = h; }
}
function show() {
  if (!S.data) return;
  if (S.page === "rf" && !(S.data.rf && S.data.rf.on)) { S.page = "overview"; history.replaceState(null, "", "#overview"); }   // this server has no Recorded Future key
  if (mounted !== S.page || (S.page === "entity" && Ent.key !== S.ent)) {
    if (mounted && Pg[mounted].unmount) Pg[mounted].unmount();
    clearTimeout(graphTimer);
    $("#main").innerHTML = (EXPLORE.includes(S.page) ? '<nav class="subnav" id="subnav" aria-label="Explore"></nav>' : "") + Pg[S.page].html();
    mounted = S.page;
    if (Pg[S.page].mount) Pg[S.page].mount();
    window.scrollTo(0, 0);
  }
  if (S.page === "search" && S.pendingSearch) { const q = S.pendingSearch; S.pendingSearch = ""; Search.start(q); }
  Pg[S.page].update();
  subnav();
  const rfs = (S.data && S.data.rf) || {};
  let rfb = $("#nav-rf");   // the Recorded Future tab exists in the page only while the server has a key: without one there is nothing to hide
  if (rfs.on && !rfb) { rfb = document.createElement("button"); rfb.id = "nav-rf"; rfb.dataset.page = "rf"; $("#nav").appendChild(rfb); }
  if (!rfs.on && rfb) rfb.remove();
  if (rfb) { const t = "Recorded Future" + (rfs.new ? ` <i class="bdg">${rfs.new}</i>` : ""); if (rfb.dataset.t !== t) { rfb.dataset.t = t; rfb.innerHTML = t; } }
  $$("#nav button").forEach(b => b.classList.toggle("on", b.dataset.group === "explore" ? EXPLORE.includes(S.page) : b.dataset.page === S.page));
  foot();
}
let footT = 0;
function flashFoot(ms) { const f = $("#foot"); f.classList.add("show"); clearTimeout(footT); footT = setTimeout(() => f.classList.remove("show"), ms); }   // the strip appears for a few seconds, then fades; the Status button keeps the details
const failing = () => Object.values(S.data.status).filter(v => v.ok === 0).length + Object.values(S.data.feeds || {}).filter(f => !f.ok && !f.opt).length;
function gemPools(ai) {
  const L = (cls, t, title) => `<div class="${cls}"${title ? ` title="${esc(title)}"` : ""}>${t}</div>`, N = { pro: "Strong pool (deep requests, big inputs, the daily brief)", flash: "Everyday pool (search, expert and case-file summaries)", lite: "Fast pool (headline checks; the safety net for everything)" };
  const G = { ready: ["g", "●"], paused: ["am", "○"], resting: ["am", "○"], "used up": ["am", "○"], refused: ["am", "○"], missing: ["sk", "○"] };
  const hm = m => m >= 60 ? Math.floor(m / 60) + " h " + (m % 60) + " min" : m + " min";
  let h = L("g", `● Google's day (midnight Pacific time) ends in ${hm(ai.reset_min || 0)}; then every model starts again from zero`);
  for (const t of ["pro", "flash", "lite"]) {
    const rows = (ai.pools || {})[t] || [];
    h += `<div class="sub" style="margin-top:6px"><b>${N[t]}</b>${(ai.auto || {})[t] ? " · no model of the list is offered to this key, using " + esc(ai.auto[t]) : ""}</div>`;
    h += rows.map(r => { const g = G[r.state] || ["sk", "○"]; return L(g[0], `${g[1]} ${esc(r.model)} · ${r.used} of ${r.rpd} today · ${r.rpm}/min${r.web ? "" : " · no web search"}${r.state === "ready" ? "" : " · " + esc(r.state) + (r.why ? ": " + esc(r.why) : "")}`); }).join("") || L("sk", "○ none");
    h += ((ai.missing || {})[t] || []).map(m => L("sk", `○ ${esc(m)}: not offered to this key (skipped)`)).join("");
  }
  return h;
}
function statusDraw(ai, pk, st) {
  const s = S.data, L = (cls, t, title) => `<div class="${cls}"${title ? ` title="${esc(title)}"` : ""}>${t}</div>`;
  const feeds = Object.entries(s.feeds || {}), fbad = feeds.filter(([, f]) => !f.ok && !f.opt), fopt = feeds.filter(([, f]) => !f.ok && f.opt), fok = feeds.filter(([, f]) => f.ok);
  let h = `<h3>Data sources</h3><div class="sl">${Object.entries(s.status).map(([k, v]) => L(["r", "g", "sk"][v.ok], `${["✕", "●", "○"][v.ok]} ${esc(k)}: ${esc(v.msg)}`)).join("")}</div>
    <h3>News feeds · ${fok.length} of ${feeds.length} reachable</h3><div class="sl">${fbad.map(([k, f]) => L("r", `✕ ${esc(k)}: ${esc(f.msg || "failed")}`)).join("")}${fopt.map(([k, f]) => L("am", `○ ${esc(k)} (optional, address not confirmed): ${esc(f.msg || "failed")}`)).join("")}${fok.length ? L("g", "● " + fok.map(([k, f]) => esc(k) + " " + f.n + (f.drop ? "−" + f.drop : "")).join(" · ") + (fok.some(([, f]) => f.drop) ? "  (number = headlines kept, −n = promotions, webinars and podcasts dropped)" : "")) : ""}</div>`;
  h += `<h3>Where your settings are kept</h3>` + (!st ? "<p>Loading…</p>" : `<div class="sl">${st.remote
    ? L(st.ok === false ? "am" : "g", `${st.ok === false ? "○" : "●"} copied to ${esc(st.kind)} · ${esc(st.msg || "ready")}${st.ts ? " · " + esc(dt(st.ts)) : ""} · saved ${st.pushed}× · adopted from another copy ${st.pulled}×`, "Feed choices, muted words, hidden stories and notes. Every Secdash that uses the same store keeps the same choices.")
    : st.ephemeral ? L("am", "○ only on this server's disk, and a free Render instance has none that lasts: your feed choices, muted words and hidden stories are lost when it sleeps or restarts. Set SECDASH_REMOTE_KIND / _URL / _TOKEN (README: Keep the settings) to keep them.")
    : L("g", "● in a file on this computer" + (st.file ? ": " + esc(st.file) : ""))}</div>`);
  h += `<h3>Package database</h3>` + (!pk ? "<p>Loading…</p>" : !pk.enabled ? "<p>Turned off (SECDASH_PKGDB=0).</p>" : `<div class="sl">${L(pk.ready ? "g" : "am", pk.ready ? `● ready · ${Object.entries(pk.stats || {}).map(([e, v]) => `${esc(PKE[e] || e)} ${fmt(v.packages || 0)}`).join(" · ")} malicious packages · last check ${esc(dt(pk.last_check))}` : `○ ${pk.state !== "idle" ? "building: " + esc(pk.stage || "") + (pk.total ? ` ${pk.done}/${pk.total}` : "") : "not built yet"}`)}${Object.entries(pk.sources || {}).map(([k, v]) => L(v.ok ? "g" : "r", `${v.ok ? "●" : "✕"} ${esc(k)}: ${esc(v.msg)}`)).join("")}${pk.error ? L("r", "✕ " + esc(pk.error)) : ""}</div>`);
  if (!s.local) h += `<h3>Run it on your own computer</h3><p>Download this exact version (no keys, no data), put your own keys in <code>config_local.py</code> and double-click <code>run_local.bat</code>: no password, and only that computer can open it. The zip is in the same folder layout as this site and carries START-HERE.txt.</p><p><a class="btn" href="/api/download/secdash.zip" download>Download secdash.zip</a></p>`;
  h += `<h3>AI (Gemini)</h3>` + (!ai ? "<p>Loading…</p>" : !ai.enabled ? "<p>Not set up. Add <code>GEMINI_API_KEY</code> in the server's environment to get headline checks, search summaries and brief summaries. Nothing is sent to Google until then.</p>"
    : `<div class="sl">${ai.pools ? gemPools(ai) : L("g", `● models: Flash-Lite ${esc((ai.models || {}).lite)} · Flash ${esc((ai.models || {}).flash)} · Pro ${esc((ai.models || {}).pro)}`)}
      ${ai.location && ai.location.on ? L("am", `○ Google refuses requests from where this server runs ("${esc(ai.location.msg)}"). It does not depend on your key. Nothing is sent for ${ai.location.minutes} more minutes, every headline is shown without AI ratings, and searches use the dashboard's own results. Open <b>Test Gemini now</b> for what can be done about it.`) : ai.down ? L("am", "○ Gemini is not answering, so stories are shown without waiting for it: " + esc(ai.down)) : ""}
      ${ai.gate ? L("g", `gate: on. Every story from the last ${ai.gate_hours} h, and each new one, waits for Gemini and needs a score of ${ai.gate_min}+ to appear (${S.data.ai ? S.data.ai.waiting : 0} waiting now)`) : ai.triage_on ? L("sk", "gate: off (stories are shown before Gemini has judged them)") : ""}
      ${ai.triage_on ? L("g", `headline checks: ${ai.checked} checked · ${ai.queue} waiting · ${ai.triage_left} of ${ai.triage_cap} daily requests left (they use the fast pool only; the other pools are kept for searches)`) : L("sk", "headline checks: off")}
      ${ai.web ? (ai.web.on ? (ai.web.off_reason ? L("am", `○ web search for summaries is off for a few hours: ${esc(ai.web.off_reason)}`) : L("g", `● web search for summaries: on · ${ai.web.left_today} of ${ai.web.cap} left today`)) : L("sk", "web search for summaries: switched off (SECDASH_AI_WEB=0)")) : ""}
            ${ai.triage_error ? L("am", "○ headline checks: " + esc(ai.triage_error)) : ""}${ai.error ? L("am", "○ " + esc(ai.error)) : ""}</div>
      <p>Each model has its own allowance. A model that is used up, rate-limited or refused is skipped without a request, and the next one answers; the Gemma models at the end of the fast pool keep the site answering when the others are used up (they cannot search the web). Google Search grounding is offered only on some keys: when Google refuses it, it is skipped for a few hours and summaries use the dashboard's results plus Google News headlines. If the AI runs out of quota or fails, nothing else changes: every headline stays visible and searches work as before.</p><p><button class="btn" data-act="ai-check">Test Gemini now</button> <span class="sub">asks the first ready model of each pool three small questions and shows Google's exact answer (about 9 requests)</span></p><div id="ai-check" aria-live="polite"></div>`);
  $("#sbody").innerHTML = h;
}
async function openStatus() {
  if (!S.data) return;
  $("#sdlg").classList.add("open"); statusDraw(null, null);
  const get = async u => { try { const r = await fetch(u, { cache: "no-store" }); return r.ok ? await r.json() : null; } catch (e) { return null; } };
  const [ai, pk, st] = await Promise.all([get("/api/ai"), get("/api/pkgdb"), get("/api/store")]);
  if ($("#sdlg").classList.contains("open")) statusDraw(ai || { enabled: false }, pk || { enabled: false }, st || { remote: false });
}
/* ───────── v3.5: hide a story, mute a word, and the Feeds manager (all changes are saved on the server, so every device sees them) ───────── */
async function api(body) {
  const r = await fetch("/api/prefs", { method: "POST", headers: H, body: JSON.stringify(body) });
  if (r.status === 401) { location.reload(); throw new Error("Signed out."); }
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(r.status === 429 ? "Slow down a little." : j.error || "Could not save (HTTP " + r.status + ").");
  if (j.cfg) F.cfg = j.cfg;
  S.ver = 0; await pull();
  return j;
}
function toastUndo(m, undo) {
  const t = $("#toast"); t.innerHTML = esc(m) + (undo ? ' <button class="undo">Undo</button>' : "");
  t.onclick = e => { if (undo && e.target.closest(".undo")) undo(); t.classList.remove("show"); };
  t.classList.add("show"); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove("show"), 9000);
}
const failMsg = e => toastUndo(String((e && e.message) || e), null);
async function hideStory(id) {
  S.gone.add(id); S.open.delete(id); rerender();
  try {
    await api({ op: "hide", id });
    toastUndo("Story hidden", async () => { S.gone.delete(id); rerender(); try { await api({ op: "unhide", id }); } catch (e) { failMsg(e); } });
  } catch (e) { S.gone.delete(id); rerender(); failMsg(e); }
}
async function muteWord(w) {
  try {
    await api({ op: "kw_add", kw: w });
    toastUndo("Muted “" + w + "”", async () => { try { await api({ op: "kw_remove", kw: w }); } catch (e) { failMsg(e); } });
  } catch (e) { failMsg(e); }
}

const F = { cfg: null, tab: "feeds", chip: "all", q: "", edit: null, msg: "", bad: false };
const FW = [[-4, "Less important"], [0, "Normal"], [4, "More important"], [8, "Top source"]];
const FTAG = [["in", "India"], ["fin", "Finance & regulators"], ["gen", "General, not security"]];
const FTAGL = { in: "INDIA", fin: "FINANCE", gen: "GENERAL" };
const pillT = (c, t, tip) => `<span class="pill ${c}" title="${esc(tip || "")}">${esc(t)}</span>`;
const wOpts = w => (FW.some(x => x[0] === w) ? FW : [...FW, [w, "Custom (" + w + ")"]]).map(([v, l]) => `<option value="${v}"${v === w ? " selected" : ""}>${esc(l)}</option>`).join("");
const hostOf = u => { try { return new URL(u).host; } catch (e) { return ""; } };
const isLow = (f, c) => { const s = f.stat; return !!s && s[0] >= c.low.min && (s[1] + s[2]) / s[0] < c.low.ratio; };
const isRep = f => { const s = f.stat; return !!s && s[3] >= 5 && s[3] >= s[0]; };
async function openFeeds(name) {
  $("#fdlg").classList.add("open");
  F.tab = "feeds"; F.chip = "all"; F.q = name || ""; F.edit = name || null; F.msg = "";
  fdraw();
  try {
    const r = await fetch("/api/feeds", { cache: "no-store" });
    if (r.status === 401) return location.reload();
    F.cfg = await r.json();
  } catch (e) { F.msg = "Could not load the feeds."; F.bad = true; }
  fdraw();
  if (name) { const el = $("#fbody .fe"); if (el) el.scrollIntoView({ block: "center" }); }
}
function fdraw() {
  const c = F.cfg, b = $("#fbody");
  if (!c) { b.innerHTML = '<div class="empty">Loading…</div>'; return; }
  $("#fsub").textContent = c.feeds.filter(f => f.on).length + " of " + c.feeds.length + " on";
  $("#ftabs").innerHTML = [["feeds", "Feeds", c.feeds.length], ["kw", "Muted words", c.kw.length], ["hid", "Hidden stories", c.hidden], ["add", "Add & import", ""]]
    .map(([k, n, x]) => `<button data-ftab="${k}" class="${F.tab === k ? "on" : ""}">${n}${x !== "" ? ` <i>${x}</i>` : ""}</button>`).join("");
  const y = b.scrollTop;
  b.innerHTML = (F.msg ? `<div class="fmsg${F.bad ? " bad" : ""}" role="status">${esc(F.msg)}</div>` : "") + { feeds: fFeeds, kw: fKw, hid: fHid, add: fAdd }[F.tab](c);
  b.scrollTop = y;
}
function fFeeds(c) {
  const low = c.feeds.filter(f => f.on && (isLow(f, c) || isRep(f))).length;
  const chips = [["all", "All", c.feeds.length], ["on", "On", c.feeds.filter(f => f.on).length], ["off", "Off", c.feeds.filter(f => !f.on).length], ["low", "Low signal", low], ["mine", "Added or edited", c.feeds.filter(f => f.kind === "custom" || f.edited).length]];
  return `<div class="fbar"><input type="search" class="fin" id="ffq" placeholder="Find a feed" value="${esc(F.q)}" aria-label="Find a feed">${chips.map(([k, l, n]) => `<span class="chips" style="padding:0"><button data-fchip="${k}" class="${F.chip === k ? "on" : ""}">${l} <i>${n}</i></button></span>`).join("")}</div>
    <p class="mut" style="margin:0 0 6px;font-size:12.5px">The bar shows how many of a feed's stories were <b>Act now</b> or <b>Watch</b>. Switch off feeds marked <b>LOW SIGNAL</b> or <b>MOSTLY REPEATS</b>; “Less important” keeps a feed but stops it from raising a story's priority. Changes apply to every device.</p><div id="flist">${fRows(c)}</div>`;
}
function fRows(c) {
  const q = F.q.trim().toLowerCase();
  const list = c.feeds.filter(f => (!q || f.name.toLowerCase().includes(q) || (f.url || "").toLowerCase().includes(q))
    && ({ all: () => true, on: () => f.on, off: () => !f.on, low: () => f.on && (isLow(f, c) || isRep(f)), mine: () => f.kind === "custom" || f.edited }[F.chip] || (() => true))());
  if (!list.length) return '<div class="empty sm">No feed matches.</div>';
  return list.map(f => {
    const s = f.stat, h = f.health, bad = f.on && h && !h.ok, ed = F.edit === f.name && f.kind !== "other";
    const pills = (f.kind === "custom" ? pillT("arm", "ADDED BY YOU") : "") + (f.edited ? pillT("src", "EDITED", "You changed the address, tags or weight of this built-in feed") : "") + (f.forced_off ? pillT("src", "OFF IN CONFIG", "Switched off in config.py (FEEDS_OFF)") : "")
      + (f.on && isLow(f, c) ? pillT("hot", "LOW SIGNAL", "Very few of its stories were Act now or Watch") : "") + (f.on && isRep(f) ? pillT("hot", "MOSTLY REPEATS", "Other outlets usually led with what this feed carries") : "")
      + (f.tags || []).map(t => pillT("src", FTAGL[t] || t)).join("");
    const hl = f.kind === "other" ? "Built-in source" : !f.on ? "Off" : !h ? "Not fetched yet" : h.ok ? `${h.n} stories · checked ${ago(h.ts)} ago` : "Failing: " + h.msg;
    const sig = s ? `<span class="fh">${s[0]} ${s[0] === 1 ? "story" : "stories"} · ${s[1]} act · ${s[2]} watch${s[3] ? " · " + s[3] + " repeats" : ""}${s[4] ? " · " + s[4] + " hidden" : ""}</span><span class="sig${isLow(f, c) ? " lo" : ""}"><i style="width:${s[0] ? Math.round((s[1] + s[2]) / s[0] * 100) : 0}%"></i></span>` : `<span class="fh">no stories yet</span>`;
    return `<div class="fr${f.on ? "" : " off"}"><label class="sw" title="${f.forced_off ? "Switched off in config.py" : f.on ? "On: switch off" : "Off: switch on"}"><input type="checkbox" data-fon="${esc(f.name)}"${f.on ? " checked" : ""}${f.forced_off ? " disabled" : ""} aria-label="${esc(f.name)} on or off"><i></i></label>
      <div class="fn"><b>${esc(f.name)}</b>${pills}<div class="fh${bad ? " bad" : ""}">${esc(f.kind === "other" ? hl : [hostOf(f.url), hl].filter(Boolean).join(" · "))}</div></div>
      <div class="fs">${sig}</div>
      <div class="fw8">${f.kind === "other" ? '<span class="fh">—</span>' : `<select data-fw="${esc(f.name)}" aria-label="Weight of ${esc(f.name)}">${wOpts(f.w || 0)}</select>`}</div>
      ${f.kind === "other" ? "<span></span>" : `<button class="btn sm" data-fedit="${esc(f.name)}">${ed ? "Close" : "Edit"}</button>`}</div>${ed ? fEdit(f) : ""}`;
  }).join("");
}
function fEdit(f) {
  const tags = FTAG.map(([k, l]) => `<label><input type="checkbox" name="fe-tag" value="${k}"${(f.tags || []).includes(k) ? " checked" : ""}> ${esc(l)}</label>`).join("");
  return `<div class="fe"><div class="fgrid"><label class="f">Feed address (URL)<input class="fin" id="fe-url" value="${esc(f.url)}" autocomplete="off"></label>
    <label class="f">Name<input class="fin" id="fe-name" value="${esc(f.name)}"${f.kind === "custom" ? "" : " disabled"} maxlength="60"></label></div>
    <div><div class="mut" style="font-size:12.5px;margin-bottom:4px">Topics it belongs to (they decide where its headlines show)</div><div class="fchecks">${tags}</div></div>
    <div class="fact"><button class="btn primary sm" data-fsave="${esc(f.name)}">Save</button><button class="btn sm" data-ftest="fe-url">Test address</button><button class="btn sm" data-fedit="${esc(f.name)}">Cancel</button><span class="grow"></span>
    ${f.kind === "builtin" && f.edited ? `<button class="btn sm" data-freset="${esc(f.name)}" title="Back to the address and topics that shipped with the dashboard">Reset to default</button>` : ""}
    ${f.kind === "custom" ? `<button class="btn sm" data-fdel="${esc(f.name)}" style="color:var(--coral)">Remove this feed</button>` : ""}</div>
    ${f.kind === "builtin" ? '<div class="mut" style="font-size:12.5px">Built-in feeds cannot be deleted, but you can switch them off with the switch on the left and back on any time.</div>' : ""}<div class="tbox"></div></div>`;
}
function fKw(c) {
  const cnt = {}; for (const i of (S.data.muted || [])) if (/^word:/.test(i.mu || "")) cnt[i.mu.slice(5)] = (cnt[i.mu.slice(5)] || 0) + 1;
  return `<h3 class="fh2">Muted words</h3><p class="mut" style="margin:0 0 10px;font-size:13px">A headline whose <b>title</b> contains one of these words is moved out of the list. Whole words only, upper or lower case. Stories about a known exploit or about your own stack are never muted, and searching still finds everything.</p>
    <form class="fact" id="fkwform"><input class="fin" id="fkw" placeholder="for example: webinar, sponsored, giveaway" maxlength="40" autocomplete="off" style="flex:1;min-width:200px"><button class="btn primary sm">Mute</button></form>
    <div class="fw" style="margin-top:12px">${c.kw.length ? c.kw.map(k => `<span class="chip">${esc(k)}${cnt[k] ? ` <span class="mut">hides ${cnt[k]} now</span>` : ""}<button data-fkwdel="${esc(k)}" aria-label="Unmute ${esc(k)}" title="Unmute">✕</button></span>`).join("") : '<span class="mut">No muted words yet. You can also mute a word from the “Not relevant?” row inside any headline.</span>'}</div>`;
}
function fHid(c) {
  const items = (S.data.muted || []).filter(i => i.mu === "item"), by = (S.data.muted || []).filter(i => /^word:/.test(i.mu || ""));
  const row = (i, extra) => `<div class="hrow"><div>${safe(i.url) ? `<a href="${esc(safe(i.url))}" target="_blank" rel="noopener noreferrer">${esc(i.title)}</a>` : esc(i.title)}<div class="fh">${esc(i.src)} · ${ago(i.ts)} ago${extra ? " · " + esc(extra) : ""}</div></div>${i.mu === "item" ? `<button class="btn sm" data-funhide="${esc(i.id)}">Restore</button>` : ""}</div>`;
  const more = c.hidden - items.length;
  return `<h3 class="fh2">Hidden stories (${c.hidden})</h3><p class="mut" style="margin:0 0 8px;font-size:13px">Stories you hid with ✕. They stay hidden if their feed lists them again.</p>
    ${items.length ? `<div class="fact" style="margin-bottom:6px"><button class="btn sm" data-funhideall="1">Restore all ${c.hidden}</button></div>${items.map(i => row(i)).join("")}` : '<div class="empty sm">Nothing hidden right now.</div>'}
    ${more > 0 ? `<p class="mut" style="font-size:12.5px">${more} more hidden stor${more > 1 ? "ies are" : "y is"} no longer in any feed.${items.length ? "" : ' <button class="btn sm" data-funhideall="1">Restore all</button>'}</p>` : ""}
    ${by.length ? `<h3 class="fh2">Caught by muted words (${by.length})</h3>${by.slice(0, 30).map(i => row(i, "word: " + i.mu.slice(5))).join("")}` : ""}`;
}
function fAdd(c) {
  const tags = FTAG.map(([k, l]) => `<label><input type="checkbox" name="fa-tag" value="${k}"> ${esc(l)}</label>`).join("");
  return `<h3 class="fh2">Add a feed</h3><div class="fadd"><div class="fgrid"><label class="f">Feed address (URL)<input class="fin" id="fa-url" placeholder="https://example.com/feed.xml" autocomplete="off"></label>
    <label class="f">Name<input class="fin" id="fa-name" placeholder="Shown next to its headlines" maxlength="60"></label></div>
    <div class="fchecks">${tags}</div><label class="f">How much should its stories count?<select id="fa-w">${wOpts(0)}</select></label>
    <div class="fact"><button class="btn primary sm" data-fadd="1">Add feed</button><button class="btn sm" data-ftest="fa-url">Test it first</button></div><div class="tbox"></div>
    ${c.allow_private ? '<div class="mut" style="font-size:12.5px">Private network addresses are allowed (SECDASH_FEEDS_ALLOW_PRIVATE=1).</div>' : '<div class="mut" style="font-size:12.5px">Only public http(s) feeds are accepted: addresses on your own network are refused on purpose.</div>'}</div>
    <h3 class="fh2">Import or export (OPML)</h3><div class="fadd"><div class="mut" style="font-size:13px">OPML is the list format every feed reader understands (Feedly, Inoreader, Miniflux, FreshRSS…). Import adds the feeds from a file; export saves your active feeds.</div>
    <div class="fact"><label class="btn sm" style="cursor:pointer">Import an OPML file…<input type="file" id="fa-opml" accept=".opml,.xml,text/xml,application/xml" hidden></label><a class="btn sm" href="/api/feeds/opml">Export my feeds</a></div></div>
    ${c.suggest.length ? `<h3 class="fh2">Suggestions</h3><div class="fadd" style="gap:0">${c.suggest.map((x, k) => `<div class="sug"><div><b>${esc(x.name)}</b><div class="fh">${esc(x.about)}</div></div><button class="btn sm" data-fsug="${k}">Try it</button></div>`).join("")}<div class="mut" style="font-size:12px;margin-top:8px">Suggested addresses are not checked in advance: “Try it” fills the form and tests it for you.</div></div>` : ""}`;
}
function testH(r) {
  if (!r) return "";
  if (r.busy) return '<div class="ftest">Testing…</div>';
  if (!r.ok) return `<div class="ftest bad">✕ ${esc(r.error || "That did not work.")}</div>`;
  return `<div class="ftest ok">✓ Works${r.title ? ": “" + esc(r.title) + "”" : ""} · ${r.n} stories${r.newest ? " · newest " + ago(r.newest) + " ago" : ""}${r.sample && r.sample.length ? `<ul>${r.sample.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}</div>`;
}
async function ftest(btn) {
  const inp = $("#" + btn.dataset.ftest), box = btn.closest(".fe, .fadd").querySelector(".tbox"), url = inp ? inp.value.trim() : "";
  if (!url) { box.innerHTML = testH({ ok: false, error: "Type the feed address first." }); return; }
  box.innerHTML = testH({ busy: true });
  try {
    const r = await fetch("/api/feeds/test", { method: "POST", headers: H, body: JSON.stringify({ url }) });
    box.innerHTML = testH(r.status === 429 ? { ok: false, error: "Slow down: 10 tests per minute." } : await r.json());
  } catch (e) { box.innerHTML = testH({ ok: false, error: "Could not reach the dashboard." }); }
}
async function fdo(body, ok, onok) {
  try { const j = await api(body); F.msg = typeof ok === "function" ? ok(j) : ok || ""; F.bad = false; if (onok) onok(j); }
  catch (e) { F.msg = String((e && e.message) || e); F.bad = true; }
  fdraw();
}
const fTags = sel => $$(sel + ":checked", $("#fbody")).map(x => x.value);
async function importOpml(file) {
  if (!file) return;
  if (file.size > 2e6) { F.msg = "That file is too large for an OPML list."; F.bad = true; return fdraw(); }
  const doc = new DOMParser().parseFromString(await file.text(), "text/xml");
  if (doc.querySelector("parsererror")) { F.msg = "That file is not valid OPML."; F.bad = true; return fdraw(); }
  const feeds = [];
  for (const o of $$("outline", doc)) { const u = o.getAttribute("xmlUrl") || o.getAttribute("xmlurl"); if (u) feeds.push({ name: (o.getAttribute("title") || o.getAttribute("text") || hostOf(u) || "Imported feed").slice(0, 60), url: u.trim() }); }
  if (!feeds.length) { F.msg = "No feeds found in that file."; F.bad = true; return fdraw(); }
  let body = JSON.stringify({ op: "feed_import", feeds }); while (body.length > 60000 && feeds.length > 1) { feeds.length = Math.floor(feeds.length * 0.8); body = JSON.stringify({ op: "feed_import", feeds }); }
  await fdo({ op: "feed_import", feeds }, j => `Imported ${j.added} feed${j.added === 1 ? "" : "s"}${j.skipped.length ? `; skipped ${j.skipped.length} (${j.skipped.slice(0, 3).map(x => x.name + ": " + x.why).join("; ")}${j.skipped.length > 3 ? "…" : ""})` : ""}. Their stories appear within a minute or two.`, () => { F.chip = "mine"; F.tab = "feeds"; });
}
{
  const dlg = $("#fdlg");
  dlg.addEventListener("click", async e => {
    const b = e.target.closest("button, a"); if (!b || b.tagName === "A") return;
    const d = b.dataset;
    if (d.ftab) { F.tab = d.ftab; F.msg = ""; fdraw(); }
    else if (d.fchip) { F.chip = d.fchip; fdraw(); }
    else if (d.fedit) { F.edit = F.edit === d.fedit ? null : d.fedit; fdraw(); }
    else if (d.ftest) ftest(b);
    else if (d.fsave) {
      const f = F.cfg.feeds.find(x => x.name === d.fsave), nn = $("#fe-name");
      await fdo({ op: "feed_edit", name: d.fsave, url: $("#fe-url").value.trim(), tags: fTags('input[name="fe-tag"]'), newname: f && f.kind === "custom" && nn ? nn.value.trim() : undefined }, "Saved. The feed is fetched again within a minute.", () => { F.edit = null; });
    }
    else if (d.fdel) { if (confirm("Remove “" + d.fdel + "”? Its stories disappear now.")) await fdo({ op: "feed_delete", name: d.fdel }, "Removed “" + d.fdel + "”.", () => { F.edit = null; }); }
    else if (d.freset) await fdo({ op: "feed_reset", name: d.freset }, "Back to the default address and topics.");
    else if (d.fadd) {
      const url = $("#fa-url").value.trim(), name = $("#fa-name").value.trim() || hostOf(url);
      await fdo({ op: "feed_add", name, url, tags: fTags('input[name="fa-tag"]'), w: +$("#fa-w").value }, "Added “" + name + "”. Its stories show up within a minute or two.", () => { F.tab = "feeds"; F.chip = "mine"; F.q = ""; });
    }
    else if (d.fsug !== undefined) {
      const x = F.cfg.suggest[+d.fsug]; if (!x) return;
      $("#fa-url").value = x.url; $("#fa-name").value = x.name; ftest($("[data-ftest=fa-url]"));
    }
    else if (d.fkwdel) await fdo({ op: "kw_remove", kw: d.fkwdel }, "Unmuted “" + d.fkwdel + "”.");
    else if (d.funhide) { S.gone.delete(d.funhide); await fdo({ op: "unhide", id: d.funhide }, "Restored."); }
    else if (d.funhideall) { S.gone.clear(); await fdo({ op: "unhide_all" }, "All stories restored."); }
  });
  dlg.addEventListener("change", async e => {
    const t = e.target, d = t.dataset;
    if (d.fon) await fdo({ op: "feed_on", name: d.fon, on: t.checked }, t.checked ? "“" + d.fon + "” is on." : "“" + d.fon + "” is off: its stories are gone from the list.");
    else if (d.fw) await fdo({ op: "feed_edit", name: d.fw, w: +t.value }, "Weight saved: ranking updates now.");
    else if (t.id === "fa-opml") { const fl = t.files && t.files[0]; t.value = ""; await importOpml(fl); }
  });
  dlg.addEventListener("input", e => { if (e.target.id === "ffq") { F.q = e.target.value; const l = $("#flist"); if (l && F.cfg) l.innerHTML = fRows(F.cfg); } });
  dlg.addEventListener("submit", async e => {
    if (e.target.id !== "fkwform") return;
    e.preventDefault(); const v = $("#fkw").value.trim(); if (!v) return;
    await fdo({ op: "kw_add", kw: v }, "Muted “" + v + "”.");
  });
}

function foot() {
  const s = S.data, g = s.gh, q = $("#ghq");
  q.textContent = g && g.limit ? `GitHub API ${g.remaining}/${g.limit}` : "";
  q.className = "quota" + (g && g.limit && g.remaining <= 2 ? " low" : "");
  $("#foot").innerHTML = Object.entries(s.status).map(([k, v]) => `<span class="${["r", "g", "sk"][v.ok]}" title="${esc(v.msg)}">${["✕", "●", "○"][v.ok]} ${esc(k)}: ${esc(v.msg)}</span>`).join("");
  const bad = failing();
  $("#sdot").className = "sdot" + (bad ? " bad" : "");
  $("#status").title = bad ? `${bad} source${bad > 1 ? "s" : ""} failing. Click for details.` : "Everything is working. Click for the details of every source.";
  $("#bai").hidden = !(s.ai && s.ai.on);
  if (!S.footShown) { S.footShown = true; flashFoot(9000); }
  const nw = [...s.news, ...s.exploits, ...s.repos].filter(i => i.new).length;
  document.title = (nw ? `(${nw}) ` : "") + "Secdash";
}
function prep() { for (const l of [S.data.news, S.data.exploits, S.data.repos, S.data.ioc, S.data.ransom, S.data.breach, S.data.attacks || [], S.data.deps, S.data.muted || []]) for (const i of l) i.q = (i.title + " " + i.desc + " " + i.cves.join(" ") + " " + i.src + " " + (i.techs || []).join(" ")).toLowerCase(); }
function toast(m, hash) { const t = $("#toast"); t.textContent = m; t.onclick = () => { location.hash = hash; t.classList.remove("show"); }; t.classList.add("show"); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove("show"), 7000); }
function showStopped(local) {   // the site was shut down (by someone here or elsewhere): stop every timer, so nothing keeps asking the server
  if ($("#stopped")) return;
  for (let i = 1; i < 10000; i++) clearInterval(i);
  const d = document.createElement("div"); d.id = "stopped"; d.setAttribute("role", "alertdialog");
  d.innerHTML = local ? `<div><h2>Secdash has stopped</h2><p>It was shut down from the dashboard. Start it again from your computer (python secdash.py or run_local.bat).</p></div>`
    : `<div><h2>Secdash was shut down</h2><p>Someone using it shut it down. Nothing is running now. Opening it again starts it (on a free Render plan about a minute). If it was only just shut down, wait 20 seconds first.</p><button class="btn" id="restart">Start it again</button></div>`;
  document.body.appendChild(d);
  const b = $("#restart"); if (b) b.onclick = () => location.reload();
}
async function pull() {
  try {
    const r = await fetch("/api/state?v=" + S.ver, { cache: "no-store" });
    if (r.status === 401) return location.reload();
    if (r.status === 503) { const j = await r.json().catch(() => ({})); if (j.stopped) return showStopped(false); }
    const j = await r.json();
    S.last = Date.now();
    if (!j.same) {
      const old = S.data && new Set([...S.data.news, ...S.data.exploits].map(i => i.id));
      S.data = j; S.ver = j.v; prep(); show();
      const sb = $("#shutdown"); if (sb) { sb.hidden = !j.shutdown; sb.textContent = j.local ? "Quit" : "Shut down"; sb.title = j.local ? "Stop Secdash on this computer" : "Shut the site down for everyone who is connected; it starts again when the address is opened"; }
      if (old && Date.now() - S.t0 > 9e4) {
        const nn = j.news.filter(i => !old.has(i.id)).length, ne = j.exploits.filter(i => !old.has(i.id)).length;
        if (nn + ne) toast("+ " + [ne && ne + " exploit" + (ne > 1 ? "s" : ""), nn && nn + " article" + (nn > 1 ? "s" : "")].filter(Boolean).join(" · "), ne ? "intel" : "overview");
      }
    }
  } catch (e) { /* offline: the LIVE badge turns red */ }
  live();
}
function live() { const e = $("#live"), off = Date.now() - S.last > 6e4; e.className = "live" + (off ? " off" : ""); $("#lt").innerHTML = off ? "OFFLINE" : "LIVE" + (S.data ? `<span class="lbl2"> · updated ${esc(ago(S.data.now))} ago</span>` : " · loading"); }   // the long part is hidden on laptop widths so the top bar stays on one line
const who = () => { let n = ""; try { n = localStorage.getItem("sd_name") || ""; } catch (e) { /* ignore */ } if (!n) { n = (prompt("Your name (shown next to your triage actions):", "") || "").trim().slice(0, 40); try { localStorage.setItem("sd_name", n); } catch (e) { /* ignore */ } } return n; };
async function tpost(o) { o.owner = who(); await fetch("/api/triage", { method: "POST", headers: { "X-Requested-With": "secdash", "Content-Type": "application/json" }, body: JSON.stringify(o) }); S.ver = 0; pull(); }
const rerender = () => { if (mounted) Pg[mounted].update(); };

document.addEventListener("change", e => { if (e.target.id === "nsrc") { S.src = e.target.value; S.maxNews = 120; Overview.lists(); return; } if (e.target.id === "gr-find") { Gph.find(e.target.value, true); return; } if (e.target.id === "pkdbeco") PkPage.dbSearch(); const k = e.target.dataset && e.target.dataset.tri; if (k) tpost({ key: k, status: e.target.value }); if (e.target.id === "pkfile") { const fl = Array.from(e.target.files || []); addFiles(fl).then(() => { e.target.value = ""; }); } });
let dbqT = 0;
document.addEventListener("input", e => {
  if (e.target.id === "pktext") S.pk.text = e.target.value;
  if (e.target.id === "cp-urls" || e.target.id === "cp-text") CampaignUI.input(e.target, S.search);
  if (e.target.id === "pkdbq") { S.pk.db.q = e.target.value; clearTimeout(dbqT); dbqT = setTimeout(() => PkPage.dbSearch(), 300); }
  if (e.target.id === "gr-find") Gph.find(e.target.value, false);
  if (e.target.id === "flt") { S.q = e.target.value.trim().toLowerCase(); S.maxNews = 120; rerender(); if (mounted === "overview") Overview.graphSoon(true); }
});
document.addEventListener("submit", e => { if (e.target.id === "pkform") { e.preventDefault(); PkPage.run(); return; } if (e.target.id === "sform") { e.preventDefault(); const q = $("#sq").value.trim(); if (q.length >= 2) { if (location.hash === "#search/" + encodeURIComponent(q)) { S.search = null; S.pendingSearch = q; show(); } else goSearch(q); } } });
document.addEventListener("click", e => {
  const t = e.target.closest("[data-toggle],[data-case],[data-rff],[data-pkf],[data-pkrm],[data-search],[data-page],[data-tab],[data-src],[data-more],[data-pin],[data-note],[data-act],[data-leg],[data-stype],[data-topic],[data-rs],[data-hide],[data-view],[data-unf],[data-q],[data-fm],[data-mute],[data-mute-in],[data-cat],[data-ent],[data-gmode],[data-gtier],[data-gwin],[data-gpivot],[data-gexp],[data-grm]");
  if (!t || !S.data) return;
  const d = t.dataset;
  if (d.case !== undefined) { e.preventDefault(); openCase(d.case); return; }
  if (d.toggle !== undefined) { if (e.target.closest("a,select,button:not(.chev)")) return; markRead([d.toggle]); S.open.has(d.toggle) ? S.open.delete(d.toggle) : S.open.add(d.toggle); rerenderLists(); return; }
  if (d.pkf) { S.pk.filter = d.pkf; S.pk.maxRows = 100; PkPage.draw(); return; }
  if (d.pkrm !== undefined) { S.pk.files.splice(+d.pkrm, 1); PkPage.draw(); return; }
  if (d.search) { goSearch(d.search); return; }
  if (d.page) { if (!t.closest("#nav")) location.hash = d.page; return; }
  if (d.pin) { tpost({ key: d.pin, pinned: !(S.data.triage[d.pin] || {}).pinned }); return; }
  if (d.note) { const n = prompt("Team note (visible to everyone):", (S.data.triage[d.note] || {}).note || ""); if (n !== null) tpost({ key: d.note, note: n }); return; }
  if (d.topic) {
    const T = S.topic;
    if (d.topic === "in") T.in = !T.in; else if (d.topic === "clear") { T.in = false; T.sec.clear(); }
    else if (d.topic.startsWith("s:")) { const id = d.topic.slice(2); T.sec.has(id) ? T.sec.delete(id) : T.sec.add(id); }
    saveTopic(); S.maxNews = 120; Overview.lists(); Overview.graphSoon(true); return;
  }
  if (d.rs) { if (d.rs === "all") S.rs = { group: "all", india: false }; else if (d.rs === "in") S.rs.india = !S.rs.india; else S.rs.group = S.rs.group === d.rs.slice(2) ? "all" : d.rs.slice(2); Threats.update(); return; }
  if (d.ent) { location.hash = "entity/" + encodeURIComponent(d.ent); return; }
  if (d.gmode) { if (GS.mode !== d.gmode) { GS.mode = d.gmode; ls.set("sd_gmode", d.gmode); Gph.build(); } return; }
  if (d.gtier) { GS.tier = d.gtier; ls.set("sd_gtier", d.gtier); Gph.draw(); return; }
  if (d.gwin !== undefined) { GS.win = +d.gwin; ls.set("sd_gwin", String(GS.win)); Gph.draw(); return; }
  if (d.gpivot) { if (mounted === "graph") Gph.pivot(d.gpivot); else { S.pendingPivot = d.gpivot; location.hash = "graph"; } return; }
  if (d.gexp) { Gph.expand(d.gexp); return; }
  if (d.grm) { Gph.remove(d.grm); return; }
  if (d.act === "gr-fit") { grGraph && grGraph.fit(); return; }
  if (d.act === "gr-layout") { grGraph && grGraph.relayout(); return; }
  if (d.act === "gr-shake") { grGraph && grGraph.shake(); return; }
  if (d.act === "gr-pin") { if (grGraph) { pinOn = grGraph.togglePin(); t.textContent = "Pin: " + (pinOn ? "on" : "off"); t.classList.toggle("on", pinOn); } return; }
  if (d.act === "gr-undo") { Gph.undo(); return; }
  if (d.act === "gr-clear") { Gph.push(); GS.V = new Set(); GS.sel = null; $("#gr-i").innerHTML = ginspectH(null); Gph.draw(); return; }
  if (d.act === "gr-png") { grGraph && grGraph.png(b => (b ? download(b, "secdash-graph.png") : toastUndo("Could not draw the picture in this browser. Try SVG.", null))); return; }
  if (d.act === "gr-svg") { grGraph && download(new Blob([grGraph.svgText()], { type: "image/svg+xml" }), "secdash-graph.svg"); return; }
  if (d.act === "back") { if (history.length > 1) history.back(); else location.hash = "overview"; return; }
  if (d.act === "ent-copy") { const x = $("#bt"); try { if (window.isSecureContext && navigator.clipboard) navigator.clipboard.writeText(S.entText || ""); else { x.value = S.entText || ""; x.select(); document.execCommand("copy"); } toastUndo("Summary copied", null); } catch (e) { toastUndo("Could not copy", null); } return; }
  if (d.hide) { hideStory(d.hide); return; }
  if (d.rff) { const [k, v] = [d.rff.slice(0, d.rff.indexOf(":")), d.rff.slice(d.rff.indexOf(":") + 1)]; if (k === "st") RFP.f.status = v; else RFP.f.rule = RFP.f.rule === v ? "" : v; RFP.update(); return; }
  if (d.act === "case-ai") { caseAi(); return; }
  if (d.act === "ai-check") {
    const box = $("#ai-check"); if (!box) return; const L = (cls, t) => `<div class="${cls}">${t}</div>`; box.innerHTML = "<p>Asking Google… this takes about 20 seconds.</p>";
    fetch("/api/ai/check", { method: "POST", headers: { "X-Requested-With": "secdash" } }).then(r => r.json()).then(x => {
      if (x.error) { box.innerHTML = `<p class="warn">${esc(x.error)}</p>`; return; }
      box.innerHTML = `<div class="sl">${(x.rows || []).map(r => L(r.ok ? "g" : "am", `${r.ok ? "●" : "○"} ${esc(r.model)} · ${esc(r.test)} · ${r.http ? "HTTP " + r.http : "no answer"} · ${r.ms} ms${r.ok ? "" : " · " + esc(r.msg)}`)).join("")}</div>` +
        `<h4>What it means</h4><ul>${(x.advice || []).map(t => `<li>${esc(t)}</li>`).join("")}</ul>`;
    }).catch(() => { box.innerHTML = '<p class="warn">The test could not run (is the server still up?).</p>'; });
    return;
  }
  if (d.act === "rf-refresh") { fetch("/api/refresh", { method: "POST", headers: { "X-Requested-With": "secdash" } }); toastUndo("Asking Recorded Future for new alerts…", null); setTimeout(() => RFP.load(), 4000); return; }
  if (d.unf !== undefined) { S.unf = !S.unf; S.maxNews = 120; Overview.lists(); const n = $("#news"); if (n) n.scrollTop = 0; return; }
  if (d.view) { S.view = d.view; ls.set("sd_view2", d.view); S.maxNews = 120; Overview.lists(); return; }
  if (d.q !== undefined) { const f = $("#flt"); S.q = S.q === d.q.toLowerCase() ? "" : d.q.toLowerCase(); if (f) f.value = S.q; S.maxNews = 120; rerender(); if (mounted === "overview") Overview.graphSoon(true); return; }
  if (d.fm) { openFeeds(d.fm); return; }
  if (d.mute) { muteWord(d.mute); return; }
  if (d.muteIn) { const f = $("#mw-" + d.muteIn); if (f && f.value.trim()) muteWord(f.value.trim()); return; }
  if (d.cat) { S.cat = d.cat; Intel.update(); return; }
  if (d.act === "unread") { S.unread = !S.unread; S.maxNews = 120; Overview.lists(); return; }
  if (d.act === "allread") { const n = Overview.cur.length; markRead(Overview.cur.map(i => i.id)); Overview.update(); toastUndo(n + " marked as read", null); return; }
  if (d.act === "dense") { S.dense = !S.dense; ls.set("sd_dense", S.dense ? "1" : "0"); document.body.classList.toggle("dense", S.dense); Overview.lists(); return; }
  if (d.act === "se-srcs" && S.search) { S.search.srcOpen = !S.search.srcOpen; Search.paint(); return; }
  if (d.act === "ai-go" || d.act === "ai-deep" || d.act === "ai-expert") { Search.ai(d.act === "ai-deep", d.act === "ai-expert" ? "expert" : (S.search && S.search.question ? "expert" : "auto")); return; }
  if (d.act === "ai-off" && S.search && S.search.ai) { S.search.ai.hideOff = !S.search.ai.hideOff; Search.aiDraw(); Search.paint(); return; }
  if (d.act === "pkdb-sync") { PkPage.dbSync(); return; }
  if (d.tab) { const [g, k] = d.tab.split(":"); S.tab[g] = k; }
  if (d.src) { S.src = d.src; S.maxNews = 120; }
  if (d.more) { if (d.more === "res") S.maxRes += 80; else if (d.more === "pk") S.pk.maxRows += 100; else S.maxNews += 60; if (d.more === "res") Search.paint(); else rerender(); return; }
  if (d.stype && S.search) { S.search.type = d.stype; Search.paint(); return; }
  if (d.leg) { const [ns, ty] = d.leg.split(":"), h = S.hidden[ns]; h.has(ty) ? h.delete(ty) : h.add(ty); ns === "gr" ? Gph.draw() : Search.paint(); return; }
  if (d.act === "ov-fit") ovGraph && ovGraph.fit();
  else if (d.act === "ov-layout") ovGraph && ovGraph.relayout();
  else if (d.act === "se-fit") seGraph && seGraph.fit();
  else if (d.act === "se-layout") seGraph && seGraph.relayout();
  else if (d.act === "ov-shake") ovGraph && ovGraph.shake();
  else if (d.act === "se-shake") seGraph && seGraph.shake();
else if (d.act && d.act.startsWith("im-") && S.search && S.search.imap) { Search.intelAct(d, t); }
  else if (d.act && d.act.startsWith("cp-") && S.search) CampaignUI.act(d, t, S.search, () => Search.campDraw(), m => toastUndo(m, null));
  else if (d.act === "se-loose" && S.search) { S.search.loose = d.v === "1"; Search.paint(); }
  else if (d.act === "ov-pin" || d.act === "se-pin") { const g = d.act === "ov-pin" ? ovGraph : seGraph; if (g) { const on = g.togglePin(); t.textContent = "Pin: " + (on ? "on" : "off"); t.classList.toggle("on", on); } }
  else if (d.act === "pk-csv") pkDownload();
  else if (d.act === "to-graph") { const g = $("#ov-graph"); if (g) g.scrollIntoView({ behavior: "smooth", block: "start" }); }
  else rerender();
});
function rerenderLists() { if (mounted === "search") Search.paint(); else if (mounted === "overview") Overview.lists(); else rerender(); }
/* keyboard triage: j / k move, o or Enter opens, x hides, r read / unread, p pins, e opens the entity page, ? lists them */
const selIds = () => $$("#main [data-toggle]").map(r => r.dataset.toggle);
function setSel(id) {
  S.sel = id; $$("#main .item.sel").forEach(x => x.classList.remove("sel")); if (!id) return;
  const r = $$("#main [data-toggle]").find(x => x.dataset.toggle === id), it = r && r.closest(".item"); if (it) { it.classList.add("sel"); it.scrollIntoView({ block: "nearest" }); }
}
function moveSel(dir) { const ids = selIds(); if (!ids.length) return; const k = ids.indexOf(S.sel); setSel(ids[Math.max(0, Math.min(ids.length - 1, k < 0 ? (dir > 0 ? 0 : ids.length - 1) : k + dir))]); }
function unmarkRead(id) { if (S.read.delete(id)) ls.set("sd_read", JSON.stringify([...S.read].slice(-4000))); }
const selItem = () => (S.sel && S.data ? gIndex().items.get(S.sel) : null);
const openKeys = () => $("#kdlg").classList.add("open");
function triageKey(e) {
  if (["#dlg", "#sdlg", "#fdlg", "#kdlg", "#cdlg"].some(q => $(q).classList.contains("open"))) return;
  const it = selItem();
  if (e.key === "j" || e.key === "k") moveSel(e.key === "j" ? 1 : -1);
  else if (S.sel && (e.key === "o" || e.key === "Enter")) { if (S.open.has(S.sel)) S.open.delete(S.sel); else { S.open.add(S.sel); markRead([S.sel]); } rerenderLists(); }
  else if (S.sel && e.key === "x") { if (it && it.sec === "news") { const ids = selIds(), k = ids.indexOf(S.sel), id = S.sel; S.sel = ids[k + 1] || ids[k - 1] || null; hideStory(id); } }
  else if (S.sel && e.key === "r") { if (S.read.has(S.sel)) unmarkRead(S.sel); else markRead([S.sel]); const el = $("#main .item.sel"); if (el) el.classList.toggle("read", S.read.has(S.sel) && !S.open.has(S.sel)); }
  else if (S.sel && e.key === "p") { if (it) tpost({ key: it.tk, pinned: !triage(it).pinned }); }
  else if (S.sel && e.key === "e") { const k = it && (it.cves[0] ? "cve:" + it.cves[0] : (it.techs || [])[0] ? "tech:" + it.techs[0] : ""); if (k) location.hash = "entity/" + encodeURIComponent(k); }
}
document.addEventListener("keydown", e => {
  if (/INPUT|TEXTAREA|SELECT/.test(e.target.tagName)) { if (e.key === "Escape") e.target.blur(); else if (e.key === "Enter" && e.target.id === "gr-find") e.target.blur(); else if (e.key === "Enter" && e.target.classList.contains("mwi")) { e.preventDefault(); const b = e.target.nextElementSibling; if (b) b.click(); } return; }
  if (e.key === "/") { e.preventDefault(); const f = $("#flt") || $("#sq") || $("#pktext"); if (f) f.focus(); }
  else if (e.key === "Escape") { $("#dlg").classList.remove("open"); $("#sdlg").classList.remove("open"); $("#fdlg").classList.remove("open"); $("#kdlg").classList.remove("open"); $("#cdlg").classList.remove("open"); }
  else if (e.key === "?") openKeys();
  else if (e.ctrlKey || e.metaKey || e.altKey) return;
  else if (/^[1-7]$/.test(e.key)) location.hash = PAGES[+e.key - 1];
  else if (e.key === "9") location.hash = "companies";
  else if (e.key === "8" && S.data && S.data.rf && S.data.rf.on) location.hash = "rf";
  else triageKey(e);
});
window.addEventListener("hashchange", () => { route(); show(); });
document.addEventListener("dragover", e => { const z = e.target.closest && e.target.closest("#pkdrop"); if (z) { e.preventDefault(); z.classList.add("over"); } });
document.addEventListener("dragleave", () => { const z = $("#pkdrop"); if (z) z.classList.remove("over"); });
document.addEventListener("drop", e => { const z = e.target.closest && e.target.closest("#pkdrop"); if (z) { e.preventDefault(); z.classList.remove("over"); addFiles(e.dataTransfer.files); } });
document.addEventListener("click", e => { const b = e.target.closest("#nav button"); if (b) location.hash = b.dataset.group === "explore" ? (S.exp || "graph") : b.dataset.page; });
document.addEventListener("click", e => {   // opening a headline's link counts as reading it
  const a = e.target.closest("a.c-title[href], a[data-rd]"); if (!a) return;
  const row = a.closest("[data-toggle]"), id = row ? row.dataset.toggle : a.dataset.rd;
  markRead([id]); const it = a.closest(".item"); if (it) it.classList.add("read");
});
document.addEventListener("click", e => { if (e.target.closest("[data-kpi=mine]")) $("#mine").click(); if (e.target.closest("#hero [data-view]")) setTimeout(() => { const g = $(".dgrid"); if (g) g.scrollIntoView({ behavior: "smooth", block: "start" }); }, 30); });
$("#mine").onclick = e => { S.mine = !S.mine; e.target.classList.toggle("on", S.mine); rerender(); if (mounted === "overview") Overview.graphSoon(true); };
document.addEventListener("click", e => { if (e.target.id === "sort") { S.sort = S.sort === "new" ? "pri" : "new"; e.target.textContent = "Sort: " + (S.sort === "new" ? "Newest" : "Priority"); rerender(); } });
$("#refresh").onclick = async () => { await fetch("/api/refresh", { method: "POST", headers: { "X-Requested-With": "secdash" } }); flashFoot(15000); let n = 0; const t = setInterval(() => { pull(); if (++n > 20) clearInterval(t); }, 3000); };
const showBrief = async f => { $("#bt").value = await (await fetch("/api/export?fmt=" + f)).text(); $("#dlg").classList.add("open"); };
const copy = () => { const t = $("#bt"); t.select(); try { if (window.isSecureContext && navigator.clipboard) navigator.clipboard.writeText(t.value); else document.execCommand("copy"); } catch (e) { /* ignore */ } };
$("#brief").onclick = () => showBrief("md");
$("#cmd").onclick = async () => { await showBrief("md"); copy(); };
$("#csl").onclick = async () => { await showBrief("slack"); copy(); };
$("#cls").onclick = () => $("#dlg").classList.remove("open");
/* ───────── ransomware case file (3.13) ───────── */
const CF = { id: "" };
const cfSec = s => `<div class="cf-sec"><h4>${esc(s.name)}</h4>${s.note ? `<p class="bad">${esc(s.note)}</p>` : ""}${(s.facts || []).length ? `<div class="cf-kv">${s.facts.map(([k, v]) => `<span>${esc(k)}</span><span>${esc(v)}</span>`).join("")}</div>` : ""}${Object.entries(s.lists || {}).map(([k, v]) => `<div class="sub">${esc(k)}</div><ul class="cf-ul">${v.map(x => `<li>${esc(x)}</li>`).join("")}</ul>`).join("")}${(s.links || []).filter(l => sh(l[1])).length ? `<div class="cf-links">${s.links.filter(l => sh(l[1])).map(l => `<a href="${esc(sh(l[1]))}" target="_blank" rel="noopener noreferrer">${esc(l[0])} ↗</a>`).join("")}</div>` : ""}</div>`;
const cfAi = x => `<div class="cf-ai"><h4>Summary <span class="mut">AI, from the public facts below only · ${esc(x.confidence || "low")} confidence</span></h4><p><b>${esc(x.headline)}</b></p><p>${esc(x.what_happened)}</p>${x.group ? `<h4>The group</h4><p>${esc(x.group)}</p>` : ""}${x.likely_impact ? `<h4>Likely impact</h4><p>${esc(x.likely_impact)}</p>` : ""}${(x.actions || []).length ? `<h4>What to do</h4><ul class="cf-ul">${x.actions.map(t => `<li>${esc(t)}</li>`).join("")}</ul>` : ""}${x.caveats ? `<p class="mut">${esc(x.caveats)}</p>` : ""}</div>`;
async function openCase(id) {
  CF.id = id; const box = $("#cbody"); $("#cdlg").classList.add("open"); box.innerHTML = '<p class="mut">Loading the case file…</p>';
  try {
    const r = await fetch("/api/ransom?id=" + encodeURIComponent(id)); const c = await r.json();
    if (!r.ok) { box.innerHTML = `<p class="warn">${esc(c.error || "Could not load it.")}</p>`; return; }
    box.innerHTML = `<div class="cf-h"><b>${esc(c.title)}</b>${c.group ? pill("arm", c.group) : ""}${c.country ? pill("", c.country) : ""}${c.sector ? pill("", c.sector) : ""}</div>
      <div class="cf-claim">This is a <b>claim</b> posted by a criminal group on its leak site, not a confirmed breach. Leak-site addresses are never shown or linked here.</div>
      ${c.desc ? `<p>${esc(c.desc)}</p>` : ""}<div class="dmeta">${c.ts ? `<span>${esc(ago(c.ts))} ago</span>` : ""}${c.site ? `<span>site: ${esc(c.site)}</span>` : ""}${c.infostealer ? "<span>infostealer data exists</span>" : ""}${sh(c.press) ? `<a href="${esc(sh(c.press))}" target="_blank" rel="noopener noreferrer">press report ↗</a>` : ""}${sh(c.plink) ? `<a href="${esc(sh(c.plink))}" target="_blank" rel="noopener noreferrer">ransomware.live ↗</a>` : ""}</div>
      <div class="tri">${c.ai ? '<button class="btn" data-act="case-ai">Summarise with AI</button>' : '<span class="mut">Add a Gemini key to get a plain-English summary here.</span>'}</div><div id="cf-ai" aria-live="polite"></div>
      ${(c.found || []).length ? `<h3 class="cf-found">What your dashboard already has</h3>${c.found.map(cfSec).join("")}<div class="tri"><button class="btn sm" data-search="${esc(c.title)}">Search every source for this victim</button>${c.group ? `<button class="btn sm" data-search="${esc(c.group)} ransomware">Trace ${esc(c.group)}: CVEs and indicators</button>` : ""}</div><h3 class="cf-found">About the claim and the group</h3>` : ""}
      ${(c.sections || []).map(cfSec).join("")}${c.pro ? "" : '<p class="mut">With a ransomware.live PRO key (RANSOMWARE_LIVE_API_KEY) this also shows the group\'s indicators, ransom notes and negotiations.</p>'}`;
  } catch (e) { box.innerHTML = '<p class="warn">The case file could not load (is the server still up?).</p>'; }
}
async function caseAi() {
  const box = $("#cf-ai"); if (!box) return; box.innerHTML = '<p class="mut">Writing the summary…</p>';
  try {
    const r = await fetch("/api/ai/case", { method: "POST", headers: { "X-Requested-With": "secdash", "Content-Type": "application/json" }, body: JSON.stringify({ id: CF.id }) }); const x = await r.json();
    box.innerHTML = r.ok ? cfAi(x) : `<p class="warn">${esc(x.error || "The AI could not answer.")}</p>`;
  } catch (e) { box.innerHTML = '<p class="warn">The AI request failed.</p>'; }
}
$("#ccls").onclick = () => $("#cdlg").classList.remove("open");
$("#cdlg").addEventListener("click", e => { if (e.target.id === "cdlg") $("#cdlg").classList.remove("open"); });

$("#status").onclick = openStatus;
$("#feedsbtn").onclick = () => openFeeds();
$("#keysbtn").onclick = openKeys;
/* v3.17 themes: dark (default) and light, one sun/moon button in the header. The choice is kept on this device (theme.js applies it before the page paints). */
const cssv = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
function syncTypes() {   // graph colours follow the theme: read --t-* and repaint what is already on screen
  for (const k of Object.keys(TYPES)) { const c = cssv("--t-" + k); if (c) TYPES[k][1] = c; }
  d3.selectAll("circle.node").attr("fill", d => (d && TYPES[d.type] ? TYPES[d.type][1] : null));
  d3.selectAll("g.zone").each(function (d) { if (d && TYPES[d.type]) d3.select(this).select("text").attr("fill", TYPES[d.type][1]); });
  $$(".lg .dot").forEach(e => { const t = (e.parentElement.dataset.leg || "").split(":")[1]; if (TYPES[t]) e.style.background = TYPES[t][1]; });
}
let themeTimer = 0;
const ACCENTS = ["violet", "plum", "graphite", "ember", "jade", "rose"];
function look(animate) {   // after any change of theme or scheme: fade the colours, refresh what JS paints itself
  const root = document.documentElement;
  if (animate && !(window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches)) { root.classList.add("theme-anim"); clearTimeout(themeTimer); themeTimer = setTimeout(() => root.classList.remove("theme-anim"), 520); }
}
function paintLook() {
  const root = document.documentElement, t = root.getAttribute("data-theme"), a = root.getAttribute("data-accent") || "violet";
  const b = $("#themetoggle");
  if (b) { const nxt = t === "dark" ? "light" : "dark"; b.setAttribute("aria-label", "Switch to " + nxt + " theme"); b.title = "Switch to " + nxt + " theme"; b.setAttribute("aria-pressed", t === "light"); }
  $$("#accentmenu button").forEach(x => x.setAttribute("aria-pressed", x.dataset.accent === a));
  const m = document.querySelector('meta[name="theme-color"]'); if (m) m.content = cssv("--bg") || (t === "light" ? "#f5f4f9" : "#0a090d");
  syncTypes();
  if (mounted === "globe") Globe.theme();
}
function setTheme(t, save = true, animate = false) {
  t = t === "light" ? "light" : "dark";
  look(animate);
  document.documentElement.setAttribute("data-theme", t);
  if (save) { ls.set("sd_theme", t); ls.set("sd_theme_v", "3.17"); }
  paintLook();
}
function setAccent(a, save = true, animate = false) {
  a = ACCENTS.includes(a) ? a : "violet";
  look(animate);
  document.documentElement.setAttribute("data-accent", a);
  if (save) ls.set("sd_accent", a);
  paintLook();
}
$("#themetoggle").addEventListener("click", () => setTheme(document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light", true, true));
setTheme(document.documentElement.getAttribute("data-theme"), false);
(function () {   // colour-scheme menu
  const btn = $("#accentbtn"), menu = $("#accentmenu");
  const close = () => { menu.hidden = true; btn.setAttribute("aria-expanded", "false"); };
  btn.addEventListener("click", e => { e.stopPropagation(); menu.hidden = !menu.hidden; btn.setAttribute("aria-expanded", String(!menu.hidden)); });
  menu.addEventListener("click", e => { const x = e.target.closest("button[data-accent]"); if (x) { setAccent(x.dataset.accent, true, true); close(); btn.focus(); } });
  document.addEventListener("click", e => { if (!menu.hidden && !e.target.closest("#accentpick")) close(); });
  document.addEventListener("keydown", e => { if (e.key === "Escape" && !menu.hidden) { close(); btn.focus(); } });
})();
$("#kcls").onclick = () => $("#kdlg").classList.remove("open");
$("#kdlg").addEventListener("click", e => { if (e.target.id === "kdlg") $("#kdlg").classList.remove("open"); });
$("#fcls").onclick = () => $("#fdlg").classList.remove("open");
$("#fdlg").addEventListener("click", e => { if (e.target.id === "fdlg") $("#fdlg").classList.remove("open"); });
$("#scls").onclick = () => $("#sdlg").classList.remove("open");
$("#bai").onclick = async () => {
  const out = $("#bai-out"), b = $("#bai");
  b.disabled = true; out.innerHTML = '<div class="empty sm">Asking Gemini… this takes a few seconds.</div>';
  try {
    const r = await fetch("/api/ai/brief", { method: "POST", headers: { "X-Requested-With": "secdash", "Content-Type": "application/json" }, body: "{}" });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || "HTTP " + r.status);
    const m = j.model || {};
    out.innerHTML = `<div class="aibody"><h3>${esc(j.headline)}</h3><p>${esc(j.summary)}</p>${j.priorities.length ? `<ol>${j.priorities.map(p => `<li><b>${esc(p.title)}</b>${p.why ? " — " + esc(p.why) : ""}${p.action ? ` <i class="mut">Do: ${esc(p.action)}</i>` : ""}</li>`).join("")}</ol>` : ""}${j.india ? `<p><b>India:</b> ${esc(j.india)}</p>` : ""}${j.watch.length ? `<p class="mut">Watch: ${j.watch.map(esc).join(" · ")}</p>` : ""}<div class="aimeta"><span>${esc(m.tier === "pro" ? "Gemini Pro" : m.tier === "lite" ? "Gemini Flash-Lite" : "Gemini Flash")} · ${esc(m.model || "")}</span><span>AI-written from public items only (no team notes): check before sharing${j.cached ? " · saved answer" : ""}</span></div></div>`;
  } catch (e) { out.innerHTML = `<div class="warn err" style="margin:0">${esc(String(e.message || e))}<div class="mut">The brief below is not affected.</div></div>`; }
  b.disabled = false;
};

$("#shutdown").onclick = async () => {
  const local = !!(S.data && S.data.local);
  if (!confirm(local ? "Stop Secdash on this computer? Start it again with python secdash.py (or run_local.bat)." : "Shut Secdash down for everyone who is connected?\n\nTheir pages will say it is stopped and nothing keeps running. It starts again when someone opens the address (on a free Render plan that takes about a minute).")) return;
  try {
    const r = await fetch("/api/shutdown", { method: "POST", headers: H, body: JSON.stringify({ confirm: "STOP" }) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) { toastUndo(j.error || "Could not shut down (HTTP " + r.status + ").", null); return; }
    showStopped(j.mode === "exit");
  } catch (e) { toastUndo("Could not reach the server.", null); }
};
route(); pull(); setInterval(pull, 10000); setInterval(live, 5000);
window.__secdash = { Globe, S, F, GS, gIndex, okView, buildGraphData, typeOf, pkCsv, addFiles, okTopic, isIndia };   // handy in the browser console / tests
})();
