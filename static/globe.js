/* The Globe page: a spinning heat globe of where security news is happening. Drag to turn it, scroll or pinch to zoom, click a country (or pick a region) to read everything about it.
   Open-source pieces (all vendored in static/vendor, no calls to other sites): D3 (d3-geo orthographic projection, ISC), topojson-client (ISC), Natural Earth borders through
   world-atlas (public domain), country names, regions and demonyms from mledoze/countries (ODbL). The heat is counted in the browser from the stories this dashboard already has:
   each item carries the countries it concerns (`cc`, from geo.py; a structured country field wins over guessing from text), and each story the actors it names (`ao`, from actors.py). It is a factory: app.js passes in the helpers it owns (K) and gets the page object back, so nothing here is global. */
window.makeGlobe = function (K) {
  "use strict";
  const { $, esc, S, ls, newsRow, rows, srt, ago, safe } = K;
  /* The layers. Each one is a different question, so they are counted apart and only the ones that are switched on make the heat. Every layer's country comes from structured data
     (a country field, a country domain, a researcher's attribution) or from names in the text; none is a guess from an address. */
  const LAYERS = [
    { id: "news", name: "News", on: true, tip: "Stories from your feeds that name the country (checked by Gemini when it is on)." },
    { id: "ransom", name: "Ransomware", on: true, tip: "Victims claimed on ransomware leak sites (ransomware.live). The country is the victim's." },
    { id: "attack", name: "Reported attacks", on: true, tip: "Attacks reported publicly, each with a press link (ransomware.live's incident list)." },
    { id: "breach", name: "Breaches", on: true, tip: "Breaches added to Have I Been Pwned. The country is the one in the breached site's own address (.in, .br, .co.uk); .com and similar say nothing, so those are not placed." },
    { id: "actor", name: "Actor origin", on: false, tip: "Stories that name a threat actor researchers attribute to the country (MISP galaxy, with Council on Foreign Relations attributions). Where the actors are said to come from, not where they strike." },
    { id: "c2", name: "C2 hosting", on: false, tip: "Botnet command servers tracked right now by abuse.ch Feodo Tracker, by where they are hosted. Where the attackers' servers are, not where the victims are." },
  ];
  const layerSrc = (id, d) => ({ news: [d.news, i => i.cc], ransom: [d.ransom, i => i.cc], attack: [d.attacks, i => i.cc], breach: [d.breach, i => i.cc],
    actor: [(d.news || []).filter(i => i.ao && i.ao.length), i => i.ao], c2: [(d.ioc || []).filter(i => i.kind === "c2"), i => i.cc] }[id]);
  const GL = {
    sel: new Set(), multi: false, region: "", k: 1, rot: [-78, -18], spin: null, geo: null, ready: false, heat: new Map(), max: 1, hover: null, web: {}, more: 40, all: false,
    cn: {}, regions: [], actors: [], byOrigin: new Map(), byTarget: new Map(), actAll: false, layers: new Set(LAYERS.filter(l => l.on).map(l => l.id)), err: "", dirty: true, last: 0, drawAt: 0, userAt: 0, anim: null, pts: new Map(), raf: 0, ro: null, pal: null,
  };
  const glOn = id => GL.layers.has(id);
  const GL_NAMES = { Kosovo: "XK", "N. Cyprus": "CY", Somaliland: "SO" };   // atlas shapes that carry no ISO number
  const glReduced = () => !!(window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches);
  const glKey = () => [...GL.sel].sort().join(",");
  const caseRow = i => `<div class="wi">${esc(i.title)}<span>${esc(i.m && i.m.grp ? i.m.grp + " · " : "")}${esc(i.src || "")} · ${ago(i.ts)} ago <button class="wi-case" data-case="${esc(i.id)}" title="Summary and group profile">case file</button></span></div>`;
  const listRow = i => { if (i.sec === "ransom") return caseRow(i); const u = safe(i.url), t = u ? "a" : "div"; return `<${t} class="wi"${u ? ` href="${esc(u)}" target="_blank" rel="noopener noreferrer"` : ""}>${esc(i.title)}<span>${esc(i.m && i.m.grp ? i.m.grp + " · " : "")}${esc(i.src || "")} · ${ago(i.ts)} ago</span></${t}>`; };
  const glName = cc => (GL.cn[cc] ? GL.cn[cc].n : cc);

  const Globe = {
    html: () => `<div class="gl">
      <section class="panel"><div class="ph"><h2>Global threat heat</h2><span class="sub" id="gl-sub"></span><span class="grow"></span>
        <button class="btn sm" id="gl-spin" data-glspin title="Turn the automatic spin on or off. It also pauses while you hover, drag or have a country selected."></button>
        <button class="btn sm" id="gl-multi" data-glmulti title="When on, a click adds a country to your choice instead of replacing it. Shift-click does the same.">Add several</button></div>
        <div class="gl-regions" id="gl-reg" role="group" aria-label="Regions"></div>
        <div class="gl-layers" id="gl-layers" role="group" aria-label="Layers"></div>
        <div class="gl-tools"><input type="search" id="gl-find" list="gl-ents" placeholder="Find a country…" autocomplete="off" aria-label="Find a country"><datalist id="gl-ents"></datalist></div>
        <div class="gl-stage" id="gl-stage"><canvas id="gl-cv" tabindex="0" role="img" aria-label="Globe of security news by country. The ranked list beside it has the same information."></canvas>
          <div class="gl-tip" id="gl-tip" hidden></div>
          <div class="gl-leg"><span>none</span><i></i><span>most</span></div>
          <div class="gl-zoom"><button data-glz="1" aria-label="Zoom in">+</button><button data-glz="-1" aria-label="Zoom out">−</button></div></div>
        <div class="gl-note" id="gl-note">Heat = items from the last 7 days on the layers switched on above. Pulsing dots: something in the last 24 hours. Drag to turn, scroll to zoom, click a country.
          <details class="gl-what"><summary>What each layer counts</summary>${LAYERS.map(L => `<p><b>${esc(L.name)}.</b> ${esc(L.tip)}</p>`).join("")}</details></div></section>
      <aside class="panel gl-side"><div class="ph"><h2 id="gl-ph">Worldwide</h2><span class="sub" id="gl-psub"></span><span class="grow"></span><button class="btn sm gl-up" data-glup>↑ Globe</button></div><div class="gl-body" id="gl-body"></div></aside></div>`,

    mount() {
      GL.dirty = true; GL.dead = false; GL.hover = null;
      if (GL.spin === null) GL.spin = ls.get("sd_gspin") !== "0" && !glReduced();
      if (!GL.layersLoaded) { GL.layersLoaded = true; try { const v = JSON.parse(ls.get("sd_glayers") || "null"); if (Array.isArray(v)) GL.layers = new Set(v.filter(x => LAYERS.some(l => l.id === x))); } catch (e) { /* keep the defaults */ } }
      const root = $(".gl");
      root.addEventListener("click", e => this.click(e));
      $("#gl-find").addEventListener("change", e => this.find(e.target.value));
      $("#gl-find").addEventListener("keydown", e => { if (e.key === "Enter") this.find(e.target.value); });
      this.chrome();
      this.load().then(() => { if (!GL.dead) this.boot(); });
    },
    unmount() {
      GL.dead = true; GL.ready = false; cancelAnimationFrame(GL.raf); GL.raf = 0;
      if (GL.vis) { document.removeEventListener("visibilitychange", GL.vis); GL.vis = null; }
      if (GL.ro) { GL.ro.disconnect(); GL.ro = null; }
      GL.ctx = null; GL.cv = null;
    },

    /* ── data: the border shapes and the country table, fetched once ── */
    async load() {
      if (GL.geo || GL.err) return;
      try {
        const [topo, list] = await Promise.all(["/static/vendor/geo/world-110m.json", "/static/vendor/geo/countries.json"].map(u => fetch(u).then(r => { if (!r.ok) throw new Error(u + " " + r.status); return r.json(); })));
        const num = {};
        for (const c of list) { GL.cn[c.a] = c; if (c.id) num[String(+c.id)] = c.a; }
        GL.regions = ["Africa", "Asia", "Europe", "Middle East", "North America", "South America", "Oceania"].filter(r => list.some(c => c.r === r));
        const feats = topojson.feature(topo, topo.objects.countries).features;
        for (const f of feats) f.cc = (f.id != null && f.id !== "" && num[String(+f.id)]) || GL_NAMES[f.properties && f.properties.name] || "";
        GL.geo = { feats, mesh: topojson.mesh(topo, topo.objects.countries), byCc: new Map(feats.filter(f => f.cc).map(f => [f.cc, f])) };
      } catch (e) { GL.err = "The map data could not be loaded (" + (e.message || e) + "). The list on the right still works."; }
      try {   // which actors researchers attribute to which country, and which countries they are reported to target (optional: the page works without it)
        const a = await fetch("/static/vendor/geo/actors.json").then(r => r.json()); GL.actors = a.a || [];
        for (const x of GL.actors) { if (x.c) (GL.byOrigin.get(x.c) || GL.byOrigin.set(x.c, []).get(x.c)).push(x); for (const t of x.t || []) (GL.byTarget.get(t) || GL.byTarget.set(t, []).get(t)).push(x); }
      } catch (e) { GL.actors = []; }
    },
    boot() {
      this.chrome();
      const cv = $("#gl-cv"); if (!cv) return;
      if (GL.err || !GL.geo) { $("#gl-stage").innerHTML = `<div class="empty">${esc(GL.err || "No map data.")}</div>`; this.update(); return; }
      GL.cv = cv; GL.ctx = cv.getContext("2d");
      GL.proj = d3.geoOrthographic().clipAngle(90).precision(0.6); GL.path = d3.geoPath(GL.proj, GL.ctx); GL.grat = d3.geoGraticule10();
      GL.ready = true;
      this.theme(); this.size();
      GL.ro = new ResizeObserver(() => this.size()); GL.ro.observe($("#gl-stage"));
      this.wire(cv);
      this.update();
      if (S.globePending) { const p = S.globePending; S.globePending = ""; this.fromHash(p); }
      GL.last = 0; cancelAnimationFrame(GL.raf); GL.raf = requestAnimationFrame(t => this.loop(t));
    },

    /* ── heat: counted from what the dashboard already holds ── */
    count() {
      const heat = new Map(), now = Date.now() / 1e3, day = now - 86400, d = S.data || {};
      for (const L of LAYERS) {
        if (!glOn(L.id)) continue;
        const [list, ccsOf] = layerSrc(L.id, d);
        for (const i of list || []) {
          if (i.hide || S.gone.has(i.id)) continue;
          for (const cc of new Set(ccsOf(i) || [])) { let h = heat.get(cc); if (!h) heat.set(cc, h = { n: 0, day: 0, by: {} }); h.n++; h.by[L.id] = (h.by[L.id] || 0) + 1; if (i.ts > day) h.day++; }
        }
      }
      GL.heat = heat; GL.max = Math.max(3, ...[...heat.values()].map(h => h.n));
      this.paint();
    },
    theme() {
      const cs = getComputedStyle(document.documentElement), v = n => cs.getPropertyValue(n).trim() || "#888";
      GL.pal = { ocean1: v("--ocean1"), ocean2: v("--ocean2"), land: v("--land"), glow: v("--glow"), line: v("--line2"), text: v("--text"), grat: v("--g-grat"), mesh: v("--g-mesh"), hov: v("--g-hov"), sel: v("--g-sel"), rim: v("--g-rim"), amber: v("--amber"), h4: v("--heat4"), h5: v("--heat5"),
        ramp: d3.interpolateRgbBasis([v("--heat1"), v("--heat2"), v("--heat3"), v("--heat4"), v("--heat5")]) };
      this.paint();
    },
    paint() {   // the colour of every country, worked out once per data change rather than once per frame
      if (!GL.pal) return;
      GL.fill = new Map();
      for (const [cc, h] of GL.heat) GL.fill.set(cc, GL.pal.ramp(Math.min(1, Math.sqrt(h.n / GL.max))));
      GL.pts = new Map();   // places too small for the 110 m map get a dot instead
      if (GL.geo) for (const [cc, h] of GL.heat) { const c = GL.cn[cc]; if (c && c.ll && !GL.geo.byCc.has(cc)) GL.pts.set(cc, [c.ll[1], c.ll[0]]); }
      GL.dirty = true;
    },

    /* ── the page around the globe ── */
    chrome() {
      const sp = $("#gl-spin"); if (sp) { sp.textContent = GL.spin ? "Pause spin" : "Spin"; sp.classList.toggle("on", !!GL.spin); }
      const mu = $("#gl-multi"); if (mu) mu.classList.toggle("on", GL.multi);
      const rg = $("#gl-reg"); if (rg && GL.regions.length) rg.innerHTML = GL.regions.map(r => `<button data-glreg="${esc(r)}" class="${GL.region === r ? "on" : ""}" aria-pressed="${GL.region === r}">${esc(r)}</button>`).join("");
      const ly = $("#gl-layers"); if (ly) ly.innerHTML = '<span class="gl-lab">Layers</span>' + LAYERS.map(L => `<button data-gllayer="${L.id}" class="${glOn(L.id) ? "on" : ""}" aria-pressed="${glOn(L.id)}" title="${esc(L.tip)}">${esc(L.name)}</button>`).join("");
      const dl = $("#gl-ents"); if (dl && !dl.children.length && Object.keys(GL.cn).length) dl.innerHTML = Object.values(GL.cn).map(c => c.n).sort().map(n => `<option value="${esc(n)}">`).join("");
    },
    update() {
      if (!S.data) return;
      this.count(); this.panel(); this.chrome();
      const sub = $("#gl-sub"); if (sub) sub.textContent = `${GL.heat.size} places in the news`;
      if (GL.ready && S.globePending) { const p = S.globePending; S.globePending = ""; this.fromHash(p); }
    },
    itemsFor(ccs) {   // what the chosen countries have, layer by layer (only layers that are switched on)
      const d = S.data || {}, out = {};
      for (const L of LAYERS) {
        if (!glOn(L.id)) { out[L.id] = []; continue; }
        const [list, ccsOf] = layerSrc(L.id, d);
        out[L.id] = srt((list || []).filter(i => !i.hide && !S.gone.has(i.id) && (ccsOf(i) || []).some(c => ccs.has(c))));
      }
      const own = new Set(out.news.map(i => i.id)); out.actor = out.actor.filter(i => !own.has(i.id));   // a story already listed under News is not listed again
      return out;
    },
    actorsFor(set, inNews) {   // researchers' attributions: actors said to come from these countries, and actors reported to target them
      const pick = m => { const seen = new Map(); for (const cc of set) for (const a of m.get(cc) || []) seen.set(a.n, a); return [...seen.values()].sort((a, b) => (inNews.has(b.n) - inNews.has(a.n)) || ((b.s || []).length - (a.s || []).length) || a.n.localeCompare(b.n)); };
      return { from: pick(GL.byOrigin), to: pick(GL.byTarget) };
    },
    actorChips(list, inNews) {
      const lim = GL.actAll ? 300 : 12;
      return list.slice(0, lim).map(a => { const u = safe(a.u), t = u ? "a" : "span", al = (a.s || []).slice(0, 5).join(", ");
        return `<${t} class="achip${inNews.has(a.n) ? " hot" : ""}"${u ? ` href="${esc(u)}" target="_blank" rel="noopener noreferrer"` : ""} title="${esc((al ? "Also known as " + al + ". " : "") + (inNews.has(a.n) ? "Named in this week's stories." : ""))}">${esc(a.n)}</${t}>`; }).join("")
        + (list.length > lim ? `<button class="btn sm" data-glactall>+${list.length - lim} more</button>` : "");
    },
    rankRow(cc, i, h) {
      const on = GL.sel.has(cc);
      return `<button data-glcc="${cc}" class="${on ? "on" : ""}" aria-pressed="${on}"><span class="rk">${i + 1}</span><span><span class="nm">${esc(glName(cc))}</span><span class="bar"><i style="width:${Math.max(4, Math.round(100 * Math.sqrt(h.n / GL.max)))}%"></i></span></span><span class="n">${h.n}${h.day ? ` · ${h.day} today` : ""}</span></button>`;
    },
    panel() {
      const body = $("#gl-body"); if (!body) return;
      const keep = body.scrollTop, d = S.data || {}, now = Date.now() / 1e3, days = d.news_days || 7;
      const ranked = [...GL.heat].sort((a, b) => b[1].n - a[1].n || b[1].day - a[1].day);
      const inNews = new Set((d.news || []).flatMap(i => (i.ac || []).map(a => a[0])));
      let h = "";
      if (!GL.sel.size) {
        const uni = new Map();
        for (const L of LAYERS) if (glOn(L.id)) { const [list, ccsOf] = layerSrc(L.id, d); for (const i of list || []) if (!i.hide && !S.gone.has(i.id) && (ccsOf(i) || []).length) uni.set(i.id, i); }
        const news = (d.news || []).filter(i => !i.hide), none = news.filter(i => !(i.cc && i.cc.length)).length;
        $("#gl-ph").textContent = "Worldwide"; $("#gl-psub").textContent = "last " + days + " days";
        h = `<div class="gl-stats"><div><b>${uni.size}</b><span>items on the globe</span></div><div><b>${ranked.length}</b><span>countries</span></div><div><b>${[...uni.values()].filter(i => i.ts > now - 86400).length}</b><span>in the last 24 h</span></div></div>
          <div class="gl-h">Hottest places<small>click one, or use the globe</small></div>
          <div class="gl-rank">${ranked.length ? ranked.slice(0, GL.all ? 200 : 12).map(([cc, x], i) => this.rankRow(cc, i, x)).join("") : `<div class="empty sm">${GL.layers.size ? "Nothing names a country yet. The heat fills in as the feeds load." : "No layer is switched on. Switch one on above."}</div>`}</div>
          ${ranked.length > 12 ? `<button class="btn sm gl-more" data-glall>${GL.all ? "Show fewer" : "Show all " + ranked.length}</button>` : ""}
          <div class="gl-note">${none} of ${news.length} news stories name no country (global stories) and are not on the globe. Everything is still on the Dashboard.</div>`;
      } else {
        const ccs = [...GL.sel], set = new Set(ccs), it = this.itemsFor(set), key = glKey();
        const names = ccs.map(glName), title = GL.region && GL.sel.size > 4 ? GL.region : names.length <= 3 ? names.join(", ") : names.length + " countries";
        $("#gl-ph").textContent = title; $("#gl-psub").textContent = "last " + days + " days";
        const uni = new Map(); for (const L of LAYERS) for (const i of it[L.id]) uni.set(i.id, i);
        const day = [...uni.values()].filter(i => i.ts > now - 86400).length, w = GL.web[key], act = this.actorsFor(set, inNews), shown = it.news.slice(0, GL.more);
        const q = `What are the main cyber security threats facing ${names.length <= 3 ? names.join(" and ") : (GL.region || "these countries")} right now, and what should organisations there do about them?`;
        const chips = GL.region && ccs.length > 4 ? `<span class="chip">${esc(GL.region)} · ${ccs.length} countries<button data-glclr aria-label="Clear the region">×</button></span>`
          : ccs.slice(0, 12).map(cc => `<span class="chip">${esc(glName(cc))}<button data-glrm="${cc}" aria-label="Remove ${esc(glName(cc))}">×</button></span>`).join("") + (ccs.length > 12 ? `<span class="mut">+${ccs.length - 12} more</span>` : "");
        const sect = (id, head, sub, body) => glOn(id) && it[id].length ? `<div class="gl-h">${head}<small>${sub}</small></div>${body}` : "";
        const by = LAYERS.filter(L => glOn(L.id) && it[L.id].length).map(L => `${esc(L.name)} ${it[L.id].length}`).join(" · ");
        h = `<div class="gl-sel">${chips}<button class="btn sm" data-glclr>Clear</button></div>
          <div class="gl-stats"><div><b>${uni.size}</b><span>items</span></div><div><b>${day}</b><span>in the last 24 h</span></div><div><b>${act.from.length}</b><span>known actors</span></div></div>
          ${by ? `<div class="gl-by">${by}</div>` : ""}
          <div class="gl-actions"><button class="btn primary sm" data-glweb ${w && w.st === "loading" ? "disabled" : ""} title="Searches Google News for security headlines about ${ccs.length > 4 ? "the four most active of these" : "these"} from the last 30 days (the dashboard never fetches older news)">${w && w.st === "loading" ? "Searching…" : "Web, last 30 days" + (ccs.length > 4 ? " (top 4)" : "")}</button>
            <a class="btn sm" href="#search/${encodeURIComponent(q)}" title="Gemini answers as a security expert and checks the live web">Expert brief ↗</a></div>
          ${glOn("news") ? `<div class="gl-h">News from your feeds<small>${it.news.length ? "newest first, checked by Gemini when it is on" : ""}</small></div>
          ${rows(shown, newsRow, "Nothing in your feeds from the last " + days + " days names " + (ccs.length > 1 ? "these places" : esc(names[0])) + ". Try the web search above: it looks 30 days back.")}
          ${it.news.length > shown.length ? `<button class="btn sm gl-more" data-glmore>Show ${Math.min(40, it.news.length - shown.length)} more of ${it.news.length - shown.length}</button>` : ""}` : ""}
          ${sect("attack", "Reported attacks", "public reports, with a press link", `<div class="gl-list">${it.attack.slice(0, 20).map(listRow).join("")}</div>`)}
          ${sect("ransom", "Ransomware claims", "victims named on leak sites", `<div class="gl-list">${it.ransom.slice(0, 30).map(listRow).join("")}</div>`)}
          ${sect("breach", "Breaches", "from Have I Been Pwned", `<div class="gl-list">${it.breach.slice(0, 20).map(listRow).join("")}</div>`)}
          ${sect("actor", "Actor-linked stories", "name an actor attributed to " + (ccs.length > 1 ? "these places" : esc(names[0])), rows(it.actor.slice(0, 15), newsRow, ""))}
          ${sect("c2", "C2 servers hosted here", "abuse.ch Feodo Tracker", `<div class="gl-list">${it.c2.slice(0, 20).map(listRow).join("")}</div>`)}
          <div class="gl-h">Web, last 30 days<small>${w && w.st === "done" ? esc(w.msg || "") : "open web, best effort"}</small></div><div class="gl-list" id="gl-web">${this.webH(w)}</div>
          ${act.from.length || act.to.length ? `<div class="gl-h">Threat actors<small>attributions by researchers, not proof</small></div><div class="gl-act">
            ${act.from.length ? `<div class="gl-al">Attributed to ${esc(names.length > 2 ? "these places" : names.join(" and "))} <span>${act.from.length}</span></div><div class="gl-chips">${this.actorChips(act.from, inNews)}</div>` : ""}
            ${act.to.length ? `<div class="gl-al">Reported to target ${esc(names.length > 2 ? "these places" : names.join(" and "))} <span>${act.to.length}</span></div><div class="gl-chips">${this.actorChips(act.to, inNews)}</div>` : ""}
            <div class="gl-note">Source: MISP galaxy (CC0), with the Council on Foreign Relations cyber operations tracker. Highlighted names appear in this week's stories.</div></div>` : ""}`;
      }
      body.innerHTML = h; body.scrollTop = keep;
      const cv = $("#gl-cv"); if (cv) cv.setAttribute("aria-label", "Globe of security news by country. Most active: " + (ranked.slice(0, 5).map(([cc, x]) => `${glName(cc)} ${x.n}`).join(", ") || "none yet") + ". The ranked list beside it has the same information.");
    },
    webH(w) {
      if (!w) return `<div class="empty sm">Press “Web, last 30 days” to look for headlines from outside your feeds.</div>`;
      if (w.st === "loading") return `<div class="empty sm">Searching Google News…</div>`;
      if (w.st === "err") return `<div class="empty sm">${esc(w.msg)}</div>`;
      if (!w.items.length) return `<div class="empty sm">${esc(w.msg || "Nothing found.")}</div>`;
      return w.items.map(i => { const u = safe(i.url); return `<${u ? "a" : "div"} class="wi"${u ? ` href="${esc(u)}" target="_blank" rel="noopener noreferrer"` : ""}>${esc(i.title)}<span>${esc(i.src || "")} · ${ago(i.ts)} ago</span></${u ? "a" : "div"}>`; }).join("");
    },
    async webSearch() {
      const key = glKey(); if (!key) return;
      const top = [...GL.sel].sort((a, b) => ((GL.heat.get(b) || {}).n || 0) - ((GL.heat.get(a) || {}).n || 0)).slice(0, 4);
      GL.web[key] = { st: "loading", items: [] }; this.panel();
      try {
        const r = await fetch("/api/geo/news?cc=" + encodeURIComponent(top.join(",")), { headers: { "X-Requested-With": "secdash" }, cache: "no-store" });
        if (r.status === 401) { location.reload(); return; }
        const d = await r.json().catch(() => ({}));
        GL.web[key] = r.ok ? { st: "done", items: d.items || [], msg: d.ok === 2 ? d.msg : (d.items || []).length ? d.msg : "No recent headlines found." } : { st: "err", items: [], msg: d.error || "The lookup failed (" + r.status + ")." };
      } catch (e) { GL.web[key] = { st: "err", items: [], msg: "Could not reach the server." }; }
      if (K.mounted() === "globe" && glKey() === key) this.panel();
    },

    /* ── choosing places ── */
    setSel(ccs, o = {}) {
      GL.sel = new Set(ccs.filter(cc => GL.cn[cc])); GL.region = o.region || ""; GL.more = 40;
      this.chrome(); this.panel(); GL.dirty = true;
      try { history.replaceState(null, "", "#globe" + (GL.sel.size ? "/" + [...GL.sel].slice(0, 30).join(",") : "")); } catch (e) { /* ignore */ }
      if (o.fly !== false && GL.sel.size) this.fly([...GL.sel], o.k);
    },
    pick(cc, add) {
      if (!cc) return;
      if (add || GL.multi) { const s = new Set(GL.sel); s.has(cc) ? s.delete(cc) : s.add(cc); this.setSel([...s], { fly: s.has(cc) }); }
      else this.setSel(GL.sel.size === 1 && GL.sel.has(cc) ? [] : [cc]);
      this.reveal();
    },
    reveal() {   // on a narrow screen the panel sits below the globe: bring it into view after a choice
      if (!matchMedia("(max-width:1100px)").matches || !GL.sel.size) return;
      const el = $(".gl-side"); if (el) el.scrollIntoView({ behavior: glReduced() ? "auto" : "smooth", block: "start" });
    },
    region_(name) {
      if (GL.region === name) return this.setSel([]);
      const ccs = Object.values(GL.cn).filter(c => c.r === name && c.ll).map(c => c.a);
      this.setSel(ccs, { region: name, k: 1 }); this.reveal();
    },
    find(v) {
      v = String(v || "").trim().toLowerCase(); if (!v) return;
      const c = Object.values(GL.cn).find(x => x.n.toLowerCase() === v || x.a.toLowerCase() === v) || Object.values(GL.cn).find(x => x.n.toLowerCase().startsWith(v));
      if (c) { this.setSel(GL.multi ? [...GL.sel, c.a] : [c.a]); $("#gl-find").value = ""; }
    },
    fromHash(p) {
      let s = ""; try { s = decodeURIComponent(p); } catch (e) { s = p; }
      const ccs = s.split(",").map(x => x.trim().toUpperCase()).filter(x => GL.cn[x]);
      if (ccs.length) this.setSel(ccs);
    },
    fly(ccs, k) {   // turn the globe so the choice is in the middle
      const pts = ccs.map(cc => GL.cn[cc]).filter(c => c && c.ll).map(c => [c.ll[1], c.ll[0]]); if (!pts.length) return;
      const to = d3.geoCentroid({ type: "MultiPoint", coordinates: pts }), f = ccs.length === 1 && GL.geo && GL.geo.byCc.get(ccs[0]);
      const kk = k || (f ? Math.max(1.3, Math.min(2.3, 0.35 / (Math.sqrt(d3.geoArea(f) / (4 * Math.PI)) * 1.8))) : 1.25);
      let lon = -to[0]; const cur = GL.rot[0]; while (lon - cur > 180) lon -= 360; while (lon - cur < -180) lon += 360;
      GL.anim = { from: [GL.rot[0], GL.rot[1], GL.k], to: [lon, Math.max(-70, Math.min(70, -to[1])), kk], t0: 0, dur: glReduced() ? 1 : 850 };
    },

    /* ── events ── */
    click(e) {
      const t = e.target.closest("[data-glcc],[data-glreg],[data-glclr],[data-glrm],[data-glweb],[data-glmore],[data-glall],[data-glspin],[data-glmulti],[data-glz],[data-glup],[data-gllayer],[data-glactall]"); if (!t) return;
      const d = t.dataset;
      if (d.glcc) this.pick(d.glcc, e.shiftKey || e.ctrlKey || e.metaKey);
      else if (d.glreg) this.region_(d.glreg);
      else if (d.glclr !== undefined) this.setSel([]);
      else if (d.glrm) this.setSel([...GL.sel].filter(c => c !== d.glrm), { fly: false });
      else if (d.glweb !== undefined) this.webSearch();
      else if (d.glmore !== undefined) { GL.more += 40; this.panel(); }
      else if (d.glall !== undefined) { GL.all = !GL.all; this.panel(); }
      else if (d.gllayer) { if (GL.layers.has(d.gllayer)) GL.layers.delete(d.gllayer); else GL.layers.add(d.gllayer); ls.set("sd_glayers", JSON.stringify([...GL.layers])); this.update(); }
      else if (d.glactall !== undefined) { GL.actAll = !GL.actAll; this.panel(); }
      else if (d.glup !== undefined) { const st = $("#gl-stage"); if (st) st.scrollIntoView({ behavior: glReduced() ? "auto" : "smooth", block: "center" }); }
      else if (d.glspin !== undefined) { GL.spin = !GL.spin; ls.set("sd_gspin", GL.spin ? "1" : "0"); this.chrome(); }
      else if (d.glmulti !== undefined) { GL.multi = !GL.multi; this.chrome(); }
      else if (d.glz) { GL.anim = null; GL.k = Math.max(0.8, Math.min(4, GL.k * (+d.glz > 0 ? 1.3 : 1 / 1.3))); GL.dirty = true; GL.userAt = performance.now(); }
    },
    wire(cv) {
      const ptrs = new Map(); let drag = null, pinch = 0;
      const xy = e => { const r = cv.getBoundingClientRect(); return [e.clientX - r.left, e.clientY - r.top]; };
      cv.addEventListener("pointerdown", e => {
        cv.setPointerCapture(e.pointerId); ptrs.set(e.pointerId, xy(e)); GL.anim = null; GL.userAt = performance.now();
        if (ptrs.size === 1) drag = { x: e.clientX, y: e.clientY, rot: [...GL.rot], moved: false };
        else { drag = null; const [a, b] = [...ptrs.values()]; pinch = Math.hypot(a[0] - b[0], a[1] - b[1]) / GL.k; }
      });
      cv.addEventListener("pointermove", e => {
        const p = xy(e);
        if (ptrs.has(e.pointerId)) ptrs.set(e.pointerId, p);
        GL.userAt = performance.now();
        if (ptrs.size === 2 && pinch) { const [a, b] = [...ptrs.values()]; GL.k = Math.max(0.8, Math.min(4, Math.hypot(a[0] - b[0], a[1] - b[1]) / pinch)); GL.dirty = true; return; }
        if (drag && ptrs.size === 1) {
          const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
          if (!drag.moved && Math.hypot(dx, dy) > 4) { drag.moved = true; $("#gl-stage").classList.add("drag"); GL.hover = null; this.tip(); }
          if (drag.moved) { const s = 57.3 / (GL.proj.scale() || 200); GL.rot = [drag.rot[0] + dx * s, Math.max(-80, Math.min(80, drag.rot[1] - dy * s))]; GL.dirty = true; }
        } else GL.hoverPt = p;
      });
      const up = e => {
        const was = drag; ptrs.delete(e.pointerId); if (ptrs.size < 2) pinch = 0; if (ptrs.size === 0) drag = null;
        $("#gl-stage") && $("#gl-stage").classList.remove("drag");
        if (was && !was.moved && e.type === "pointerup") { const h = this.at(xy(e)); if (h && h.cc) this.pick(h.cc, e.shiftKey || e.ctrlKey || e.metaKey); }
      };
      cv.addEventListener("pointerup", up); cv.addEventListener("pointercancel", up);
      cv.addEventListener("pointerleave", () => { GL.hoverPt = null; GL.hover = null; this.tip(); GL.dirty = true; });
      cv.addEventListener("wheel", e => { e.preventDefault(); GL.anim = null; GL.userAt = performance.now(); GL.k = Math.max(0.8, Math.min(4, GL.k * Math.exp(-e.deltaY * 0.0014))); GL.dirty = true; }, { passive: false });
      cv.addEventListener("keydown", e => {
        const s = 12 / GL.k, m = { ArrowLeft: [s, 0], ArrowRight: [-s, 0], ArrowUp: [0, -s], ArrowDown: [0, s] }[e.key];
        if (m) { e.preventDefault(); GL.anim = null; GL.rot = [GL.rot[0] + m[0], Math.max(-80, Math.min(80, GL.rot[1] + m[1]))]; GL.userAt = performance.now(); GL.dirty = true; }
        else if (e.key === "+" || e.key === "=") { GL.k = Math.min(4, GL.k * 1.2); GL.dirty = true; } else if (e.key === "-") { GL.k = Math.max(0.8, GL.k / 1.2); GL.dirty = true; }
      });
      if (GL.vis) document.removeEventListener("visibilitychange", GL.vis);
      document.addEventListener("visibilitychange", GL.vis = () => { GL.last = 0; });
    },
    size() {
      const st = $("#gl-stage"), cv = GL.cv; if (!st || !cv) return;
      const w = st.clientWidth, h = st.clientHeight, dpr = Math.min(2, window.devicePixelRatio || 1);
      cv.width = Math.max(1, Math.round(w * dpr)); cv.height = Math.max(1, Math.round(h * dpr)); GL.w = w; GL.h = h; GL.dpr = dpr; GL.dirty = true;
    },

    /* ── what is under a pixel ── */
    at(p) {
      if (!GL.ready) return null;
      for (const [cc, pt] of GL.pts) {   // dots for the places too small to see
        if (d3.geoDistance(pt, [-GL.rot[0], -GL.rot[1]]) > Math.PI / 2 - 0.05) continue;
        const q = GL.proj(pt); if (q && Math.hypot(q[0] - p[0], q[1] - p[1]) < 10) return { cc, name: glName(cc) };
      }
      const ll = GL.proj.invert(p); if (!ll || !isFinite(ll[0]) || !isFinite(ll[1])) return null;
      const c = GL.proj([ll[0], ll[1]]); if (!c || Math.hypot(c[0] - p[0], c[1] - p[1]) > 2) return null;   // outside the globe
      for (const f of GL.geo.feats) if (d3.geoContains(f, ll)) return { cc: f.cc, name: f.cc ? glName(f.cc) : (f.properties && f.properties.name) || "" };
      return null;
    },
    tip() {
      const t = $("#gl-tip"); if (!t) return;
      const h = GL.hover, p = GL.hoverPt; if (!h || !h.name || !p) { t.hidden = true; return; }
      const x = GL.heat.get(h.cc);
      const by = x ? LAYERS.filter(L => x.by[L.id]).map(L => `${L.name} ${x.by[L.id]}`).join(" · ") : "";
      t.innerHTML = `<b>${esc(h.name)}</b>` + (x ? `${x.n} item${x.n === 1 ? "" : "s"} in 7 days${x.day ? ` · ${x.day} in 24 h` : ""}<br><span class="mut">${esc(by)}</span>` : `<span class="mut">nothing on the layers switched on</span>`);
      t.hidden = false; t.style.left = Math.min(p[0], (GL.w || 400) - 200) + "px"; t.style.top = p[1] + "px";
    },

    /* ── the frame loop: draws only when something changed, and stops when the page is left ── */
    loop(ts) {
      if (GL.dead || !GL.ctx) return;
      GL.raf = requestAnimationFrame(t => this.loop(t));
      if (document.hidden) { GL.last = 0; return; }
      const dt = GL.last ? Math.min(64, ts - GL.last) : 16; GL.last = ts;
      let busy = false;
      const a = GL.anim;
      if (a) {
        if (!a.t0) a.t0 = ts;
        const t = Math.min(1, (ts - a.t0) / a.dur), e = t < .5 ? 4 * t ** 3 : 1 - (-2 * t + 2) ** 3 / 2;
        GL.rot = [a.from[0] + (a.to[0] - a.from[0]) * e, a.from[1] + (a.to[1] - a.from[1]) * e]; GL.k = a.from[2] + (a.to[2] - a.from[2]) * e;
        if (t >= 1) GL.anim = null; busy = true;
      } else if (GL.spin && !GL.sel.size && !GL.hover && !GL.hoverPt && performance.now() - GL.userAt > 3000 && !glReduced()) { GL.rot = [GL.rot[0] + 0.0045 * dt, GL.rot[1]]; busy = true; }
      if (GL.hoverPt && !a) {   // what is under the pointer, checked once a frame at most
        const h = this.at(GL.hoverPt), same = (h && h.name) === (GL.hover && GL.hover.name);
        if (!same) { GL.hover = h && h.name ? h : null; GL.dirty = true; $("#gl-stage").style.cursor = GL.hover && GL.hover.cc ? "pointer" : ""; }
        this.tip();
      }
      const pulsing = !glReduced() && [...GL.heat.values()].some(h => h.day);
      if (!(GL.dirty || busy || (pulsing && ts - GL.drawAt > 33))) return;
      GL.drawAt = ts; GL.dirty = false; this.draw(ts);
    },
    draw(ts) {
      const c = GL.ctx, P = GL.pal; if (!c || !P || !GL.w) return;
      const w = GL.w, h = GL.h, r0 = Math.min(w, h) / 2 * 0.9, r = r0 * GL.k, cx = w / 2, cy = h / 2;
      GL.proj.scale(r).translate([cx, cy]).rotate([GL.rot[0], GL.rot[1]]);
      c.setTransform(GL.dpr, 0, 0, GL.dpr, 0, 0); c.clearRect(0, 0, w, h);
      const path = GL.path, sphere = { type: "Sphere" };
      const glow = c.createRadialGradient(cx, cy, r * 0.96, cx, cy, r * 1.2); glow.addColorStop(0, P.glow + "66"); glow.addColorStop(1, P.glow + "00");   // the halo
      c.fillStyle = glow; c.beginPath(); c.arc(cx, cy, r * 1.2, 0, 7); c.fill();
      const sea = c.createRadialGradient(cx - r * 0.35, cy - r * 0.4, r * 0.1, cx, cy, r); sea.addColorStop(0, P.ocean1); sea.addColorStop(1, P.ocean2);
      c.fillStyle = sea; c.beginPath(); path(sphere); c.fill();
      c.strokeStyle = P.grat; c.lineWidth = 0.6; c.beginPath(); path(GL.grat); c.stroke();
      for (const f of GL.geo.feats) {   // countries, coloured by heat
        c.fillStyle = (f.cc && GL.fill.get(f.cc)) || P.land; c.beginPath(); path(f); c.fill();
      }
      c.strokeStyle = P.mesh; c.lineWidth = 0.6; c.beginPath(); path(GL.geo.mesh); c.stroke();
      const mark = (cc, col, lw) => { const f = GL.geo.byCc.get(cc); if (!f) return; c.beginPath(); path(f); c.strokeStyle = col; c.lineWidth = lw; c.stroke(); };
      if (GL.hover && GL.hover.cc && !GL.sel.has(GL.hover.cc)) { const f = GL.geo.byCc.get(GL.hover.cc); if (f) { c.fillStyle = P.hov; c.beginPath(); path(f); c.fill(); mark(GL.hover.cc, P.text, 1.2); } }
      for (const cc of GL.sel) { const f = GL.geo.byCc.get(cc); if (f) { c.fillStyle = P.sel; c.beginPath(); path(f); c.fill(); mark(cc, P.h5, 2.2); } }
      const centre = [-GL.rot[0], -GL.rot[1]], moving = !glReduced(), tt = (ts || 0) / 1700;
      const dot = (cc, pt, big) => {   // pulse rings for the last 24 h, a dot for tiny places
        if (d3.geoDistance(pt, centre) > Math.PI / 2 - 0.04) return; const q = GL.proj(pt); if (!q) return; const x = GL.heat.get(cc) || {};
        if (x.day) { const ph = moving ? (tt + (cc.charCodeAt(0) * 7 + cc.charCodeAt(1)) % 10 / 10) % 1 : 0.4; c.beginPath(); c.arc(q[0], q[1], 4 + ph * 17 * Math.sqrt(GL.k), 0, 7); c.strokeStyle = P.h4; c.globalAlpha = (1 - ph) * 0.9; c.lineWidth = 1.6; c.stroke(); c.globalAlpha = 1; }
        if (x.day || big) { c.beginPath(); c.arc(q[0], q[1], big ? 4 : 2.6, 0, 7); c.fillStyle = big ? (GL.fill.get(cc) || P.h4) : P.h5; c.fill(); if (big) { c.strokeStyle = GL.sel.has(cc) ? P.h5 : "rgba(0,0,0,.6)"; c.lineWidth = GL.sel.has(cc) ? 2 : 1; c.stroke(); } }
      };
      const top = [...GL.heat].filter(([, x]) => x.day).sort((a, b) => b[1].day - a[1].day).slice(0, 45);
      for (const [cc] of top) { const ll = GL.cn[cc] && GL.cn[cc].ll; if (ll && !GL.pts.has(cc)) dot(cc, [ll[1], ll[0]], false); }
      for (const [cc, pt] of GL.pts) dot(cc, pt, true);
      c.strokeStyle = P.rim; c.lineWidth = 1; c.beginPath(); path(sphere); c.stroke();   // the rim
    },
  };
  Globe.state = GL;   // for tests
  return Globe;
};
