/* Threat map panel: pure functions that turn the server's evidence (intel.py) into HTML. No network, no AI.
   Every string from the server is escaped; the only links are attack.mitre.org / nvd.nist.gov / ransomware.live and an https reference a reporter gave. */
(function () {
  const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const link = u => (/^https:\/\/(attack\.mitre\.org|nvd\.nist\.gov|www\.ransomware\.live)\//.test(u || "") ? u : "");
  const ref = u => (/^https:\/\//i.test(u || "") && !/\.onion/i.test(u) ? u : "");
  const KIND = { group: "ATT&CK group", software: "ATT&CK software", ransomware: "ransomware.live", cve: "CVE" };
  const HOW = { name: "matched on its exact name", alias: "matched on an exact alias", version: "matched as the name + a version number", id: "exact id" };
  const LAYER = { direct: ["●", "its own techniques"], tool: ["○", "via its tools (software)"], cve: ["◆", "from CVEs reported with it"] };
  const day = t => (t ? new Date(t * 1000).toISOString().slice(0, 10) : "");

  function layerOf(t, ui) { return t.src === "direct" ? "direct" : t.src === "tool" ? "tool" : "cve"; }
  function visible(I, ui) {
    const have = new Map();
    for (const t of I.techniques || []) if (ui.layers[layerOf(t)] !== false) have.set(t.id, Object.assign({}, t, { layer: layerOf(t) }));
    if (ui.layers.cve) for (const t of I.cve_layer || []) if (!have.has(t.id)) have.set(t.id, Object.assign({}, t, { layer: "cve" }));
    return [...have.values()];
  }
  function tech(t, extra) {
    const mark = LAYER[t.layer] ? LAYER[t.layer][0] : "";
    const by = (t.by || []).length ? " · " + (t.layer === "tool" ? "through " : t.layer === "cve" ? "via " : "used by ") + t.by.join(", ") : "";
    const role = (t.role || []).length ? " · " + t.role.join(" + ") : "";
    return `<a class="im-t ${esc(t.layer || "")}" href="${esc(link(t.url))}" target="_blank" rel="noopener noreferrer" title="${esc(t.id + " " + t.name + by + role)}"><i>${mark}</i><b>${esc(t.id)}</b> ${esc(t.name)}</a>`;
  }
  function entityCard(I) {
    const ents = (I.entities || []).map(e => `<li><span class="tag ${e.kind === "cve" ? "cve" : "adv"}">${esc(KIND[e.kind] || e.kind)}</span> ${link(e.url) ? `<a href="${esc(link(e.url))}" target="_blank" rel="noopener noreferrer"><b>${esc(e.name)}</b> ↗</a>` : `<b>${esc(e.name)}</b>`}
      <span class="mut">${esc(HOW[e.how] || e.how)}${e.alias ? ` ('${esc(e.alias)}')` : ""}${e.n_tech != null ? ` · ${e.n_tech} techniques on record` : ""}${(e.aliases || []).length ? ` · also known as ${esc(e.aliases.slice(0, 6).join(", "))}` : ""}</span></li>`).join("");
    const notes = (I.notes || []).map(n => `<li>${esc(n)}</li>`).join("");
    return `<ul class="im-ents">${ents || `<li class="mut">No ATT&amp;CK group, tool or CVE record matches “${esc(I.q)}” exactly.</li>`}</ul>${notes ? `<ul class="im-notes">${notes}</ul>` : ""}`;
  }
  function matrix(I, ui) {
    const vis = visible(I, ui), by = {};
    vis.forEach(t => (t.tactics || []).forEach(a => (by[a] = by[a] || []).push(t)));
    const full = ui.full && ui.fullData ? ui.fullData : null, tacs = I.tactics || [];
    if (!vis.length && !full) return `<p class="mut">No technique to highlight with the layers selected.</p>`;
    const cols = tacs.map(a => {
      const hit = (by[a.s] || []).sort((x, y) => x.id.localeCompare(y.id));
      if (!full && !hit.length) return "";
      let body = "";
      if (full) {
        const hv = new Map(hit.map(t => [t.id, t])), parents = Object.entries(full.tech).filter(([id, v]) => !id.includes(".") && v.t.includes(a.s)).sort((x, y) => x[1].n.localeCompare(y[1].n));
        body = parents.map(([id, v]) => {
          const subs = hit.filter(t => t.id.startsWith(id + "."));
          return (hv.has(id) ? tech(hv.get(id)) : `<a class="im-t dim" href="https://attack.mitre.org/techniques/${esc(id)}/" target="_blank" rel="noopener noreferrer"><b>${esc(id)}</b> ${esc(v.n)}</a>`) + subs.map(t => `<span class="im-sub">${tech(t)}</span>`).join("");
        }).join("");
      } else body = hit.map(t => tech(t)).join("");
      return `<div class="im-col"><h4>${esc(a.n)}<span>${hit.length}</span></h4>${body}</div>`;
    }).join("");
    return `<div class="im-matrix">${cols}</div>`;
  }
  function flow(I, ui) {
    if (I.cve_chain) {
      const c = I.cve_chain, step = (k, title, sub) => `<div class="im-box"><h4>${title}</h4><p class="mut">${sub}</p>${(c[k] || []).map(t => tech(Object.assign({}, t, { layer: "cve" }))).join("") || `<p class="mut">none recorded</p>`}</div>`;
      return `<div class="im-flow">${step("x", "1 · How it is exploited", "the technique an attacker uses against the flaw")}<span class="im-arr">→</span>${step("p", "2 · Immediate result", "what exploiting it gives")}<span class="im-arr">→</span>${step("s", "3 · What follows", "what that access enables")}</div>
        <p class="im-cav">Source: ${esc(I.attack.cve_map)}. These are the Center for Threat-Informed Defense's analyst-made links for this CVE, not a log of any attack.</p>`;
    }
    const vis = visible(I, ui), by = {};
    vis.forEach(t => (t.tactics || []).forEach(a => (by[a] = by[a] || []).push(t)));
    const steps = (I.tactics || []).filter(a => by[a.s] && by[a.s].length);
    if (!steps.length) return `<p class="mut">No technique to draw with the layers selected.</p>`;
    return `<div class="im-flow wrap">${steps.map((a, i) => `${i ? `<span class="im-arr">→</span>` : ""}<div class="im-box"><h4>${esc(a.n)}</h4><p class="mut">${by[a.s].length} technique${by[a.s].length === 1 ? "" : "s"}</p>${by[a.s].sort((x, y) => x.id.localeCompare(y.id)).slice(0, 6).map(t => tech(t)).join("")}${by[a.s].length > 6 ? `<p class="mut">+ ${by[a.s].length - 6} more in the matrix</p>` : ""}</div>`).join("")}</div>
      <p class="im-cav"><b>Read this as ATT&amp;CK's order of tactics, not a story.</b> The boxes follow the framework's column order and show the techniques on record for this name. They are not the sequence of any real intrusion.</p>`;
  }
  function cves(I) {
    if (!(I.cves || []).length) return `<p class="mut">No CVE is reported together with “${esc(I.q)}” in a headline the dashboard holds. Nothing is inferred from the description or from the techniques.</p>`;
    return `<ul class="im-cves">${I.cves.map(c => `<li><a class="chip" href="#search/${encodeURIComponent(c.id)}">${esc(c.id)}</a> <span class="mut">${c.n} headline${c.n === 1 ? "" : "s"}</span>${c.map ? ` <span class="tag cve" title="${esc(I.attack.cve_map)}">${[...new Set([...c.map.x, ...c.map.p, ...c.map.s].map(t => t.id))].length} ATT&amp;CK techniques (CTID)</span>` : ` <span class="mut">not in the CTID mapping</span>`}
      <ul>${c.evidence.map(e => `<li>“${esc(e.t)}” <span class="mut">· ${esc(e.s)}${e.ts ? " · " + day(e.ts) : ""}</span></li>`).join("")}</ul></li>`).join("")}</ul>
      <p class="im-cav"><b>Reported together is not attribution.</b> A headline that names both is a lead. The CVE's own techniques are kept apart from the ones ATT&amp;CK lists for the name (switch them on under Layers).</p>`;
  }

  /* ───── hunting: turn the indicators on screen into queries and a STIX bundle. Pure text, nothing is sent anywhere. ─────
     Indicator values come from outside, so a value is only put into a query if it is strictly a plain address, domain, URL or hash.
     Anything else is skipped and counted: a quote or a newline in a value must never be able to change what a query does. */
  const RX = {
    md5: /^[0-9a-f]{32}$/i, sha256: /^[0-9a-f]{64}$/i,
    domain: /^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$/i,
    url: /^https?:\/\/[^\s"'`\\<>^{}|\x00-\x1f\x7f]{4,500}$/i,
  };
  function v4(s) { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s); return !!m && m.slice(1).every(o => +o <= 255 && String(+o) === o); }
  function hostOf(u) { const m = /^https?:\/\/([^\/:?#]+)/i.exec(u); return m ? m[1].toLowerCase() : ""; }
  function categorize(rows) {
    const c = { ips: [], hosts: [], urls: [], md5: [], sha256: [], skipped: 0 }, add = (a, v) => { if (!a.includes(v)) a.push(v); };
    for (const r of rows || []) {
      const v = String(r.v || "").trim(), t = r.t;
      if (t === "sha256" && RX.sha256.test(v)) add(c.sha256, v.toLowerCase());
      else if (t === "md5" && RX.md5.test(v)) add(c.md5, v.toLowerCase());
      else if (t === "ip" || t === "ip:port") { const ip = v.replace(/:\d{1,5}$/, ""); if (v4(ip)) add(c.ips, ip); else c.skipped++; }
      else if (t === "domain" && RX.domain.test(v)) add(c.hosts, v.toLowerCase());
      else if (t === "url" && RX.url.test(v)) {
        add(c.urls, v); const h = hostOf(v);
        if (v4(h)) add(c.ips, h); else if (RX.domain.test(h) && !r.note) add(c.hosts, h);   // a URL on a popular site is hunted by its full address only
      } else c.skipped++;
    }
    return c;
  }
  const list = (a, q) => a.map(x => q + x + q).join(", ");
  function kql(c) {
    const out = [], w = "| where Timestamp > ago(30d)";
    if (c.ips.length) out.push(`// Defender for Endpoint: connections to listed addresses\nDeviceNetworkEvents\n${w}\n| where RemoteIP in (${list(c.ips, '"')})\n| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort, RemoteUrl\n| order by Timestamp desc`);
    if (c.hosts.length || c.urls.length) out.push(`// Defender for Endpoint: connections to listed domains and URLs\nDeviceNetworkEvents\n${w}\n| where RemoteUrl has_any (${list(c.hosts.concat(c.urls), '"')})\n| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteUrl, RemoteIP\n| order by Timestamp desc`);
    if (c.hosts.length) out.push(`// Microsoft Sentinel: DNS lookups of listed domains\nDnsEvents\n| where TimeGenerated > ago(30d)\n| where Name in~ (${list(c.hosts, '"')})\n| project TimeGenerated, Computer, ClientIP, Name, IPAddresses`);
    if (c.sha256.length) out.push(`// Defender for Endpoint: files with a listed SHA-256\nDeviceFileEvents\n${w}\n| where SHA256 in~ (${list(c.sha256, '"')})\n| project Timestamp, DeviceName, FolderPath, FileName, SHA256, InitiatingProcessFileName\n| order by Timestamp desc`);
    if (c.md5.length) out.push(`// Defender for Endpoint: files with a listed MD5\nDeviceFileEvents\n${w}\n| where MD5 in~ (${list(c.md5, '"')})\n| project Timestamp, DeviceName, FolderPath, FileName, MD5, InitiatingProcessFileName\n| order by Timestamp desc`);
    return out.join("\n\n");
  }
  function spl(c) {
    const out = [], t = "summariesonly=false count min(_time) as first max(_time) as last";
    if (c.ips.length) out.push(`| tstats ${t} from datamodel=Network_Traffic.All_Traffic where All_Traffic.dest_ip IN (${list(c.ips, '"')}) by All_Traffic.src_ip, All_Traffic.dest_ip, All_Traffic.dest_port`);
    if (c.hosts.length) out.push(`| tstats ${t} from datamodel=Network_Resolution.DNS where DNS.query IN (${list(c.hosts, '"')}) by DNS.src, DNS.query`);
    if (c.hosts.length || c.urls.length) out.push(`| tstats ${t} from datamodel=Web.Web where (${[c.hosts.length ? `Web.dest IN (${list(c.hosts, '"')})` : "", c.urls.length ? `Web.url IN (${list(c.urls, '"')})` : ""].filter(Boolean).join(" OR ")}) by Web.src, Web.dest, Web.url`);
    const hs = c.sha256.concat(c.md5);
    if (hs.length) out.push(`| tstats ${t} from datamodel=Endpoint.Filesystem where Filesystem.file_hash IN (${list(hs, '"')}) by Filesystem.dest, Filesystem.file_name, Filesystem.file_hash`);
    return out.length ? `/* Splunk, assuming CIM-mapped data: change the datamodels if yours are named differently. Set the time range to the last 30 days. */\n` + out.join("\n\n") : "";
  }
  /* CrowdStrike Falcon (LogScale CQL). in() takes a list of values and reads * as "anything", so a URL that itself holds * is left out of the command-line search. */
  function cql(c) {
    const out = [], q = a => a.map(x => `"${x}"`).join(", "), show = f => `| table([@timestamp, aid, ComputerName, ${f}], limit=1000)`;
    const urls = c.urls.filter(u => !u.includes("*"));
    if (c.ips.length) out.push(`// connections to listed addresses\n#event_simpleName=NetworkConnectIP4\n| in(field="RemoteAddressIP4", values=[${q(c.ips)}])\n${show("RemoteAddressIP4, RemotePort, ContextProcessId")}`);
    if (c.hosts.length) out.push(`// DNS lookups of listed domains and their subdomains\n#event_simpleName=DnsRequest\n| in(field="DomainName", ignoreCase=true, values=[${q(c.hosts.flatMap(h => [h, "*." + h]))}])\n${show("DomainName, ContextProcessId")}`);
    if (urls.length) out.push(`// processes started with a listed URL on their command line\n#event_simpleName=ProcessRollup2\n| in(field="CommandLine", ignoreCase=true, values=[${q(urls.map(u => `*${u}*`))}])\n${show("FileName, CommandLine, ParentBaseFileName")}`);
    if (c.sha256.length) out.push(`// any event carrying a listed SHA-256\nin(field="SHA256HashData", values=[${q(c.sha256)}])\n${show("#event_simpleName, FileName, FilePath, CommandLine, SHA256HashData")}`);
    if (c.md5.length) out.push(`// any event carrying a listed MD5\nin(field="MD5HashData", values=[${q(c.md5)}])\n${show("#event_simpleName, FileName, FilePath, CommandLine, MD5HashData")}`);
    return out.length ? `// CrowdStrike Falcon, Advanced event search (CQL). Run each block on its own, with the time picker on the last 30 days.\n// Not tested against a live Falcon tenant: check the field names on a short time range first.\n\n` + out.join("\n\n") : "";
  }
  function elastic(c) {
    const out = [];
    if (c.ips.length) out.push(`destination.ip : (${c.ips.map(x => `"${x}"`).join(" or ")})`);
    if (c.hosts.length) out.push(`dns.question.name : (${c.hosts.map(x => `"${x}"`).join(" or ")}) or url.domain : (${c.hosts.map(x => `"${x}"`).join(" or ")})`);
    if (c.urls.length) out.push(`url.full : (${c.urls.map(x => `"${x}"`).join(" or ")})`);
    if (c.sha256.length) out.push(`file.hash.sha256 : (${c.sha256.map(x => `"${x}"`).join(" or ")})`);
    if (c.md5.length) out.push(`file.hash.md5 : (${c.md5.map(x => `"${x}"`).join(" or ")})`);
    return out.length ? `// Kibana (KQL) on ECS fields. Paste each line as its own search, last 30 days.\n` + out.join("\n\n") : "";
  }
  function uuid() {
    try { if (typeof crypto !== "undefined" && crypto.randomUUID) return crypto.randomUUID(); } catch (e) { /* fall through */ }
    return "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx".replace(/[xy]/g, ch => { const r = Math.random() * 16 | 0; return (ch === "x" ? r : (r & 3 | 8)).toString(16); });
  }
  function stix(rows, q, now) {
    const when = (now ? new Date(now) : new Date()).toISOString(), objs = [], seen = new Set();
    for (const r of rows || []) {
      const v = String(r.v || "").trim(), t = r.t; let pat = "", name = "";
      if (t === "sha256" && RX.sha256.test(v)) { pat = `[file:hashes.'SHA-256' = '${v.toLowerCase()}']`; name = "SHA-256 " + v.toLowerCase(); }
      else if (t === "md5" && RX.md5.test(v)) { pat = `[file:hashes.MD5 = '${v.toLowerCase()}']`; name = "MD5 " + v.toLowerCase(); }
      else if ((t === "ip" || t === "ip:port") && v4(v.replace(/:\d{1,5}$/, ""))) { const ip = v.replace(/:\d{1,5}$/, ""); pat = `[ipv4-addr:value = '${ip}']`; name = "IPv4 " + ip; }
      else if (t === "domain" && RX.domain.test(v)) { pat = `[domain-name:value = '${v.toLowerCase()}']`; name = "Domain " + v.toLowerCase(); }
      else if (t === "url" && RX.url.test(v)) { pat = `[url:value = '${v}']`; name = "URL " + v; }
      if (!pat || seen.has(pat)) continue;
      seen.add(pat);
      const o = { type: "indicator", spec_version: "2.1", id: "indicator--" + uuid(), created: when, modified: when, name: name.slice(0, 200), description: `Listed for '${q}': ${r.ev || "see source"}. Source: ${r.src}${r.fam ? ", family " + r.fam : ""}. Exported from Secdash; verify before blocking.`.slice(0, 500),
        indicator_types: ["malicious-activity"], pattern: pat, pattern_type: "stix", valid_from: r.first ? new Date(r.first * 1000).toISOString() : when };
      if (r.c != null) o.confidence = Math.max(0, Math.min(100, +r.c || 0));
      objs.push(o);
    }
    return JSON.stringify({ type: "bundle", id: "bundle--" + uuid(), objects: objs }, null, 2);
  }
  const FORMATS = { kql: ["Defender / Sentinel (KQL)", kql], cql: ["CrowdStrike (CQL)", cql], spl: ["Splunk (CIM)", spl], elastic: ["Elastic (KQL)", elastic] };
  const CREDITS = [
    ["https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules", "Bert-JanP: Hunting Queries & Detection Rules", "free KQL hunting queries for Defender and Sentinel; search it for the technique ids above (BSD-3)"],
    ["https://github.com/Bert-JanP/Open-Source-Threat-Intel-Feeds", "Bert-JanP: Open Source Threat Intel Feeds", "a maintained list of free feeds by type (IP, DNS, URL, hash, CVE) to add to your SIEM (BSD-3)"],
    ["https://github.com/SigmaHQ/sigma", "SigmaHQ: Sigma rules", "vendor-neutral detections tagged with ATT&CK ids (attack.t1059.001)"],
    ["https://github.com/MISP/misp-warninglists", "MISP warninglists", "used here to hide indicators that are not attacker infrastructure"],
    ["https://github.com/center-for-threat-informed-defense/mappings-explorer", "CTID Mappings Explorer", "the CVE → ATT&CK technique mapping used here"],
    ["https://abuse.ch/", "abuse.ch", "ThreatFox, MalwareBazaar and Feodo Tracker, the indicator sources used here"],
  ];
  function hunt(I, ui) {
    const rows = iocRows(Object.assign({}, I, { iocs_low: [] }), Object.assign({}, ui, { low: false })), c = categorize(rows), n = c.ips.length + c.hosts.length + c.urls.length + c.md5.length + c.sha256.length;
    const fmt = ui.hfmt || "kql", cred = `<h3 class="im-h3">Credit and where to go next</h3><ul class="im-cred">${CREDITS.map(([u, t, d]) => `<li><a href="${esc(u)}" target="_blank" rel="noopener noreferrer"><b>${esc(t)}</b> ↗</a> <span class="mut">${esc(d)}</span></li>`).join("")}</ul>`;
    if (!n) return `<p class="mut">No indicator is shown, so there is nothing to hunt with. ${(I.iocs_low || []).length ? "Hidden indicators are not used in queries." : ""}</p>${cred}`;
    const tabs = `<span class="im-fl">${[...Object.entries(FORMATS).map(([k, [l]]) => [k, l]), ["stix", "STIX 2.1"], ["lists", "Plain lists"]].map(([k, l]) => `<button data-act="im-hfmt" data-v="${k}" class="${fmt === k ? "on" : ""}">${esc(l)}</button>`).join("")}</span>`;
    let body;
    if (fmt === "stix") body = stix(rows, I.q); else if (fmt === "lists") body = [["IP addresses", c.ips], ["Domains", c.hosts], ["URLs", c.urls], ["SHA-256", c.sha256], ["MD5", c.md5]].filter(x => x[1].length).map(([l, a]) => `# ${l}\n${a.join("\n")}`).join("\n\n");
    else body = FORMATS[fmt][1](c) || "Nothing of this kind to query.";
    return `<div class="im-tools">${tabs}<span class="grow"></span><button class="btn sm" data-act="im-hcopy">Copy</button><button class="btn sm" data-act="im-hdl">Download</button></div>
      <pre class="im-code" id="im-hbody">${esc(body)}</pre>
      <p class="im-cav"><b>${n} indicator${n === 1 ? "" : "s"}</b> (${c.ips.length} address${c.ips.length === 1 ? "" : "es"}, ${c.hosts.length} domain${c.hosts.length === 1 ? "" : "s"}, ${c.urls.length} URL${c.urls.length === 1 ? "" : "s"}, ${c.sha256.length + c.md5.length} hash${c.sha256.length + c.md5.length === 1 ? "" : "es"}) taken from the table as filtered. Hidden indicators are left out${c.skipped ? `, and ${c.skipped} value${c.skipped === 1 ? "" : "s"} of a kind that cannot be queried safely were skipped` : ""}. Values are checked before they go into a query, so a strange indicator cannot alter it.
      <b>A match is a lead, not a verdict.</b> Addresses change hands quickly: look at the last 30 days, then check who connected, from which process, and what else that machine did. Hashes keep their value; addresses and domains lose it fast.</p>${cred}`;
  }
  function huntText(I, ui) {
    const rows = iocRows(Object.assign({}, I, { iocs_low: [] }), Object.assign({}, ui, { low: false })), c = categorize(rows), f = ui.hfmt || "kql";
    return f === "stix" ? stix(rows, I.q) : f === "lists" ? [["IP addresses", c.ips], ["Domains", c.hosts], ["URLs", c.urls], ["SHA-256", c.sha256], ["MD5", c.md5]].filter(x => x[1].length).map(([l, a]) => `# ${l}\n${a.join("\n")}`).join("\n\n") : (FORMATS[f] || FORMATS.kql)[1](c);
  }
  function iocRows(I, ui) {
    let rows = (I.iocs || []).concat(ui.low ? I.iocs_low || [] : []);
    if (ui.itype && ui.itype !== "all") rows = rows.filter(r => r.t === ui.itype);
    if (ui.isrc && ui.isrc !== "all") rows = rows.filter(r => r.src === ui.isrc);
    return rows.sort((a, b) => (b.first || 0) - (a.first || 0));
  }
  function iocs(I, ui) {
    const all = (I.iocs || []).concat(ui.low ? I.iocs_low || [] : []);
    const types = [...new Set(all.map(r => r.t))].sort(), srcs = [...new Set(all.map(r => r.src))].sort(), rows = iocRows(I, ui), shown = rows.slice(0, 200);
    const msgs = (I.sources || []).filter(s => s.ok !== 1).map(s => `<li class="${s.ok === 0 ? "bad" : ""}"><b>${esc(s.name)}</b> ${esc(s.msg)}</li>`).join("");
    if (!all.length && !I.iocs_hidden) return `<p class="mut">No indicator is labelled “${esc(I.q)}” on the platforms asked.</p>${msgs ? `<ul class="im-notes">${msgs}</ul>` : ""}`;
    const chips = (k, list) => list.length > 1 ? `<span class="im-fl">${["all", ...list].map(x => `<button data-act="im-f" data-k="${k}" data-v="${esc(x)}" class="${(ui[k] || "all") === x ? "on" : ""}">${esc(x)}</button>`).join("")}</span>` : "";
    const hb = I.hidden_by || {}, parts = [hb.benign ? `${hb.benign} not attacker infrastructure` : "", hb.old ? `${hb.old} not seen for 180 days` : "", hb.low ? `${hb.low} low confidence` : ""].filter(Boolean).join(", ");
    return `<div class="im-tools">${chips("itype", types)}${chips("isrc", srcs)}${I.iocs_hidden ? `<button class="btn sm${ui.low ? " on" : ""}" data-act="im-low" title="${esc(parts)}">${ui.low ? "Hide" : "Show"} ${I.iocs_hidden} hidden</button>` : ""}
      <span class="grow"></span><button class="btn sm" data-act="im-copy" data-d="1">Copy defanged</button><button class="btn sm" data-act="im-copy">Copy raw</button><button class="btn sm" data-act="im-csv">CSV</button></div>
      ${!all.length ? `<p class="mut">Every indicator found is hidden by default (see why under “Show hidden”).</p>` : ""}<div class="im-tbl"><table><thead><tr><th>Indicator (defanged)</th><th>Type</th><th>Labelled</th><th>Why it is listed</th><th>Source</th><th>First seen</th></tr></thead><tbody>${shown.map(r => `<tr class="${r.hide ? "hid" : ""}"><td><code>${esc(r.d)}</code></td><td>${esc(r.t)}</td><td>${esc(r.fam || "")}</td><td>${esc(r.ev || "")}${r.c != null ? ` <span class="mut">· ${esc(r.c)}%</span>` : ""}${r.note ? `<div class="im-warn">⚠ ${esc(r.note)}</div>` : ""}${r.hide ? `<div class="im-warn hidwhy">hidden: ${esc(r.why || "")}</div>` : ""}</td><td>${esc(r.src)}${ref(r.ref) ? ` <a href="${esc(ref(r.ref))}" target="_blank" rel="noopener noreferrer" title="the reporter's reference">ref ↗</a>` : ""}</td><td>${esc(day(r.first))}</td></tr>`).join("")}</tbody></table></div>
      <p class="im-cav">${rows.length} indicator${rows.length === 1 ? "" : "s"}${rows.length > 200 ? " (first 200 shown, the copy and CSV buttons take all)" : ""}. Each row says why it is listed. ${I.cve_chain ? `For a CVE only indicators whose reporter tagged exactly “${esc(I.q)}” are listed, which is rare: most CVEs have none.` : `The family label equals “${esc(I.q)}” exactly; nothing is matched by similarity or proximity.`}${parts ? ` Hidden by default: ${esc(parts)}.` : ""}</p>${msgs ? `<ul class="im-notes">${msgs}</ul>` : ""}`;
  }
  function panel(I, ui) {
    if (!I) return "";
    const nT = (I.techniques || []).length, nI = (I.iocs || []).length, nC = (I.cves || []).length, isCve = !!I.cve_chain;
    const views = [["matrix", "ATT&CK matrix", nT], ["flow", "Flow", null], ["iocs", "Indicators", nI], ["hunt", "Hunt", null], ...(isCve ? [] : [["cves", "Reported CVEs", nC]])];
    const layers = isCve || !(I.cve_layer || []).length && !(I.techniques || []).some(t => t.src === "tool") ? "" : `<span class="im-fl"><span class="mut">Layers</span>${["direct", "tool", "cve"].filter(k => k !== "cve" || (I.cve_layer || []).length).filter(k => k !== "tool" || (I.techniques || []).some(t => t.src === "tool")).map(k => `<button data-act="im-layer" data-k="${k}" class="${ui.layers[k] ? "on" : ""}" title="${esc(LAYER[k][1])}"><i>${LAYER[k][0]}</i> ${esc(LAYER[k][1])}</button>`).join("")}</span>`;
    const body = ui.view === "flow" ? flow(I, ui) : ui.view === "iocs" ? iocs(I, ui) : ui.view === "hunt" ? hunt(I, ui) : ui.view === "cves" && !isCve ? cves(I) : matrix(I, ui);
    const fullBtn = ui.view === "matrix" && !isCve ? `<button class="btn sm${ui.full ? " on" : ""}" data-act="im-full" title="Show every technique of the matrix, dimmed, with these highlighted">${ui.full ? "Highlighted only" : "Full matrix"}</button>` : "";
    return `<div class="panel im"><div class="ph"><h2>Threat map</h2><span class="sub">${esc(I.q)} · ATT&amp;CK v${esc(I.attack.version)} · evidence only, no AI</span></div>
      ${entityCard(I)}
      <div class="im-bar"><span class="im-fl">${views.map(([k, n, c]) => `<button data-act="im-view" data-v="${k}" class="${ui.view === k ? "on" : ""}">${esc(n)}${c == null ? "" : ` <i>${c}</i>`}</button>`).join("")}</span>${layers}<span class="grow"></span>${fullBtn}</div>
      <div class="im-body">${body}</div>
      <p class="im-foot">How each link is known: <b>●</b> MITRE ATT&amp;CK lists the technique for the group or tool · <b>○</b> only a tool the group uses is listed with it · <b>◆</b> a CVE → technique mapping by the Center for Threat-Informed Defense · indicators are the platform's own label. Nothing here is sent to an AI.</p></div>`;
  }
  function csv(I, ui) {
    const q = v => { let s = String(v == null ? "" : v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };   // a spreadsheet must never run a cell as a formula
    const rows = iocRows(I, ui);
    return "indicator,defanged,type,label,source,confidence,first_seen,why_listed,hidden\n" + rows.map(r => [r.v, r.d, r.t, r.fam, r.src, r.c == null ? "" : r.c, day(r.first), r.ev, r.hide ? "hidden: " + r.why : ""].map(q).join(",")).join("\n");
  }
  (typeof window !== "undefined" ? window : globalThis).IntelUI = { panel, csv, rows: iocRows, esc, hunt: { categorize, kql, cql, spl, elastic, stix, text: huntText, formats: FORMATS } };
})();
