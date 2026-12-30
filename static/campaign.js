/* "Trace campaign → CVE → IOCs" on the Search page: the server's links (correlate.py, extract.py) as one tickable table, and that table as queries or block lists.
   Every string from the server is escaped. Indicators are only ever text here: nothing in this file links to one or fetches one. */
(function () {
  const U = () => (typeof window !== "undefined" ? window : globalThis).IntelUI;
  const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const web = u => (/^https:\/\//i.test(u || "") && !/\.onion/i.test(u) ? u : "");
  const out = (u, text) => (web(u) ? `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(text)}</a>` : esc(text));
  const day = t => (t ? new Date(t * 1000).toISOString().slice(0, 10) : "");
  const FMT = [["cql", "CrowdStrike (CQL)"], ["kql", "Defender / Sentinel"], ["spl", "Splunk"], ["elastic", "Elastic"], ["stix", "STIX 2.1"], ["block", "Block list"], ["csv", "CSV"]];
  const HOW = { defanged: "report (defanged)", listed: "report (table)", mentioned: "report (in text)", platform: "abuse.ch / feeds" };

  const fresh = () => ({ loading: false, data: null, error: "", pick: null, urls: "", paste: "", ex: null, reading: false, readError: "", tick: {}, fmt: "cql", showLeft: false });
  const offered = st => !st.question && st.q.trim().length >= 3 && !/^\d{1,3}(\.\d{1,3}){3}$/.test(st.q.trim()) && !/^[0-9a-f]{32,64}$/i.test(st.q.trim());

  /* one row per indicator, whether it came from a platform, a report or both. A "legitimate" warning from any of them wins. */
  function rows(c) {
    const map = new Map(), legit = r => /legitimate/.test(r.note || "");
    for (const r of [...((c.data && c.data.iocs) || []), ...((c.ex && c.ex.rows) || [])]) {
      const k = r.t + "|" + String(r.v).toLowerCase(), o = map.get(k);
      if (!o) { map.set(k, Object.assign({}, r, { k, sources: [...new Set(r.sources || [r.src])] })); continue; }
      for (const s of r.sources || [r.src]) if (!o.sources.includes(s)) o.sources.push(s);
      if (legit(r)) Object.assign(o, { sel: false, note: r.note, ev: r.ev });
      else if (!legit(o) && r.sel && !o.sel) Object.assign(o, { sel: true, note: r.note, ev: r.ev, how: r.how, ref: r.ref });
    }
    return [...map.values()].sort((a, b) => (b.sel - a.sel) || b.sources.length - a.sources.length);
  }
  const ticked = (c, r) => (r.k in c.tick ? c.tick[r.k] : !!r.sel);

  function csv(list) {
    const q = v => { let s = String(v == null ? "" : v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; };   // a spreadsheet must never run a cell as a formula
    return "indicator,defanged,type,sources,found_as,note,evidence,reference\n" + list.map(r => [r.v, r.d, r.t, r.sources.join(" + "), r.how, r.note, r.ev, r.ref].map(q).join(",")).join("\n");
  }
  function output(c, q) {
    const H = U().hunt, list = rows(c).filter(r => ticked(c, r)), k = H.categorize(list);
    if (!list.length) return "";
    if (c.fmt === "csv") return csv(list);
    if (c.fmt === "stix") return H.stix(list, q);
    if (c.fmt === "block") return [["IP addresses", k.ips], ["Domains", k.hosts], ["URLs", k.urls], ["SHA-256", k.sha256], ["MD5", k.md5]].filter(x => x[1].length).map(([l, a]) => `# ${l}\n${a.join("\n")}`).join("\n\n")
      + (list.some(r => r.t === "sha1") ? `\n\n# SHA-1\n${list.filter(r => r.t === "sha1" && /^[0-9a-f]{40}$/i.test(r.v)).map(r => r.v.toLowerCase()).join("\n")}` : "");
    return H.formats[c.fmt][1](k) || "Nothing of this kind to query with these indicators.";
  }

  function cveRows(c) {
    const have = new Set(c.data.cves.map(x => x.id));
    const main = c.data.cves.map(x => `<tr><td><button class="chip" data-search="${esc(x.id)}" title="Search this CVE">${esc(x.id)}</button></td>
      <td>${x.kev ? `<span class="pill hot">EXPLOITED</span>${x.kev.ransom ? ' <span class="pill hot">RANSOMWARE</span>' : ""}` : '<span class="mut">not in CISA KEV</span>'}</td>
      <td class="${x.level >= 2 ? "" : "mut"}">${esc(x.why)}${(x.evidence || []).slice(0, 2).map(e => `<div class="cp-ev">${out(e.u, e.t)} <span class="mut">· ${esc(e.s)} ${esc(day(e.ts))}</span></div>`).join("")}</td>
      <td>${(x.exploits || []).slice(0, 3).map(e => `<div>${out(e.u, e.s)}</div>`).join("") || '<span class="mut">none loaded</span>'}</td></tr>`).join("");
    const extra = ((c.ex && c.ex.cves) || []).filter(x => !have.has(x.id)).slice(0, 30);
    return (main ? `<div class="im-tbl"><table><thead><tr><th>CVE</th><th>Status</th><th>Why it is linked</th><th>Exploit code</th></tr></thead><tbody>${main}</tbody></table></div>` : "")
      + (extra.length ? `<p class="cp-more">Also written in what you read: ${extra.map(x => `<button class="chip" data-search="${esc(x.id)}" title="${esc(x.ev || "")}">${esc(x.id)}${x.kev ? " ⚠" : ""}</button>`).join(" ")} <span class="mut">(⚠ = in CISA KEV. A report often names related or older flaws too.)</span></p>` : "");
  }
  function reportRows(c) {
    const list = c.data.reports || [];
    return (list.length ? `<ul class="cp-reports">${list.map(r => `<li><label>${r.fetchable ? `<input type="checkbox" data-act="cp-rep" data-u="${esc(r.u)}" ${c.pick.has(r.u) ? "checked" : ""}>` : '<span class="cp-nobox" title="This link cannot be read directly. Open it, then paste the article\'s own address below.">↗</span>'}
      <span>${out(r.u, r.title)} <span class="mut">· ${esc(r.src)} ${esc(day(r.ts))}${r.research ? " · vendor research" : ""}${r.fetchable ? "" : " · open it yourself"}</span></span></label></li>`).join("")}</ul>` : "")
      + `<div class="cp-inputs"><label><span>Report addresses (articles only, never an indicator), one per line</span><textarea id="cp-urls" rows="3" placeholder="https://vendor.example/research/the-campaign"></textarea></label>
      <label><span>Or paste the indicator table or text</span><textarea id="cp-text" rows="3" placeholder="203.0.113[.]7&#10;evil-domain[.]example&#10;e3b0c442…"></textarea></label></div>
      <div class="cp-bar"><button class="btn sm primary" data-act="cp-read" ${c.reading ? "disabled" : ""}>${c.reading ? "Reading…" : "Get indicators"}</button><span class="mut">Up to 6 pages. Web pages only: for a PDF, paste the table.</span></div>`;
  }
  function readNotes(c) {
    if (c.readError) return `<div class="warn err">${esc(c.readError)}</div>`;
    if (!c.ex) return "";
    return `<ul class="im-notes">${c.ex.docs.map(d => `<li class="${d.error ? "bad" : ""}"><b>${esc(d.title || d.url || "pasted text")}</b> ${d.error ? esc(d.error) : `${d.n} indicator${d.n === 1 ? "" : "s"}`}${d.note ? " · " + esc(d.note) : ""}</li>`).join("")}</ul>`;
  }
  function iocTable(c, q) {
    const all = rows(c), on = all.filter(r => ticked(c, r)).length, left = (c.ex && c.ex.left_out) || [];
    if (!all.length) return `<p class="mut cp-pad">No indicators yet. Tick a report above and press “Get indicators”, or paste the table from it.${left.length ? ` ${left.length} value${left.length === 1 ? " was" : "s were"} left out as not attacker infrastructure.` : ""}</p>`;
    const text = output(c, q);
    return `<div class="im-tools"><b>${on}</b> of ${all.length} ticked <button class="btn sm" data-act="cp-all">Tick all</button><button class="btn sm" data-act="cp-none">Untick all</button><button class="btn sm" data-act="cp-default">Reset</button>${left.length ? `<button class="btn sm${c.showLeft ? " on" : ""}" data-act="cp-left">${left.length} left out</button>` : ""}</div>
      ${c.showLeft && left.length ? `<ul class="im-notes">${left.map(x => `<li><code>${esc(x.v)}</code> ${esc(x.why)}</li>`).join("")}</ul>` : ""}
      <div class="im-tbl cp-tbl"><table><thead><tr><th></th><th>Indicator (defanged)</th><th>Type</th><th>From</th><th>Evidence</th></tr></thead><tbody>${all.slice(0, 400).map(r => `<tr class="${ticked(c, r) ? "" : "off"}"><td><input type="checkbox" data-act="cp-tick" data-k="${esc(r.k)}" ${ticked(c, r) ? "checked" : ""} aria-label="Include ${esc(r.d)}"></td><td><code>${esc(r.d)}</code></td><td>${esc(r.t)}</td>
        <td>${esc(HOW[r.how] || r.how)}<div class="mut">${out(r.ref, r.sources.join(" + "))}</div></td><td>${esc(r.ev || "")}${r.note ? `<div class="im-warn">⚠ ${esc(r.note)}</div>` : ""}</td></tr>`).join("")}</tbody></table></div>
      ${all.length > 400 ? `<p class="mut cp-pad">First 400 shown. Queries and files include every ticked row.</p>` : ""}
      <div class="im-tools"><span class="im-fl">${FMT.map(([k, l]) => `<button data-act="cp-fmt" data-v="${k}" class="${c.fmt === k ? "on" : ""}">${l}</button>`).join("")}</span><span class="grow"></span><button class="btn sm" data-act="cp-copy" ${text ? "" : "disabled"}>Copy</button><button class="btn sm" data-act="cp-dl" ${text ? "" : "disabled"}>Download</button></div>
      <pre class="im-code cp-code">${esc(text || "Tick at least one indicator.")}</pre>
      <p class="im-cav"><b>Read before you block.</b> A ticked row means a source wrote it as an indicator, not that it is safe to block in your network: addresses are reused and shared. Hunt first, check what matched, then block.</p>`;
  }
  function html(st) {
    if (!offered(st)) return "";
    const c = st.camp || (st.camp = fresh());
    const head = `<div class="ph"><h2>Campaign → CVE → IOCs</h2><span class="sub">${c.data ? esc(c.data.q) + " · " : ""}rules only, no AI</span><span class="grow"></span>${c.data ? `<button class="btn sm" data-act="cp-close">Close</button>` : ""}</div>`;
    if (!c.data) return `<div class="panel cp">${head}<div class="cp-start"><span class="mut">The CVEs reported with “${esc(st.q)}”, the reports about it, and one list of indicators you can hunt or block (CrowdStrike, Defender, Splunk, Elastic, STIX).</span>
      <button class="btn sm primary" data-act="cp-trace" ${c.loading ? "disabled" : ""}>${c.loading ? "Tracing…" : "Trace"}</button></div>${c.error ? `<div class="warn err">${esc(c.error)}</div>` : ""}</div>`;
    const notes = (c.data.notes || []).map(n => `<li>${esc(n)}</li>`).join("");
    return `<div class="panel cp">${head}${notes ? `<ul class="im-notes">${notes}</ul>` : ""}
      <h3 class="cp-h">1 · CVEs</h3>${cveRows(c) || '<p class="mut cp-pad">None linked by a headline yet.</p>'}
      <h3 class="cp-h">2 · Reports</h3>${reportRows(c)}${readNotes(c)}
      <h3 class="cp-h">3 · Indicators</h3>${iocTable(c, st.q)}</div>`;
  }

  async function call(url, opts) {
    const r = await fetch(url, opts);
    if (r.status === 401) { location.reload(); throw new Error("signed out"); }
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || "HTTP " + r.status);
    return j;
  }
  async function trace(st, redraw) {
    const c = st.camp; c.loading = true; c.error = ""; redraw();
    try {
      c.data = await call("/api/campaign?q=" + encodeURIComponent(st.q.slice(0, 80)), { cache: "no-store" });
      c.pick = new Set((c.data.reports || []).filter(r => r.fetchable && r.research).slice(0, 4).map(r => r.u));
    } catch (e) { c.error = String(e.message || e); }
    c.loading = false; redraw();
  }
  async function read(st, redraw) {
    const c = st.camp;
    const typed = c.urls.split(/\s+/).map(x => x.trim()).filter(Boolean);
    const urls = [...new Set([...(c.pick || []), ...typed])];
    if (!urls.length && !c.paste.trim()) { c.readError = "Tick a report, paste an article address, or paste the indicator table."; redraw(); return; }
    if (urls.length > 6) { c.readError = `That is ${urls.length} pages: at most 6 at a time.`; redraw(); return; }
    c.reading = true; c.readError = ""; redraw();
    try { c.ex = await call("/api/extract", { method: "POST", headers: { "X-Requested-With": "secdash", "Content-Type": "application/json" }, body: JSON.stringify({ urls, text: c.paste }) }); c.tick = {}; }
    catch (e) { c.readError = String(e.message || e); }
    c.reading = false; redraw();
  }
  const EXT = { cql: "cql", kql: "kql", spl: "spl", elastic: "kql", stix: "json", block: "txt", csv: "csv" };
  function act(d, t, st, redraw, toast) {
    const c = st.camp;
    if (!c) return;
    if (d.act === "cp-trace") return void trace(st, redraw);
    if (d.act === "cp-read") return void read(st, redraw);
    if (d.act === "cp-close") st.camp = fresh();
    else if (d.act === "cp-rep") { if (t.checked) c.pick.add(d.u); else c.pick.delete(d.u); }
    else if (d.act === "cp-tick") c.tick[d.k] = t.checked;
    else if (d.act === "cp-all" || d.act === "cp-none") for (const r of rows(c)) c.tick[r.k] = d.act === "cp-all" && !/legitimate/.test(r.note || "");
    else if (d.act === "cp-default") c.tick = {};
    else if (d.act === "cp-left") c.showLeft = !c.showLeft;
    else if (d.act === "cp-fmt") c.fmt = d.v;
    else if (d.act === "cp-copy") { (navigator.clipboard ? navigator.clipboard.writeText(output(c, st.q)) : Promise.reject()).then(() => toast && toast("Copied"), () => toast && toast("This browser did not allow copying. Use Download.")); return; }
    else if (d.act === "cp-dl") {
      const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([output(c, st.q)], { type: "text/plain" }));
      a.download = "iocs-" + st.q.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 40) + "-" + c.fmt + "." + EXT[c.fmt]; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); return;
    }
    redraw();
  }
  function input(el, st) {
    if (!st || !st.camp) return;
    if (el.id === "cp-urls") st.camp.urls = el.value; else if (el.id === "cp-text") st.camp.paste = el.value;
  }
  (typeof window !== "undefined" ? window : globalThis).CampaignUI = { html, act, input, rows, output, offered, fresh };
})();
