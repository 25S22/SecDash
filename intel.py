"""The threat map: what is KNOWN about a name or a CVE, from sources that say so, with the source named on every link. No AI, no guessing, no fuzzy matching.

Evidence, strongest first:
  attested   MITRE ATT&CK says it (group / software -> technique, group -> software), or the Center for Threat-Informed Defense says it (CVE -> exploitation / impact techniques).
  labelled   a malware-sharing platform (abuse.ch ThreatFox, MalwareBazaar, the Feodo tracker) labels the indicator with that family, and the whole family name equals the name searched.
  reported   a headline from one of your feeds names the entity and the CVE together. Shown with the headline; it does not say the entity used that CVE.
What is never done: matching part of a name (so "nemesis" does not pick up an unrelated tool whose alias is "NemesisGemina"), carrying an actor's techniques over to a CVE or the other way round,
or attributing an indicator because it appeared near a name. Every indicator carries the reason it is listed (ev). Hidden by default but counted, with the reason: ThreatFox confidence below 75, a network indicator not seen for 180 days,
and indicators that are not attacker infrastructure at all (private addresses, public resolvers, sinkholes, top websites, empty files: benign.py)."""
import calendar, json, re, time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlencode

import attack as A
import benign as B

TF_URL, MB_URL = "https://threatfox-api.abuse.ch/api/v1/", "https://mb-api.abuse.ch/api/v1/"
MIN_CONF = 75          # ThreatFox confidence (0-100) shown by default
MAX_IOCS, MAX_NAMES = 300, 8
STALE_DAYS = 180       # a network indicator (address, domain, URL) not seen for this long is probably dead; a file hash never expires
NETWORK = ("ip", "ip:port", "domain", "url")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.I)


def defang(v, t=""):
    v = str(v)
    if re.match(r"(?i)^https?://", v):
        v = re.sub(r"(?i)^http", "hxxp", v, count=1)
    return v.replace(".", "[.]") if t in ("url", "domain", "ip:port", "ip", "") and not re.fullmatch(r"[0-9a-fA-F]{32,64}", v) else v


def _ts(s):
    try:
        return calendar.timegm(time.strptime(str(s)[:19], "%Y-%m-%d %H:%M:%S")) if s else 0   # abuse.ch times are UTC
    except (ValueError, TypeError):
        return 0


def _names_for(q, ents, rl):
    """The names an indicator platform may know this entity by: what was typed, the matched entities' own names and aliases, the ransomware group's names. Whole names only."""
    out = {}
    def add(n):
        n = " ".join(str(n).split())
        if 3 <= len(n) <= 40 and A.fold(n) and A.fold(n) not in out:
            out[A.fold(n)] = n
    add(q)
    for e in ents:
        add(e["name"])
        for a in e.get("aliases", []):
            add(a)
    if rl:
        add(rl.get("name", ""))
        for a in rl.get("alt", []):
            add(a)
    return list(out.values())[:MAX_NAMES]


# ───────────── indicator platforms (every call is exact-name only) ─────────────
def _tf(ctx, body):
    return json.loads(ctx.post(TF_URL, {"Auth-Key": ctx.abusech_key, "Content-Type": "application/json"}, json.dumps(body).encode()))


def tf_family(ctx, name):
    """ThreatFox labels (slug, printable) whose WHOLE name or alias is `name`. get_label is a fuzzy search on their side: anything that is not an exact match is dropped here."""
    d = _tf(ctx, {"query": "get_label", "malware": name})
    if d.get("query_status") != "ok":
        return []
    want, out = A.fold(name), []
    for x in d.get("data") or []:
        names = {A.fold(x.get("malware_printable")), A.fold(str(x.get("malware", "")).split(".", 1)[-1])} | {A.fold(a) for a in str(x.get("malware_alias") or "").split(",")}
        if want in names and want:
            out.append((x["malware"], x.get("malware_printable") or x["malware"]))
    return out


def _ref(u):
    """A reporter's reference link is kept only if it is https and not a hidden-service address (never a link to a criminal site or a plain-http page)."""
    u = str(u or "").strip()
    return u[:300] if u.lower().startswith("https://") and ".onion" not in u.lower() and " " not in u else ""


def tf_iocs(ctx, slug, printable, limit=200):
    d = _tf(ctx, {"query": "malwareinfo", "malware": slug, "limit": limit})
    if d.get("query_status") != "ok":
        return []
    rows = []
    for x in d.get("data") or []:
        if x.get("malware") != slug or not x.get("ioc"):
            continue
        t = str(x.get("ioc_type") or "")
        t = {"md5_hash": "md5", "sha256_hash": "sha256"}.get(t, t)
        rows.append({"v": x["ioc"], "d": defang(x["ioc"], t), "t": t, "fam": printable, "src": "ThreatFox", "c": int(x.get("confidence_level") or 0), "first": _ts(x.get("first_seen")),
                     "last": _ts(x.get("last_seen")), "ref": _ref(x.get("reference")), "tags": [str(t)[:30] for t in (x.get("tags") or [])][:6], "ev": f"ThreatFox label is exactly '{printable}'"})
    return rows


def tf_tag(ctx, cve, limit=200):
    """Indicators ThreatFox reporters tagged with exactly this CVE id."""
    d = _tf(ctx, {"query": "taginfo", "tag": cve, "limit": limit})
    if d.get("query_status") != "ok":
        return []
    rows = []
    for x in d.get("data") or []:
        if cve.upper() not in {str(t).upper() for t in (x.get("tags") or [])} or not x.get("ioc"):
            continue
        t = {"md5_hash": "md5", "sha256_hash": "sha256"}.get(str(x.get("ioc_type") or ""), str(x.get("ioc_type") or ""))
        rows.append({"v": x["ioc"], "d": defang(x["ioc"], t), "t": t, "fam": x.get("malware_printable") or "", "src": "ThreatFox", "c": int(x.get("confidence_level") or 0), "first": _ts(x.get("first_seen")),
                     "last": _ts(x.get("last_seen")), "ref": _ref(x.get("reference")), "tags": [str(t)[:30] for t in (x.get("tags") or [])][:6], "ev": f"its reporter tagged it {cve} on ThreatFox"})
    return rows


def mb_samples(ctx, name, limit=200):
    """MalwareBazaar samples whose signature is exactly this family name."""
    d = json.loads(ctx.post(MB_URL, {"Auth-Key": ctx.abusech_key, "Content-Type": "application/x-www-form-urlencoded"}, urlencode({"query": "get_siginfo", "signature": name, "limit": limit}).encode()))
    if d.get("query_status") != "ok":
        return [], d.get("query_status")
    rows = []
    for x in d.get("data") or []:
        if A.fold(x.get("signature")) != A.fold(name) or not x.get("sha256_hash"):
            continue
        rows.append({"v": x["sha256_hash"], "d": x["sha256_hash"], "t": "sha256", "fam": x.get("signature"), "src": "MalwareBazaar", "c": None, "first": _ts(x.get("first_seen")), "last": _ts(x.get("last_seen")), "ref": "",
                     "tags": [str(t)[:30] for t in (x.get("tags") or [])][:6], "file": str(x.get("file_name") or "")[:80], "ftype": str(x.get("file_type") or "")[:12], "ev": f"MalwareBazaar signature is exactly '{x.get('signature')}'"})
    return rows, "ok"


def mb_tag(ctx, cve, limit=200):
    """MalwareBazaar samples whose reporter tagged them with exactly this CVE id (typically documents and files built to exploit it)."""
    d = json.loads(ctx.post(MB_URL, {"Auth-Key": ctx.abusech_key, "Content-Type": "application/x-www-form-urlencoded"}, urlencode({"query": "get_taginfo", "tag": cve, "limit": limit}).encode()))
    if d.get("query_status") != "ok":
        return [], d.get("query_status")
    rows = []
    for x in d.get("data") or []:
        if cve.upper() not in {str(t).upper() for t in (x.get("tags") or [])} or not x.get("sha256_hash"):
            continue
        rows.append({"v": x["sha256_hash"], "d": x["sha256_hash"], "t": "sha256", "fam": x.get("signature") or "", "src": "MalwareBazaar", "c": None, "first": _ts(x.get("first_seen")), "last": _ts(x.get("last_seen")), "ref": "",
                     "tags": [str(t)[:30] for t in (x.get("tags") or [])][:6], "file": str(x.get("file_name") or "")[:80], "ftype": str(x.get("file_type") or "")[:12], "ev": f"its reporter tagged it {cve} on MalwareBazaar"})
    return rows, "ok"


def local_iocs(ctx, names):
    """Entries of the dashboard's own IOC feeds (Feodo C2, ThreatFox) whose family label is exactly one of the names."""
    want = {A.fold(n) for n in names}
    rows = []
    for it in ctx.items():
        m = it.get("m") or {}
        fam = m.get("malware")
        if it.get("sec") != "ioc" or not fam or A.fold(fam) not in want or not m.get("ioc"):
            continue
        t = {"c2": "ip:port", "url": "url"}.get(it.get("kind"), str(m.get("ioc_type") or "ioc"))
        rows.append({"v": m["ioc"], "d": defang(m["ioc"], t), "t": t, "fam": fam, "src": it.get("src", "feed"), "c": m.get("conf"), "first": it.get("ts", 0), "last": 0, "ref": "", "tags": [], "ev": f"{it.get('src', 'feed')} lists it with the family '{fam}'"})
    return rows


# ───────────── the map ─────────────
def build(q, ctx):
    q = " ".join(str(q).split())
    cve = q.upper() if CVE_RE.match(q) else ""
    out = {"q": q, "entities": [], "near": [], "techniques": [], "software": [], "groups": [], "cves": [], "cve_layer": [], "iocs": [], "iocs_hidden": 0, "sources": [], "notes": [],
           "attack": {"version": A.D["meta"].get("attack", ""), "modified": A.D["meta"].get("attack_modified", ""), "cve_map": A.D["meta"].get("cve_map", "")}, "tactics": [{"s": t["s"], "n": t["n"], "id": t["id"]} for t in A.D["tactics"]]}
    ents, rl = [], None
    if cve:
        out["entities"].append({"kind": "cve", "id": cve, "name": cve, "how": "id", "url": "https://nvd.nist.gov/vuln/detail/" + cve})
        m = A.cve_map(cve)
        if m:
            out["cve_chain"] = dict(m, id=cve)
            seen = {}
            for role, key in (("exploitation", "x"), ("primary impact", "p"), ("secondary impact", "s")):
                for t in m[key]:
                    e = seen.setdefault(t["id"], dict(t, src="cve", by=[cve], role=[]))
                    if role not in e["role"]:
                        e["role"].append(role)
            out["techniques"] = list(seen.values())
        else:
            out["notes"].append(f"{cve} is not in the Center for Threat-Informed Defense's CVE-to-ATT&CK mapping ({len(A.D['cve'])} CVEs), so no technique is shown for it. Nothing is guessed from its description.")
    else:
        r = A.resolve(q)
        ents = r["match"]
        out["entities"] = ents   # the same list on purpose: n_tech set below shows in the output
        out["near"] = r["near"]
        try:
            rl = ctx.ransom_group(q)
        except Exception as e:   # the group profile is a bonus; the map never depends on it
            rl = None
            out["sources"].append({"name": "ransomware.live", "ok": 0, "msg": f"{type(e).__name__}"})
        n_att = len(ents)
        if rl:
            out["entities"].append({"kind": "ransomware", "id": rl["name"], "name": rl["name"], "how": "name", "aliases": rl.get("alt", [])[:8], "url": rl.get("url", ""), "src": "ransomware.live"})
        tech = {}
        for e in [x for x in ents if x["kind"] in ("group", "software")]:   # a ransomware.live entry has no ATT&CK record
            p = A.profile(e["kind"], e["id"])
            for t in p["techniques"]:
                x = tech.setdefault(t["id"], dict(t, by=[], src=t["src"]))
                x["by"] = sorted(set(x["by"]) | {e["name"]} | set(t["by"]))
                if t["src"] == "direct":
                    x["src"] = "direct"
            e["n_tech"] = len(p["techniques"])
            if e["kind"] == "group":
                out["software"] += [dict(s, group=e["name"]) for s in p["software"]]
            else:
                out["groups"] += [dict(g, software=e["name"]) for g in p["groups"]]
        out["techniques"] = sorted(tech.values(), key=lambda t: t["id"])
        if not n_att:
            out["notes"].append(f"MITRE ATT&CK has no group or tool named '{q}'" + (" (ransomware.live lists it, but publishes no technique list for it)." if rl else ".") + " No technique is shown: nothing is guessed from similar names.")
        if out["near"]:
            out["notes"].append("Names that only CONTAIN the search and were NOT used: " + ", ".join(f"{n['name']} (alias '{n['via']}')" if n["via"] != n["name"] else n["name"] for n in out["near"]) + ".")
        # CVEs: only those a headline names together with the entity, shown with the headline (evidence 'reported')
        names = {A.norm(q)} | {A.norm(e["name"]) for e in ents} | ({A.norm(rl["name"])} if rl else set())
        rx = re.compile(r"(?<![A-Za-z0-9])(?:" + "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True) if len(n) >= 3) + r")(?![A-Za-z0-9])", re.I) if names else None
        found = {}
        for it in ctx.items() if rx else []:
            if it.get("sec") != "news" or it.get("hide") or it.get("junk") or not it.get("cves") or not rx.search(it.get("title", "")):
                continue
            for c in it["cves"]:
                found.setdefault(c.upper(), []).append({"t": it["title"][:160], "s": it.get("src", ""), "u": it.get("url", ""), "ts": it.get("ts", 0)})
        cves = []
        for c, ev in sorted(found.items(), key=lambda kv: (-len(kv[1]), -max(e["ts"] for e in kv[1])))[:12]:
            cm = A.cve_map(c)
            cves.append({"id": c, "evidence": sorted(ev, key=lambda e: -e["ts"])[:3], "n": len(ev), "map": cm})
        out["cves"] = cves
        layer = {}
        for c in cves:
            for key in ("x", "p", "s"):
                for t in (c["map"] or {}).get(key, []):
                    e = layer.setdefault(t["id"], dict(t, src="cve", by=[]))
                    if c["id"] not in e["by"]:
                        e["by"].append(c["id"])
        out["cve_layer"] = sorted(layer.values(), key=lambda t: t["id"])
    # ── indicators ──
    rows, names = [], _names_for(q, ents, rl) if not cve else []
    jobs = []
    if ctx.abusech_key:
        if cve:
            jobs.append(("ThreatFox", lambda: ("ThreatFox", tf_tag(ctx, cve), "ok")))
            jobs.append(("MalwareBazaar", lambda: ("MalwareBazaar",) + mb_tag(ctx, cve)))
        for n in names:
            jobs.append(("ThreatFox", lambda n=n: ("ThreatFox", [r for slug, pr in tf_family(ctx, n) for r in tf_iocs(ctx, slug, pr)], "ok")))
            jobs.append(("MalwareBazaar", lambda n=n: ("MalwareBazaar",) + mb_samples(ctx, n)))
        with ThreadPoolExecutor(min(6, max(1, len(jobs)))) as ex:
            futs = [(lbl, ex.submit(fn)) for lbl, fn in jobs]
            agg = {}
            for lbl, f in futs:
                a = agg.setdefault(lbl, {"name": lbl, "ok": 1, "msg": ""})
                try:
                    src, got, status = f.result(timeout=40)
                    rows += got
                    if status not in ("ok", "signature_not_found", "no_results") and not a["msg"]:
                        a.update(ok=0, msg=str(status)[:60])   # abuse.ch's own status word, e.g. unauthorized
                except Exception as e:
                    a.update(ok=0, msg=(f"HTTP {e.status}" if getattr(e, "status", None) else type(e).__name__))
            out["sources"] += list(agg.values())
    else:
        out["sources"].append({"name": "abuse.ch (ThreatFox, MalwareBazaar)", "ok": 2, "msg": "set ABUSECH_AUTH_KEY (free at abuse.ch) to look up indicators"})
    if not cve:
        rows += local_iocs(ctx, names)
    seen, uniq = set(), []
    for r in sorted(rows, key=lambda r: (-(r["c"] if r["c"] is not None else 100), -r["first"])):
        k = (r["v"].lower(), r["src"] == "MalwareBazaar")
        if k not in seen:
            seen.add(k); uniq.append(r)
    now = getattr(ctx, "now", None) or time.time()
    keep, hidden = [], []
    for r in uniq:   # why a row is hidden (first reason wins): not attacker infrastructure, not seen for a long time, low confidence. Hidden rows are counted and can be shown.
        why, hide = B.check(r["v"], r["t"])
        if hide:
            r["why"] = why; r["hide"] = "benign"
        elif r["t"] in NETWORK and (r["last"] or r["first"]) and now - (r["last"] or r["first"]) > STALE_DAYS * 86400:
            r["why"] = f"not seen for over {STALE_DAYS} days"; r["hide"] = "old"
        elif r["c"] is not None and r["c"] < MIN_CONF:
            r["why"] = f"ThreatFox confidence {r['c']}% is under {MIN_CONF}%"; r["hide"] = "low"
        else:
            if why:
                r["note"] = why
            keep.append(r); continue
        hidden.append(r)
    out["iocs_hidden"] = len(hidden)
    out["hidden_by"] = {k: sum(1 for r in hidden if r["hide"] == k) for k in ("benign", "old", "low")}
    out["iocs_low"] = hidden[:MAX_IOCS]   # name kept for the page: every hidden row, each with its reason
    out["iocs"] = sorted(keep, key=lambda r: -r["first"])[:MAX_IOCS]
    if ctx.abusech_key and not out["iocs"] and not out["iocs_low"] and all(s["ok"] == 1 for s in out["sources"]):
        out["notes"].append("abuse.ch has no indicators labelled " + (cve if cve else "'" + q + "'") + (" (the whole family name has to match)" if not cve else " (reporters tag a CVE rarely: most CVEs have no indicator of their own)") + ". Nothing is shown rather than a look-alike.")
    return out
