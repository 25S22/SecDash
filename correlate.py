"""Join up what the dashboard already holds. Plain rules: no AI, and every link says why it is there.

campaign()       a campaign or malware name (or a CVE) -> the CVEs that headlines name with it -> reports worth reading
platform_iocs()  those CVEs -> indicators that reporters tagged with them on abuse.ch
case_sections()  one ransomware claim -> news naming the victim and the group, CVEs reported with the group, its other claims, its ATT&CK techniques
A headline naming two things together is a lead to read, not proof that one did the other, and each link is worded that way."""
import re, time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

import attack as A
import benign as B
import intel as I
import relevance as RL

_CVE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
MAX_CVES, MAX_REPORTS = 12, 15
ROUNDUP = 5   # an article naming more CVEs than this is a round-up: it says nothing about which one belongs to what

# publishers that usually carry their own indicator tables: listed first, never trusted more than that
RESEARCH = ("acronis.com", "forescout.com", "talosintelligence.com", "paloaltonetworks.com", "microsoft.com", "cloud.google.com", "sentinelone.com", "crowdstrike.com", "rapid7.com", "huntress.com",
            "sophos.com", "trendmicro.com", "checkpoint.com", "securelist.com", "welivesecurity.com", "elastic.co", "fortinet.com", "volexity.com", "zscaler.com", "cisa.gov", "thedfirreport.com",
            "sekoia.io", "proofpoint.com", "watchtowr.com", "horizon3.ai", "wiz.io", "akamai.com", "cloudflare.com", "bitdefender.com", "security.com", "greynoise.io", "censys.com", "trellix.com")
NOT_A_REPORT = ("news.google.com", "reddit.com", "news.ycombinator.com", "twitter.com", "x.com", "youtube.com", "nvd.nist.gov", "cve.org")   # an address that does not hand back the article itself


def _key(title):
    return re.sub(r"[\W_]+", "", str(title).lower())[:90]


def _host(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _on(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def _ev(it):
    return {"t": it.get("title", "")[:180], "s": it.get("src", ""), "u": it.get("url", ""), "ts": it.get("ts", 0)}


def campaign(q, items):
    q = " ".join(str(q).replace('"', " ").split())
    cve = q.upper() if _CVE.fullmatch(q) else ""
    rx = RL.word_rx(q.lower())
    hits, seen = [], set()
    for it in items:
        if it.get("sec") not in ("news", "exploit") or it.get("junk"): continue
        title = it.get("title", "")
        if cve:
            in_title = cve in title.upper()
            if not (in_title or cve in (it.get("cves") or [])): continue
        else:
            in_title = bool(rx.search(title.lower()))
            if not (in_title or rx.search(it.get("desc", "").lower())): continue
        k = (it.get("src"), _key(title))
        if k in seen: continue
        seen.add(k); hits.append((it, in_title))
    found = {}
    for it, in_title in hits:
        cves = it.get("cves") or []
        if cve or not cves or len(cves) > ROUNDUP: continue
        titled = {c.upper() for c in _CVE.findall(it.get("title", ""))}
        for c in cves:
            if in_title and c in titled: level, why = 3, "one headline names both"
            elif in_title: level, why = 2, "the headline names it and the summary names the CVE"
            elif len(cves) <= 2: level, why = 1, "only a summary names both: the headline is about something else"
            else: continue
            e = found.setdefault(c, {"id": c, "level": 0, "why": "", "evidence": []})
            if level > e["level"]: e["level"], e["why"] = level, why
            e["evidence"].append(dict(_ev(it), level=level))
    if cve:
        found[cve] = {"id": cve, "level": 3, "why": "the CVE you asked for", "evidence": [dict(_ev(it), level=3) for it, _ in hits[:6]]}
    strong = any(e["level"] >= 2 for e in found.values())
    rows = sorted(found.values(), key=lambda e: (-e["level"], -len({x["s"] for x in e["evidence"]}), e["id"]))[:MAX_CVES]
    for e in rows:
        e["sel"] = e["level"] >= 2 or not strong
        e["n"] = len(e["evidence"])
        e["evidence"] = sorted(e["evidence"], key=lambda x: (-x["level"], -x["ts"]))[:4]
        e["kev"], e["exploits"] = None, []
        for it in items:
            if it.get("sec") != "exploit" or e["id"] not in (it.get("cves") or []): continue
            m = it.get("m") or {}
            if it.get("kind") == "itw":
                e["kev"] = {"due": m.get("due", ""), "ransom": bool(m.get("ransom"))}
            elif it.get("url") and len(e["exploits"]) < 5 and it["url"] not in [x["u"] for x in e["exploits"]]:
                e["exploits"].append({"k": it.get("kind", ""), "s": it.get("src", ""), "t": it.get("title", "")[:140], "u": it["url"]})
        e["map"] = A.cve_map(e["id"])
    reports, urls = [], set()
    for it, in_title in hits:
        u = it.get("url", "")
        if it.get("sec") != "news" or not u.startswith(("http://", "https://")): continue
        k = _key(it.get("title", ""))
        if u in urls or k in urls: continue
        urls.update((u, k))
        h = _host(u)
        reports.append({"title": it.get("title", "")[:180], "src": it.get("src", ""), "u": u, "ts": it.get("ts", 0), "fetchable": u.startswith("https://") and not _on(h, NOT_A_REPORT),
                        "research": _on(h, RESEARCH), "titled": in_title})
    reports.sort(key=lambda r: (not r["fetchable"], not r["research"], not r["titled"], -r["ts"]))
    notes = []
    if not hits:
        notes.append(f"Nothing loaded right now mentions '{q}'. Paste a report's address or its indicator table below.")
    elif not rows:
        notes.append(f"No headline or summary names a CVE together with '{q}'. Read a report below: the CVE ids written in it are listed.")
    return {"q": q, "cve": cve, "cves": rows, "reports": reports[:MAX_REPORTS], "mentions": len(hits), "notes": notes}


def platform_iocs(ctx, cves, is_cve):
    """Indicators reporters tagged with these CVE ids on ThreatFox / MalwareBazaar. Returns (rows, notes)."""
    if not ctx.abusech_key:
        return [], ["Set ABUSECH_AUTH_KEY (free at abuse.ch) to also look up indicators that reporters tagged with these CVEs."]
    jobs, rows, notes = [], [], []
    for c in cves[:6]:
        jobs.append(("ThreatFox", c, lambda c=c: I.tf_tag(ctx, c)))
        jobs.append(("MalwareBazaar", c, lambda c=c: I.mb_tag(ctx, c)[0]))
    if not jobs: return [], []
    with ThreadPoolExecutor(min(6, len(jobs))) as pool:
        futs = [(label, c, pool.submit(fn)) for label, c, fn in jobs]
        for label, c, f in futs:
            try:
                rows += [dict(r, cve=c) for r in f.result(timeout=40)]
            except Exception as e:
                notes.append(f"{label} did not answer for {c} ({type(e).__name__}).")
    return [r for r in (ioc_row(r, "" if is_cve else f"tagged {r['cve']}: another campaign may be using the same flaw") for r in rows) if r], notes


def ioc_row(r, doubt=""):
    """An intel.py indicator as a table row. None when it cannot be attacker infrastructure. `doubt` leaves it unticked and says why."""
    why, hide = B.check(r["v"], r["t"])
    if hide: return None
    note = why
    if r.get("c") is not None and r["c"] < I.MIN_CONF: note = f"ThreatFox confidence is only {r['c']}%"
    elif r["t"] in I.NETWORK and (r.get("last") or r.get("first")) and time.time() - (r.get("last") or r.get("first")) > I.STALE_DAYS * 86400: note = f"not seen for over {I.STALE_DAYS} days"
    stale = note != why
    return {"v": r["v"], "d": r.get("d") or I.defang(r["v"], r["t"]), "t": r["t"], "how": "platform", "sel": not (stale or doubt), "note": note or doubt, "ev": r.get("ev", ""), "src": r.get("src", ""),
            "ref": r.get("ref", ""), "fam": r.get("fam", ""), "c": r.get("c"), "first": r.get("first", 0), "last": r.get("last", 0), "tags": r.get("tags", [])}


# ───────────── one ransomware claim ─────────────
_INCIDENT = re.compile(r"ransom|extort|leak site|data leak|cyber|breach|hack|stolen|stole|encrypt|attack|victim", re.I)
_SUFFIX = re.compile(r"[,.]?\s*\b(incorporated|inc|llc|llp|ltd|limited|gmbh|corporation|corp|company|plc|sarl|srl|pvt|private)\b\.?", re.I)
_PLAIN_WORDS = {"space", "cactus", "everest", "medusa", "royal", "hunters", "cloak", "global", "chaos", "nova", "money", "dragon", "embargo", "kraken", "anubis", "safepay", "interlock", "warlock"}


def _exact(word):
    return re.compile(r"(?<![a-z0-9])" + re.escape(word.lower()) + r"(?![a-z0-9])")


def names_group(grp, title, desc=""):
    """A group name is often an ordinary word (Play, INC, Akira): a short or common one must sit next to 'ransomware', 'gang' or 'group'."""
    g, t = grp.lower().strip(), str(title).lower()
    if len(g) < 3 or not _exact(g).search(t): return False
    if len(g) <= 5 or g in _PLAIN_WORDS:
        e = re.escape(g)
        return bool(re.search(rf"(?<![a-z0-9]){e}(?![a-z0-9])[\s\-]{{0,3}}(?:ransomware|ransom|gang|group)|ransomware (?:gang |group |crew |actors? )?(?:known as |called )?{e}(?![a-z0-9])", t + " \n " + str(desc).lower()))
    return bool(_INCIDENT.search(t + " " + str(desc)))


def names_victim(victim, site, title, desc=""):
    text = str(title) + " \n " + str(desc)
    if not _INCIDENT.search(text): return False
    if site and _exact(site).search(text.lower()): return True
    name = " ".join(_SUFFIX.sub("", str(victim)).split()).strip(" .,-")
    if len(name) < 4 or "*" in name or name.isdigit(): return False
    if " " not in name and len(name) < 8:   # one short word: it must be written the same way, in the headline
        return bool(re.search(r"(?<![A-Za-z0-9])" + re.escape(name) + r"(?![A-Za-z0-9])", str(title)))
    return bool(_exact(name).search(text.lower()))


def _sec(name, facts=(), lists=None, links=()):
    return {"name": name, "ok": True, "note": "", "facts": [list(f) for f in facts], "lists": lists or {}, "links": [list(l) for l in links]}


def case_sections(item, items):
    m = item.get("m") or {}
    grp, victim, site = str(m.get("grp") or ""), item.get("title", ""), str(m.get("site") or "")
    grp = "" if grp == "?" else grp
    news = [i for i in items if i.get("sec") == "news" and not i.get("junk")]
    out, seen = [], set()
    about, grp_news = [], []
    for i in news:
        k = _key(i.get("title", ""))
        if k in seen: continue
        seen.add(k)
        if names_victim(victim, site, i.get("title", ""), i.get("desc", "")): about.append(i)
        if grp and names_group(grp, i.get("title", ""), i.get("desc", "")): grp_news.append(i)
    about.sort(key=lambda i: -i.get("ts", 0)); grp_news.sort(key=lambda i: -i.get("ts", 0))
    links = [(f'{i.get("src", "")}: {i.get("title", "")[:110]}', i["url"]) for i in about[:6] if i.get("url")]
    out.append(_sec("News naming this victim", [("Found", f"{len(about)} in the stories loaded now" if about else "none in the stories loaded now. A claim with no press report is unconfirmed.")], links=links))
    if not grp: return out
    cves = {}
    for i in grp_news:
        ids = i.get("cves") or []
        if len(ids) > ROUNDUP: continue
        for c in ids: cves.setdefault(c, []).append(i)
    kev = {c: (x.get("m") or {}) for x in items if x.get("sec") == "exploit" and x.get("kind") == "itw" for c in x.get("cves") or []}
    lines = []
    for c, ev in sorted(cves.items(), key=lambda kv: (kv[0] not in kev, -len(kv[1])))[:8]:
        tag = " · known exploited (CISA)" if c in kev else ""
        if (kev.get(c) or {}).get("ransom"): tag += " · CISA: used in ransomware"
        lines.append(f'{c}{tag}: “{ev[0].get("title", "")[:120]}” ({ev[0].get("src", "")})')
    links = [(f'{i.get("src", "")}: {i.get("title", "")[:110]}', i["url"]) for i in grp_news[:6] if i.get("url")]
    out.append(_sec("News and CVEs reported with this group", [("Stories naming " + grp, str(len(grp_news))), ("How sure", "A story naming both is a lead to read. It does not show this flaw was used on this victim.")],
                    {"CVEs named in those stories": lines} if lines else {}, links))
    others = [i for i in items if i.get("sec") == "ransom" and str((i.get("m") or {}).get("grp", "")).lower() == grp.lower() and i.get("title", "").lower() != victim.lower()]
    others = list({i.get("title", "").lower(): i for i in others}.values())
    if others:
        others.sort(key=lambda i: -i.get("ts", 0))
        top = lambda key: ", ".join(f"{k} ({n})" for k, n in Counter(str((i.get("m") or {}).get(key) or "") for i in others).most_common(6) if k and k != "?")
        facts = [("Claims loaded", str(len(others)))] + [(label, v) for label, v in (("Countries", top("country")), ("Sectors", top("sector"))) if v]
        out.append(_sec("Other claims by this group", facts, {"Newest": [f'{i.get("title", "")[:80]} · {(i.get("m") or {}).get("country") or "?"} · {time.strftime("%Y-%m-%d", time.gmtime(i.get("ts", 0)))}' for i in others[:8]]}))
    iocs = [r for r in I.local_iocs(type("C", (), {"items": lambda self: items})(), [grp])][:15]
    if iocs:
        out.append(_sec("Indicators in your feeds labelled with this name", lists={"Indicators": [f'{r["d"]} ({r["src"]})' for r in iocs]}))
    techs, ents = {}, [e for e in A.resolve(grp)["match"] if e["kind"] in ("group", "software")]
    for e in ents:
        for t in A.profile(e["kind"], e["id"])["techniques"]:
            if t["src"] == "direct": techs.setdefault(t["id"], t)   # what MITRE says of this name itself, not of every tool it borrows
    if techs:
        out.append(_sec("MITRE ATT&CK techniques for this name", [("Matched", ", ".join(e["name"] for e in ents))], {f"{len(techs)} techniques": [f"{t['id']} {t['name']}" for t in sorted(techs.values(), key=lambda t: t["id"])][:40]},
                        [(f"{e['name']} on attack.mitre.org", e["url"]) for e in ents if e.get("url")]))
    return out
