"""Indicator enrichment for Secdash: what is this IP / domain / hash / URL / CVE, according to every platform that has a key?

This module only (a) recognises what the person typed, (b) turns each platform's own answer into ONE common shape, and (c) combines them into a summary.
The network calls are made by run.py (it owns the HTTP session, proxy and certificate settings); Recorded Future's own parsing lives in rf.py.

Nothing here is ever sent to Gemini: results are shown to the person and cached, nothing else.

Common shape of one platform's answer:
  {"key": "vt", "name": "VirusTotal", "ok": True,
   "verdict": "malicious" | "suspicious" | "low" | "clean" | "unknown" | "error",
   "headline": "14 of 94 engines flag it", "facts": [["Reputation", "-12"], ...], "evidence": ["...", ...], "link": "https://...", "note": ""}
'verdict' is that platform's opinion: 'unknown' = it has no record (it never votes), 'error' = it could not be asked (it never votes either).
"""
import base64, hashlib, ipaddress, re
from datetime import datetime, timezone
from urllib.parse import urlparse

# severity of an opinion; unknown and error have none
RANK = {"malicious": 4, "suspicious": 3, "low": 2, "clean": 1, "unknown": 0, "error": 0}
LABEL = {"malicious": "Malicious", "suspicious": "Suspicious", "low": "Low risk", "clean": "No detections", "unknown": "No opinion"}
INTERNAL_TLDS = {"local", "localhost", "internal", "intranet", "lan", "corp", "home", "localdomain", "private", "invalid", "test", "example", "arpa", "onion"}

HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})$")


def refang(q):
    """Analysts paste defanged indicators (hxxps://evil[.]com, 1[.]2[.]3[.]4): turn them back into the real thing before looking them up."""
    q = (q or "").strip()
    q = re.sub(r"^hxxp", "http", q, flags=re.I)
    q = q.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".").replace("[:]", ":").replace("[://]", "://").replace("[@]", "@")
    return q


def classify(q):
    """What did the person type? Returns (kind, value) with kind in ip / domain / hash / url / cve, or None for an ordinary keyword search."""
    q = refang(q)
    if not q or len(q) > 2000 or any(c.isspace() for c in q):
        return None
    try:
        return "ip", str(ipaddress.ip_address(q))
    except ValueError:
        pass
    if CVE_RE.match(q):
        return "cve", q.upper()
    if HASH_RE.match(q.lower()):
        return "hash", q.lower()
    if re.match(r"^https?://", q, re.I):
        u = urlparse(q)
        return ("url", q) if u.hostname and "." in u.hostname or (u.hostname and ":" in u.hostname) else None
    d = q.lower().rstrip(".")
    if DOMAIN_RE.match(d) and d.rsplit(".", 1)[-1] not in INTERNAL_TLDS:
        return "domain", d
    return None


def public_ok(kind, value):
    """Internal names and private addresses are never sent to a third party. Returns (ok, reason)."""
    def host_ok(h):
        h = (h or "").strip("[]").lower()
        try:
            return ipaddress.ip_address(h).is_global
        except ValueError:
            return "." in h and h.rsplit(".", 1)[-1] not in INTERNAL_TLDS
    if kind == "ip":
        return (True, "") if host_ok(value) else (False, "Private / non-routable addresses are never sent to third parties.")
    if kind == "url":
        return (True, "") if host_ok(urlparse(value).hostname) else (False, "That URL points at a private or internal host: it is never sent to third parties.")
    if kind == "domain":
        return (True, "") if host_ok(value) else (False, "Internal names are never sent to third parties.")
    return True, ""


def _num(x, default=0):
    try:
        return int(x)
    except (TypeError, ValueError):
        return default


def _day(ts):
    try:
        return datetime.fromtimestamp(int(ts), timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError, OSError, OverflowError):
        return ""


def clean(s, n=200):
    return re.sub(r"[\x00-\x1f\x7f]+", " ", re.sub(r"<[^>]*>", "", str(s if s is not None else ""))).strip()[:n]


def facts(*pairs):
    return [[k, clean(v, 160)] for k, v in pairs if v not in (None, "", [], {}) and clean(v)]


def rec(key, name, verdict, headline, fact=None, evidence=None, link="", note="", ok=True):
    return {"key": key, "name": name, "ok": ok, "verdict": verdict, "headline": clean(headline, 160), "facts": fact or [],
            "evidence": [clean(e, 240) for e in (evidence or [])][:6], "link": link if str(link).startswith("https://") else "", "note": clean(note, 200)}


def failed(key, name, why):
    return rec(key, name, "error", why, ok=False)


# ───────────── Shodan InternetDB (free, no key) ─────────────
def norm_shodan(raw, ip=""):
    raw = raw or {}
    ip = ip or raw.get("ip", "")
    if raw.get("error") or (raw.get("detail") and not raw.get("ports") and not raw.get("ip")):
        d = str(raw.get("detail") or raw.get("error") or "")
        if "no information" in d.lower() or raw.get("detail"):
            return rec("shodan", "Shodan", "unknown", "Shodan has not seen this address", link=f"https://www.shodan.io/host/{ip}" if ip else "")
        return failed("shodan", "Shodan", d or "no answer")
    tags, vulns, ports = raw.get("tags") or [], raw.get("vulns") or [], raw.get("ports") or []
    bad = [t for t in tags if t in ("malware", "compromised", "c2", "botnet")]
    verdict = "suspicious" if bad else "low" if vulns else "unknown"
    head = ("Tagged " + ", ".join(bad)) if bad else (f"{len(vulns)} known CVE{'s' if len(vulns) != 1 else ''} on the exposed services" if vulns else f"{len(ports)} open port{'s' if len(ports) != 1 else ''}, nothing flagged" if ports else "Seen, nothing notable")
    return rec("shodan", "Shodan", verdict, head,
               facts(("Open ports", ", ".join(map(str, ports[:25]))), ("Hostnames", ", ".join(raw.get("hostnames") or [])), ("Tags", ", ".join(tags)),
                     ("CVEs", ", ".join(vulns[:12]) + (f" +{len(vulns) - 12} more" if len(vulns) > 12 else "")), ("Software (CPE)", ", ".join((raw.get("cpes") or [])[:6]))),
               link=f"https://www.shodan.io/host/{ip}" if ip else "")


# ───────────── GreyNoise (community API) ─────────────
def norm_greynoise(raw, ip=""):
    raw = raw or {}
    link = f"https://viz.greynoise.io/ip/{ip or raw.get('ip', '')}" if (ip or raw.get("ip")) else ""
    if raw.get("error"):
        return failed("greynoise", "GreyNoise", str(raw["error"]))
    cls = str(raw.get("classification") or "").lower()
    if not cls and "not observed" in str(raw.get("message", "")).lower():
        return rec("greynoise", "GreyNoise", "unknown", "Not seen scanning the internet", link=link)
    f = facts(("Classification", cls), ("Name", raw.get("name")), ("Mass scanner (noise)", "yes" if raw.get("noise") else "no"), ("Known business service (RIOT)", "yes" if raw.get("riot") else None), ("Last seen", raw.get("last_seen")), ("Note", raw.get("message")))
    if cls == "malicious":
        return rec("greynoise", "GreyNoise", "malicious", "Classified malicious" + (f" ({raw['name']})" if raw.get("name") else ""), f, link=link)
    if cls == "benign":
        return rec("greynoise", "GreyNoise", "clean", "Classified benign" + (f": {raw['name']}" if raw.get("name") else ""), f, link=link)
    if raw.get("noise"):
        return rec("greynoise", "GreyNoise", "low", "Internet background noise: scans many hosts, not targeting you", f, link=link)
    return rec("greynoise", "GreyNoise", "unknown", "Seen, not classified", f, link=link)


# ───────────── VirusTotal (API v3) ─────────────
VT_PATH = {"ip": "ip_addresses", "domain": "domains", "hash": "files", "url": "urls"}
VT_GUI = {"ip": "ip-address", "domain": "domain", "hash": "file", "url": "url"}


def vt_id(kind, value):
    """The identifier VirusTotal's API uses for this indicator (a URL is its URL-safe base64 without padding)."""
    if kind == "url":
        return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")
    return value


def vt_link(kind, value):
    key = hashlib.sha256(value.encode()).hexdigest() if kind == "url" else value
    return f"https://www.virustotal.com/gui/{VT_GUI[kind]}/{key}"


def norm_vt(kind, value, raw):
    link = vt_link(kind, value)
    a = ((raw or {}).get("data") or {}).get("attributes") or {}
    st = a.get("last_analysis_stats") or {}
    mal, sus, harm, und = _num(st.get("malicious")), _num(st.get("suspicious")), _num(st.get("harmless")), _num(st.get("undetected"))
    total = mal + sus + harm + und + _num(st.get("timeout"))
    if not a or not total:
        return rec("vt", "VirusTotal", "unknown", "VirusTotal has no analysis of this yet", link=link)
    verdict = "malicious" if mal >= 5 else "suspicious" if mal >= 1 or sus >= 1 else "clean" if harm else "unknown"
    head = f"{mal} of {total} engines flag it as malicious" + (f", {sus} as suspicious" if sus else "")
    votes = a.get("total_votes") or {}
    cls = a.get("popular_threat_classification") or {}
    f = [["Detections", f"{mal} malicious · {sus} suspicious · {harm} harmless · {und} undetected"]]
    f += facts(("Reputation", a.get("reputation")), ("Community votes", f"{votes.get('malicious', 0)} malicious · {votes.get('harmless', 0)} harmless" if votes else None),
               ("Last analysed", _day(a.get("last_analysis_date"))), ("Tags", ", ".join((a.get("tags") or [])[:8])))
    if kind == "ip":
        f += facts(("Owner", a.get("as_owner")), ("ASN", a.get("asn")), ("Country", a.get("country")), ("Network", a.get("network")))
    elif kind == "domain":
        f += facts(("Registrar", a.get("registrar")), ("Created", _day(a.get("creation_date"))), ("Categories", ", ".join(sorted(set((a.get("categories") or {}).values()))[:5])))
    elif kind == "hash":
        f += facts(("Name", a.get("meaningful_name")), ("Type", a.get("type_description")), ("Size", f"{a.get('size')} bytes" if a.get("size") else None), ("Threat label", cls.get("suggested_threat_label")),
                   ("First seen", _day(a.get("first_submission_date"))))
    elif kind == "url":
        f += facts(("Title", a.get("title")), ("Final URL", a.get("last_final_url")), ("Categories", ", ".join(sorted(set((a.get("categories") or {}).values()))[:5])))
    ev = []
    if mal or sus:   # which engines said what: the first few, so the card shows names and not just a count
        for eng, r in sorted((a.get("last_analysis_results") or {}).items()):
            if isinstance(r, dict) and r.get("category") in ("malicious", "suspicious") and r.get("result"):
                ev.append(f"{eng}: {r['result']}")
            if len(ev) >= 6: break
    return rec("vt", "VirusTotal", verdict, head, f, ev, link)


# ───────────── the summary across platforms ─────────────
def summarize(kind, value, provs):
    """One verdict from every platform that answered. The worst opinion wins (a single 'malicious' is worth looking at), and the card says how many agree."""
    voters = [p for p in provs if p["ok"] and RANK.get(p["verdict"], 0) > 0]
    top = max((RANK[p["verdict"]] for p in voters), default=0)
    verdict = {4: "malicious", 3: "suspicious", 2: "low", 1: "clean", 0: "unknown"}[top]
    flag = [p["name"] for p in voters if p["verdict"] in ("malicious", "suspicious")]
    said = [p["name"] for p in provs if p["ok"] and p["verdict"] == "unknown"]
    errs = [p["name"] for p in provs if not p["ok"]]
    if flag:
        line = f"{len(flag)} of {len(voters)} platform{'s' if len(voters) != 1 else ''} with an opinion flag this: {', '.join(flag)}."
    elif voters:
        line = f"None of the {len(voters)} platform{'s' if len(voters) != 1 else ''} with an opinion flags this."
    else:
        line = "No platform has an opinion on this yet."
    if said: line += " No record at: " + ", ".join(said) + "."
    if errs: line += " Could not ask: " + ", ".join(errs) + "."
    return {"kind": kind, "value": value, "verdict": verdict, "label": LABEL[verdict], "line": line, "flagged": len(flag), "voters": len(voters), "asked": len(provs)}
