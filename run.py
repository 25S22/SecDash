#!/usr/bin/env python3
"""Secdash: live security dashboard. One command starts every collector in the background and serves the UI on a random
port behind an access code.   Usage:  pip install -r requirements.txt  &&  python run.py
Libraries: requests (HTTP, retries, TLS), feedparser (RSS/Atom), cachetools (search/lookup caches), d3 (graph, vendored in static/)."""
import atexit, calendar, csv, gzip, hashlib, io, ipaddress, json, math, os, random, re, secrets, socket, ssl, sys, tempfile, threading, time, uuid, webbrowser
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutTimeout, as_completed
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, unquote, urljoin, urlparse, urlsplit

try:
    import certifi, feedparser, requests
    from cachetools import TTLCache
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError as e:
    sys.exit(f"\n  Missing library '{e.name}'.  Run:  pip install -r requirements.txt\n")
import config as C
import actors, ai, attack, geo, intel, pkgdb
import companies as CO, victims as VC
import correlate as CR, extract as EX, relevance as RL
import enrich as EN, rf as RFM
import prefs as PF
import remote as RM
import signal
import traceback

VERSION = "3.20.0"
UA = f"secdash/{VERSION} (+self-hosted dashboard)"
BASE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(BASE, "static")
STATE_FILE = os.path.join(os.environ.get("SECDASH_DATA_DIR") or BASE, ".secdash_state.json")   # triage notes, "seen" markers
LOCK = threading.RLock()
ITEMS, STATUS = {}, {}                                   # per-source items, per-source health
KEV_IDS, MSF_IDS, EDB_IDS, NUC_IDS, SIG_IDS = set(), set(), set(), set(), set()
KEV_DATE = {}                                              # CVE id -> when CISA added it to KEV (epoch seconds)
KEV_ALL, EDB_ROWS, MSF_MODS = [], [], []                 # full local indexes, used by search
STATE = {"v": 0, "data": b"{}", "gz": b"", "obj": None}
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
SEC_RE = re.compile(r"secur|vuln|exploit|pentest|red.?team|malware|ransom|\bcve|forensic|dfir|osint|phish|fuzz|reverse.?eng|"
                    r"\bc2\b|offensive|hack|threat|\bctf\b|burp|nmap|decompil|obfuscat|payload|shellcode|\bedr\b|siem|recon|"
                    r"credential|jailbreak|prompt.?inject|pwn|infosec|cyber|bypass|rootkit|backdoor|stealer", re.I)
TOKEN = C.GITHUB_TOKEN
GH_SLEEP = 2.2 if TOKEN else 6.5
TLS = getattr(C, "TLS", None) or {}
VERIFY_SSL = getattr(C, "VERIFY_SSL", True)
CA_BUNDLE = getattr(C, "CA_BUNDLE", "")
TLS_CTX = None


# ───────────── HTTP layer (requests) ─────────────
KEY_HEADERS = {"authorization", "auth-key", "x-api-key", "apikey", "key", "x-apikey", "x-goog-api-key", "x-rftoken"}

class KeySafeSession(requests.Session):
    """requests drops the Authorization header when a redirect goes to another site, but not custom key headers (Auth-Key, X-API-KEY, apiKey...).
    Drop them too, so an API key can never be forwarded to a different host."""
    def rebuild_auth(self, prepared_request, response):
        super().rebuild_auth(prepared_request, response)
        if self.should_strip_auth(response.request.url, prepared_request.url):
            for h in [h for h in prepared_request.headers if h.lower() in KEY_HEADERS]:
                del prepared_request.headers[h]

def build_session():
    s = KeySafeSession()
    s.headers.update({"User-Agent": UA})
    retry = Retry(total=2, connect=2, read=1, backoff_factor=0.7, status_forcelist=(500, 502, 503, 504),
                  allowed_methods=frozenset({"GET", "POST"}), respect_retry_after_header=True, raise_on_status=False)
    ad = HTTPAdapter(max_retries=retry, pool_connections=16, pool_maxsize=48)
    s.mount("https://", ad); s.mount("http://", ad)
    if not VERIFY_SSL:
        s.verify = False
        requests.packages.urllib3.disable_warnings()
    elif CA_BUNDLE:   # extra CA is ADDED to the normal roots (requests would otherwise replace them)
        path = os.path.join(tempfile.gettempdir(), f"secdash-ca-{os.getpid()}.pem")
        with open(path, "wb") as o, open(certifi.where(), "rb") as a, open(CA_BUNDLE, "rb") as b:
            o.write(a.read() + b"\n" + b.read())
        s.verify = path
        atexit.register(lambda: os.path.exists(path) and os.remove(path))
    return s
SESSION = build_session()


class HTTPFail(Exception):
    def __init__(self, status, body=b"", headers=None):
        self.status, self.body, self.headers = status, body, headers or {}
        super().__init__(f"HTTP {status}: {body[:120].decode('utf-8', 'replace')}")


def request(url, headers=None, data=None, params=None, timeout=40, cap=40_000_000):
    """GET (POST when data is given). Returns (status, headers, body). Raises HTTPFail on >= 400."""
    try:
        r = SESSION.request("POST" if data is not None else "GET", url, headers=headers, data=data, params=params, timeout=timeout, stream=True)
    except requests.RequestException as e:
        raise ConnectionError(f"{type(e).__name__}: {str(e)[:100]}") from None
    try:
        body = bytearray()
        if r.status_code != 304:
            for chunk in r.iter_content(1 << 16):
                body += chunk
                if len(body) > cap:
                    raise ValueError("response too large")
        if r.status_code >= 400:
            raise HTTPFail(r.status_code, bytes(body), r.headers)
        return r.status_code, r.headers, bytes(body)
    finally:
        r.close()

def request_checked(url, headers=None, timeout=25, cap=8_000_000, session=None, private=None, deadline=0):
    """GET for an address a PERSON typed into the Feeds manager. The server fetches it, so every hop (the address itself and each redirect) must point at the public
    internet: otherwise a feed address such as http://169.254.169.254/ or a redirect to http://localhost:8080/ would turn this dashboard into a way into the network it runs on."""
    stop = time.time() + deadline if deadline else 0
    for _ in range(5):
        PF.check_url(url, getattr(C, "FEEDS_ALLOW_PRIVATE", False) if private is None else private)
        try:
            r = (session or SESSION).get(url, headers=headers, timeout=timeout, stream=True, allow_redirects=False)
        except requests.RequestException as e:
            raise ConnectionError(f"{type(e).__name__}: {str(e)[:100]}") from None
        try:
            if r.status_code in (301, 302, 303, 307, 308) and r.headers.get("Location"):
                url = urljoin(url, r.headers["Location"]); continue
            body = bytearray()
            if r.status_code != 304:
                for chunk in r.iter_content(1 << 16):
                    body += chunk
                    if len(body) > cap: raise ValueError("response too large")
                    if stop and time.time() > stop: raise ValueError("the site is answering too slowly")
            if r.status_code >= 400: raise HTTPFail(r.status_code, bytes(body), r.headers)
            return r.status_code, r.headers, bytes(body)
        finally:
            r.close()
    raise ConnectionError("too many redirects")

def fetch(url, headers=None, **kw): return request(url, headers, **kw)[2]
def jget(url, headers=None, **kw): return json.loads(fetch(url, headers, **kw))

def iter_json_array(raw):
    """Yield the items of a big top-level JSON array one at a time. json.loads would build every item first: about 15x the file size in memory,
    which matters on a 512 MB free host."""
    s = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else raw
    del raw
    dec, i, n = json.JSONDecoder(), 0, len(s)
    while i < n and s[i] in " \t\r\n\ufeff": i += 1
    if i >= n or s[i] != "[": raise ValueError("expected a JSON array")
    i += 1
    while True:
        while i < n and s[i] in " \t\r\n,": i += 1
        if i >= n or s[i] == "]": return
        obj, i = dec.raw_decode(s, i)
        yield obj

def jarray(url, headers=None, **kw): return iter_json_array(fetch(url, headers, **kw))
JSON_H = {"Content-Type": "application/json"}


# ───────────── helpers ─────────────
def ts(s):
    s = str(s or "").strip()
    if not s:
        return 0
    try:
        return int(parsedate_to_datetime(s).timestamp())
    except Exception:
        pass
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00").replace(" +0000", "+00:00"))
        return int((d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp())
    except Exception:
        return 0

def clean(s, n=240):
    import html
    t = html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", s or ""))).strip()
    return t[:n] + ("…" if len(t) > n else "")

def mk(sec, src, kind, title, url, t, desc="", **meta):
    cves = sorted({c.upper() for c in CVE_RE.findall(f"{title} {desc} {meta.get('cves_raw', '')}")})
    meta.pop("cves_raw", None)
    return {"id": hashlib.sha1(f"{sec}|{src}|{url or title}".encode()).hexdigest()[:14], "sec": sec, "src": src,
            "kind": kind, "title": clean(title, 200), "url": url if str(url).startswith(("http://", "https://")) else "",
            "ts": min(int(t or time.time()), int(time.time()) + 3600), "desc": clean(desc), "cves": cves, "m": meta}

def parse_feed(b, src, sec="news", kind="news"):
    if b"<!ENTITY" in b:   # refuse entity-expansion tricks from untrusted feeds
        raise ValueError("unsafe XML")
    d = feedparser.parse(b)
    if d.bozo and not d.entries:
        raise ValueError(f"unparseable feed ({type(d.bozo_exception).__name__})")
    out = []
    for e in d.entries:
        url, title = e.get("link") or "", e.get("title") or ""
        if not title or not url.startswith(("http://", "https://")):
            continue
        tm = e.get("published_parsed") or e.get("updated_parsed")
        desc = e.get("summary") or ((e.get("content") or [{}])[0].get("value") or "")
        out.append(mk(sec, src, kind, title, url, calendar.timegm(tm) if tm else time.time(), desc))
    return out


# ───────────── collectors: each returns (items, note) ─────────────
class Skip(Exception):
    """Source not configured (e.g. free API key not set). Shown as 'skipped', not as a failure."""

FEED_CACHE = {}   # url -> (etag, last-modified, items, number dropped as low-signal): unchanged feeds answer 304 and cost nothing
FEED_HEALTH = {}  # feed name -> {"ok", "n", "opt", "msg", "ts"}: what the Status panel shows; best-effort ("opt") feeds never raise an error in the footer

def effective_feeds():
    """The feed list after YOUR changes in the Feeds manager: built-in feeds with your edits, minus those you switched off (or FEEDS_OFF), plus the ones you added.
    Entries are (name, address, tags as one string, typed_in): typed_in is True when the address came from a person, so it gets the stricter fetch."""
    s, off, out = PREFS.snapshot(), set(getattr(C, "FEEDS_OFF", [])) | set(PREFS.off_set()), []
    for f in C.FEEDS:
        name, url, tags = f[0], f[1], (f[2].split() if len(f) > 2 else [])
        e = s["edit"].get(name) or {}
        if e.get("url"): url = e["url"]
        if "tags" in e: tags = [t for t in tags if t not in PF.TAGS] + e["tags"]   # keeps the built-in 'opt' flag
        if name not in off: out.append((name, url, " ".join(tags), bool(e.get("url"))))
    out += [(c["name"], c["url"], " ".join(c["tags"]), True) for c in s["custom"] if c["name"] not in off]
    return out

def feeds():
    cut, bad, out = time.time() - C.NEWS_DAYS * 86400, [], []
    skip = {k: re.compile(v, re.I) for k, v in getattr(C, "FEED_SKIP", {}).items()}
    low = re.compile(C.LOW_SIGNAL, re.I) if getattr(C, "LOW_SIGNAL", "") else None   # promotions, webinars, podcasts, deals: dropped from every feed
    per = int(getattr(C, "FEED_MAX_PER_FEED", 30))
    flist = effective_feeds()
    for n in [n for n in FEED_HEALTH if n not in {f[0] for f in flist}]: FEED_HEALTH.pop(n, None)   # a feed you switched off is no longer "failing"
    def one(f):
        name, url = f[0], f[1]
        tags = f[2].split()
        opt, ft = "opt" in tags, [t for t in tags if t != "opt"]
        c, h = FEED_CACHE.get(url), {}
        if c and c[0]: h["If-None-Match"] = c[0]
        if c and c[1]: h["If-Modified-Since"] = c[1]
        try:
            st, hd, body = (request_checked if f[3] else request)(url, h, timeout=25, cap=8_000_000)
            if st == 304 and c:
                items = c[2]
            else:
                items = parse_feed(body, name)
                if name in skip: items = [i for i in items if not skip[name].search(i["title"])]
                n0 = len(items)
                if low: items = [i for i in items if not low.search(i["title"])]
                dropped = n0 - len(items)
                items = sorted(items, key=lambda i: -i["ts"])[:per]
                FEED_CACHE[url] = (hd.get("ETag"), hd.get("Last-Modified"), items, dropped)
            for i in items: i["m"]["ft"], i["src"] = ft, name   # also for a "not modified" answer: your edits to a feed's tags or name apply at once
            FEED_HEALTH[name] = {"ok": 1, "n": len(items), "opt": opt, "tags": ft, "ts": int(time.time()), "drop": (FEED_CACHE.get(url) or (0, 0, 0, 0))[3]}
            return items
        except Exception as e:
            FEED_HEALTH[name] = {"ok": 0, "n": 0, "opt": opt, "tags": ft, "msg": f"{type(e).__name__}: {str(e)[:90]}", "ts": int(time.time())}
            if not opt: bad.append(name)
            return c[2] if c else []
    with ThreadPoolExecutor(8) as ex:
        for items in ex.map(one, flist):
            out += [i for i in items if i["ts"] >= cut]
    if bad and not out:
        raise RuntimeError("all feeds failed (offline?): " + ", ".join(bad[:4]) + "…")
    out.sort(key=lambda i: -i["ts"])
    live = sum(1 for f in flist if FEED_HEALTH.get(f[0], {}).get("ok"))
    return out[:900], f"{len(out)} articles from {live} of {len(flist)} feeds" + (f"; failed: {', '.join(bad)}" if bad else "")

def hn():
    if PREFS.is_off("Hacker News"): return [], "switched off in the Feeds manager"
    out, seen, cut = [], set(), time.time() - C.NEWS_DAYS * 86400
    for q in C.HN_QUERIES:
        d = jget("https://hn.algolia.com/api/v1/search_by_date",
                 params={"tags": "story", "query": q, "numericFilters": "points>20", "hitsPerPage": 15})
        for h in d.get("hits", []):
            if h["objectID"] in seen or not h.get("url") or not h.get("title") or (h.get("created_at_i") or 0) < cut:
                continue
            seen.add(h["objectID"])
            out.append(mk("news", "Hacker News", "news", h["title"], h["url"], h.get("created_at_i"),
                          f'{h.get("points", 0)} points · {h.get("num_comments", 0)} comments', points=h.get("points", 0)))
    return out, f"{len(out)} stories"

def kev():
    global KEV_IDS, KEV_ALL, KEV_DATE
    v = jget("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")["vulnerabilities"]
    KEV_IDS, KEV_ALL = {x["cveID"] for x in v}, v
    KEV_DATE = {x["cveID"]: ts(x["dateAdded"]) for x in v if x.get("dateAdded")}
    v = sorted(v, key=lambda x: x["dateAdded"], reverse=True)[:C.KEV_COUNT]
    epss = {}
    try:
        for x in jget("https://api.first.org/data/v1/epss", params={"cve": ",".join(i["cveID"] for i in v)})["data"]:
            epss[x["cve"]] = round(float(x["epss"]) * 100, 1)
    except Exception:
        pass
    return [kev_item(x, epss.get(x["cveID"])) for x in v], f"{len(v)} newest of {len(KEV_IDS)}"

def kev_item(x, epss=None):
    return mk("exploit", "CISA KEV", "itw", f'{x["cveID"]}: {x["vendorProject"]} {x["product"]}: {x["vulnerabilityName"]}',
              f'https://nvd.nist.gov/vuln/detail/{x["cveID"]}', ts(x["dateAdded"]), x["shortDescription"], due=x["dueDate"],
              ransom=x.get("knownRansomwareCampaignUse") == "Known", epss=epss)

def edb_item(r):
    return mk("exploit", "Exploit-DB", "public", r[1], f"https://www.exploit-db.com/exploits/{r[0]}", ts(r[2]),
              f"{r[3]} · {r[4]}", cves_raw=r[5], verified=r[6])

def edb():
    global EDB_IDS, EDB_ROWS
    text = fetch("https://gitlab.com/exploit-database/exploitdb/-/raw/main/files_exploits.csv").decode("utf-8", "replace")
    ids, rows, total = set(), [], 0   # one pass, keeping only the 7 fields used (a list of full row dicts costs about 120 MB)
    for r in csv.DictReader(io.StringIO(text)):
        total += 1
        for c in (r.get("codes") or "").split(";"):
            c = c.strip().upper()
            if c.startswith("CVE-"): ids.add(c)
        if r.get("id"):
            rows.append((r["id"], r["description"], r.get("date_published") or "", r.get("platform", ""), r.get("type", ""), r.get("codes", ""), r.get("verified") == "1"))
    del text
    rows.sort(key=lambda r: r[2], reverse=True)
    EDB_IDS, EDB_ROWS = ids, rows
    return [edb_item(r) for r in EDB_ROWS[:40]], f"{total} in DB"

def msf_item(v):
    return mk("exploit", "Metasploit", "public", v["name"], "https://github.com/rapid7/metasploit-framework/blob/master" + v["path"],
              ts(v.get("mod_time")), v.get("description", ""), cves_raw=" ".join(v.get("references", [])), module=v["fullname"])

def msf():
    global MSF_IDS, MSF_MODS
    m = list(jget("https://raw.githubusercontent.com/rapid7/metasploit-framework/master/db/modules_metadata_base.json", cap=150_000_000).values())
    MSF_IDS = {r.upper() for v in m for r in v.get("references", []) if r.upper().startswith("CVE-")}
    MSF_MODS = sorted((v for v in m if v.get("type") == "exploit"), key=lambda v: v.get("mod_time", ""), reverse=True)
    return [msf_item(v) for v in MSF_MODS[:30]], f"{len(MSF_MODS)} exploit modules"

def nuclei():
    global NUC_IDS
    ids = set()
    for line in fetch("https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json").decode("utf-8", "replace").splitlines():
        try:
            ids.add(json.loads(line)["ID"].upper())
        except Exception:
            pass
    if not ids:
        raise RuntimeError("no templates parsed")
    NUC_IDS = ids
    return [], f"{len(ids)} CVEs have a ready Nuclei template"

def sigma():
    """CVEs that already have a community Sigma rule, read from rule file names. Each rules* folder is fetched on its own because the
    whole-repo tree is too large for one GitHub API call (it comes back truncated)."""
    global SIG_IDS
    root, ids = None, set()
    for br in ("master", "main"):
        try:
            root = jget(f"https://api.github.com/repos/SigmaHQ/sigma/git/trees/{br}", GH_H).get("tree", [])
            break
        except HTTPFail as e:
            if e.status != 404: raise
    if root is None:
        raise RuntimeError("Sigma repository tree not found")
    for d in (t for t in root if t["type"] == "tree" and t["path"].startswith("rules")):
        tree = jget(f'https://api.github.com/repos/SigmaHQ/sigma/git/trees/{d["sha"]}', GH_H, params={"recursive": 1})
        ids |= {f"CVE-{y}-{n}" for t in tree.get("tree", []) for y, n in re.findall(r"cve[-_](\d{4})[-_](\d{4,7})", t["path"], re.I)}
    if not ids: raise RuntimeError("no CVE-named Sigma rules found")
    SIG_IDS = ids
    return [], f"{len(ids)} CVEs have a Sigma detection rule"

GH ={"remaining": None, "limit": None, "reset": 0, "last": 0}
GH_LOCK = threading.Lock()   # every GitHub search goes through one lane, so groups can't burst together
GH_H = {"Accept": "application/vnd.github+json", **({"Authorization": "Bearer " + TOKEN} if TOKEN else {})}

def gh(q, sort="stars", n=30, tries=3):
    params = {"q": q, "sort": sort, "order": "desc", "per_page": n}
    for i in range(tries):
        with GH_LOCK:
            time.sleep(max(0, GH_SLEEP - (time.time() - GH["last"])))
            if GH["remaining"] == 0 and GH["reset"] > time.time():
                time.sleep(min(GH["reset"] - time.time() + 1, 70))
            GH["last"] = time.time()
            try:
                _, h, body = request("https://api.github.com/search/repositories", GH_H, params=params)
                GH.update(remaining=int(h.get("X-RateLimit-Remaining", -1)), limit=int(h.get("X-RateLimit-Limit", 0)), reset=int(h.get("X-RateLimit-Reset", 0)))
                return json.loads(body).get("items", [])
            except HTTPFail as e:
                if e.status not in (403, 429):
                    raise
                reset = int(e.headers.get("X-RateLimit-Reset") or 0)
                pause = int(e.headers.get("Retry-After") or 0) or (max(5, min(reset - time.time() + 1, 65)) if reset else 15 * (i + 1))
                GH.update(remaining=0, reset=time.time() + pause)
                time.sleep(pause)   # back off, then retry
    raise RuntimeError("GitHub rate limit: gave up after retries" + ("" if TOKEN else " (set GITHUB_TOKEN to triple the limit)"))

def repo(r, kind):
    age = max(1, (time.time() - ts(r["created_at"])) / 86400)
    return mk("repo", "GitHub", kind, r["full_name"], r["html_url"], ts(r["pushed_at"]), r.get("description") or "",
              stars=r["stargazers_count"], lang=r.get("language"), created=ts(r["created_at"]),
              per_day=round(r["stargazers_count"] / age, 1), topics=(r.get("topics") or [])[:4])

def ghpoc():
    d = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")
    out, seen, now = [], set(), datetime.now(timezone.utc)
    for yr in sorted({now.year, (now - timedelta(days=7)).year}, reverse=True):   # also finds repos around New Year
        for r in gh(f"CVE-{yr} in:name created:>{d}", "updated", 40):
            if r["full_name"] in seen: continue
            seen.add(r["full_name"])
            it = repo(r, "poc"); it["sec"], it["src"], it["ts"] = "exploit", "GitHub PoC", ts(r["created_at"]); out.append(it)
    return out, f"{len(out)} new CVE repos (unvetted)"

def by_terms(kind, extra, n, key):
    seen, out, errs = set(), [], []
    for group in C.GITHUB["term_groups"]:
        terms = " OR ".join(f'"{t}"' if " " in t else t for t in group[:6])   # GitHub allows max 5 OR operators per query
        try:
            for r in gh(f"{terms} in:topics,description {extra}", "stars", n):
                if r["full_name"] not in seen:
                    seen.add(r["full_name"]); out.append(repo(r, kind))
        except Exception as e:   # keep partial results instead of losing everything
            errs.append(str(e)[:70])
    if errs and not out:
        raise RuntimeError("; ".join(errs))
    out.sort(key=key, reverse=True)
    return out[:40], f"{len(out)} repos" + (f" (partial: {errs[0]})" if errs else "")

def rising():
    d = (datetime.now(timezone.utc) - timedelta(days=C.GITHUB["rising_days"])).strftime("%Y-%m-%d")
    return by_terms("rising", f"created:>{d}", 30, lambda i: i["m"]["per_day"])

def active():
    d = (datetime.now(timezone.utc) - timedelta(days=C.GITHUB["active_days"])).strftime("%Y-%m-%d")
    return by_terms("active", f"stars:>1000 pushed:>{d}", 20, lambda i: i["m"]["stars"])

def trending():
    out, seen = [], set()
    for lang, since in [("", "daily"), ("", "weekly")] + [(l, "daily") for l in C.GITHUB["trending_langs"]]:
        try:
            t = fetch(f"https://github.com/trending/{lang}?since={since}", timeout=25).decode("utf-8", "replace")
        except Exception:
            continue
        for a in re.findall(r'<article class="Box-row">(.*?)</article>', t, re.S):
            m = re.search(r'<h2[^>]*>\s*<a[^>]*href="/([^"/]+/[^"/]+)"', a)
            if not m or m.group(1) in seen:
                continue
            d = re.search(r'<p class="[^"]*">\s*(.*?)\s*</p>', a, re.S)
            desc = clean(d.group(1)) if d else ""
            if not SEC_RE.search(m.group(1) + " " + desc):
                continue
            seen.add(m.group(1))
            today = re.search(r"([\d,]+)\s+stars?\s+(today|this week)", a)
            tot = re.search(r'href="/[^"]+/stargazers"[^>]*>(.*?)</a>', a, re.S)
            stars = int(re.sub(r"\D", "", clean(tot.group(1)) if tot else "") or 0)
            lg = re.search(r'itemprop="programmingLanguage">([^<]+)', a)
            out.append(mk("repo", "GitHub", "trending", m.group(1), "https://github.com/" + m.group(1), time.time(), desc,
                          stars=stars, lang=lg.group(1) if lg else None, today=int(re.sub(r"\D", "", today.group(1))) if today else 0,
                          window=today.group(2) if today else since))
        time.sleep(1)
    if not out:
        raise RuntimeError("no trending repos parsed (GitHub changed its page, or it is unreachable); Rising/Active still work")
    out.sort(key=lambda i: -i["m"]["today"])
    return out, f"{len(out)} security-related trending repos"

EPSS = {}

def epss():
    with LOCK:
        ids = sorted({c for items in ITEMS.values() for it in items for c in it["cves"]}, reverse=True)[:600]   # newest CVE ids first
    for i in range(0, len(ids), 100):
        for x in jget("https://api.first.org/data/v1/epss", params={"cve": ",".join(ids[i:i + 100])}).get("data", []):
            EPSS[x["cve"].upper()] = round(float(x["epss"]) * 100, 1)
    return [], f"{len(EPSS)} exploit-probability scores"

def ghsa():
    out, errs = [], []
    for sev in ("critical", "high"):
        try:
            rows = jget("https://api.github.com/advisories", GH_H, params={"severity": sev, "per_page": 25, "type": "reviewed"})
        except Exception as e:   # keep the other severity if one call is rate-limited
            errs.append(f"{sev}: {str(e)[:50]}"); continue
        out += [ghsa_item(a, sev) for a in rows]
    if errs and not out:
        raise RuntimeError("; ".join(errs) + (" (set GITHUB_TOKEN to raise the limit)" if not TOKEN else ""))
    out.sort(key=lambda i: -i["ts"])
    return out[:40], f"{len(out)} critical/high advisories" + (f" (partial: {errs[0]})" if errs else "")

def ghsa_item(a, sev=None):
    sev = sev or a.get("severity") or ""
    pk = ", ".join(sorted({f'{(v.get("package") or {}).get("name", "?")} ({(v.get("package") or {}).get("ecosystem", "")})'
                           for v in a.get("vulnerabilities", [])}))[:160]
    return mk("exploit", "GitHub Advisory", "adv", f'{a["ghsa_id"]}: {a["summary"]}', a["html_url"], ts(a["published_at"]),
              f"{sev.upper()} · {pk}", cves_raw=a.get("cve_id") or "", sev=sev)

# ENISA's EU Vulnerability Database: public, no key. A second opinion on what is exploited, and vendor flaws rated critical that package advisories do not cover.
EUVD_API = "https://euvdservices.enisa.europa.eu/api/search"

def euvd_date(s):
    """'Dec 9, 2026, 12:00:00 AM' -> seconds (read as UTC)."""
    try: return int(datetime.strptime(str(s).strip(), "%b %d, %Y, %I:%M:%S %p").replace(tzinfo=timezone.utc).timestamp())
    except ValueError: return 0

def euvd_item(x, kind):
    """One EUVD record. None when it has no id, or (for a new entry) no publication date."""
    eid = str(x.get("id") or "")
    if not re.fullmatch(r"EUVD-\d{4}-\d{1,9}", eid): return None
    cves = [a.strip().upper() for a in str(x.get("aliases") or "").split("\n") if CVE_RE.fullmatch(a.strip())]
    when = euvd_date(x.get("exploitedSince") if kind == "itw" else x.get("datePublished")) or euvd_date(x.get("datePublished"))
    if not when: return None
    names = []
    for v in x.get("enisaIdVendor") or []:
        n = str(((v or {}).get("vendor") or {}).get("name") or "")[:40] if isinstance(v, dict) else ""
        if n and n.lower() != "n/a" and n not in names: names.append(n)
    desc = str(x.get("description") or "")
    score, epss_ = x.get("baseScore"), x.get("epss")
    score = score if isinstance(score, (int, float)) and 0 <= score <= 10 else None
    head = (cves[0] if cves else eid) + ": " + (", ".join(names[:2]) + " · " if names else "")
    return mk("exploit", "ENISA EUVD", kind, head + clean(desc, 140), "https://euvd.enisa.europa.eu/vulnerability/" + eid, when, desc,
              cves_raw=" ".join(cves), cvss=score, epss=epss_ if isinstance(epss_, (int, float)) and 0 <= epss_ <= 100 else None, euvd=eid)

def euvd():
    used = jget(EUVD_API, params={"exploited": "true", "size": 100}, cap=8_000_000).get("items") or []
    since = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 7 * 86400))
    crit = jget(EUVD_API, params={"fromScore": 9, "toScore": 10, "fromDate": since, "size": 100}, cap=8_000_000).get("items") or []
    newest = lambda rows, kind, n: sorted(filter(None, (euvd_item(x, kind) for x in rows if isinstance(x, dict))), key=lambda i: -i["ts"])[:n]
    a, b = newest(used, "itw", 40), newest(crit, "adv", 30)
    have = {c for i in a for c in i["cves"]}
    b = [i for i in b if not have & set(i["cves"])]   # already listed as exploited
    return a + b, f"{len(a)} exploited · {len(b)} new critical"

def feodo():
    d = jget("https://feodotracker.abuse.ch/downloads/ipblocklist.json")
    d = d if isinstance(d, list) else next((v for v in d.values() if isinstance(v, list)), [])
    d.sort(key=lambda x: x.get("first_seen") or x.get("first_seen_utc") or "", reverse=True)
    return [mk("ioc", "Feodo C2", "c2", f'{x["ip_address"]}:{x.get("port", "")}', "", ts(x.get("first_seen") or x.get("first_seen_utc")),
               f'{x.get("malware", "")} · {x.get("country", "")} · {x.get("status", "")}', ioc=x["ip_address"], country=str(x.get("country") or "")[:2], malware=str(x.get("malware") or "")[:40]) for x in d[:100]], f"{len(d)} C2s tracked (newest 100)"

def need_abusech():
    if not C.ABUSECH_KEY:
        raise Skip("set ABUSECH_AUTH_KEY (free at abuse.ch)")

def threatfox():
    need_abusech()
    d = json.loads(fetch("https://threatfox-api.abuse.ch/api/v1/", {"Auth-Key": C.ABUSECH_KEY, **JSON_H}, data=json.dumps({"query": "get_iocs", "days": 1}).encode()))
    if d.get("query_status") != "ok":
        raise RuntimeError(f"ThreatFox: {d.get('query_status')}")
    rows = sorted(d["data"], key=lambda x: x.get("first_seen_utc", ""), reverse=True)[:100]
    return [mk("ioc", "ThreatFox", "ioc", x["ioc"], "", ts(x.get("first_seen_utc")),
               f'{x.get("malware_printable", "")} · {x.get("ioc_type", "")} · confidence {x.get("confidence_level", "?")}%', ioc=x["ioc"], malware=str(x.get("malware_printable") or "")[:40], conf=x.get("confidence_level"), ioc_type=str(x.get("ioc_type") or "")[:20]) for x in rows], f"{len(rows)} IOCs (24h)"

def urlhaus():
    need_abusech()
    d = jget("https://urlhaus-api.abuse.ch/v1/urls/recent/limit/100/", {"Auth-Key": C.ABUSECH_KEY})
    if d.get("query_status") != "ok":
        raise RuntimeError(f"URLhaus: {d.get('query_status')}")
    return [mk("ioc", "URLhaus", "url", re.sub(r"^http", "hxxp", x["url"]), "", ts(x.get("date_added")),   # defanged, never a live link
               f'{x.get("threat", "")} · {", ".join(x.get("tags") or [])} · {x.get("url_status", "")}', ioc=x["url"]) for x in d["urls"]], f"{len(d['urls'])} malware URLs"

def ransom_items(d, limit, src="ransomware.live"):
    """Victims as dashboard items. Leak-site links are never kept: the dashboard shows who and which group, and never links to a criminal site."""
    if isinstance(d, dict): d = next((v for v in d.values() if isinstance(v, list)), [])
    out = []
    for v in (d if isinstance(d, list) else [])[:limit]:
        if not isinstance(v, dict): continue
        name = v.get("victim") or v.get("post_title") or v.get("name") or "?"
        grp, when = v.get("group") or v.get("group_name") or "?", v.get("discovered") or v.get("attackdate") or ""
        press = v.get("press") or v.get("press_url") or ""
        press = press[0] if isinstance(press, list) and press else press
        press = press.get("url") if isinstance(press, dict) else press
        plink = str(v.get("permalink") or v.get("url") or "")
        site = re.sub(r"^https?://|/.*$", "", str(v.get("website") or v.get("domain") or "").strip().lower())[:80]
        out.append(mk("ransom", src, "ransom", f"{name}", "", ts(when), f'{grp} · {v.get("country") or "?"} · {v.get("activity") or v.get("sector") or "?"}', grp=grp, country=str(v.get("country") or "")[:40],
                      sector=clean(v.get("activity") or v.get("sector") or "", 60), vdesc=clean(VC.no_onion(v.get("description") or v.get("summary") or ""), 420),
                      site="" if ".onion" in site or not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", site) else site,
                      press=str(press)[:300] if str(press).startswith("https://") and ".onion" not in str(press) else "",
                      plink=plink[:200] if re.match(r"https://([a-z0-9-]+\.)?ransomware\.live/", plink) else "", info=bool(v.get("infostealer"))))
    return out

# every tracker feeds one local archive (victims.py), so the list is not limited to what one API returns today
_DATA = os.environ.get("SECDASH_DATA_DIR") or BASE
VICTIMS = VC.Archive(os.path.join(_DATA, ".secdash_victims.sqlite"))
WATCH = CO.Watch(os.path.join(_DATA, ".secdash_watch.json"), getattr(C, "WATCH_COMPANIES", ""))

def archive_add(items):
    return VICTIMS.add([{"name": i["title"], "grp": i["m"].get("grp"), "ts": i["ts"], "source": i["src"], **{k: i["m"].get(k) for k in VC.FIELDS},
                         "country": "" if i["m"].get("country") == "?" else i["m"].get("country")} for i in items])

def archive_items(days, limit):
    out, used = [], set()
    for d in VICTIMS.recent(days, limit):
        it = mk("ransom", d["sources"][0], "ransom", d["name"], "", d["ts"], f'{d["grp"]} · {d.get("country") or "?"} · {d.get("sector") or "?"}',
                grp=d["grp"], trackers=d["sources"], **{k: d.get(k, "") for k in VC.FIELDS})
        if it["id"] in used:   # the same name claimed by two groups
            it["id"] = hashlib.sha1(f'{it["id"]}|{d["grp"]}|{d["ts"]}'.encode()).hexdigest()[:14]
        used.add(it["id"]); out.append(it)
    return out

def ransomware():
    """Newest claims from ransomware.live (the PRO API first when a free key is set), then the merged list out of the archive."""
    tries = ([("https://api-pro.ransomware.live/victims/recent", {"X-API-KEY": C.RANSOMWARE_KEY})] if C.RANSOMWARE_KEY else []) + [("https://api.ransomware.live/v2/recentvictims", {})]
    error = None
    for url, h in tries:
        try:
            archive_add(ransom_items(jget(url, {**h, "Accept": "application/json"}), 500)); error = None
            break
        except (HTTPFail, ConnectionError, ValueError) as e:
            error = e
    out = archive_items(C.RANSOM_DAYS, C.RANSOM_SHOW)
    if error and not out: raise error
    return out, f"{len(out)} victim(s) in the last {C.RANSOM_DAYS} days (local archive)" + (". ransomware.live did not answer just now" if error else "")

def ransomlook():
    """The second tracker (RansomLook, open source, data CC BY 4.0). Point RANSOMLOOK_URL at your own instance to use your own crawler."""
    base = str(getattr(C, "RANSOMLOOK_URL", "")).rstrip("/")
    if not base: raise Skip("RANSOMLOOK_URL is empty")
    items = ransom_items(jget(base + "/api/recent/300", {"Accept": "application/json"}), 300, src="RansomLook")
    return [], f"{len(items)} posts read, {archive_add(items)} new to the archive"

HISTORY = {"n": 0}
def ransom_history():
    """A whole month from ransomware.live, so the archive is not limited to the newest 100. One month per run (current, previous, current ...), because the keyless API is rate limited."""
    now = datetime.now(timezone.utc)
    y, m = (now.year, now.month) if HISTORY["n"] % 2 == 0 else ((now.year, now.month - 1) if now.month > 1 else (now.year - 1, 12))
    items = ransom_items(jget(f"https://api.ransomware.live/v2/victims/{y}/{m:02d}", {"Accept": "application/json"}), 6000)
    HISTORY["n"] += 1
    new = archive_add(items); VICTIMS.prune()
    return [], f"{y}-{m:02d}: {len(items)} claims read, {new} new to the archive"

def attacks():
    """Publicly reported cyber attacks (ransomware.live's incident list: a human-curated list with a press link, unlike the leak-site claims). Shown on the Globe page only, never on the Dashboard.
    The field names are read leniently because this list's format is not documented in detail; if nothing can be read the source says so instead of failing."""
    try:
        d = jget("https://api.ransomware.live/v2/recentcyberattacks", {"Accept": "application/json"})
    except HTTPFail as e:
        raise Skip(f"ransomware.live attack list not available ({e})")
    if isinstance(d, dict): d = next((v for v in d.values() if isinstance(v, list)), [])
    cut, out, seen = time.time() - C.NEWS_DAYS * 86400, [], 0
    for v in (d if isinstance(d, list) else [])[:300]:
        if not isinstance(v, dict): continue
        seen += 1
        first = lambda *ks: next((v[k] for k in ks if v.get(k) not in (None, "", [], {})), "")
        t = ts(str(first("date", "attackdate", "discovered", "created", "published")))
        title = first("title", "victim", "name", "headline") or str(first("summary", "description"))[:140]
        src = first("url", "link", "source", "press")
        src = src[0] if isinstance(src, list) and src else src
        src = src.get("url", "") if isinstance(src, dict) else src
        country = first("country", "countrycode", "country_code")
        country = country[0] if isinstance(country, list) and country else country
        if not title or not t or t < cut: continue
        out.append(mk("attack", "ransomware.live", "attack", str(title), str(src or ""), t, str(first("summary", "description", "text")), country=str(country or "")[:40]))
    if seen and not out and not any(isinstance(x, dict) and (x.get("title") or x.get("victim")) for x in d[:5]):
        raise Skip("the attack list answered, but in a format this version does not recognise")
    return out, f"{len(out)} reported attacks in the last {C.NEWS_DAYS} days"

HIBP_ALL = []   # the whole public list, for company matching
def breaches():
    d = jget("https://haveibeenpwned.com/api/v3/breaches")
    d.sort(key=lambda b: b.get("AddedDate", ""), reverse=True)
    HIBP_ALL[:] = d
    return [mk("breach", "HIBP", "breach", b["Title"] + (f' ({b["Domain"]})' if b.get("Domain") else ""),
               f'https://haveibeenpwned.com/PwnedWebsites#{b["Name"]}', ts(b.get("AddedDate")),
               f'{b.get("PwnCount", 0):,} accounts · ' + ", ".join(b.get("DataClasses", [])[:5]), domain=b.get("Domain") or "") for b in d[:40]], f"{len(d)} breaches on record"

def osv():
    if not C.PACKAGES:
        raise Skip("add PACKAGES in config.py")
    out = []
    for p in C.PACKAGES:
        d = json.loads(fetch("https://api.osv.dev/v1/query", JSON_H, data=json.dumps(
            {"package": {"name": p["name"], "ecosystem": p["ecosystem"]}, "version": str(p["version"])}).encode()))
        for v in d.get("vulns", []):
            out.append(mk("dep", "OSV", "dep", f'{p["name"]} {p["version"]}: {v["id"]}', "https://osv.dev/vulnerability/" + v["id"],
                          ts(v.get("published") or v.get("modified")), v.get("summary") or v.get("details", ""), cves_raw=" ".join(v.get("aliases", []))))
    return out, f"{len(out)} known vulns across {len(C.PACKAGES)} packages"

# (group, name, function, minimum minutes between runs of heavy sources)
SOURCES = [("news", "News feeds", feeds, 0), ("news", "Hacker News", hn, 0),
           ("exploits", "CISA KEV", kev, 0), ("exploits", "Exploit-DB", edb, 120), ("exploits", "Metasploit", msf, 120),
           ("exploits", "Nuclei templates", nuclei, 360), ("exploits", "Sigma rules", sigma, 360),
           ("exploits", "GitHub PoCs", ghpoc, 0), ("exploits", "GitHub advisories", ghsa, 0), ("exploits", "EPSS scores", epss, 0),
           ("exploits", "ENISA EUVD", euvd, 30),
           ("github", "GitHub rising", rising, 0), ("github", "GitHub trending", trending, 0), ("github", "GitHub active", active, 0),
           ("threats", "Feodo C2", feodo, 0), ("threats", "ThreatFox", threatfox, 0), ("threats", "URLhaus", urlhaus, 0),
           ("threats", "RansomLook", ransomlook, 15), ("threats", "Ransomware history", ransom_history, 60),
           ("threats", "Ransomware victims", ransomware, 0), ("threats", "Reported attacks", attacks, 0), ("threats", "Breaches (HIBP)", breaches, 60),
           ("intel", "My dependencies (OSV)", osv, 0), ("threats", "Company watch", lambda: watch_run(), 30)]
SOURCES = [x for x in SOURCES if x[1] not in set(getattr(C, "SOURCES_OFF", []))]   # config.py: SOURCES_OFF


# ───────────── search: one query fans out to every source in parallel, results stream back as each finishes ─────────────
SEARCH_CACHE, LOOKUP_CACHE, SEARCH_ITEMS = TTLCache(maxsize=64, ttl=600), TTLCache(maxsize=256, ttl=900), TTLCache(maxsize=32, ttl=1800)
CACHE_LOCK = threading.Lock()
RATE = {}

def toks(q): return [t for t in re.split(r"\s+", q.lower().strip()) if t]
_TOK_RX = {}
def _trx(t):
    """A search word matches at the START of a word ('exploit' finds 'exploits'); short words (3 letters or fewer) must be whole words, so 'ios' does not find 'bios' or 'radios'."""
    r = _TOK_RX.get(t)
    if r is None:
        if len(_TOK_RX) > 500: _TOK_RX.clear()
        r = _TOK_RX[t] = re.compile(r"(?<![a-z0-9])" + re.escape(t) + ("" if len(t) > 3 else r"(?![a-z0-9])"))
    return r
def match(hay, tk): return all(_trx(t).search(hay) for t in tk)
def norm_title(t): return re.sub(r"[^a-z0-9]+", " ", t.lower()).strip()[:70]
FIN_Q = re.compile(r"(?<![\w-])(?:" + C.FINANCE_TERMS + "|" + C.NBFC_TERMS + r"|rbi|sebi|npci|upi)(?![\w-])", re.I)

def s_local(q):
    """Live feeds. A headline must contain every word (as a word, not inside another word); relevance.py ranks what is found, so a headline about
    the thing comes before a passing mention; the same story from several outlets is shown once; general finance headlines only appear when the search itself is about finance."""
    rq = RL.parse(q)
    tk, out = toks(rq.text), []
    fin_q = bool(FIN_Q.search(q))
    with LOCK:
        for items in ITEMS.values():
            for it in items:
                if it["sec"] == "news" and (it.get("hide") or it.get("junk") or (not it.get("sx", True) and not fin_q)): continue
                title = it["title"].lower()
                hay = f'{title} {it["desc"].lower()} {" ".join(it["cves"]).lower()} {it["src"].lower()} {" ".join(it.get("techs", []))}'
                if not (match(title, tk) or match(hay, tk)): continue
                sc, why = RL.level(rq, title, hay, it["cves"])
                if not sc: continue
                d = dict(it); d["m"] = dict(it["m"], rel=sc, relwhy=why); out.append(d)
    out.sort(key=lambda i: (-i["m"]["rel"], -i.get("p", 0), -i["ts"]))
    seen, uniq = set(), []
    for i in out:
        k = norm_title(i["title"])
        if k in seen: continue
        seen.add(k); uniq.append(i)
    strong = [i for i in uniq if i["m"]["rel"] > 1]
    rest = [i for i in uniq if i["m"]["rel"] == 1][:30 if strong else 60]   # mentioned only in the body text: a few, never a flood
    res = (strong + rest)[:150]
    return res, f"{len(res)} matches in the live feeds" + (f" ({len(out) - len(res)} duplicates / weaker matches left out)" if len(out) > len(res) else "")

def s_edb(q):
    if not EDB_ROWS: raise Skip("Exploit-DB index still loading")
    tk = toks(q)
    hits = [r for r in EDB_ROWS if match(f"{r[1]} {r[3]} {r[5]}".lower(), tk)]
    return [edb_item(r) for r in hits[:40]], f"{len(hits)} exploits" + (" (newest 40 shown)" if len(hits) > 40 else "")

def s_msf(q):
    if "Metasploit" in getattr(C, "SOURCES_OFF", []): raise Skip("turned off in config.py (SOURCES_OFF)")
    if not MSF_MODS: raise Skip("Metasploit index still loading")
    tk = toks(q)
    hits = [v for v in MSF_MODS if match(f'{v["name"]} {v.get("description", "")} {v["fullname"]} {" ".join(v.get("references", []))}'.lower(), tk)]
    return [msf_item(v) for v in hits[:25]], f"{len(hits)} modules" + (" (newest 25 shown)" if len(hits) > 25 else "")

def s_kev(q):
    if not KEV_ALL: raise Skip("KEV catalogue still loading")
    tk = toks(q)
    hits = sorted((x for x in KEV_ALL if match(f'{x["cveID"]} {x["vendorProject"]} {x["product"]} {x["vulnerabilityName"]} {x["shortDescription"]}'.lower(), tk)),
                  key=lambda x: x["dateAdded"], reverse=True)
    return [kev_item(x) for x in hits[:30]], f"{len(hits)} known-exploited CVEs"

def s_github(q):
    qq = q.replace('"', " ").strip()
    term, out, errs = (f'"{qq}"' if " " in qq else qq), {}, []
    for extra, sort in (("exploit", "stars"), ("cve", "updated"), ("pentest", "stars"))[:3 if TOKEN else 2]:
        try:
            for r in gh(f"{term} {extra} in:name,description,topics", sort, 12, tries=2):
                if extra != "cve" and (r.get("stargazers_count") or 0) < 2: continue   # a zero-star repo that happens to say 'exploit' is noise; the 'cve' query keeps fresh PoCs
                out.setdefault(r["full_name"], repo(r, "search"))
        except Exception as e:
            errs.append(str(e)[:70])
    if errs and not out: raise RuntimeError("; ".join(errs))
    return list(out.values()), f"{len(out)} repos" + (f" (partial: {errs[0]})" if errs else "")

def s_nvd(q):
    p = {"resultsPerPage": 40}
    p["cveId" if CVE_RE.fullmatch(q.strip()) else "keywordSearch"] = q.strip().upper() if CVE_RE.fullmatch(q.strip()) else q
    d = jget("https://services.nvd.nist.gov/rest/json/cves/2.0", {"apiKey": C.NVD_KEY} if C.NVD_KEY else {}, params=p, timeout=30)
    out = []
    for v in d.get("vulnerabilities", []):
        c = v["cve"]
        desc = next((x["value"] for x in c.get("descriptions", []) if x.get("lang") == "en"), "")
        score, sev = None, ""
        for k in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if c.get("metrics", {}).get(k):
                e = c["metrics"][k][0]; score = e["cvssData"].get("baseScore"); sev = e.get("baseSeverity") or e["cvssData"].get("baseSeverity", ""); break
        out.append(mk("exploit", "NVD", "cve", f'{c["id"]}: {desc}', f'https://nvd.nist.gov/vuln/detail/{c["id"]}', ts(c.get("published")), desc, cvss=score, sev=sev))
    out.sort(key=lambda i: -i["ts"])
    return out, f'{d.get("totalResults", len(out))} CVE records' + (" (newest 40 shown)" if d.get("totalResults", 0) > 40 else "")

def s_ghsa(q):
    qq = q.strip()
    if CVE_RE.fullmatch(qq): p = {"cve_id": qq.upper(), "per_page": 10}
    elif re.fullmatch(r"[\w.@/-]{2,60}", qq): p = {"affects": qq, "per_page": 15}
    else: raise Skip("advisories are searched by CVE id or package name")
    rows = jget("https://api.github.com/advisories", GH_H, params=p)
    return [ghsa_item(a) for a in rows], f"{len(rows)} advisories"

def s_osv(q):
    if not CVE_RE.fullmatch(q.strip()): raise Skip("OSV is queried for CVE ids")
    v = jget("https://api.osv.dev/v1/vulns/" + quote(q.strip().upper(), safe=""))
    return [mk("exploit", "OSV", "adv", f'{v["id"]}: {v.get("summary") or clean(v.get("details", ""), 120)}', "https://osv.dev/vulnerability/" + v["id"],
               ts(v.get("published") or v.get("modified")), v.get("details", ""), cves_raw=" ".join(v.get("aliases", [])) + " " + v["id"])], "1 record"

def s_hn(q):
    d = jget("https://hn.algolia.com/api/v1/search", params={"query": q, "tags": "story", "hitsPerPage": 20, "numericFilters": f"created_at_i>{int(time.time() - C.SEARCH_NEWS_DAYS * 86400)}"})
    out = [mk("news", "Hacker News", "news", h["title"], h.get("url") or f'https://news.ycombinator.com/item?id={h["objectID"]}', h.get("created_at_i"),
              f'{h.get("points", 0)} points · {h.get("num_comments", 0)} comments', points=h.get("points", 0))
           for h in d.get("hits", []) if h.get("title") and (h.get("points") or 0) >= 3 and match(f'{h["title"]} {h.get("url") or ""}'.lower(), toks(q))]
    return out, f"{len(out)} stories"

def gnews_parse(body, limit=25):
    """Google News RSS -> news items (title without the ' - Outlet' tail, outlet as the source)."""
    d = feedparser.parse(body)
    out, seen = [], set()
    for e in d.entries:
        link, title = e.get("link") or "", " ".join((e.get("title") or "").split())
        if not title or not link.startswith("https://"): continue
        pub = " ".join(str((e.get("source") or {}).get("title") or "").split())
        if pub and title.endswith(" - " + pub): title = title[:-len(pub) - 3]
        elif " - " in title: title, _, tail = title.rpartition(" - "); pub = pub or tail.strip()
        k = norm_title(title)
        if not title or k in seen: continue
        seen.add(k)
        tm = e.get("published_parsed")
        out.append(mk("news", pub[:30] or "Web news", "news", title, link, calendar.timegm(tm) if tm else time.time(), "", via="Google News"))
        if len(out) >= limit: break
    return out

def s_webnews(q):
    """Headlines from the open web (Google News RSS, no key): news about ANY company, product or actor, not only what the security feeds happened to publish.
    A name with no security word in it is searched together with cyber words, so 'AU small finance bank' finds its breach / fraud / ransomware stories, not its share price.
    Best effort: when Google does not answer, the source is skipped (not an error)."""
    if "Web news" in getattr(C, "SOURCES_OFF", []): raise Skip("turned off in config.py (SOURCES_OFF)")
    qq = re.sub(r'["\\]', " ", q).strip()
    phrase = f'"{qq}"' if " " in qq else qq
    extra = "" if (SEC_RE.search(qq) or CVE_RE.search(qq)) else ' (cyber OR breach OR ransomware OR hacked OR "data leak" OR vulnerability OR fraud)'
    try:
        body = fetch("https://news.google.com/rss/search", params={"q": f"{phrase}{extra} when:30d", "hl": "en-IN", "gl": "IN", "ceid": "IN:en"}, timeout=20, cap=3_000_000)
    except (HTTPFail, ConnectionError, ValueError) as e:
        raise Skip(f"Google News did not answer ({str(e)[:70]}): web headlines are best effort")
    out = gnews_parse(body, 25)
    return out, f"{len(out)} headlines from the open web (Google News)"

GEO_CACHE, GEORATE = TTLCache(maxsize=64, ttl=1800), {}
def geo_news(ccs):
    """Headlines about one to four countries from the open web (Google News, last SEARCH_NEWS_DAYS days only), the country's own edition first so local outlets come through.
    Best effort: when Google does not answer, the source is skipped, never an error."""
    out, seen, fails = [], set(), 0
    words = '(cyber OR "cyber attack" OR breach OR ransomware OR hacked OR "data leak" OR vulnerability OR malware OR phishing)'
    for cc in ccs[:4]:
        q = f'"{geo.name(cc)}" {words} when:{C.SEARCH_NEWS_DAYS}d'
        body = None
        for ed in ((cc, "en"), ("US", "en")):
            try:
                body = fetch("https://news.google.com/rss/search", params={"q": q, "hl": "en", "gl": ed[0], "ceid": f"{ed[0]}:{ed[1]}"}, timeout=20, cap=3_000_000)
                break
            except (HTTPFail, ConnectionError, ValueError):
                continue
        if body is None:
            fails += 1
            continue
        for it in gnews_parse(body, 25):
            k = norm_title(it["title"])
            if k in seen: continue
            seen.add(k); it["cc"] = [cc]; out.append(it)
    if not out and fails:
        raise Skip("Google News did not answer: web headlines are best effort")
    out.sort(key=lambda i: -i["ts"])
    return out[:60], f"{len(out)} headlines from the open web (Google News, last {C.SEARCH_NEWS_DAYS} days)"

RANSOM_SEARCH, RANSOM_CACHE, RANSOM_LOCK = {"t": 0.0}, TTLCache(maxsize=64, ttl=3600), threading.Lock()
def s_ransom(q):
    """Victims that ransomware groups have claimed on their leak sites (ransomware.live, keyless v2): the closest thing to 'dark web news' that can be searched legally and safely.
    The keyless API allows about one request a minute, so answers are kept for an hour and a second search inside the minute is skipped, not failed."""
    if "Ransomware.live" in getattr(C, "SOURCES_OFF", []): raise Skip("turned off in config.py (SOURCES_OFF)")
    kw = " ".join(re.sub(r"[\x00-\x1f\x7f/?#%]", " ", q).split())[:60]
    skipped = None
    try:
        rl_search(kw)
    except Skip as e:
        skipped = e
    wanted = CO.matcher(kw)[1] if kw else lambda *_: False
    hit = [mk("ransom", d["sources"][0], "ransom", d["name"], "", d["ts"], f'{d["grp"]} · {d.get("country") or "?"} · {d.get("sector") or "?"}', grp=d["grp"],
              trackers=d["sources"], **{k: d.get(k, "") for k in VC.FIELDS}) for d in VICTIMS.search(wanted, 40)]
    if skipped and not hit: raise skipped
    return hit, f"{len(hit)} claimed victims match"

def rl_search(kw):
    """ransomware.live's keyword search, into the archive. About one request a minute is allowed, so answers are kept for an hour."""
    with RANSOM_LOCK:
        if RANSOM_CACHE.get(kw.lower()) is not None: return
        wait = 62 - (time.time() - RANSOM_SEARCH["t"])
        if wait > 0: raise Skip(f"ransomware.live allows one search a minute: try again in {int(wait) + 1} s")
        RANSOM_SEARCH["t"] = time.time()
    try:
        hit = ransom_items(jget("https://api.ransomware.live/v2/searchvictims/" + quote(kw, safe=""), {"Accept": "application/json"}, timeout=25), 200)
    except HTTPFail as e:
        if e.status == 404: hit = []   # nothing matches
        elif e.status == 429: raise Skip("ransomware.live is limiting this server (HTTP 429): try again in a minute")
        else: raise
    archive_add(hit); RANSOM_CACHE[kw.lower()] = len(hit)

# ───────────── company watch: the companies on the watchlist are searched for you, on a timer ─────────────
WATCH_FOUND, WATCH_DONE, WATCH_ALERTED, WATCH_PER_RUN = TTLCache(maxsize=200, ttl=24 * 3600), {}, set(), 8
DOSSIER, COMPANYRATE, WATCHRATE = TTLCache(maxsize=64, ttl=900), {}, {}

def check_company(e, live_search):
    """Fresh headlines and tracker claims about one company. Returns what could not be reached."""
    name, problems = e["name"], []
    in_text, is_victim = CO.matcher(name, e.get("domain", ""))
    try:
        body = fetch("https://news.google.com/rss/search", params={"q": f'"{name}" (breach OR ransomware OR cyberattack OR hacked OR "data leak" OR phishing) when:30d',
                     "hl": "en-IN", "gl": "IN", "ceid": "IN:en"}, timeout=20, cap=3_000_000)
        WATCH_FOUND[name] = [i for i in gnews_parse(body, 40) if in_text(i["title"])]
    except Exception as ex:
        problems.append(f"Google News: {type(ex).__name__}")
    base = str(getattr(C, "RANSOMLOOK_URL", "")).rstrip("/")
    if base:
        try:
            d = jget(base + "/api/search?q=" + quote(name, safe=""), {"Accept": "application/json"}, timeout=25)
            archive_add([i for i in ransom_items(d.get("posts") or [], 200, src="RansomLook") if is_victim(i["title"], i["m"].get("site", ""))])
        except Exception as ex:
            problems.append(f"RansomLook: {type(ex).__name__}")
    if live_search:
        try:
            rl_search(" ".join(re.sub(r"[/?#%]", " ", name).split())[:60])
        except Exception as ex:
            problems.append(str(ex)[:90] if isinstance(ex, Skip) else f"ransomware.live: {type(ex).__name__}")
    WATCH_DONE[name] = time.time()
    return problems

def watch_run():
    entries = WATCH.all()
    if not entries: raise Skip("no companies on the watchlist yet (add them on the Companies page)")
    due = sorted(entries, key=lambda e: WATCH_DONE.get(e["name"], 0))[:WATCH_PER_RUN]
    bad = sum(bool(check_company(e, n == 0)) for n, e in enumerate(due))
    return [], f"{len(entries)} watched, {len(due)} checked just now" + (f" ({bad} with a source not reachable)" if bad else "")

def company_hits(e, news, attacks):
    """Everything known that names this company, newest first. Nothing is fetched here."""
    in_text, is_victim = CO.matcher(e["name"], e.get("domain", ""))
    found = {}
    def put(kind, title, url, src, t, note=""):
        found.setdefault((kind, norm_title(title) if kind == "news" else f"{title.lower()}|{note}"),
                         {"company": e["name"], "kind": kind, "title": title, "url": url or "", "src": src, "ts": t, "note": note})
    for d in VICTIMS.search(is_victim, 100):
        put("claim", d["name"], d.get("plink"), " + ".join(d["sources"]), d["ts"], " · ".join(x for x in (d["grp"], d.get("country"), d.get("sector")) if x))
    for b in HIBP_ALL:
        if is_victim(b.get("Title", ""), b.get("Domain", "")):
            put("breach", b.get("Title", "?"), f'https://haveibeenpwned.com/PwnedWebsites#{b.get("Name", "")}', "HIBP", ts(b.get("AddedDate")), f'{b.get("PwnCount", 0):,} accounts, breached {b.get("BreachDate", "?")}')
    for i in list(WATCH_FOUND.get(e["name"], [])) + list(news):
        if in_text(i["title"] + " " + i.get("desc", "")): put("news", i["title"], i["url"], i["src"], i["ts"])
    for i in attacks:
        if in_text(i["title"]): put("incident", i["title"], i["url"], i["src"], i["ts"])
    return sorted(found.values(), key=lambda h: -h["ts"])

def watch_view(news, attacks):
    companies, hits = [], []
    for e in WATCH.all():
        h = company_hits(e, news, attacks)
        hits += h[:25]
        companies.append({"name": e["name"], "domain": e["domain"], "checked": int(WATCH_DONE.get(e["name"], 0)),
                          **{many: sum(1 for x in h if x["kind"] == k) for k, many in (("claim", "claims"), ("breach", "breaches"), ("incident", "incidents"))}, "news": sum(1 for x in h if x["kind"] == "news"), "latest": h[0]["ts"] if h else 0})
    hits.sort(key=lambda h: -h["ts"])
    return {"companies": companies, "hits": hits[:120]}

def watch_alerts(view):
    fresh = [h for h in view["hits"] if h["ts"] >= RUN_START - 86400 and (h["company"], h["title"]) not in WATCH_ALERTED][:10]
    if fresh and C.ALERTS.get("webhook"):
        WATCH_ALERTED.update((h["company"], h["title"]) for h in fresh)
        threading.Thread(target=notify, args=([{"title": f'{h["company"]}: {h["title"]}', "flags": ["WATCHLIST", h["kind"]], "mine": False, "p": 100, "url": h["url"]} for h in fresh],), daemon=True).start()

def dossier(name, domain):
    key = (name.lower(), domain)
    if key not in DOSSIER:
        e = {"name": name, "domain": domain}
        problems = check_company(e, True)
        obj = STATE["obj"] or {}
        DOSSIER[key] = {"name": name, "domain": domain, "hits": company_hits(e, obj.get("news", []), obj.get("attacks", []))[:200],
                        "problems": problems, "pivots": CO.pivots(name, domain), "at": int(time.time())}
    return DOSSIER[key]

# ───────────── Threat map: entity or CVE -> ATT&CK techniques -> indicators. Evidence only; see intel.py ─────────────
INTEL_CACHE, INTEL_LOCK = TTLCache(maxsize=64, ttl=1800), threading.Lock()
RL_GROUP = TTLCache(maxsize=256, ttl=6 * 3600)

class IntelCtx:
    """What intel.build needs from the dashboard: the key, one POST, the feeds already loaded, and ransomware.live's group record."""
    abusech_key = property(lambda self: C.ABUSECH_KEY)
    def post(self, url, headers, data): return fetch(url, headers, data=data)
    def items(self):
        with LOCK: return [i for v in list(ITEMS.values()) for i in v]
    def ransom_group(self, q):
        slug = re.sub(r"[^a-z0-9]", "", q.lower())
        if not (2 <= len(slug) <= 40): return None
        with CACHE_LOCK:
            if slug in RL_GROUP: return RL_GROUP[slug]
        r = None
        try:
            d = jget("https://api.ransomware.live/v2/group/" + slug)
            d = d[0] if isinstance(d, list) and d else d
            nm = str(d.get("name") or "") if isinstance(d, dict) else ""
            if nm and attack.fold(nm) == attack.fold(q):   # the very group asked for, never a near one
                alt = [str(a)[:40] for a in (d.get("altname") or d.get("aliases") or []) if isinstance(a, str)] if isinstance(d.get("altname") or d.get("aliases") or [], list) else []
                r = {"name": nm[:60], "alt": alt, "url": "https://www.ransomware.live/group/" + slug}   # never a leak-site address
        except HTTPFail as e:
            if e.status != 404: raise
        with CACHE_LOCK: RL_GROUP[slug] = r
        return r

def intel_for(q):
    key = q.lower()
    with INTEL_LOCK:
        if key in INTEL_CACHE: return INTEL_CACHE[key]
    o = intel.build(q, IntelCtx())
    with INTEL_LOCK: INTEL_CACHE[key] = o
    return o

def s_intel(q):
    cl = EN.classify(q)
    if cl and cl[0] != "cve": raise Skip("for a name or a CVE")
    o = intel_for(cl[1] if cl else q)
    if not (o["entities"] or o["techniques"] or o["iocs"] or o["cves"] or o["near"]): raise Skip("nothing on record for this name")
    return [], f'{len(o["techniques"])} techniques · {len(o["iocs"])} indicators', {"intel": o}

SEARCH_SOURCES = [("Live feeds", s_local), ("Web news", s_webnews), ("Ransomware.live", s_ransom), ("Exploit-DB", s_edb), ("Metasploit", s_msf), ("CISA KEV", s_kev), ("GitHub repos", s_github),
                  ("NVD", s_nvd), ("GitHub advisories", s_ghsa), ("OSV", s_osv), ("Hacker News", s_hn), ("Threat map", s_intel)]

def run_source(name, fn, q):
    t0 = time.time()
    try:
        rq = RL.parse(q)   # "quoted phrases" and -excluded words are applied here; the source is asked for the plain words
        res = fn(q if fn is s_local else rq.text or q)
        items, msg = res[0], res[1]
        extra = res[2] if len(res) > 2 else {}
        ncut = time.time() - C.SEARCH_NEWS_DAYS * 86400   # search never returns NEWS older than a month, whatever the source: older questions are for Gemini
        items = [i if "flags" in i else enrich(i) for i in items if not (i.get("sec") == "news" and i["ts"] < ncut)]
        items = RL.apply(rq, items, CYB_RE)
        return {"source": name, "ok": 1, "msg": msg, "items": items, "ms": int((time.time() - t0) * 1000), **extra}
    except Skip as e:
        return {"source": name, "ok": 2, "msg": str(e), "items": []}
    except Exception as e:
        return {"source": name, "ok": 0, "msg": f"{type(e).__name__}: {str(e)[:110]}", "items": []}



# ───────────── Package check: parse an uploaded list, then ask OSV (free), Aikido's public malware lists and, if configured, Socket ─────────────
OSV_ECOS = {"npm", "PyPI", "Maven", "Go", "NuGet", "RubyGems", "crates.io"}
PK_ECOS = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "go": "Go", "golang": "Go", "nuget": "NuGet", "gem": "RubyGems", "rubygems": "RubyGems", "cargo": "crates.io", "crates.io": "crates.io"}
PK_TYPE = {"npm": "npm", "PyPI": "pypi", "Maven": "maven", "Go": "golang", "NuGet": "nuget", "RubyGems": "gem", "crates.io": "cargo"}
PK_CFG = getattr(C, "PACKAGE_CHECK", {})
PK_LEVEL = {"malware": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
PK_NAME_RE = re.compile(r"^[A-Za-z0-9@_./:+~-]{1,214}$")
PK_VER_RE = re.compile(r"^\d[A-Za-z0-9._+~!-]{0,63}$")
OSV_DETAIL, SOCKET_CACHE, SOCKET_CALLS = TTLCache(maxsize=8000, ttl=6 * 3600), TTLCache(maxsize=30000, ttl=12 * 3600), []
AIKIDO = {"t": 0, "data": None}
PKRATE, PKRATE_Q, PKRATE_DL, PKRATE_SYNC = {}, {}, {}, {}

def pk_norm(eco, name):
    return re.sub(r"[-_.]+", "-", name.strip()).lower() if eco == "PyPI" else name.strip()

def pk_pick_version(spec):
    """(version, inferred). Exact pins pass through; for a range the lowest bound is used and flagged as inferred."""
    s = str(spec or "").strip().strip("\"'")
    if not s or s in ("*", "latest", "x") or re.match(r"^[A-Za-z][\w+.-]*:", s) or "/" in s:
        return None, False
    m = re.fullmatch(r"=?\s*v?(\d[\w.+-]*)", s)
    if m:
        return m.group(1), False
    m = re.search(r"\d+(?:\.\d+){0,3}", s)
    return (m.group(0), True) if m else (None, False)

def pk_add(out, seen, eco, name, ver, inferred=False, src=""):
    name = (name or "").strip()
    if not PK_NAME_RE.match(name):
        return 0
    ver = str(ver).strip() if ver else None
    if ver and not PK_VER_RE.match(ver):
        ver = None
    key = (eco, pk_norm(eco, name), ver)
    if key in seen:
        return 0
    seen.add(key)
    out.append({"eco": eco, "name": pk_norm(eco, name) if eco == "PyPI" else name, "ver": ver, "inferred": bool(inferred and ver), "src": src})
    return 1

def pk_from_purl(p):
    m = re.match(r"^pkg:([a-z.]+)/(.+?)(?:@([^?#]+))?(?:[?#].*)?$", p.strip(), re.I)
    eco = PK_ECOS.get(m.group(1).lower()) if m else None
    if not eco:
        return None
    name = unquote(m.group(2))
    return eco, (name.replace("/", ":", 1) if eco == "Maven" else name), unquote(m.group(3) or "")

def pk_lines(text, default, out, seen, src):
    n = 0
    for raw in text.splitlines():
        line = re.sub(r"\s+#.*$", "", raw).strip().strip(",")
        if not line or line.startswith(("#", "//", "-", "git+", "http")):
            continue
        if line.lower().startswith("pkg:"):
            r = pk_from_purl(line)
            if r:
                n += pk_add(out, seen, r[0], r[1], r[2], False, src)
            continue
        if "," in line and "==" not in line:
            parts = [x.strip().strip("\"'") for x in line.split(",")]
            if parts[0].lower() in ("name", "package", "ecosystem", "purl", "type"):
                continue
            if len(parts) >= 3 and parts[0].lower() in PK_ECOS:
                v, inf = pk_pick_version(parts[2])
                n += pk_add(out, seen, PK_ECOS[parts[0].lower()], parts[1], v, inf, src)
            elif len(parts) >= 2:
                v, inf = pk_pick_version(parts[1])
                n += pk_add(out, seen, default, parts[0], v, inf, src)
            continue
        m = re.match(r"^(npm|pypi|maven|go|golang|nuget|gem|rubygems|cargo|crates\.io):(.+)$", line, re.I)
        eco = default
        if m:
            eco, line = PK_ECOS[m.group(1).lower()], m.group(2).strip()
        m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(===|==|~=|>=|<=|>|<|!=)\s*([^\s;,]+)", line)
        if m:   # requirements.txt style: always PyPI
            if m.group(2) in ("==", "==="):
                n += pk_add(out, seen, "PyPI", m.group(1), m.group(3), False, src)
            elif m.group(2) in ("~=", ">=", ">"):
                n += pk_add(out, seen, "PyPI", m.group(1), pk_pick_version(m.group(3))[0], True, src)
            else:
                n += pk_add(out, seen, "PyPI", m.group(1), None, False, src)
            continue
        m = re.match(r"^(@?[^@\s]+(?:/[^@\s]+)?)@(\S+)$", line)
        if m:
            v, inf = pk_pick_version(m.group(2))
            n += pk_add(out, seen, eco, m.group(1), v, inf, src)
            continue
        m = re.match(r"^(\S+)\s+v?(\d[\w.+-]*)$", line)   # "name 1.2.3" or go.mod style "module v1.2.3"
        if m:
            n += pk_add(out, seen, eco, m.group(1), m.group(2), False, src)
            continue
        if re.fullmatch(r"[A-Za-z0-9@][A-Za-z0-9@_./:+~-]*", line):
            n += pk_add(out, seen, eco, line, None, False, src)
    return n

def pk_parse(files, default):
    """files: [{name, text}] -> (packages, notes). Understands package.json, package-lock.json, Pipfile.lock, poetry.lock, requirements.txt, purls, CSV and plain lists."""
    out, seen, notes = [], set(), []
    default = PK_ECOS.get(str(default).lower(), "npm")
    for f in files[:12]:
        name, text = str(f.get("name") or "pasted list")[:100], str(f.get("text") or "")
        low, n, kind = name.lower(), 0, "list"
        try:
            head = text.lstrip()[:1]
            if head in ("{", "[") and (low.endswith(".json") or head == "{"):
                d = json.loads(text)
                if not isinstance(d, dict):
                    raise ValueError("JSON is not an object")
                if "lockfileVersion" in d or "packages" in d and "dependencies" not in d:
                    kind = "package-lock.json"
                    pk = d.get("packages")
                    if isinstance(pk, dict):
                        for path, v in pk.items():
                            if path and isinstance(v, dict) and not v.get("link") and v.get("version") and PK_VER_RE.match(str(v["version"])):
                                n += pk_add(out, seen, "npm", v.get("name") or path.rsplit("node_modules/", 1)[-1], str(v["version"]), False, name)
                    else:
                        def walk(deps, depth=0):
                            c = 0
                            for nm, v in (deps or {}).items():
                                if isinstance(v, dict) and depth < 40:
                                    if v.get("version") and PK_VER_RE.match(str(v["version"])):
                                        c += pk_add(out, seen, "npm", nm, str(v["version"]), False, name)
                                    c += walk(v.get("dependencies"), depth + 1)
                            return c
                        n += walk(d.get("dependencies"))
                elif "_meta" in d and ("default" in d or "develop" in d):
                    kind = "Pipfile.lock"
                    for sec in ("default", "develop"):
                        for nm, v in (d.get(sec) or {}).items():
                            ver = str(v.get("version") or "").lstrip("=") if isinstance(v, dict) else ""
                            n += pk_add(out, seen, "PyPI", nm, ver or None, False, name)
                else:
                    kind = "package.json"
                    for sec in ("dependencies", "devDependencies", "optionalDependencies"):
                        for nm, spec in (d.get(sec) or {}).items():
                            v, inf = pk_pick_version(spec)
                            n += pk_add(out, seen, "npm", nm, v, inf, name)
            elif "[[package]]" in text:
                kind = "poetry.lock"
                for m in re.finditer(r'\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"', text):
                    n += pk_add(out, seen, "PyPI", m.group(1), m.group(2), False, name)
            else:
                kind = "requirements.txt" if "requirements" in low or "constraints" in low else "list"
                n = pk_lines(text, "PyPI" if kind == "requirements.txt" else default, out, seen, name)
        except (ValueError, RecursionError) as e:
            notes.append(f"{name}: could not be read ({str(e)[:80]})")
            continue
        notes.append(f"{name}: {n} package{'s' if n != 1 else ''} ({kind})")
    cap = int(PK_CFG.get("max_packages", 3000))
    if len(out) > cap:
        notes.append(f"Only the first {cap} of {len(out)} packages are checked (max_packages in config.py).")
        out = out[:cap]
    inferred = sum(1 for p in out if p["inferred"])
    if inferred:
        notes.append(f"{inferred} entries are version ranges: the lowest allowed version was checked. Upload the lock file for exact results.")
    nover = sum(1 for p in out if not p["ver"])
    if nover:
        notes.append(f"{nover} {'entry has' if nover == 1 else 'entries have'} no usable version: only name-based checks are possible for {'it' if nover == 1 else 'them'}.")
    return out, notes

def cvss3(vec):
    try:
        m = dict(x.split(":", 1) for x in vec.split("/")[1:])
        sc = m["S"]
        av, ac = {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]], {"L": .77, "H": .44}[m["AC"]]
        pr = {"N": .85, "L": .62 if sc == "U" else .68, "H": .27 if sc == "U" else .5}[m["PR"]]
        ui = {"N": .85, "R": .62}[m["UI"]]
        c, i, a = ({"H": .56, "L": .22, "N": 0}[m[k]] for k in "CIA")
        iss = 1 - (1 - c) * (1 - i) * (1 - a)
        imp = 6.42 * iss if sc == "U" else 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15
        if imp <= 0:
            return 0.0
        raw = min(imp + 8.22 * av * ac * pr * ui, 10) if sc == "U" else min(1.08 * (imp + 8.22 * av * ac * pr * ui), 10)
        r = round(raw * 100000)
        return r / 100000.0 if r % 10000 == 0 else (math.floor(r / 10000) + 1) / 10.0
    except Exception:
        return None

def aikido_load():
    cfg = PK_CFG.get("aikido", {})
    if not cfg.get("enabled", True):
        raise Skip("turned off in config.py")
    with CACHE_LOCK:
        if AIKIDO["data"] and time.time() - AIKIDO["t"] < 3600:
            return
    base, data, seen, limit, reasons = cfg.get("base") or "https://malware-list.aikido.dev", {}, 0, int(cfg.get("max_entries", 300_000)), {}
    for eco, path in (("npm", "malware_predictions.json"), ("PyPI", "malware_pypi.json")):
        d = {}
        for r in jarray(f"{base.rstrip('/')}/{path}", timeout=60, cap=80_000_000):
            if isinstance(r, dict) and r.get("package_name"):
                seen += 1
                if seen > limit:   # about 1 KB of memory per entry: fail loudly rather than run a small host out of memory or silently drop entries
                    raise RuntimeError(f"the Aikido lists have more than {limit} entries: too big for this host's memory (raise PACKAGE_CHECK aikido max_entries if you have the RAM)")
                reason = str(r.get("reason") or "MALWARE").upper()
                d.setdefault(pk_norm(eco, str(r["package_name"])), {})[str(r.get("version", ""))] = reasons.setdefault(reason, reason)
        data[eco] = d
    with CACHE_LOCK:
        AIKIDO.update(t=time.time(), data=data)

def aikido_iter():
    """(eco, name, version, reason) for every entry of Aikido's public lists: feeds the local database."""
    cfg = PK_CFG.get("aikido", {})
    if not cfg.get("enabled", True):
        return
    base = cfg.get("base") or "https://malware-list.aikido.dev"
    for eco, path in (("npm", "malware_predictions.json"), ("PyPI", "malware_pypi.json")):
        for r in jarray(f"{base.rstrip('/')}/{path}", timeout=60, cap=80_000_000):
            if isinstance(r, dict) and r.get("package_name"):
                yield eco, pk_norm(eco, str(r["package_name"])), str(r.get("version", "")), str(r.get("reason") or "MALWARE").upper()

PKDB_CFG = getattr(C, "PKGDB", {})
PKDB = pkgdb.PkDb(os.path.join(os.environ.get("SECDASH_DATA_DIR") or BASE, ".secdash_pkgdb.sqlite"), PKDB_CFG, SESSION, aikido_iter=aikido_iter) if PKDB_CFG.get("enabled", True) else None

def osv_scan(R):
    out, q = {}, [(i, r) for i, r in enumerate(R) if r["ver"] and r["eco"] in OSV_ECOS]
    for k in range(0, len(q), 500):
        chunk = q[k:k + 500]
        body = {"queries": [{"package": {"name": r["name"], "ecosystem": r["eco"]}, "version": r["ver"]} for _, r in chunk]}
        res = json.loads(fetch("https://api.osv.dev/v1/querybatch", JSON_H, data=json.dumps(body).encode(), timeout=60))["results"]
        for (i, _), x in zip(chunk, res):
            out[i] = [v["id"] for v in (x or {}).get("vulns", []) if v.get("id")]
    return out

def osv_detail(vid):
    with CACHE_LOCK:
        d = OSV_DETAIL.get(vid)
    if d:
        return d
    v = jget("https://api.osv.dev/v1/vulns/" + quote(vid, safe=""), timeout=25)
    sev, score = str((v.get("database_specific") or {}).get("severity") or "").upper(), None
    for x in v.get("severity") or []:
        if str(x.get("score", "")).startswith("CVSS:3"):
            score = cvss3(x["score"])
    if score is not None and sev not in ("CRITICAL", "HIGH", "MODERATE", "MEDIUM", "LOW"):
        sev = "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MODERATE" if score >= 4 else "LOW"
    fixed = next((e["fixed"] for a in v.get("affected") or [] for r in a.get("ranges") or [] for e in r.get("events") or [] if e.get("fixed")), "")
    d = {"id": vid, "title": clean(v.get("summary") or v.get("details") or vid, 170), "sev": sev, "score": score, "fixed": fixed, "aliases": v.get("aliases") or []}
    with CACHE_LOCK:
        OSV_DETAIL[vid] = d
    return d

def pk_full(eco, name):
    return name.replace(":", "/", 1) if eco == "Maven" else name

def pk_key(typ, full, ver):
    return f"{typ}|{full}|{ver}".lower()

def pk_purl(r):
    return f"pkg:{PK_TYPE[r['eco']]}/{quote(pk_full(r['eco'], r['name']), safe='/')}@{quote(r['ver'], safe='')}"

def sk_apply(r, alerts, cfg):
    floor = {"critical": 4, "high": 4, "middle": 3, "low": 2}.get(str(cfg.get("min_severity", "high")).lower(), 4)
    r["checked"].append("Socket")
    typ = PK_TYPE[r["eco"]]
    page = f"https://socket.dev/{typ}/package/{quote(r['name'], safe='@/')}/overview/{quote(r['ver'], safe='')}" if typ in ("npm", "pypi") else "https://socket.dev"
    for a in alerts or []:
        if not isinstance(a, dict):
            continue
        t, sv = str(a.get("type") or "alert"), str(a.get("severity") or "").lower()
        if t in ("pendingScan", "notFound"):
            r.setdefault("notes", []).append("Socket has not analysed this version yet" if t == "pendingScan" else "Socket does not know this package version")
            continue
        rank = {"critical": 4, "high": 4, "middle": 3, "low": 2}.get(sv, 1)
        lvl = "malware" if t in ("malware", "gptMalware") else "medium" if t == "didYouMean" else ({4: "high", 3: "medium", 2: "low"}[rank] if rank >= floor else "info")
        r["findings"].append({"src": "Socket", "id": t, "title": clean(f'{a.get("category") or "alert"}: {t}', 120), "level": lvl, "sev": sv.upper(), "url": page})

def socket_scan(R):
    cfg = PK_CFG.get("socket", {})
    tok, org = cfg.get("token"), cfg.get("org")
    if not tok or not org:
        raise Skip("not configured: free API token + org slug, see config.py")
    pending, hit = [], 0
    for r in (x for x in R if x["ver"] and x["eco"] in PK_TYPE):
        with CACHE_LOCK:
            c = SOCKET_CACHE.get(pk_key(PK_TYPE[r["eco"]], pk_full(r["eco"], r["name"]), r["ver"]))
        if c is not None:
            if c != "NA": sk_apply(r, c, cfg)   # "NA" = Socket answered earlier without data for this version: don't spend quota on it again
            hit += 1
        else:
            pending.append(r)
    now, limit = time.time(), int(cfg.get("calls_per_hour", 4))
    SOCKET_CALLS[:] = [t for t in SOCKET_CALLS if now - t < 3600]
    budget = limit - len(SOCKET_CALLS)
    if pending and budget <= 0:
        raise Skip(f"quota guard: {limit} batch calls already used this hour (free plan allows 5), retry in {int((3600 - (now - min(SOCKET_CALLS))) / 60) + 1} min" + (f"; {hit} answered from cache" if hit else ""))
    done, nodata, sent, batch = 0, 0, 0, min(1024, int(cfg.get("batch", 1024)))
    for k in range(0, len(pending), batch):
        if budget <= 0:
            break
        chunk = pending[k:k + batch]
        sent += len(chunk)
        SOCKET_CALLS.append(time.time()); budget -= 1
        try:
            raw = fetch(f"https://api.socket.dev/v0/orgs/{quote(org, safe='')}/purl", {"Authorization": "Bearer " + tok, "Content-Type": "application/json", "Accept": "application/x-ndjson"},
                        params={"alerts": "true", "compact": "true"}, data=json.dumps({"components": [{"purl": pk_purl(r)} for r in chunk]}).encode(), timeout=150, cap=80_000_000)
        except HTTPFail as e:
            raise RuntimeError({401: "token rejected (HTTP 401)", 403: "HTTP 403: token needs the packages:list scope, or the plan quota is too low", 404: "organisation slug not found (HTTP 404)",
                                429: f"quota exhausted (HTTP 429), retry in {e.headers.get('Retry-After', '?')}s"}.get(e.status, f"HTTP {e.status}")) from None
        txt, objs = raw.decode("utf-8", "replace").strip(), []
        try:
            d = json.loads(txt); objs = d if isinstance(d, list) else [d]
        except ValueError:
            for ln in txt.splitlines():
                try: objs.append(json.loads(ln))
                except ValueError: pass
        got = {pk_key(o.get("type") or "", (o["namespace"] + "/" if o.get("namespace") else "") + o["name"], o.get("version") or ""): o.get("alerts") or [] for o in objs if isinstance(o, dict) and o.get("name")}
        for r in chunk:
            key = pk_key(PK_TYPE[r["eco"]], pk_full(r["eco"], r["name"]), r["ver"])
            with CACHE_LOCK:
                SOCKET_CACHE[key] = got[key] if key in got else "NA"
            if key in got:
                sk_apply(r, got[key], cfg); done += 1
            else:
                nodata += 1
    left = len(pending) - sent
    return (f"{done} checked via API ({hit} from cache)" + (f", {nodata} unknown to Socket" if nodata else "")
            + (f", {left} not reached: quota guard, scan again next hour" if left else "") + f"; {len(SOCKET_CALLS)}/{limit} calls used this hour")

OSM_TYPES = {"npm": "npm", "PyPI": "pypi", "Maven": "maven", "NuGet": "nuget"}
OSM_CACHE, OSM_CALLS, OSM_LAST, OSM_LOCK = TTLCache(maxsize=20000, ttl=24 * 3600), [], [0.0], threading.Lock()

def osm_norm(d):
    """Compact form of a check-malicious response. version_info is 'all' / blank (every version) or a comma-separated list."""
    if not isinstance(d, dict) or not d.get("malicious"):
        return {"mal": False}
    det = d.get("details") if isinstance(d.get("details"), dict) else {}
    vi = str(det.get("version_info") or "").strip()
    url = str(d.get("osm_url") or "")
    return {"mal": True, "versions": None if not vi or vi.lower() == "all" else [v for v in re.split(r"[,\s]+", vi) if v],
            "sev": str(det.get("severity_level") or "").upper(), "desc": clean(det.get("description") or "Listed as malicious", 200),
            "url": url if url.startswith("https://opensourcemalware.com/") else "https://opensourcemalware.com"}

def osm_apply(r, c):
    r["checked"].append("OpenSourceMalware")
    if not c["mal"]:
        return
    whole = c["versions"] is None or (r["ver"] and r["ver"] in c["versions"])
    title = c["desc"] if whole else f'other versions are listed as malicious ({", ".join(c["versions"][:6])})' + ("" if r["ver"] else "; your version is unknown")
    r["findings"].append({"src": "OpenSourceMalware", "id": "OSM", "title": title, "level": "malware" if whole else "medium", "sev": c["sev"], "url": c["url"]})

def osm_scan(R):
    """Generator: yields progress, returns a status message. One call per unique package name (not per version), cached 24 h, paced and budgeted for the free plan (60/min, 2000/day)."""
    cfg = PK_CFG.get("osm", {})
    if not cfg.get("token"):
        raise Skip("not configured: free API token from opensourcemalware.com, see config.py")
    groups, pending, hit = {}, [], 0
    for r in R:
        if r["eco"] in OSM_TYPES and not any(f["level"] == "malware" for f in r["findings"]):   # already condemned elsewhere: don't spend quota
            groups.setdefault((r["eco"], r["name"]), []).append(r)
    for key, rs in groups.items():
        with CACHE_LOCK:
            c = OSM_CACHE.get(key)
        if c is not None:
            for r in rs: osm_apply(r, c)
            hit += 1
        else:
            pending.append(key)
    now, daily = time.time(), int(cfg.get("daily_budget", 1800))
    OSM_CALLS[:] = [t for t in OSM_CALLS if now - t < 86400]
    todo = pending[:max(0, min(int(cfg.get("max_per_scan", 150)), daily - len(OSM_CALLS)))]
    if pending and not todo:
        raise Skip(f"daily budget used ({len(OSM_CALLS)} of {daily} calls in 24 h; the free plan allows 2000)" + (f"; {hit} answered from cache" if hit else ""))
    interval, done = 60.0 / max(1, int(cfg.get("per_minute", 50))), 0
    for key in todo:
        with OSM_LOCK:   # one pacing lane, so concurrent scans cannot burst past the per-minute limit
            time.sleep(max(0.0, OSM_LAST[0] + interval - time.time()))
            OSM_LAST[0] = time.time(); OSM_CALLS.append(OSM_LAST[0])
        try:
            c = osm_norm(jget("https://api.opensourcemalware.com/functions/v1/check-malicious", {"Authorization": "Bearer " + cfg["token"]},
                              params={"report_type": "package", "resource_identifier": key[1], "ecosystem": OSM_TYPES[key[0]]}, timeout=30))
        except HTTPFail as e:
            if e.status != 404:
                raise RuntimeError({401: "token rejected (HTTP 401)", 403: "token refused (HTTP 403)", 429: "rate limit reached (free plan: 60/min, 2000/day)"}.get(e.status, f"HTTP {e.status}")) from None
            c = {"mal": False}
        with CACHE_LOCK:
            OSM_CACHE[key] = c
        for r in groups[key]: osm_apply(r, c)
        done += 1
        if done % 5 == 0 or done == len(todo):
            yield {"progress": {"source": "OpenSourceMalware", "done": done, "total": len(todo)}}
    left = len(pending) - done
    return f"{done} looked up ({hit} from cache)" + (f", {left} not checked: per-scan or daily limit, scan again to continue (answers are cached)" if left else "") + f"; {len(OSM_CALLS)} calls in the last 24 h"

def pk_scan(files, default):
    """Generator of progress events; the last one carries the results."""
    t0 = time.time()
    yield {"stage": "Reading the uploaded files"}
    pkgs, notes = pk_parse(files, default)
    yield {"parsed": {"count": len(pkgs), "notes": notes}}
    R = [{"eco": p["eco"], "name": p["name"], "ver": p["ver"], "inferred": p["inferred"], "file": p["src"], "findings": [], "checked": []} for p in pkgs]
    src = {}
    def note(name, ok, msg):
        src[name] = {"ok": ok, "msg": msg}
        return {"source": name, "ok": ok, "msg": msg}
    if R:
        use_db_aik = False
        if not PKDB:
            yield note("Local DB", 2, "turned off (SECDASH_PKGDB=0)")
        elif not PKDB.ready():
            s = PKDB.status()
            yield note("Local DB", 2, ("not built yet: " + s["error"][:100]) if s["state"] == "error" else "still building for the first time" + (f" ({s['stage']})" if s["stage"] else "") + ": live sources are used meanwhile")
        else:
            yield {"stage": "Local malicious-package database"}
            try:
                dbs = PKDB.status()
                local = PKDB.lookup_many([(r["eco"], r["name"]) for r in R])
                covered = flagged = 0
                for r in R:
                    aik_cov = bool(dbs["stats"].get(r["eco"], {}).get("aikido_entries"))
                    if r["eco"] not in dbs["ecos"] and not aik_cov:
                        continue
                    covered += 1
                    r["checked"].append("Local DB")
                    if aik_cov:
                        r["checked"].append("Aikido")   # Aikido's lists live inside the database
                    rows = local.get((r["eco"], pkgdb.norm(r["eco"], r["name"])))
                    if not rows:
                        continue
                    flagged += 1
                    for fsrc, vid, lvl, txt in pkgdb.verdict(rows, r["ver"]):
                        r["findings"].append({"src": fsrc, "id": vid, "title": clean(txt, 220), "level": lvl, "sev": "",
                                              "url": "https://intel.aikido.dev/?tab=malware" if fsrc == "Aikido" else "https://osv.dev/vulnerability/" + vid})
                use_db_aik = any(v.get("aikido_entries") for v in dbs["stats"].values())
                yield note("Local DB", 1, f"{flagged} of {covered} packages are listed as malicious (database updated {time.strftime('%Y-%m-%d %H:%M', time.gmtime(dbs['last_check']))} UTC)")
            except Exception as e:
                yield note("Local DB", 0, f"{type(e).__name__}: {str(e)[:100]}")
        yield {"stage": "Aikido malware lists"}
        try:
            if use_db_aik:
                raise Skip("included in the local database")
            aikido_load()
            data, flagged = AIKIDO["data"], 0
            for r in R:
                d = data.get(r["eco"], {}).get(pk_norm(r["eco"], r["name"])) if r["eco"] in data else None
                if r["eco"] not in data:
                    continue
                r["checked"].append("Aikido")
                if not d:
                    continue
                flagged += 1
                reason = d.get(r["ver"] or "")
                if reason:
                    r["findings"].append({"src": "Aikido", "id": reason, "title": f'This exact version is on Aikido\'s malware list ({reason.lower()})', "level": "malware" if reason == "MALWARE" else "medium", "sev": reason, "url": "https://intel.aikido.dev/?tab=malware"})
                else:
                    r["findings"].append({"src": "Aikido", "id": "OTHER-VERSIONS", "title": f'{len(d)} other version(s) of this package are on Aikido\'s malware list' + ("" if r["ver"] else " (your version is unknown)"), "level": "medium", "sev": "", "url": "https://intel.aikido.dev/?tab=malware"})
            yield note("Aikido", 1, f"{flagged} of {sum(1 for r in R if 'Aikido' in r['checked'])} npm/PyPI packages appear in the lists")
        except Skip as e:
            yield note("Aikido", 2, str(e))
        except Exception as e:
            yield note("Aikido", 0, f"{type(e).__name__}: {str(e)[:100]}")
        yield {"stage": "OSV: vulnerabilities and malicious-package advisories"}
        if not PK_CFG.get("osv", {}).get("enabled", True):
            yield note("OSV", 2, "turned off in config.py")
        else:
            try:
                ids = osv_scan(R)
                uniq = sorted({v for l in ids.values() for v in l}, key=lambda v: (not v.startswith("MAL-"), v))   # malware advisories first
                det = {}
                with ThreadPoolExecutor(8) as ex:
                    futs = {ex.submit(osv_detail, v): v for v in uniq[:int(PK_CFG.get("max_osv_details", 400))]}
                    for f in as_completed(futs):
                        try: det[futs[f]] = f.result()
                        except Exception: pass
                for i, l in ids.items():
                    R[i]["checked"].append("OSV")
                    for vid in l[:25]:
                        if any(f["id"] == vid for f in R[i]["findings"]):
                            continue   # already reported from the local database
                        d = det.get(vid) or {"title": "(details not fetched)", "sev": "", "score": None, "fixed": "", "aliases": []}
                        lvl = "malware" if vid.startswith("MAL-") else {"CRITICAL": "high", "HIGH": "high", "MODERATE": "medium", "MEDIUM": "medium", "LOW": "low"}.get(d["sev"], "medium")
                        R[i]["findings"].append({"src": "OSV", "id": vid, "title": d["title"], "level": lvl, "sev": d["sev"], "score": d["score"], "fixed": d["fixed"], "aliases": d["aliases"][:4], "url": "https://osv.dev/vulnerability/" + vid})
                yield note("OSV", 1, f"{sum(1 for l in ids.values() if l)} of {len(ids)} packages have advisories")
            except Exception as e:
                yield note("OSV", 0, f"{type(e).__name__}: {str(e)[:100]}")
        yield {"stage": "Socket.dev"}
        try:
            yield note("Socket", 1, socket_scan(R))
        except Skip as e:
            yield note("Socket", 2, str(e))
        except Exception as e:
            yield note("Socket", 0, f"{type(e).__name__}: {str(e)[:120]}")
        yield {"stage": "OpenSourceMalware (free plan: 60 requests/min, so this one is paced)"}
        try:
            yield note("OpenSourceMalware", 1, (yield from osm_scan(R)))
        except Skip as e:
            yield note("OpenSourceMalware", 2, str(e))
        except Exception as e:
            yield note("OpenSourceMalware", 0, f"{type(e).__name__}: {str(e)[:120]}")
    names = {v: k for k, v in PK_LEVEL.items()}
    for r in R:
        r["findings"].sort(key=lambda f: -PK_LEVEL[f["level"]])
        r["findings"] = r["findings"][:20]
        top = max((PK_LEVEL[f["level"]] for f in r["findings"]), default=0)
        r["verdict"] = names[top] if top >= 2 else "clean" if r["ver"] and ({"OSV", "Socket", "OpenSourceMalware"} & set(r["checked"])) else "unknown"
    order = {"malware": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4, "clean": 5}
    R.sort(key=lambda r: (order[r["verdict"]], r["eco"], r["name"].lower()))
    counts = {k: sum(1 for r in R if r["verdict"] == k) for k in order}
    yield {"done": True, "results": R, "sources": src, "summary": counts, "ms": int((time.time() - t0) * 1000)}

# ───────────── IP lookup ─────────────
def lookup(ip):
    with CACHE_LOCK:
        out = dict(LOOKUP_CACHE.get(ip) or {})
    if not out:
        out = {"ip": ip}
        for name, url, h in (("shodan_internetdb", f"https://internetdb.shodan.io/{ip}", {}),
                             ("greynoise_community", f"https://api.greynoise.io/v3/community/{ip}", {"key": C.GREYNOISE_KEY} if C.GREYNOISE_KEY else {})):
            try:
                out[name] = jget(url, h, timeout=15)
            except HTTPFail as e:
                try: out[name] = json.loads(e.body)
                except Exception: out[name] = {"error": f"HTTP {e.status}"}
            except Exception as e:
                out[name] = {"error": str(e)[:80]}
        with CACHE_LOCK:
            LOOKUP_CACHE[ip] = dict(out)
    with LOCK:
        out["seen_in_local_feeds"] = [f'{it["title"]} ({it["src"]})' for items in ITEMS.values() for it in items
                                      if it["sec"] == "ioc" and it["m"].get("ioc", "").split(":")[0] == ip][:10]
    return out

# ───────────── indicator enrichment (Recorded Future, VirusTotal, GreyNoise, Shodan) ─────────────
LOCAL = bool(getattr(C, "LOCAL", False))
LOCAL_LOCKED = LOCAL and bool(getattr(C, "LOCAL_LOCK", False))   # local mode + a random one-time link, for computers other people can also log in to
VT_KEY = getattr(C, "VT_KEY", "")
def rf_get(url, headers=None, params=None, timeout=25): return request(url, headers, params=params, timeout=timeout, cap=8_000_000)[2]
RFC = None
if getattr(C, "RF_KEY", ""):
    if getattr(C, "PUBLIC", False) and os.environ.get("SECDASH_RF_ALLOW_PUBLIC") != "1":
        print("  ! RF_API_KEY is set but this server is internet-facing (SECDASH_PUBLIC=1): Recorded Future stays OFF so its data is not published. Set SECDASH_RF_ALLOW_PUBLIC=1 to override.", file=sys.stderr)
    else:
        RFC = RFM.RF(C.RF_KEY, rf_get, C.RF)
RFS, RFS_LOCK = {"alerts": [], "news": [], "total": 0, "at": 0, "error": "", "ok": False}, threading.Lock()   # Recorded Future's alerts: its own store, never mixed into ITEMS (so never reaches Gemini)
ENRICH_CACHE = TTLCache(maxsize=1024, ttl=max(1, int(getattr(C, "RF", {}).get("cache_minutes", 60))) * 60)

def rf_state():
    """All the rest of the dashboard learns about Recorded Future: whether it is on, and three numbers. The alerts themselves are served only by /api/rf."""
    if not RFC: return {"on": False}
    with RFS_LOCK:
        return {"on": True, "n": len(RFS["alerts"]), "new": sum(1 for a in RFS["alerts"] if a["status"].lower() == "new"), "at": RFS["at"], "error": RFS["error"]}

def rf_refresh():
    try:
        r = RFC.fetch_alerts(int(C.RF.get("alert_hours", 168)), int(C.RF.get("alert_max", 100)))
        with RFS_LOCK: RFS.update(alerts=r["alerts"], news=r["news"], total=r["total"], at=int(time.time()), error="", ok=True)
        return f"{len(r['alerts'])} alerts, {len(r['news'])} documents"
    except RFM.RFError as e:
        msg = str(e)
    except Exception as e:   # a parsing surprise must not kill the thread: show it and keep the last good list
        msg = f"Unexpected problem reading Recorded Future's answer ({type(e).__name__})."
    with RFS_LOCK: RFS.update(error=msg, at=int(time.time()), ok=False)
    return "FAIL: " + msg

def rf_loop():
    while True:
        idle()
        msg = rf_refresh()
        print(f"  [{'ok  ' if RFS['ok'] else 'FAIL'}] Recorded Future alerts: {msg}", flush=True)
        publish()
        KICK["rf"].wait(max(2, int(C.RF.get("refresh_minutes", 10))) * 60); KICK["rf"].clear()

def vt_lookup(kind, value):
    try:
        j = jget(f"https://www.virustotal.com/api/v3/{EN.VT_PATH[kind]}/{quote(EN.vt_id(kind, value), safe='')}", {"x-apikey": VT_KEY}, timeout=20)
    except HTTPFail as e:
        if e.status == 404: return EN.rec("vt", "VirusTotal", "unknown", "VirusTotal has never seen this", link=EN.vt_link(kind, value))
        why = {401: "VirusTotal rejected the API key (401). Check VT_API_KEY.", 403: "VirusTotal refused this key for that lookup (403).", 429: "VirusTotal rate limit reached (free keys: 4 lookups a minute, 500 a day). Try again shortly."}.get(e.status, f"VirusTotal answered HTTP {e.status}.")
        return EN.failed("vt", "VirusTotal", why)
    except Exception as e:
        return EN.failed("vt", "VirusTotal", f"Could not reach VirusTotal ({type(e).__name__}).")
    return EN.norm_vt(kind, value, j)

def local_ioc(kind, value):
    """Entries of the IOC feeds this dashboard already collects (Feodo, ThreatFox, URLhaus...) that are this indicator."""
    v, out = value.lower().rstrip("/"), []
    with LOCK:
        for items in ITEMS.values():
            for it in items:
                if it["sec"] != "ioc": continue
                ioc = str(it["m"].get("ioc", "")).lower().rstrip("/")
                if (ioc.split(":")[0] == v) if kind == "ip" else (ioc == v):
                    out.append(f'{it["title"]} ({it["src"]})')
    return out[:10]

def enrichers(kind):
    """Which platforms can be asked about this kind of indicator right now (the free ones always, the others when their key is set)."""
    return [n for n, on in (("rf", bool(RFC) and kind in RFM.CATS), ("vt", bool(VT_KEY) and kind in EN.VT_PATH), ("net", kind == "ip")) if on]

PROV_ORDER = ["rf", "vt", "greynoise", "shodan", "local"]
def enrich_indicator(kind, value):
    """Ask every platform that applies, in parallel, and return their answers in one shape plus a summary. Results are cached per platform; a failed platform is asked again next time."""
    def cached(prov, fn):
        k = (prov, kind, value)
        with CACHE_LOCK: hit = ENRICH_CACHE.get(k)
        if hit is not None: return hit
        r = fn()
        if all(x["verdict"] != "error" for x in r):
            with CACHE_LOCK: ENRICH_CACHE[k] = r
        return r
    def net():
        L = lookup(value)
        return [EN.norm_shodan(L.get("shodan_internetdb"), value), EN.norm_greynoise(L.get("greynoise_community"), value)]
    jobs = {}
    if RFC and kind in RFM.CATS: jobs["rf"] = lambda: cached("rf", lambda: [RFC.enrich(kind, value)])
    if VT_KEY and kind in EN.VT_PATH: jobs["vt"] = lambda: cached("vt", lambda: [vt_lookup(kind, value)])
    if kind == "ip": jobs["net"] = net
    provs, ex = [], ThreadPoolExecutor(max(1, len(jobs)))
    futs = {ex.submit(f): n for n, f in jobs.items()}
    try:
        for f in as_completed(futs, timeout=40):
            try: provs += f.result()
            except Exception as e: provs.append(EN.failed(futs[f], futs[f], f"{type(e).__name__}"))
    except FutTimeout:
        for f, n in futs.items():
            if not f.done(): provs.append(EN.failed(n, {"rf": "Recorded Future", "vt": "VirusTotal"}.get(n, n), "timed out"))
    ex.shutdown(wait=False, cancel_futures=True)
    if kind != "cve":
        hits = local_ioc(kind, value)
        provs.append(EN.rec("local", "Local threat feeds", "malicious", f"Listed in {len(hits)} IOC feed entr{'y' if len(hits) == 1 else 'ies'} this dashboard collects", evidence=hits) if hits
                     else EN.rec("local", "Local threat feeds", "unknown", "Not in the IOC feeds this dashboard collects"))
    provs.sort(key=lambda p: PROV_ORDER.index(p["key"]) if p["key"] in PROV_ORDER else 9)
    return {"kind": kind, "value": value, "providers": provs, "summary": EN.summarize(kind, value, [p for p in provs if p["key"] != "local" or p["verdict"] != "unknown"])}

def notify(items):
    url = C.ALERTS.get("webhook")
    for it in items:
        txt = f'🚨 {it["title"]} [{", ".join(it["flags"] + (["MY STACK"] if it["mine"] else []))}] P{it["p"]} {it["url"]}'
        try:
            fetch(url, JSON_H, data=json.dumps({"text": txt, "content": txt}).encode(), timeout=10)   # Slack/Teams use "text", Discord "content"
        except Exception as e:
            print(f"  [alert failed] {e}")


# ───────────── state, scoring, publishing ─────────────
FIRST_RUN, PREV_SEEN, PREV_STARS, FIRST_STARS, SEEN, TRIAGE, DIRTY, ALERTED = True, set(), {}, {}, {}, {}, [False], set()
def gate_on():
    """The Gemini gate: with a key and C.GEMINI['gate'] on, a news story is shown only after Gemini has judged it. With no key there is nothing to wait for, so the feed is shown unfiltered."""
    return bool(GEM) and bool(C.GEMINI.get("gate", True)) and bool(C.GEMINI.get("triage", True)) and not GEM.down()   # the gate needs the headline checks running; while Gemini is not answering (location refused, key rejected, 30+ minutes of failures) stories are shown without waiting for it
def trusted(src):
    """Outlets that skip the Gemini gate (config.py GEMINI["trusted"]): well-verified sources, shown at once and never sent to Gemini."""
    return src in (C.GEMINI.get("trusted") or [])
AI_V = {}   # headline id -> Gemini verdict {k, cyber, in, sc, s, w, t}; filled by ai_triage_loop
_prefs_raw = None
# The durable store (optional): a copy of the shared settings outside the server, read at start-up and every minute (remote.py)
REMOTE = RM.from_config(getattr(C, "REMOTE", {}), SESSION)
RSTAT = {"ok": None, "msg": "", "ts": 0, "pulled": 0, "pushed": 0, "state_ts": 0.0}
PREFS_REV = [0.0]                                  # when the shared settings last changed (here or in another copy)
PUSH_PREFS, PUSH_STATE, WAKE = [False], [False], threading.Event()
STOP, STOPINFO, STOP_GRACE = threading.Event(), {"at": 0.0}, 20   # Shut down button: while STOP is set nothing runs and every page says 'stopped'; the first visit to "/" after STOP_GRACE seconds starts it again


def _boot_state():
    """The saved state: this computer's file, or the store's copy when that is newer (a hosted copy that has just been woken has no file). The settings come from whichever is newer."""
    local = None
    try:
        with open(STATE_FILE) as f:
            local = json.load(f)
    except Exception:
        local = None
    local = local if isinstance(local, dict) else None
    if REMOTE:
        try:
            rs = RM.unpack(REMOTE.get("state"))
            if isinstance(rs, dict) and (local is None or float(rs.get("saved", 0) or 0) > float(local.get("saved", 0) or 0)):
                local = rs
            pr = RM.unpack(REMOTE.get("prefs"))
            if isinstance(pr, dict) and isinstance(pr.get("prefs"), dict) and float(pr.get("rev", 0) or 0) > float((local or {}).get("prefs_rev", 0) or 0):
                local = dict(local or {}); local["prefs"], local["prefs_rev"] = pr["prefs"], float(pr["rev"])
            RSTAT.update(ok=True, msg="read at start-up", ts=int(time.time()))
        except Exception as e:
            RSTAT.update(ok=False, msg=("start-up read failed: " + str(e).replace(REMOTE.token, "***"))[:200], ts=int(time.time()))
    return local


try:
    _s = _boot_state()
    if not isinstance(_s, dict): raise ValueError("no saved state")
    PREFS_REV[0] = float(_s.get("prefs_rev", 0) or 0)
    FIRST_RUN, SEEN, PREV_STARS = False, _s.get("seen", {}), _s.get("stars", {})
    FIRST_STARS, TRIAGE, ALERTED = _s.get("first_stars", {}), _s.get("triage", {}), set(_s.get("alerted", []))
    AI_V.update(_s.get("ai", {}) if isinstance(_s.get("ai"), dict) else {})
    _prefs_raw = _s.get("prefs")
    PREV_SEEN = set(SEEN)
except Exception:
    pass
CUR_STARS, RUN_START = {}, int(time.time())
OTHER_NEWS = [x[1] for x in SOURCES if x[0] == "news" and x[1] != "News feeds"]   # news collectors that are not RSS feeds (Hacker News): can be switched off, not edited
PREFS = PF.Prefs(_prefs_raw, {f[0]: {"url": f[1], "tags": [t for t in (f[2].split() if len(f) > 2 else []) if t in PF.TAGS]} for f in C.FEEDS},
                 OTHER_NEWS, getattr(C, "FEEDS_ALLOW_PRIVATE", False))   # your Feeds-manager choices: shared by everyone, kept in the state file

def state_dict():
    with LOCK:
        cut = time.time() - 45 * 86400
        return {"seen": {k: v for k, v in SEEN.items() if v > cut}, "stars": CUR_STARS or PREV_STARS,
                "first_stars": FIRST_STARS, "triage": TRIAGE, "alerted": list(ALERTED)[-2000:],
                "ai": {k: v for k, v in AI_V.items() if v.get("t", 0) > cut}, "prefs": PREFS.to_json(), "saved": time.time(), "prefs_rev": PREFS_REV[0]}

def save_state():
    d = state_dict()
    if REMOTE: PUSH_STATE[0] = True; WAKE.set()   # the store's copy follows (at most every 5 minutes, at once for settings changes)
    tmp = STATE_FILE + ".tmp"
    try:
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
            json.dump(d, f)
        os.replace(tmp, STATE_FILE)
    except OSError as e:   # read-only disk / full disk: keep running, notes just won't survive a restart
        if not SAVE_WARNED:
            SAVE_WARNED.append(1); print(f"  ! cannot save {STATE_FILE}: {e}. Triage notes will be lost on restart (set SECDASH_DATA_DIR to a writable folder).", file=sys.stderr)
SAVE_WARNED = []
atexit.register(lambda: DIRTY[0] and save_state())


def _safe(e):
    m = str(e)
    return (m.replace(REMOTE.token, "***") if REMOTE else m)[:200]

def remote_push(final=False):
    """Write what changed to the store. Never raises. Settings go at once; the larger state at most every 5 minutes (at once when final)."""
    if not REMOTE: return
    try:
        done = False
        if PUSH_PREFS[0]:
            REMOTE.put("prefs", RM.pack({"rev": PREFS_REV[0], "prefs": PREFS.to_json()})); PUSH_PREFS[0] = False; done = True
        if PUSH_STATE[0] and (final or time.time() - RSTAT["state_ts"] >= 300):
            txt = RM.pack(state_dict())
            if len(txt) > RM.MAX_CHARS: txt = RM.pack(dict(state_dict(), ai={}))   # too big: Gemini's headline notes go first, never the settings
            REMOTE.put("state", txt); PUSH_STATE[0] = False; RSTAT["state_ts"] = time.time(); done = True
        if done: RSTAT.update(ok=True, msg="saved", ts=int(time.time()), pushed=RSTAT["pushed"] + 1)
    except Exception as e:
        RSTAT.update(ok=False, msg="could not save: " + _safe(e), ts=int(time.time()))

def remote_pull():
    """Adopt settings another copy of Secdash saved to the same store (newer than ours, and we have nothing waiting to send)."""
    if not REMOTE or PUSH_PREFS[0]: return
    try:
        pr = RM.unpack(REMOTE.get("prefs"))
        if isinstance(pr, dict) and isinstance(pr.get("prefs"), dict):
            rev = float(pr.get("rev", 0) or 0)
            if rev > PREFS_REV[0] + 0.001:
                PREFS.replace(pr["prefs"]); PREFS_REV[0] = rev; DIRTY[0] = True
                prune_items(); publish(); KICK["news"].set()
                RSTAT.update(pulled=RSTAT["pulled"] + 1)
        if RSTAT["ok"] is False and RSTAT["msg"].startswith("could not read"): RSTAT.update(ok=True, msg="in sync", ts=int(time.time()))
    except Exception as e:
        RSTAT.update(ok=False, msg="could not read: " + _safe(e), ts=int(time.time()))

def remote_loop():
    time.sleep(5)
    while True:
        if not STOP.is_set():
            remote_push(); remote_pull()
        WAKE.wait(60); WAKE.clear()

def store_view():
    """What Status shows about where the shared settings are kept."""
    ephemeral = bool(getattr(C, "PUBLIC", False)) and not REMOTE and not os.environ.get("SECDASH_DATA_DIR")
    return {"remote": bool(REMOTE), "kind": REMOTE.describe() if REMOTE else "", "ok": RSTAT["ok"], "msg": RSTAT["msg"], "ts": RSTAT["ts"], "pushed": RSTAT["pushed"], "pulled": RSTAT["pulled"],
            "file": STATE_FILE if not ephemeral else "", "ephemeral": ephemeral, "local": bool(LOCAL)}

def idle():
    """Background loops call this: while the site is shut down they do nothing."""
    while STOP.is_set(): time.sleep(2)

def resume():
    STOP.clear(); STOPINFO["at"] = 0.0
    for ev in KICK.values(): ev.set()
    WAKE.set()
    print("  Secdash started again (someone opened the address).", flush=True)

def flush_and_stop(code=0):
    try: save_state()
    finally:
        remote_push(final=True)
        os._exit(code)

def shut_down():
    """-> 'exit' (local copy: the program ends) or 'stopped' (hosted copy: it goes quiet until the address is opened again)."""
    if LOCAL:
        threading.Timer(0.8, flush_and_stop).start()
        return "exit"
    STOP.set(); STOPINFO["at"] = time.time()
    print("  Secdash was shut down from the dashboard; it starts again when the address is opened.", flush=True)
    def flush():
        try: save_state()
        finally: remote_push(final=True)
    threading.Thread(target=flush, daemon=True).start()
    return "stopped"

STOPPED_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="dark"><meta name="theme-color" content="#0a090d"><title>Secdash is stopped</title>
<style>:root{color-scheme:dark}body{margin:0;min-height:100vh;display:grid;place-items:center;color:#ececf2;font:16px system-ui,sans-serif;background:radial-gradient(800px 480px at 10%% -8%%,#7c5fcb2e,transparent 70%%),#0a090d}main{width:min(420px,90vw);background:linear-gradient(180deg,#19171f,#111016);border:1px solid #2e2a39;border-radius:18px;padding:28px}
h1{font-size:20px;margin:0 0 10px}p{color:#a2a0b0;line-height:1.5}a{display:inline-block;margin-top:8px;background:linear-gradient(135deg,#8467d6,#6445b8);color:#fff;padding:10px 16px;border-radius:9px;text-decoration:none;font-weight:600}</style></head>
<body><main><h1>Secdash is shut down</h1><p>Someone using it shut it down. Nothing is running and no requests are being made.</p><p>Open it again to start it (on a free Render plan that takes about a minute). If you only just shut it down, wait %s seconds first.</p><a href="/">Start it again</a></main></body></html>"""

def _alt(words, short=4):
    words = [w for w in words if w and len(w) > 2]
    if not words: return None
    return re.compile("|".join((r"\b" + re.escape(w) + r"\b") if len(w) <= short else re.escape(w) for w in sorted(set(words), key=len, reverse=True)), re.I)
KW_RE = _alt([k.lower() for k in C.KEYWORDS])
def _rx(p): return re.compile(r"(?<![\w-])(?:" + p + r")(?![\w-])", re.I)
IN_RE = _rx(C.INDIA_TERMS)
SECTORS = [(sid, label, _rx(rx)) for sid, label, rx in C.SECTORS]
SECTOR_IDS = [x[0] for x in SECTORS]
# "security-relevant" test for finance headlines: SEC_RE minus "securities" (markets news is full of it), plus cyber-crime words
CYB_RE = re.compile(SEC_RE.pattern.replace("secur|", "secur(?!ities)|", 1) + r"|fraud|scam|data (?:breach|leak|theft|protection|privacy)|dpdp|cert-in|digital arrest|identity theft|mule account|sim[- ]swap|deepfake", re.I)

def topics(it):
    """Region / sector tags of a news item: from its feed (India publisher, finance feed) and from the words in the headline and summary."""
    txt, ft, tp = f'{it["title"]} {it["desc"]}', it["m"].get("ft") or [], set()
    if "in" in ft or IN_RE.search(txt): tp.add("in")
    if "fin" in ft: tp.add("bfsi")
    for sid, _, rx in SECTORS:
        if rx.search(txt): tp.add(sid)
    if "nbfc" in tp: tp.add("bfsi")
    return sorted(tp)
TECH_RE = re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(t) for t in sorted(set(C.TECH_TERMS), key=len, reverse=True)) + r")(?![\w-])", re.I) if C.TECH_TERMS else None
_EXACT = sorted(set(getattr(C, "TECH_TERMS_EXACT", [])), key=len, reverse=True)   # names that are also ordinary words (Slack, Zoom, SAP): matched with exactly this capitalisation
TECH_RE_EXACT = re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(t) for t in _EXACT) + r")(?![\w-])") if _EXACT else None

def src_weight(src):
    """Priority points for a source: the built-in weights in config.py plus what you set for that feed in the Feeds manager."""
    return getattr(C, "SOURCE_WEIGHT", {}).get(src, 0) + PREFS.weight(src)

def priority(it):
    """0-100: exploited > weaponized > fresh PoC > news; corroboration, ransomware, EPSS and YOUR stack push it up."""
    if it["sec"] in ("ioc", "ransom", "breach", "attack"):
        return 0
    m = it["m"]
    s = {"itw": 50, "public": 30, "poc": 10, "adv": 35, "dep": 40, "cve": 12}.get(it["kind"], (5 if it.get("sx", True) else 1) if it["sec"] == "news" else 0)
    if it["sec"] == "news":
        s += src_weight(it["src"]) + getattr(C, "CORROBORATION", 3) * min(3, len(m.get("also") or []))   # primary sources, and stories several outlets carry, rank higher
        if it.get("ai"): s += (it["ai"]["s"] - 30) * 0.15
    s += 15 * bool(m.get("ransom")) + min(20, (m.get("epss") or 0) * 0.2)
    s += 8 * len([f for f in it["flags"] if not (it["kind"] == "itw" and f == "KEV")])
    s += C.STACK_BOOST * it["mine"] + 5 * it["new"]
    return int(min(100, s))

def rank(it):
    """Where a news story stands in its day (higher = nearer the top). Gemini's 0-100 importance leads; the local rules only nudge it: known-exploited (act) +15, watch +5, your stack +10,
    +3 per extra outlet carrying it. A story Gemini has not scored yet (a trusted outlet, or one still in the queue) is ranked by the local priority alone, capped at 60."""
    ai = it.get("ai")
    r = ai["s"] if ai else min(60, 20 + it.get("p", 0))
    r += {"act": 15, "watch": 5}.get(it.get("tier"), 0) + 10 * bool(it.get("mine")) + 3 * min(3, len(it["m"].get("also") or []))
    return int(min(130, r))

TIER_CFG = {"watch_outlets": 2, "watch_epss": 30, "watch_ai": 70, "trusted_source": 4, "kev_recent_days": 45, **getattr(C, "TIERS", {})}

def kev_days(it):
    """Days since CISA listed the newest of this item's CVEs in KEV (0 when unknown, so an undated KEV hit is treated as fresh)."""
    d = [KEV_DATE[c] for c in it["cves"] if c in KEV_DATE]
    return max(0, int((time.time() - max(d)) / 86400)) if d else 0

def tiering(it, raw=False):
    """('act' | 'watch' | 'fyi', reasons). The tier decides what the Focus view shows; the reasons are the plain-words 'Why it is here' line, so the ranking is never a black box.
    ACT: names a CVE CISA added to KEV recently (an old KEV CVE in a retrospective is only Watch), hits your stack with a CVE or ransomware, or is a dependency of yours that is
    known-exploited, has public exploit code or a high EPSS. WATCH: any other reason below. FYI: none.   raw=True ignores the weights you set for feeds (used for the feed signal stats)."""
    T, m, fl, why = TIER_CFG, it["m"], set(it["flags"]), []
    kev, pub = "KEV" in fl, bool({"MSF", "EDB"} & fl)
    epss, outlets = m.get("epss") or 0, 1 + len(m.get("also") or [])
    uw, tw = (0 if raw else PREFS.weight(it["src"])), getattr(C, "SOURCE_WEIGHT", {}).get(it["src"], 0)
    if it["sec"] == "news" and not it.get("sx", True): return "fyi", []   # a regulator circular or general headline with no security angle
    if it["kind"] == "dep": why.append("A known vulnerability in one of your dependencies")
    age = kev_days(it) if kev else 0
    fresh = kev and age <= T["kev_recent_days"]
    if kev: why.append("Exploited in the wild (CISA KEV)" if fresh else f"Known exploited (CISA KEV), listed {age // 30} months ago" if age >= 60 else f"Known exploited (CISA KEV), listed {age} days ago")
    elif pub: why.append("Public exploit code exists")
    if epss >= T["watch_epss"]: why.append(f"EPSS {epss:g}%: likely to be exploited")
    if it["mine"]:
        hit = sorted({x.lower() for x in KW_RE.findall(f'{it["title"]} {it["desc"]}')})[:3] if KW_RE else []
        why.append("Matches your stack" + (": " + ", ".join(hit) if hit else ""))
    if m.get("ransom"): why.append("Ransomware")
    if outlets >= T["watch_outlets"]: why.append(f"Reported by {outlets} outlets")
    if it["cves"] and tw >= T["trusted_source"]: why.append(f"Trusted source: {it['src']}")
    if (it.get("ai") or {}).get("s", 0) >= T["watch_ai"]: why.append("Rated important by the AI")
    if uw >= 4: why.append(f"You marked {it['src']} as important")
    act = fresh or (it["kind"] == "dep" and (kev or pub or epss >= T["watch_epss"])) or (it["mine"] and (bool(it["cves"]) or bool(m.get("ransom"))))
    if not act and uw <= -4 and not it["mine"]: return "fyi", [f"You marked {it['src']} as less important"]
    return ("act" if act else "watch" if why else "fyi"), why[:4]

PRIMARY_SRC = frozenset(["CISA KEV", "NVD", "GitHub Advisory", "OSV", "Metasploit", "Exploit-DB"])
def grade(src):
    """Reliability of a source, A (primary / authoritative) to D (unreliable). config.SOURCE_GRADES overrides; otherwise the primary databases and the top-weighted vendor / government
    feeds are A, established security press B, everything else C. It says how far to trust a single report from that source, not whether a story is true."""
    g = getattr(C, "SOURCE_GRADES", {}).get(src)
    if g in ("A", "B", "C", "D"): return g
    if src in PRIMARY_SRC: return "A"
    w = getattr(C, "SOURCE_WEIGHT", {}).get(src, 0)
    return "A" if w >= 5 else "B" if w >= 3 else "C"

EVIDENCE = {"kev": "Confirmed exploited", "code": "Exploit code public", "multi": "Corroborated", "primary": "Primary source", "single": "Single source"}
def evidence(it):
    """How well-supported a story is, strongest reason first: listed in CISA KEV, public exploit code, several independent outlets, a primary source, or a single report."""
    fl, outlets = set(it["flags"]), 1 + len((it["m"] or {}).get("also") or [])
    if "KEV" in fl: return "kev"
    if {"MSF", "EDB"} & fl: return "code"
    if outlets >= 2: return "multi"
    return "primary" if grade(it["src"]) == "A" else "single"

REPO_CATS = [(cid, label, re.compile(rx, re.I)) for cid, label, rx in getattr(C, "REPO_CATEGORIES", [])]

def repo_meta(it):
    """Category chips and 'vet it before you use it' hints for a GitHub repo, from what GitHub already told us (no extra requests)."""
    m = it["m"]
    txt = f'{it["title"]} {it["desc"]} {" ".join(m.get("topics") or [])}'
    it["cat"] = [cid for cid, _, rx in REPO_CATS if rx.search(txt)]
    age = (time.time() - m["created"]) / 86400 if m.get("created") else None
    it["vet"] = {"age": int(age) if age is not None else None, "young": age is not None and age < 30,
                 "hype": age is not None and age < 21 and (m.get("stars") or 0) >= 300}   # a very young repo with a lot of stars: stars can be bought, read the code first

def item_cc(it):
    """Countries one item concerns. Structured fields beat guessing: a ransomware claim's country, a C2 server's hosting country, a breached site's country domain. Text is only read for news and attacks."""
    m, sec = it["m"], it["sec"]
    if sec == "ransom": c = geo.from_field(m.get("country")); return [c] if c else []
    if sec == "ioc": c = geo.from_field(m.get("country")) if it["kind"] == "c2" else ""; return [c] if c else []
    if sec == "breach": c = geo.from_domain(m.get("domain")); return [c] if c else geo.tag(it["title"], it["desc"])
    if sec == "attack":
        c = geo.from_field(m.get("country")); return [c] if c else geo.tag(it["title"], it["desc"])
    cc = geo.tag(it["title"], it["desc"])
    if not cc and sec == "news" and "in" in (m.get("ft") or []): cc = ["IN"]   # a story from an India feed that names no country
    return cc


def enrich(it, new=False):
    """Adds the derived fields the UI relies on. Used for the live feeds and for search results."""
    txt = f'{it["title"]} {it["desc"]}'
    it["new"] = new
    it["mine"] = bool(KW_RE and KW_RE.search(txt))
    it["flags"] = [f for f, st in (("KEV", KEV_IDS), ("MSF", MSF_IDS), ("EDB", EDB_IDS), ("NUC", NUC_IDS), ("SIG", SIG_IDS)) if any(c in st for c in it["cves"])]
    it["tk"] = it["cves"][0] if it["cves"] else it["id"]   # team triage is shared per CVE
    if it["cves"] and it["m"].get("epss") is None:
        e = [EPSS[c] for c in it["cves"] if c in EPSS]
        if e: it["m"]["epss"] = max(e)
    if "cc" not in it:   # which countries it concerns (see geo.py): a feed's own country field when it has one, else the countries named in the text
        it["cc"] = item_cc(it)
    if it["sec"] == "news" and "ac" not in it:   # threat actors the story names, and where researchers attribute them (see actors.py)
        it["ac"] = actors.tag(it["title"], it["desc"]); it["ao"] = sorted({a[1] for a in it["ac"]})
    it["techs"] = sorted({x.lower() for x in (TECH_RE.findall(txt) if TECH_RE else []) + (TECH_RE_EXACT.findall(txt) if TECH_RE_EXACT else [])})[:6]
    if it["sec"] == "news":
        it["m"].pop("also", None)   # corroboration is worked out afresh by cluster_news() right after: a story whose twin has aged out must not keep the points
        it["tp"] = topics(it)
        it["sx"] = bool(it["cves"]) or bool(CYB_RE.search(txt)) or not ({"fin", "gen"} & set(it["m"].get("ft") or []))   # headlines from finance / general-news feeds are 'background' unless they have a security angle
        it["hide"], it["ai"], it["wait"], it["skip"] = False, None, False, False
        it["tr"] = tr = trusted(it["src"])
        it["rg"] = bool({"in", "fin", "gen"} & set(it["m"].get("ft") or []))   # from a regional / finance / general feed: shown only when India or a sector is chosen
        v = AI_V.get(it["id"])
        if v:   # Gemini's judgement refines the word lists; it can hide a headline but never one with a CVE, a known-exploited flag or a match on your stack
            it["tp"] = sorted(set(it["tp"]) | ({"in"} if v.get("in") else set()) | set(v.get("sc") or []))
            it["sx"] = bool(v.get("cyber", True)) or bool(it["cves"]) or bool(it["flags"])
            it["ai"] = {"s": v.get("s", 0), "w": v.get("w", "")}
            if gate_on():   # the gate: Gemini must keep it AND rate it high enough. Only a known-exploited flag, public exploit code or a match on your own stack overrides a "no" (a CVE number alone does not)
                low = (not v.get("k", True)) or int(v.get("s", 0)) < int(C.GEMINI.get("gate_min_score", 20))
                it["hide"] = low and not (it["flags"] or it["mine"]) and not tr   # a trusted outlet is never hidden by the gate
            else:
                it["hide"] = (not v.get("k", True)) and not (it["cves"] or it["flags"] or it["mine"])
        elif gate_on() and not tr:   # trusted outlets are not held back and not skipped: they are shown for the whole news window
            if it["ts"] >= time.time() - int(C.GEMINI.get("gate_hours", 168)) * 3600: it["wait"] = True   # not judged yet: held back, counted in the banner, never shown unchecked
            else: it["skip"] = it["hide"] = True   # older than the window Gemini scores: never judged, so never ranked: it is listed under Unfiltered only (no tokens are spent on it)
        it["junk"] = it["rg"] and not it["sx"] and it["src"] not in getattr(C, "BACKGROUND_FEEDS", [])   # finance / general headline with no security angle: not kept at all
    else:
        it["tp"], it["sx"], it["hide"], it["ai"], it["rg"], it["junk"], it["wait"], it["skip"] = [], True, False, None, False, False, False, False
    it["p"] = priority(it)
    it["gr"] = grade(it["src"])
    if it["sec"] in ("news", "exploit", "dep"): it["tier"], it["why"] = tiering(it); it["ev"] = evidence(it); it["t0"] = tiering(it, True)[0]
    elif it["sec"] == "repo" or it["kind"] == "poc": repo_meta(it)
    return it

_STOP = frozenset("the and for with from that this these those are was were been has have had its our your you they their will would could can may not but how why what when who whom new says say said after over into via vs about more than out all any one two three just now".split())
def _ttoks(t): return {w for w in re.findall(r"[a-z0-9][a-z0-9.+#-]*", t.lower()) if len(w) > 2 and w not in _STOP}

def cluster_news(news, window=5 * 86400):
    """The same story from several outlets becomes ONE row: the best source leads and the others are listed under it ('also: ...').
    Two headlines are the same story when they share the same one or two CVE ids and at least two words, or when most of their words agree (cautious on purpose: a wrong merge hides news)."""
    for it in news:
        it["m"].pop("also", None); it["dup"] = False
    leads, ltok, lcve, post, out = [], [], [], {}, []
    for it in sorted(news, key=lambda i: (-src_weight(i["src"]), i["ts"])):
        tk, cs, hit = _ttoks(it["title"]), frozenset(it["cves"]), None
        shared = {}
        for t in tk:
            for j in post.get(t, ()): shared[j] = shared.get(j, 0) + 1
        for j, n in sorted(shared.items(), key=lambda x: -x[1]):
            if n < 2: break
            L = leads[j]
            if L["src"] == it["src"] or abs(L["ts"] - it["ts"]) > window: continue
            if (cs and cs == lcve[j] and len(cs) <= 2) or (n >= 4 and n / (len(tk) + len(ltok[j]) - n) >= 0.6):
                hit = L; break
        if hit is None:
            leads.append(it); ltok.append(tk); lcve.append(cs); out.append(it)
            for t in tk: post.setdefault(t, []).append(len(leads) - 1)
            continue
        it["dup"] = True
        a = hit["m"].setdefault("also", [])
        if len(a) < 5 and not any(x["src"] == it["src"] for x in a):
            a.append({"src": it["src"], "url": it["url"], "title": it["title"][:160], "id": it["id"]})
        hit["tp"] = sorted(set(hit["tp"]) | set(it["tp"]))   # an India outlet carrying a global story keeps the story visible under the India chip
        hit["new"] = hit["new"] or it["new"]
    for it in out:
        if it["m"].get("also"): it["p"] = priority(it); it["tier"], it["why"] = tiering(it); it["ev"] = evidence(it); it["t0"] = tiering(it, True)[0]
    return out

def mute_reason(it):
    """Why a story is hidden by YOU (None = shown): 'item' = you hid it (or the same story under another outlet), 'word:x' = a muted word is in its headline.
    A muted word never hides a story about an actively exploited CVE or one that matches your stack: you could not see those coming back."""
    if PREFS.is_hidden(it["id"]) or any(PREFS.is_hidden(a.get("id")) for a in it["m"].get("also") or []): return "item"
    rx = PREFS.kw_regex()
    if rx and not it["mine"] and "KEV" not in it["flags"]:
        mm = rx.search(it["title"])
        if mm: return "word:" + mm.group(0).lower()
    return None

def feed_stats(shown, muted):
    """Per news source: [stories, act now, watch, repeats, hidden by you]. 'Repeats' = its stories that another outlet had already led with. The Feeds manager shows it so you can
    switch off the feeds that never produce anything worth reading, on evidence rather than on a hunch."""
    st = {}
    row = lambda s: st.setdefault(s, [0, 0, 0, 0, 0])
    for lst, hid in ((shown, 0), (muted, 1)):
        for i in lst:
            if not i["sx"]: continue
            r = row(i["src"]); r[0] += 1; t0 = i.get("t0", i["tier"]); r[1] += t0 == "act"; r[2] += t0 == "watch"; r[4] += hid   # t0 = the tier before your own weight for the feed, so marking a feed "less important" cannot make it look low-signal
            for a in i["m"].get("also") or []: row(a["src"])[3] += 1
    return st

SRC_ORDER = ("CISA KEV", "ENISA EUVD", "Exploit-DB", "Metasploit", "GitHub Advisory", "OSV", "GitHub PoC", "NVD")

def merge_exploits(rows):
    """Rows on the same tab about the same single CVE, from DIFFERENT sources, become one row; the other sources are listed under it (m.also), with their links.
    Two entries from one source (two exploits for a CVE) stay two rows, and a row naming several CVEs is never merged. The originals are not changed."""
    groups, order = {}, []
    for it in rows:
        k = (it["kind"], it["cves"][0]) if len(it["cves"]) == 1 else ("", it["id"])
        if k not in groups: order.append(k)
        groups.setdefault(k, []).append(it)
    out = []
    for k in order:
        g = sorted(groups[k], key=lambda i: (SRC_ORDER.index(i["src"]) if i["src"] in SRC_ORDER else len(SRC_ORDER), -i["ts"]))
        head, rest = g[0], g[1:]
        others = [i for i in rest if i["src"] != head["src"]]
        out += [i for i in rest if i["src"] == head["src"]]
        if not others:
            out.append(head); continue
        m = dict(head["m"], also=[{"src": i["src"], "url": i["url"], "title": i["title"]} for i in others][:8])
        for i in others:
            for f in ("epss", "ransom", "due", "cvss", "sev"):
                if i["m"].get(f) and not m.get(f): m[f] = i["m"][f]
        d = dict(head, m=m, mine=any(i.get("mine") for i in g), flags=list(dict.fromkeys(f for i in g for f in i.get("flags", []))))
        if "p" in head:   # score the joined row, so that what one feed knows (ransomware, EPSS) counts for the row as a whole
            d["p"] = priority(d); d["tier"], d["why"] = tiering(d); d["ev"] = evidence(d); d["t0"] = tiering(d, True)[0]
        out.append(d)
    out.sort(key=lambda i: -i["ts"])
    return out

def publish():
    with LOCK:
        now, news, ex, repos, kinds = time.time(), [], [], {}, {}
        oth = {"ioc": [], "ransom": [], "breach": [], "attack": [], "dep": []}
        ncut = now - C.NEWS_DAYS * 86400   # the feed is the last NEWS_DAYS days only: anything older is for the search box
        for items in ITEMS.values():
            for it in items:
                if it["sec"] == "news" and it["ts"] < ncut: continue
                if it["id"] not in SEEN:
                    SEEN[it["id"]] = now; DIRTY[0] = True
                enrich(it, (not FIRST_RUN) and it["id"] not in PREV_SEEN)
                if it["sec"] == "news":
                    news.append(it)
                elif it["sec"] == "exploit": ex.append(it)
                elif it["sec"] in oth: oth[it["sec"]].append(it)
                else:
                    n, stars = it["title"], it["m"].get("stars", 0)
                    CUR_STARS[n] = stars
                    if stars:
                        if n not in FIRST_STARS:
                            FIRST_STARS[n] = stars; DIRTY[0] = True
                        if n in PREV_STARS: it["m"]["gained"] = stars - PREV_STARS[n]
                        it["m"]["total_gain"] = stars - FIRST_STARS[n]
                    if n in repos:   # same repo found by several collectors: merge
                        o = repos[n]; kinds[n].append(it["kind"])
                        for k, v in it["m"].items():
                            if k != "kinds" and o["m"].get(k) in (None, 0, "") and v: o["m"][k] = v
                        o["new"] = o["new"] or it["new"]
                    else:
                        kinds[n] = [it["kind"]]; repos[n] = it
        for n, o in repos.items(): o["m"]["kinds"] = kinds[n]; repo_meta(o)   # after the merge, so a trending repo also learns its age from the "rising" search
        news.sort(key=lambda i: -i["ts"]); ex.sort(key=lambda i: -i["ts"])
        off = PREFS.off_set() | set(getattr(C, "FEEDS_OFF", []))
        news_all = [i for i in news if not i["junk"] and not i["wait"] and i["src"] not in off]
        waiting = sum(1 for i in news if i["wait"] and not i["junk"] and i["src"] not in off)
        clustered = sorted(cluster_news([i for i in news_all if not i["hide"]]), key=lambda i: -i["ts"])   # same story once; finance / general headlines without a security angle are gone
        shown, muted = [], []
        for i in clustered:   # what YOU hid or muted leaves the list (and the graph, the brief and the exports) but stays recoverable under Feeds > Hidden stories
            i.pop("mu", None)
            r = mute_reason(i)
            if r: i["mu"] = r; muted.append(i)
            else: shown.append(i)
        for i in news_all: i["rk"] = rank(i)   # after clustering: a story several outlets carry has moved up
        stats = feed_stats(shown, muted)
        # global security news, India / finance-feed security news, regulator background and AI-hidden ones each have their own cap: none can push the others out
        news = sorted([i for i in shown if i["sx"] and not i["rg"]][:400] + [i for i in shown if i["sx"] and i["rg"]][:200]
                      + [i for i in shown if not i["sx"]][:int(getattr(C, "FINANCE_NEWS_MAX", 150))] + sorted((i for i in news_all if i["hide"]), key=lambda i: -i["ts"])[:400], key=lambda i: -i["ts"])
        for l in oth.values(): l.sort(key=lambda i: -i["ts"])
        mentions = {}
        for it in news + ex:
            for c in it["cves"]:
                mentions.setdefault(c, {"src": set(), "t": it["title"]})["src"].add(it["src"])
        hot = sorted(({"cve": c, "n": len(v["src"]), "kev": c in KEV_IDS, "msf": c in MSF_IDS, "edb": c in EDB_IDS, "nuc": c in NUC_IDS, "sig": c in SIG_IDS, "t": v["t"]}
                      for c, v in mentions.items() if len(v["src"]) >= 2 or (c in KEV_IDS or c in MSF_IDS)),
                     key=lambda h: (h["kev"], h["n"], h["msf"]), reverse=True)[:14]
        payload = {"v": STATE["v"] + 1, "now": int(now), "run_start": RUN_START, "first_run": FIRST_RUN,
                   "status": STATUS, "hot": hot, "news": news, "exploits": merge_exploits(ex)[:300],
                   "sectors": [[sid, label] for sid, label, _ in SECTORS], "feeds": dict(FEED_HEALTH),
                   "ai": {"on": bool(GEM), "checked": len(AI_V), "hidden": sum(1 for i in news_all if i["hide"]), "unjudged": sum(1 for i in news_all if i.get("skip")), "scored": sum(1 for i in news_all if i.get("ai")), "queue": AI_STAT["queue"], "error": AI_STAT["err"],
                          "gate": gate_on(), "hours": int(C.GEMINI.get("gate_hours", 168)), "waiting": waiting, "min": int(C.GEMINI.get("gate_min_score", 20)), "kept": sum(1 for i in news_all if not i["hide"] and not i.get("dup") and not i.get("tr")),
                          "trusted": sorted({i["src"] for i in news_all if i.get("tr")}) if gate_on() else [], "trusted_n": sum(1 for i in news_all if i.get("tr") and not i.get("dup")) if gate_on() else 0},
                   "rf": rf_state(), "local": bool(LOCAL), "shutdown": bool(getattr(C, "SHUTDOWN", True)), "news_days": C.NEWS_DAYS, "top_n": max(0, int(getattr(C, "TOP_PER_DAY", 15))), "search_news_days": C.SEARCH_NEWS_DAYS,
                   "repos": list(repos.values()), "triage": TRIAGE, "muted": muted[:80], "feedstats": stats, "repo_cats": [[c[0], c[1]] for c in REPO_CATS],
                   "prefs": {"kw": PREFS.snapshot()["kw"], "hidden": PREFS.hidden_count(), "off": len(PREFS.off_set()), "muted_n": len(muted)},
                   "ioc": oth["ioc"][:150], "ransom": oth["ransom"][:C.RANSOM_SHOW], "watch": watch_view([i for i in news_all if not i["hide"]], oth["attack"]), "breach": oth["breach"][:60], "attacks": oth["attack"][:100], "deps": oth["dep"],
                   "statuses": C.TRIAGE_STATUSES, "keywords": C.KEYWORDS, "gh": {k: GH[k] for k in ("remaining", "limit", "reset")}}
        watch_alerts(payload["watch"])
        data = json.dumps(payload).encode()
        STATE.update(v=payload["v"], data=data, gz=gzip.compress(data, 5), obj=payload)
        if C.ALERTS.get("webhook") and not FIRST_RUN:   # push brand-new high-priority items to Slack / Teams / Discord
            fresh = [i for i in ex + oth["dep"] if i["new"] and i["kind"] in ("itw", "public", "adv", "dep")
                     and i["p"] >= C.ALERTS.get("min_priority", 70) and i["id"] not in ALERTED][:10]
            if fresh:
                ALERTED.update(i["id"] for i in fresh); DIRTY[0] = True
                threading.Thread(target=notify, args=(fresh,), daemon=True).start()
        if DIRTY[0] and now - getattr(publish, "last", 0) > 15:
            publish.last = now; DIRTY[0] = False; save_state()


# ───────────── Gemini: headline triage (automatic), search summary and brief summary (only when someone presses the button) ─────────────
# Only public text goes to Google: headlines, feed summaries, exploit / CVE titles and the search words. Never package lists, triage notes, owner names or IP addresses.
# The model can only (a) hide a headline, (b) add region / sector tags and a score, (c) write a summary. It never sees credentials, never calls tools, and every answer is validated (ai.py).
C.GEMINI.setdefault("ledger", os.path.join(os.environ.get("SECDASH_DATA_DIR") or BASE, ".secdash_ai_ledger.json"))   # per-model usage of today (Pacific day), so a restart does not forget what is used up
GEM = ai.Gemini(C.GEMINI, SESSION, log=lambda *a: print(*a, flush=True)) if C.GEMINI.get("key") and C.GEMINI.get("enabled", True) else None
AI_STAT = {"queue": 0, "err": "", "batches": 0, "last_run": 0}
AI_TRIED = {}                                   # headline id -> (attempts, time of last try): one the model keeps failing on is retried only every 6 hours
AI_CACHE = TTLCache(maxsize=256, ttl=7200)      # summaries are shared by the team: the second person to press the button costs nothing, for two hours (the strong models have only about 20 requests a day each)
AIRATE = {}

def ai_pending():
    now, cand = time.time(), []
    with LOCK:
        for items in ITEMS.values():
            for it in items:
                v = AI_V.get(it["id"])
                redo = bool(v) and v.get("pv", 1) < ai.TRIAGE_PV and (not v.get("k", True) or int(v.get("s", 0)) < 40)   # the stricter rubric of 3.10 and before rejected it: look again once, with the new one
                if it["sec"] == "news" and (v is None or redo) and not it.get("junk") and not it.get("dup") and (C.GEMINI.get("trusted_score", True) or not trusted(it["src"])) and it["ts"] >= now - min(C.NEWS_DAYS * 24, int(C.GEMINI.get("gate_hours", 168))) * 3600:   # only the last gate_hours (168) and what arrives later: no tokens spent on older stories
                    n, t = AI_TRIED.get(it["id"], (0, 0))
                    if n < 3 or now - t > 6 * 3600: cand.append(it)
    cand.sort(key=lambda i: (not (i.get("flags") or i.get("mine")), -i["ts"]))   # known-exploited and your-stack stories are judged first, then newest first
    return cand[:int(C.GEMINI.get("triage_backlog", 400))]

def ai_triage_batch(batch):
    system = ai.TRIAGE_SYSTEM.format(sectors=", ".join(f"{sid} ({label})" for sid, label, _ in SECTORS))
    obj, meta = GEM.generate("triage", system, ai.triage_prompt(batch), max_out=4096)
    verdicts = ai.triage_clean(obj, {i["id"] for i in batch}, SECTOR_IDS)
    now = time.time()
    with LOCK:
        AI_V.update(verdicts); DIRTY[0] = True
        for i in batch:
            if i["id"] not in verdicts: AI_TRIED[i["id"]] = (AI_TRIED.get(i["id"], (0, 0))[0] + 1, now)   # the model skipped it
    return len(verdicts)

def ai_triage_pass():
    """One look at the unchecked headlines. Returns how many seconds to wait before the next look. Never raises: whatever happens here, the dashboard carries on without the AI."""
    size, minb = max(5, min(60, int(C.GEMINI.get("triage_batch", 30)))), int(C.GEMINI.get("triage_min_batch", 15))
    wait, err0 = 60, AI_STAT["err"]
    try:
        todo = ai_pending(); AI_STAT["queue"] = len(todo); fails = 0
        while todo:
            batch, todo = todo[:size], todo[size:]
            if len(batch) < minb and time.time() - AI_STAT["last_run"] < 600:   # a few stragglers: wait for more, one fuller request is cheaper than several small ones
                todo = batch + todo; break
            AI_STAT["last_run"] = time.time()
            try:
                ai_triage_batch(batch)
                AI_STAT["batches"] += 1; AI_STAT["err"] = ""; fails = 0
                AI_STAT["queue"] = len(todo); publish()
            except ai.AIBusy as e:
                AI_STAT["err"] = f"paused: {str(e)[:100]}"; wait = 900; break   # out of allowance / rate-limited: the site carries on without it, we look again later
            except ai.AIError as e:
                AI_STAT["err"] = str(e)[:140]
                if e.fatal: wait = 1800; break
                fails += 1
            except ValueError as e:   # the model answered in an unusable shape: count it against these headlines
                AI_STAT["err"] = f"unusable answer: {str(e)[:80]}"; fails += 1
            if fails:
                now = time.time()
                for i in batch: AI_TRIED[i["id"]] = (AI_TRIED.get(i["id"], (0, 0))[0] + 1, now)
                if fails >= 3: wait = 300; break
        AI_STAT["queue"] = len(todo)
    except Exception as e:   # never let the helper thread die
        AI_STAT["err"] = f"{type(e).__name__}: {str(e)[:100]}"; wait = 300
    if AI_STAT["err"] != err0:
        try: publish()   # a new problem (or a recovery) shows in the banner now, not at the next refresh
        except Exception: pass
    return wait

def ai_triage_loop():
    GEM.discover()
    while True:
        idle()
        time.sleep(ai_triage_pass())

def ai_pick(parts, n=40):
    """The results worth sending to the model: highest priority first, the same story once. Loose matches are left out unless there is little else."""
    pool = [i for p in parts for i in p.get("items", [])]
    solid = [i for i in pool if (i.get("m") or {}).get("rel", 2) > 1]
    if len(solid) >= 8: pool = solid
    pool.sort(key=lambda i: (-(i.get("m") or {}).get("rel", 2), -i.get("p", 0), -i["ts"]))
    seen, out = set(), []
    for it in pool:
        k = norm_title(it["title"])
        if k in seen: continue
        seen.add(k); out.append(it)
        if len(out) >= n: break
    return out

def ai_cached(key, fn):
    with CACHE_LOCK: hit = AI_CACHE.get(key)
    if hit: return dict(hit, cached=True)
    res = fn()
    with CACHE_LOCK: AI_CACHE[key] = res
    return res

_Q_START = re.compile(r"^(what|whats|what's|why|how|when|where|who|which|whom|whose|explain|describe|define|compare|difference|differences|should|can|could|does|do|did|is|are|was|were|will|would|tell me|give me|list|summari[sz]e|teach|help|recommend|walk me|show me|suggest|advise|any |best way|steps to)\b", re.I)
def is_question(q):
    """A general question or a wide topic ('how does kerberoasting work?'), as opposed to a name or an id to look up ('fortinet', 'CVE-2024-3400', 'lockbit'). Those go to Gemini as a security expert, not to the feeds."""
    q = " ".join(str(q).split())
    if not q or CVE_RE.fullmatch(q.upper()) : return False
    try: ipaddress.ip_address(q); return False
    except ValueError: pass
    return q.endswith("?") or bool(_Q_START.match(q)) or len(q.split()) >= 9

def ai_expert(q, deep=False, note="", web=None):
    """Gemini answers as a security expert. Where the key allows it, it ALSO searches the live web with Google Search (so a question about what is happening now gets today's answer, not
       a guess from training data); with no web search (switched off, refused for this key, out of allowance, or a hiccup) it answers from its own knowledge and the answer says so."""
    if not GEM: raise ai.AIError("AI is not set up: add GEMINI_API_KEY in the server's environment")
    use_web = GEM.web_ok() if web is None else bool(web) and GEM.web_ok()
    def go():
        res, p0 = None, GEM.pressure
        if use_web:
            try:
                obj, meta = GEM.generate("expert", ai.EXPERT_WEB_SYSTEM, ai.expert_prompt(q, time.strftime("%Y-%m-%d")), deep=deep, max_out=3072, temperature=0.3, web=True)
                res = ai.expert_clean(obj)
                if not (res["answer"] or res["points"]): raise ai.AIError("empty")
                w = meta.get("web") or {}
                res.update(grounded=True, web_sources=w.get("sources", []), web_queries=w.get("queries", []))
                res["grounded"] = bool(res["web_sources"] or res["web_queries"])   # only claim a web search when Google reports one
                if not res["grounded"]: res["web_note"] = "Gemini did not search the web for this question" if res["on_topic"] else ""
            except (ai.AIError, ValueError):
                res, GEM.pressure = None, p0   # refused (no billing), out of web allowance, unreadable or a hiccup: answer without Google Search
        if res is None:
            obj, meta = GEM.generate("expert", ai.EXPERT_SYSTEM, ai.expert_prompt(q), deep=deep, max_out=3072, temperature=0.3)
            try: res = ai.expert_clean(obj)
            except ValueError: raise ai.AIError("Gemini's answer could not be read")
            if not (res["answer"] or res["points"]): raise ai.AIError("Gemini returned an empty answer")
            res.update(grounded=False, web_sources=[], web_queries=[])
            if web is None: res["web_note"] = web_why() if (not use_web or GEM.web_off[0] > time.time()) else "Google Search did not answer this time"
        res["model"] = {k: v for k, v in meta.items() if k != "web"}
        res["items"] = []
        return res
    res = dict(ai_cached(("x", q.lower(), bool(deep), use_web), go))
    if note: res["note"] = note
    return res

def web_why():
    """Why Gemini's own web search is not being used right now, in words."""
    if not (GEM and GEM.cfg.get("web", True)): return "it is switched off (SECDASH_AI_WEB=0)"
    if GEM.web_off[0] > time.time(): return f"Google refused it for this key: {GEM.web_off[1]}. It is tried again in {max(1, int((GEM.web_off[0] - time.time()) / 60))} min"
    return f"today's allowance of {int(GEM.cfg.get('web_daily', 25))} web-searching summaries is used up (web_daily in config.py)"

def ai_search(q, deep=False):
    """The AI summary of a search. It never needs the dashboard to have found anything:
       1. the dashboard's own results (live feeds, exploits, KEV, GitHub, NVD ...) are used when there are some;
       2. headlines from the open web (Google News) are added, fetched now if the search did not already have them;
       3. when the key allows it, Gemini ALSO searches the web itself (Google Search grounding). That is a billing-enabled-key feature: a refusal switches it off for a few hours and the answer
          is written from 1 and 2 instead. With nothing from anywhere and no web search, it says so and does not invent an answer."""
    if not GEM: raise ai.AIError("AI is not set up: add GEMINI_API_KEY in the server's environment")
    with CACHE_LOCK: parts = list(SEARCH_ITEMS.get(q.lower()) or [])
    if not any(p.get("source") == "Web news" and p.get("ok") == 1 for p in parts):
        wn = run_source("Web news", s_webnews, q)   # the person went straight to the AI button, or that source had been skipped: ask again now
        if wn["ok"] == 1: parts.append(wn)
    items = ai_pick(parts)
    use_web = GEM.web_ok()
    def finish(res, meta, items):
        res["items"] = [{"n": n, "id": i["id"], "title": i["title"][:160], "url": i["url"], "src": i["src"]} for n, i in enumerate(items, 1)]
        res["model"] = {k: v for k, v in meta.items() if k != "web"}
        return res
    def go():
        res, p0 = None, GEM.pressure
        if use_web:
            try:
                obj, meta = GEM.generate("search", ai.SEARCH_WEB_SYSTEM, ai.search_prompt(q, items), deep=deep, max_out=3072, temperature=0.2, web=True)
                res = finish(ai.search_clean(obj, len(items)), meta, items)
                w = meta.get("web") or {}
                res.update(grounded=True, web_sources=w.get("sources", []), web_queries=w.get("queries", []))
            except ai.AIError:
                res, GEM.pressure = None, p0   # refused (no billing), out of web allowance or a hiccup: carry on without Google Search
        if res is None:
            if not items:   # no news from the last month anywhere: Gemini answers from its own knowledge instead of inventing a summary of nothing
                return ai_expert(q, deep, f"Nothing from the last {C.SEARCH_NEWS_DAYS} days turned up in the dashboard's sources or Google News" + ("" if use_web else f" (and Gemini's web search is not being used: {web_why()})") + ", so this is Gemini's own knowledge, not live news.", web=False)
            obj, meta = GEM.generate("search", ai.SEARCH_SYSTEM, ai.search_prompt(q, items), deep=deep, max_out=3072, temperature=0.2)
            res = finish(ai.search_clean(obj, len(items)), meta, items)
            res.update(grounded=False, web_sources=[], web_queries=[])
            why = web_why() if (not use_web or GEM.web_off[0] > time.time()) else ""
            if why or use_web: res["web_note"] = why or "Google Search did not answer this time"
        return res
    return ai_cached(("s", q.lower(), bool(deep), use_web, tuple(i["id"] for i in items)), go)

# ───────── ransomware case file: what the person asked for: a summary and the detail behind a claim ─────────
RC_CACHE, RCRATE = TTLCache(maxsize=300, ttl=6 * 3600), {}
_RC_SKIP = {"locations", "claim_url", "screenshot", "id", "_id", "slug", "image", "logo"}
_RC_LABEL = ("technique_name", "name", "title", "tool", "cve", "value", "ioc", "indicator", "note", "id")

def _rc_pretty(k): return re.sub(r"[_\-]+", " ", re.sub(r"([a-z])([A-Z])", r"\1 \2", str(k))).strip().capitalize()[:40]

def _rc_ok(s): return ".onion" not in s.lower() and not s.lower().startswith(("http://", "ftp://", "javascript:", "data:"))

def case_digest(obj):
    """Whatever JSON a platform sent -> readable facts, lists and https links. The exact field names of these APIs are not guaranteed, so nothing here depends on one:
    short values become facts, lists become bullet lists, https links are kept, and a leak-site (.onion) or plain-http address is never shown."""
    facts, lists, links = [], {}, []
    def label_of(x):
        if isinstance(x, dict):
            parts = [str(x[k]) for k in ("technique_id", "id") if isinstance(x.get(k), (str, int)) and k in x][:1] + [str(x[k]) for k in _RC_LABEL if isinstance(x.get(k), (str, int)) and x.get(k) != ""][:1]
            if not parts:   # field names are not documented for every endpoint: fall back to the first few short values
                parts = [str(v) for v in x.values() if isinstance(v, (str, int)) and not isinstance(v, bool) and 0 < len(str(v)) <= 80][:3]
            return " · ".join(dict.fromkeys(parts))
        return str(x) if isinstance(x, (str, int, float)) and not isinstance(x, bool) else ""
    def put(prefix, k, v, depth):
        if str(k).lower() in _RC_SKIP: return
        lab = (prefix + " · " if prefix else "") + _rc_pretty(k)
        if isinstance(v, bool): facts.append([lab, "yes" if v else "no"])
        elif isinstance(v, (int, float)): facts.append([lab, str(v)])
        elif isinstance(v, str):
            s = v.strip()
            if not s: return
            if s.startswith("https://") and _rc_ok(s) and len(s) < 300:
                if len(links) < 12: links.append([lab, s])
            elif _rc_ok(s) and len(facts) < 40: facts.append([lab, clean(s, 400)])
        elif isinstance(v, list):
            items = [clean(label_of(x), 120) for x in v[:60]]
            items = [x for x in items if x and _rc_ok(x)]
            if items: lists[f"{lab} ({len(v)})"] = items[:15]
            for x in v[:12]:
                if isinstance(x, str) and x.startswith("https://") and _rc_ok(x) and len(links) < 12: links.append([lab, x[:300]])
        elif isinstance(v, dict) and depth < 1:
            for k2, v2 in list(v.items())[:25]: put(lab, k2, v2, depth + 1)
    if isinstance(obj, dict):
        for k, v in list(obj.items())[:60]: put("", k, v, 0)
    elif isinstance(obj, list):
        put("", "items", obj, 0)
    return {"facts": facts[:40], "lists": dict(list(lists.items())[:14]), "links": links[:12]}

def _rc_fetch(label, url, headers, key):
    """One platform section; a failure becomes a sentence, never an exception, so the rest of the case file still shows."""
    with CACHE_LOCK: hit = RC_CACHE.get(key)
    if hit: return hit
    try:
        d = jget(url, {**headers, "Accept": "application/json"}, timeout=25)
        sec = {"name": label, "ok": True, "note": "", **case_digest(d)}
        if not (sec["facts"] or sec["lists"] or sec["links"]): sec["note"] = "Answered, but with nothing to show for this one."
    except HTTPFail as e:
        sec = {"name": label, "ok": False, "note": {401: "ransomware.live rejected the key", 403: "Not included in your ransomware.live plan", 404: "No record at ransomware.live", 429: "ransomware.live is rate-limiting this computer; try again in a minute"}.get(e.status, f"ransomware.live answered HTTP {e.status}"), "facts": [], "lists": {}, "links": []}
    except Exception as e:
        sec = {"name": label, "ok": False, "note": f"Could not reach ransomware.live ({type(e).__name__})", "facts": [], "lists": {}, "links": []}
    if sec["ok"]:
        with CACHE_LOCK: RC_CACHE[key] = sec
    return sec

def ransom_case(item):
    m, grp = item.get("m") or {}, str(item.get("m", {}).get("grp") or "")
    case = {"id": item["id"], "title": item["title"], "group": grp, "country": m.get("country", ""), "sector": m.get("sector", ""), "ts": item["ts"], "desc": m.get("vdesc", ""), "site": m.get("site", ""),
            "press": m.get("press", ""), "plink": m.get("plink", ""), "infostealer": bool(m.get("info")), "pro": bool(C.RANSOMWARE_KEY), "ai": bool(GEM), "sections": []}
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._+-]{0,39}", grp) or grp == "?":
        case["sections"].append({"name": "Group", "ok": False, "note": "The group name is not usable for a lookup.", "facts": [], "lists": {}, "links": []}); return case
    g = quote(grp.lower().replace(" ", ""), safe="")
    case["sections"].append(_rc_fetch("About the group", f"https://api.ransomware.live/v2/group/{g}", {}, ("free", "group", g)))
    if C.RANSOMWARE_KEY:
        H_ = {"X-API-KEY": C.RANSOMWARE_KEY}
        for label, path, kind in (("Group profile (PRO)", f"groups/{g}", "groups"), ("Indicators (PRO)", f"iocs/{g}", "iocs"), ("Ransom notes (PRO)", f"ransomnotes/{g}", "notes"), ("Negotiations (PRO)", f"negotiations/{g}", "negs")):
            case["sections"].append(_rc_fetch(label, "https://api-pro.ransomware.live/" + path, H_, ("pro", kind, g)))
        v = _rc_fetch("This victim (PRO)", "https://api-pro.ransomware.live/victims/search?q=" + quote(item["title"][:80], safe=""), H_, ("pro", "victim", g, item["title"][:80].lower()))
        case["sections"].insert(0, v)
    return case

# ───────────── campaign trace and report indicators (correlate.py, extract.py) ─────────────
CAMPAIGN_CACHE, CAMPAIGNRATE, EXTRACTRATE = TTLCache(maxsize=64, ttl=600), {}, {}
REPORT_HTTP = requests.Session()   # no retries: a page someone pasted must not be able to keep a request waiting with Retry-After
REPORT_HTTP.headers["User-Agent"] = UA
REPORT_HTTP.verify = SESSION.verify
MAX_URLS, REPORT_CAP = 6, 4_000_000

def campaign_for(q):
    """A name or a CVE -> CVEs that headlines name with it, reports to read, and indicators the platforms have for them."""
    key = q.lower()
    with INTEL_LOCK:
        if key in CAMPAIGN_CACHE: return CAMPAIGN_CACHE[key]
    items, notes = IntelCtx().items(), []
    with ThreadPoolExecutor(2) as pool:
        for r in pool.map(lambda s: run_source(s[0], s[1], q), (("Live feeds", s_local), ("Web news", s_webnews))):
            items += [i for i in r["items"] if (i.get("m") or {}).get("rel", 3) > 1]
            if r["ok"] == 0: notes.append(f'{r["source"]} did not answer, so this may be incomplete.')
    c = CR.campaign(q, items)
    rows = []
    if not c["cve"]:
        try: rows = [r for r in (CR.ioc_row(x) for x in intel_for(c["q"])["iocs"]) if r]
        except Exception: notes.append("Indicators labelled with this name could not be looked up.")
    more, extra = CR.platform_iocs(IntelCtx(), [x["id"] for x in c["cves"] if x["sel"]], bool(c["cve"]))
    have = {(r["t"], r["v"].lower()) for r in rows}
    for r in more:
        if (r["t"], r["v"].lower()) not in have:
            have.add((r["t"], r["v"].lower())); rows.append(r)
    c["iocs"] = rows[:300]
    c["notes"] += notes + extra
    if not notes:   # a half answer is not worth remembering
        with INTEL_LOCK: CAMPAIGN_CACHE[key] = c
    return c

def fetch_report(url):
    """One page a person asked to have read. https and the public internet only (every redirect too); web pages and plain text only. Returns (text, is_plain)."""
    if not url.lower().startswith("https://"): raise ValueError("only https:// addresses are read")
    host = (urlsplit(url).hostname or "").lower()
    if host.endswith(".onion"): raise ValueError("criminal (.onion) addresses are never opened")
    if host == "news.google.com": raise ValueError("a Google News link does not lead straight to the article: open it, then paste the article's own address")
    _, headers, body = request_checked(url, {"Accept": "text/html,application/xhtml+xml,text/plain;q=0.9"}, timeout=20, cap=REPORT_CAP, session=REPORT_HTTP, private=False, deadline=30)
    ctype = str(headers.get("Content-Type", "")).lower()
    if body[:5] == b"%PDF-" or (ctype and not any(t in ctype for t in ("text/html", "text/plain", "xhtml"))):
        raise ValueError("this is not a web page (PDFs and other files are not read): copy the indicator table and paste it")
    m = re.search(r"charset=([\w-]+)", ctype)
    try: text = body.decode(m.group(1) if m else "utf-8", "replace")
    except LookupError: text = body.decode("utf-8", "replace")
    return text, "text/plain" in ctype

def _read_report(url):
    try:
        page, plain = fetch_report(url)
        return EX.from_text(page, url, urlsplit(url).hostname or "report") if plain else EX.from_html(page, url)
    except HTTPFail as e:
        return {"url": url, "error": f"the site answered HTTP {e.status} (some block automated readers): open it and paste the indicator table instead"}
    except (PF.PrefError, ValueError) as e:
        return {"url": url, "error": str(e)}
    except Exception as e:
        return {"url": url, "error": f"could not read it ({type(e).__name__})"}

def extract_for(urls, text):
    """Indicators out of up to six report pages and/or pasted text, merged into one table."""
    with ThreadPoolExecutor(3) as pool:
        docs = list(pool.map(_read_report, urls[:MAX_URLS]))
    if text.strip(): docs.append(EX.from_text(text))
    good = [d for d in docs if "error" not in d]
    out = EX.merge(good)
    kev = {c for i in IntelCtx().items() if i.get("sec") == "exploit" and i.get("kind") == "itw" for c in i.get("cves") or []}
    for c in out["cves"]: c["kev"] = c["id"] in kev
    out["docs"] = [{"url": d.get("url", ""), "title": d.get("title", ""), "n": len(d.get("rows", [])), "note": d.get("note", ""), "error": d.get("error", "")} for d in docs]
    return out

def ai_case(item):
    """A plain-English summary of one claim. Gemini is given ONLY public facts: the victim's name, group, country, sector, the description ransomware.live published, and the group's public profile.
    Never ransom notes, negotiations, indicators, Recorded Future data or anything typed by your team."""
    if not GEM: raise ai.AIError("AI is not set up: add GEMINI_API_KEY in config_local.py")
    c = ransom_case(item)
    prof = next((s for s in c["sections"] if s["name"] == "About the group"), {})
    lines = [f"Victim: {c['title']}", f"Group: {c['group']}", f"Country: {c['country'] or 'unknown'}", f"Sector: {c['sector'] or 'unknown'}", f"Published description: {c['desc'] or 'none'}"]
    lines += [f"Group profile · {k}: {v}" for k, v in prof.get("facts", [])[:14]] + [f"Group profile · {k}: " + "; ".join(v[:8]) for k, v in prof.get("lists", {}).items()]
    prompt = "<case>\n" + "\n".join(lines)[:6000] + "\n</case>"
    def go():
        obj, meta = GEM.generate("search", ai.CASE_SYSTEM, prompt, max_out=2048, temperature=0.2)
        return dict(ai.case_clean(obj), model=meta.get("model"), tier=meta.get("tier"))
    return ai_cached(("case", item["id"]), go)

def ai_brief_prompt(P):
    """Lines for the executive summary: exploited bugs, your stack, hot CVEs, top security news, India. No triage notes, owners or anything typed by the team."""
    rows, seen = [], set()
    def add(i):
        if i["id"] in seen: return
        seen.add(i["id"])
        bits = [i["kind"], i["src"], ",".join(i["cves"][:2]), " ".join(i["flags"]), "MY STACK" if i["mine"] else "", "INDIA" if "in" in i.get("tp", []) else "", ",".join(t for t in i.get("tp", []) if t != "in")]
        rows.append(f'[{len(rows) + 1}] {" | ".join(b for b in bits if b)} | {i["title"][:170]}')
    top = lambda l, n: sorted(l, key=lambda i: (-i.get("p", 0), -i["ts"]))[:n]
    news = [i for i in P["news"] if i.get("sx", True) and not i.get("hide")]
    for i in top([i for i in P["exploits"] if i["kind"] == "itw"], 8): add(i)
    for i in top([i for i in P["exploits"] + news if i["mine"]], 8): add(i)
    for i in top([i for i in P["exploits"] if i["kind"] == "public"], 5): add(i)
    for i in top(news, 10): add(i)
    for i in top([i for i in news if "in" in i.get("tp", [])], 6): add(i)
    hot = "; ".join(f'{h["cve"]} ({h["n"]} sources{", KEV" if h["kev"] else ""})' for h in P["hot"][:8])
    return f'Date: {time.strftime("%Y-%m-%d", time.localtime(P["now"]))}\n' + (f"Hot CVEs: {hot}\n" if hot else "") + "<items>\n" + "\n".join(rows) + "\n</items>", rows

def ai_brief(deep=False):
    if not GEM: raise ai.AIError("AI is not set up: add GEMINI_API_KEY in the server's environment")
    P = STATE["obj"]
    if not P: raise ValueError("The dashboard is still loading.")
    prompt, rows = ai_brief_prompt(P)
    if not rows: raise ValueError("Nothing to summarise yet.")
    def go():
        obj, meta = GEM.generate("brief", ai.BRIEF_SYSTEM, prompt, deep=deep, max_out=3072, temperature=0.2)
        res = ai.brief_clean(obj); res["model"] = meta
        return res
    return ai_cached(("b", bool(deep), hash(prompt)), go)


# ───────────── exports: daily brief (Markdown / Slack), CSV, JSON ─────────────
STIX_NS = uuid.UUID("5f7a2f3e-9d1b-4c3e-8a55-3b1e6d0c2a11")
def _sid(kind, key): return f"{kind}--{uuid.uuid5(STIX_NS, key)}"
def _stime(t): return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(t))

def stix_bundle(P, q=""):
    """A STIX 2.1 bundle OpenCTI, MISP and other platforms can import: one Vulnerability per CVE and one Report that points at them and lists every source story as an external reference.
    q = a CVE or technology (or a few title words): everything that mentions it. No q: the Act now and Watch stories. Ids are derived from the CVE, so importing twice updates, not duplicates."""
    q = re.sub(r"[\x00-\x1f\x7f]", " ", q or "").strip()[:80]; ql = q.lower()
    pool = [*P["news"], *P["exploits"], *P["deps"], *P["repos"]]
    if ql: pool = [i for i in pool if ql in {c.lower() for c in i["cves"]} or ql in {t.lower() for t in i.get("techs", [])} or (len(ql) >= 3 and ql in i["title"].lower())]
    else: pool = [i for i in pool if i.get("tier") in ("act", "watch")]
    pool = sorted(pool, key=lambda i: (i.get("tier") == "act", i.get("p", 0), i["ts"]), reverse=True)[:150]
    now, me, day = _stime(time.time()), _sid("identity", "secdash"), time.strftime("%Y-%m-%d")
    objs, vul = [{"type": "identity", "spec_version": "2.1", "id": me, "created": now, "modified": now, "name": "Secdash", "identity_class": "system"}], {}
    for i in pool:
        for c in i["cves"][:6]:
            v = vul.get(c)
            if not v:
                v = vul[c] = {"type": "vulnerability", "spec_version": "2.1", "id": _sid("vulnerability", c), "created": now, "modified": now, "created_by_ref": me, "name": c,
                              "external_references": [{"source_name": "cve", "external_id": c}, {"source_name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/" + c}], "x_secdash_kev": False}
            if "KEV" in i["flags"]: v["x_secdash_kev"] = True
            if i["m"].get("epss") is not None: v["x_secdash_epss"] = i["m"]["epss"]
            if i["m"].get("cvss") is not None: v["x_secdash_cvss"] = i["m"]["cvss"]
    cited = [(i["src"], i["url"], i["title"]) for i in pool] + [(a["src"], a["url"], a["title"]) for i in pool if i["sec"] == "exploit" for a in i["m"].get("also") or []]
    refs = [{"source_name": s[:60], "url": u, "description": t[:200]} for s, u, t in cited if u][:60]
    objs += list(vul.values())
    objs.append({"type": "report", "spec_version": "2.1", "id": _sid("report", f"{q or 'focus'}|{day}"), "created": now, "modified": now, "created_by_ref": me,
                 "name": f"Secdash: {q}" if q else f"Secdash briefing {day}", "report_types": ["threat-report"], "published": now,
                 "description": f"{len(pool)} stories from Secdash{' mentioning ' + q if q else ' ranked Act now or Watch'}. Source links are in external_references.",
                 "object_refs": [v["id"] for v in vul.values()] or [me], **({"external_references": refs} if refs else {})})
    return {"type": "bundle", "id": "bundle--" + str(uuid.uuid4()), "objects": objs}

def brief(P, slack=False):
    B = (lambda t: f"*{t}*") if slack else (lambda t: f"**{t}**")
    def L(i):
        t = i["title"].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;") if slack else re.sub(r"([\[\]\\])", r"\\\1", i["title"])
        return (f"<{i['url']}|{t}>" if slack else f"[{t}]({i['url']})") if i["url"] else t
    def line(i):
        tg = P["triage"].get(i["tk"], {})
        bits = [i["src"], *i["flags"], *(["MY STACK"] if i["mine"] else []), *([f"P{i['p']}"] if i.get("p") else [])]
        if tg.get("status", "New") != "New":
            bits.append(tg["status"] + (f" · {tg['owner']}" if tg.get("owner") else ""))
        return f"{L(i)} ({', '.join(bits)})" + (f' — "{tg["note"][:140]}"' if tg.get("note") else "")
    day = time.strftime("%Y-%m-%d", time.localtime(P["now"]))
    out = [B(f"Threat brief {day}") if slack else f"# Threat brief {day}"]
    def sec(title, rows):
        if rows: out.extend(["", B(title), *[("• " if slack else "- ") + line(i) for i in rows]])
    allx = P["exploits"] + P["news"]
    top = lambda l, n: sorted(l, key=lambda i: (-i.get("p", 0), -i["ts"]))[:n]
    seen, work = set(), []
    for i in allx:
        if P["triage"].get(i["tk"], {}).get("status") in ("Escalated", "Investigating") and i["tk"] not in seen:
            seen.add(i["tk"]); work.append(i)
    sec("Being worked (Escalated / Investigating)", work)
    sec("Act now", top([i for i in allx if i.get("tier") == "act"], 8))
    sec("Hits on our stack", top([i for i in allx if i["mine"] and i.get("tier") != "act"], 8))
    sec("Exploited in the wild", top([i for i in P["exploits"] if i["kind"] == "itw"], 8))
    sec("New public exploits", [i for i in P["exploits"] if i["kind"] == "public"][:6])
    if P["hot"]:
        out.extend(["", B("Hot CVEs")] + [("• " if slack else "- ") + f'{h["cve"]} ({h["n"]} sources' + "".join(", " + k.upper() for k in ("kev", "msf", "edb", "nuc", "sig") if h[k]) + ")" for h in P["hot"][:8]])
    rr = sorted((r for r in P["repos"] if "rising" in r["m"]["kinds"]), key=lambda r: -(r["m"].get("per_day") or 0))[:5]
    if rr: out.extend(["", B("Rising security repos")] + [("• " if slack else "- ") + f'{L(r)} ({r["m"].get("stars", 0)}★, {r["m"].get("per_day", 0)}/day)' for r in rr])
    sec("Top news", top([i for i in P["news"] if i.get("sx", True) and not i.get("hide")], 8))
    sec("India", top([i for i in P["news"] if i.get("sx", True) and not i.get("hide") and "in" in i.get("tp", [])], 5))
    return "\n".join(out)

def to_csv(P):
    buf, cell = io.StringIO(), (lambda v: "'" + v if isinstance(v, str) and v and v[0] in "=+-@\t\r" else v)   # spreadsheet-formula safe
    w = csv.writer(buf)
    w.writerow(["section", "kind", "title", "url", "source", "published_utc", "cves", "flags", "priority", "my_stack", "triage_status", "triage_by", "triage_note", "topics", "tier", "why"])
    for sec, rows in (("exploit", P["exploits"]), ("news", P["news"]), ("repo", P["repos"])):
        for i in rows:
            tg = P["triage"].get(i["tk"], {})
            src = " + ".join([i["src"]] + [a["src"] for a in i["m"].get("also") or []]) if sec == "exploit" else i["src"]
            w.writerow([cell(x) for x in [sec, i["kind"], i["title"], i["url"], src, datetime.fromtimestamp(i["ts"], timezone.utc).strftime("%Y-%m-%d %H:%M"),
                                         " ".join(i["cves"]), " ".join(i["flags"]), i.get("p", ""), "yes" if i["mine"] else "", tg.get("status", ""), tg.get("owner", ""), tg.get("note", ""), " ".join(i.get("tp", [])), i.get("tier", ""), "; ".join(i.get("why", []))]])
    return buf.getvalue()


# ───────────── Feeds manager: what the dialog shows, and the helpers behind its buttons ─────────────
def cfg_view():
    """Everything the Feeds manager shows: every feed with your changes, its health, and how many of its stories were worth reading (feedstats)."""
    s, health, stats = PREFS.snapshot(), dict(FEED_HEALTH), (STATE["obj"] or {}).get("feedstats", {})
    off, forced, rows = set(s["off"]), set(getattr(C, "FEEDS_OFF", [])), []
    for f in C.FEEDS:
        name, url, tags = f[0], f[1], (f[2].split() if len(f) > 2 else [])
        dt, e = [t for t in tags if t in PF.TAGS], s["edit"].get(name) or {}
        rows.append({"name": name, "kind": "builtin", "url": e.get("url", url), "tags": e.get("tags", dt), "w": e.get("w", 0), "on": name not in off and name not in forced,
                     "forced_off": name in forced, "edited": bool(e), "default": {"url": url, "tags": dt}, "health": health.get(name), "stat": stats.get(name)})
    for c in s["custom"]:
        rows.append({"name": c["name"], "kind": "custom", "url": c["url"], "tags": c["tags"], "w": c["w"], "on": c["name"] not in off, "health": health.get(c["name"]), "stat": stats.get(c["name"])})
    for n in OTHER_NEWS:
        rows.append({"name": n, "kind": "other", "on": n not in off, "stat": stats.get(n), "health": None})
    have = {r["name"] for r in rows} | {r.get("url") for r in rows}
    return {"feeds": rows, "kw": s["kw"], "hidden": PREFS.hidden_count(), "allow_private": bool(getattr(C, "FEEDS_ALLOW_PRIVATE", False)),
            "suggest": [{"name": n, "url": u, "about": a} for n, u, a in getattr(C, "FEED_SUGGESTIONS", []) if n not in have and u not in have],
            "low": {"min": TIER_CFG["low_signal_min"], "ratio": TIER_CFG["low_signal_ratio"]}}

def opml():
    """The active feeds as an OPML file: the standard list format of Feedly, Inoreader, Miniflux, FreshRSS and every other reader."""
    from xml.sax.saxutils import quoteattr
    body = "".join(f'    <outline type="rss" text={quoteattr(r["name"])} title={quoteattr(r["name"])} xmlUrl={quoteattr(r["url"])}/>\n'
                   for r in cfg_view()["feeds"] if r["kind"] != "other" and r["on"])
    return f'<?xml version="1.0" encoding="UTF-8"?>\n<opml version="2.0">\n  <head><title>Secdash feeds {time.strftime("%Y-%m-%d")}</title></head>\n  <body>\n{body}  </body>\n</opml>\n'

def prune_items():
    """A feed you switched off or deleted disappears at once (and from live-feed search), not at the next refresh."""
    with LOCK:
        live = {f[0] for f in effective_feeds()}
        if "News feeds" in ITEMS: ITEMS["News feeds"] = [i for i in ITEMS["News feeds"] if i["src"] in live]
        if "Hacker News" in ITEMS and PREFS.is_off("Hacker News"): ITEMS["Hacker News"] = []

def story_ids(sid, hidden):
    """A story shown once may stand for several outlets: hide / restore all of its ids, so another outlet's copy does not take its place."""
    P = STATE["obj"] or {}
    for it in P.get("muted" if hidden else "news", []):
        if it["id"] == sid: return [sid] + [a["id"] for a in it["m"].get("also") or [] if a.get("id")]
    return [sid]

def test_feed(url):
    """What the Feeds manager's Test button shows: does this address answer with a feed, how many stories, the first headlines."""
    try:
        url = PF.check_url(url, getattr(C, "FEEDS_ALLOW_PRIVATE", False))
        _, _, body = request_checked(url, timeout=15, cap=3_000_000)
        if b"<!ENTITY" in body: raise ValueError("That feed uses XML tricks the dashboard refuses to read.")
        d = feedparser.parse(body)
        if not d.version: raise ValueError("That address did not return an RSS or Atom feed (it looks like a web page).")   # feedparser leaves version empty for anything that is not a feed
        ents = [e for e in d.entries if e.get("title")]
        times = [calendar.timegm(e.get("published_parsed") or e.get("updated_parsed")) for e in ents if e.get("published_parsed") or e.get("updated_parsed")]
        return {"ok": True, "title": clean(d.feed.get("title") or "", 60), "n": len(ents), "newest": max(times) if times else 0, "sample": [clean(e["title"], 110) for e in ents[:3]]}
    except PF.PrefError as e: return {"ok": False, "error": str(e)}
    except HTTPFail as e: return {"ok": False, "error": f"The server answered HTTP {e.status}."}
    except (ConnectionError, ValueError) as e: return {"ok": False, "error": str(e)[:160]}

KICK = {g: threading.Event() for g in {x[0] for x in SOURCES} | {"rf"}}
LAST = {}

def run_group(group):
    while True:
        idle()
        for g, name, fn, every in SOURCES:
            if g != group or (every and time.time() - LAST.get(name, 0) < every * 60 and STATUS.get(name, {}).get("ok") and not KICK[group].is_set()):
                continue
            try:
                items, note = fn()
                with LOCK:
                    ITEMS[name] = items; STATUS[name] = {"ok": 1, "msg": note, "ts": int(time.time())}
                LAST[name] = time.time()
            except Skip as e:
                with LOCK:
                    STATUS[name] = {"ok": 2, "msg": str(e), "ts": int(time.time())}
            except Exception as e:
                with LOCK:
                    STATUS[name] = {"ok": 0, "msg": f"{type(e).__name__}: {str(e)[:120]}", "ts": int(time.time())}
            print(f"  [{['FAIL', 'ok  ', 'skip'][STATUS[name]['ok']]}] {name}: {STATUS[name]['msg']}", flush=True)
            publish()
        KICK[group].wait(C.REFRESH_MINUTES.get(group, 30) * 60); KICK[group].clear()


# ───────────── web server ─────────────
CODE = (C.ACCESS_CODE or "".join(secrets.choice("ABCDEFGHJKMNPQRSTUVWXYZ23456789") for _ in range(16 if LOCAL_LOCKED else 6))).upper()
SESSIONS, FAILS, LOOKUPS = {}, {}, {}
PREFRATE, FTESTRATE = {}, {}
MIME = {".json": "application/json", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".woff2": "font/woff2"}
CSP = ("default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")

# ───────── "Run it on your computer": the server hands out its own source as a zip ─────────
SRC_TOP = (".py", ".bat", ".sh", ".md", ".txt", ".yaml", ".yml", ".example")
SRC_NAMES = {"Dockerfile", ".gitignore", ".dockerignore", ".env.example", "requirements.txt"}
SRC_DIRS = ("static", "tests", "deploy", "tools")
SRC_NEVER = {"config_local.py", "secrets.bat", "secrets.env", ".env"}
SRC_SECRET_DEFAULT = re.compile(r'(K\(\s*"[A-Z0-9_]*_(?:KEY|TOKEN|SECRET|CODE|PASS|PASSWORD)"\s*,\s*)"[^"]+"(\s*\))')
_SRC_ZIP = {"sig": None, "data": b""}
SRC_LOCK = threading.Lock()

def source_files():
    """(archive path, bytes) for every program file; never keys, never data, never the logs. A key typed as a default into config.py is blanked on the way out."""
    out = []
    for name in sorted(os.listdir(BASE)):
        p = os.path.join(BASE, name)
        if os.path.isfile(p) and name not in SRC_NEVER and not name.startswith(".secdash_") and (name in SRC_NAMES or name.endswith(SRC_TOP)):
            out.append((name, p))
    for d in SRC_DIRS:
        for dp, dn, fn in os.walk(os.path.join(BASE, d)):
            dn[:] = sorted(x for x in dn if x not in ("__pycache__", ".venv", "node_modules"))
            for f in sorted(fn):
                if f.endswith((".pyc", ".log", ".sqlite", ".gz")) or f in SRC_NEVER: continue
                out.append((os.path.relpath(os.path.join(dp, f), BASE).replace(os.sep, "/"), os.path.join(dp, f)))
    res = []
    for arc, p in out:
        with open(p, "rb") as f: b = f.read()
        if arc == "config.py": b = SRC_SECRET_DEFAULT.sub(r'\1""\2', b.decode("utf-8")).encode("utf-8")
        res.append((arc, b, os.stat(p).st_mode & 0o777))
    return res

def source_zip():
    files = source_files()
    sig = hash(tuple((a, len(b), hash(b)) for a, b, _ in files))
    with SRC_LOCK:
        if _SRC_ZIP["sig"] == sig: return _SRC_ZIP["data"]
        import io, zipfile
        bio = io.BytesIO(); top = f"secdash-{VERSION}/"
        with zipfile.ZipFile(bio, "w", zipfile.ZIP_DEFLATED) as z:
            for arc, b, mode in files:
                zi = zipfile.ZipInfo(top + arc, time.localtime(time.time())[:6]); zi.compress_type = zipfile.ZIP_DEFLATED; zi.external_attr = ((mode or 0o644) | 0o100000) << 16
                if arc.endswith(".bat"): b = b.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
                z.writestr(zi, b)
            z.writestr(top + "START-HERE.txt", "Run it on this computer\r\n\r\n1. Install Python 3.9 or newer (python.org).\r\n2. Copy config_local.example.py to config_local.py and paste your own keys into it (Recorded Future, VirusTotal, ...). This copy contains NO keys: the server never puts any in the zip.\r\n3. Double-click run_local.bat (Linux/macOS: ./run_local.sh). The browser opens on http://127.0.0.1:8590 with no password.\r\n\r\nWithout a Recorded Future key the Recorded Future tab does not appear.\r\n")
        _SRC_ZIP.update(sig=sig, data=bio.getvalue())
        return _SRC_ZIP["data"]

SRCRATE = {}
AICHECK, SHUTRATE = {}, {}
def rate(bucket, ip, limit, window=60):
    now = time.time()
    if len(bucket) > 2000:   # a scanner using many addresses must not grow this forever
        for k in [k for k, v in bucket.items() if not v or now - v[-1] > window]: bucket.pop(k, None)
    b = bucket[ip] = [t for t in bucket.get(ip, []) if now - t < window] + [now]
    return len(b) <= limit

class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = not (LOCAL and os.name == "nt")   # on Windows SO_REUSEADDR lets ANOTHER program bind the same port and receive the traffic: local mode (no password) must own its port
    def server_bind(self):
        if LOCAL and os.name == "nt" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"): self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()
    def handle_error(self, request, client_address): pass   # port scanners / bad TLS handshakes: stay quiet

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def setup(self):
        if TLS_CTX:   # TLS handshake happens here, in the request's own thread (a slow client can't block the server)
            self.request.settimeout(15)
            self.request = TLS_CTX.wrap_socket(self.request, server_side=True)
        super().setup()
    def head(self, code, ctype, extra=None, length=None):
        h = {"Content-Type": ctype if "charset" in ctype or not ctype.startswith(("text/", "application/json")) else ctype + "; charset=utf-8",
             "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer"}
        if length is not None: h["Content-Length"] = str(length)
        if self.secure(): h["Strict-Transport-Security"] = "max-age=31536000"
        h.update(extra or {})
        self.send_response(code)
        for k, v in h.items(): self.send_header(k, v)
        for c in getattr(self, "cookies", []): self.send_header("Set-Cookie", c)
        self.end_headers()
    def out(self, code, body, ctype="application/json", extra=None, cookie=None):
        b = body if isinstance(body, bytes) else body.encode()
        self.cookies = [cookie] if cookie else []
        self.head(code, ctype, extra, len(b))
        self.wfile.write(b)
    def redirect(self, cookie):
        self.out(303, "", "text/plain", {"Location": "/"}, cookie)
    def page(self, src, code=200):
        self.out(code, src, "text/html", {"Content-Security-Policy": CSP})
    def ip(self):
        """Client address. Behind a reverse proxy every request comes from the proxy, so rate limits and the login lockout would be shared by all
        users: with TRUST_PROXY = n, the address the n-th proxy from the server appended to X-Forwarded-For is used instead."""
        n = int(getattr(C, "TRUST_PROXY", 0) or 0)
        if n > 0:
            parts = [p.strip() for p in self.headers.get("X-Forwarded-For", "").split(",") if p.strip()]
            if len(parts) >= n:
                try: return str(ipaddress.ip_address(parts[-n]))
                except ValueError: pass
        return self.client_address[0]
    def secure(self):
        return bool(TLS_CTX) or bool(getattr(C, "HTTPS", False)) or (int(getattr(C, "TRUST_PROXY", 0) or 0) > 0 and self.headers.get("X-Forwarded-Proto", "").split(",")[-1].strip().lower() == "https")
    def local_ok(self):
        """LOCAL MODE has no password, so what protects it: the listener is bound to 127.0.0.1 only (see main), the Host header must be localhost (a web page cannot rebind a DNS name to
        reach it), and a browser request that comes from another website or another local port is refused."""
        h = (self.headers.get("Host") or "").lower()
        name = (h.split("]")[0] + "]") if h.startswith("[") else h.rsplit(":", 1)[0]
        if name not in ("127.0.0.1", "localhost", "[::1]"): return False
        if self.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"): return False
        o = self.headers.get("Origin")
        return (not o) or o == f"http://{h}"
    def authed(self):
        if LOCAL and not LOCAL_LOCKED: return True
        ck = SimpleCookie(self.headers.get("Cookie", ""))
        return "sd" in ck and SESSIONS.get(ck["sd"].value, 0) > time.time()
    def try_code(self, code):
        ip, now = self.ip(), time.time()
        if len(FAILS) > 2000:
            for k in [k for k, v in FAILS.items() if not v or now - v[-1] > C.LOCKOUT_MINUTES * 60]: FAILS.pop(k, None)
        FAILS[ip] = [t for t in FAILS.get(ip, []) if now - t < C.LOCKOUT_MINUTES * 60]
        if len(FAILS[ip]) >= C.MAX_LOGIN_FAILS: return None
        if secrets.compare_digest(code.strip().upper().encode(), CODE.encode()):
            t = secrets.token_urlsafe(24); SESSIONS[t] = now + 86400
            for k in [k for k, e in SESSIONS.items() if e < now]: del SESSIONS[k]
            return f"sd={t}; HttpOnly; SameSite=Lax; Path=/; Max-Age=86400" + ("; Secure" if self.secure() else "")
        FAILS[ip].append(now); return False
    def static(self, rel):
        p = os.path.realpath(os.path.join(STATIC, rel))
        ext = os.path.splitext(p)[1].lower()
        if os.path.commonpath([p, STATIC]) != STATIC or not os.path.isfile(p) or ext not in MIME:
            return self.out(404, "not found", "text/plain")
        with open(p, "rb") as f: body = f.read()
        self.out(200, body, MIME[ext], {"Cache-Control": "private, max-age=86400" if "/vendor/" in p.replace(os.sep, "/") else "no-cache"})
    def stream_search(self, q):
        self.cookies = []
        self.head(200, "application/x-ndjson", {"X-Accel-Buffering": "no", "Connection": "close"})   # HTTP/1.0: body ends when the connection closes
        def send(o):
            self.wfile.write(json.dumps(o).encode() + b"\n"); self.wfile.flush()
        try:
            cl = EN.classify(q)   # an IP, domain, hash, URL or CVE (defanged forms like hxxps://evil[.]com are put back)
            kind, val = cl if cl else (None, None)
            if cl: q = val
            use_enrich = bool(kind) and (kind == "ip" or bool(enrichers(kind)))   # something to ask besides the keyword sources
            solo = use_enrich and kind in ("ip", "url")                            # an IP or URL is not a keyword: the platforms and the local feeds only
            if use_enrich:
                ok, why = EN.public_ok(kind, val)
                if not ok: return send({"error": why, "done": True})
            def enrich_part():   # NOT stored with the search results, so it never reaches the AI summary
                r = enrich_indicator(kind, val)
                answered = [p["name"] for p in r["providers"] if p["ok"] and p["key"] != "local"]
                return {"source": "Indicator intel", "ok": 1 if answered else 0, "msg": ", ".join(answered) or "no platform answered", "items": [], "enrich": r}
            key = q.lower()
            if not solo:
                with CACHE_LOCK: cached = SEARCH_CACHE.get(key)
                if cached:
                    with CACHE_LOCK: SEARCH_ITEMS[key] = cached
                    if use_enrich: send(enrich_part())
                    for part in cached: send(part)
                    return send({"done": True, "cached": True})
            parts = []
            if GEM and not cl and is_question(q):   # a general question: no sources to fan out to, Gemini answers it as a security expert (the page asks for that next)
                send({"plan": [], "question": True}); return send({"done": True})
            send({"plan": ((["Indicator intel"] if use_enrich else []) + (["Live feeds"] if solo else [n for n, _ in SEARCH_SOURCES]))})
            if use_enrich: send(enrich_part())
            if solo:   # local IOC matches
                p = run_source("Live feeds", s_local, q); parts.append(p); send(p)
            else:
                ex = ThreadPoolExecutor(len(SEARCH_SOURCES))
                futs = {ex.submit(run_source, n, fn, q): n for n, fn in SEARCH_SOURCES}
                try:
                    for f in as_completed(futs, timeout=100):
                        parts.append(f.result()); send(parts[-1])
                except FutTimeout:
                    for f, n in futs.items():
                        if not f.done(): send({"source": n, "ok": 0, "msg": "timed out", "items": []})
                ex.shutdown(wait=False, cancel_futures=True)
            if not solo:
                with CACHE_LOCK: SEARCH_ITEMS[key] = parts   # the AI summary of this search reads these
            if not solo and all(p["ok"] != 0 for p in parts):
                with CACHE_LOCK: SEARCH_CACHE[key] = parts
            send({"done": True})
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError, TimeoutError):
            pass   # the browser navigated away mid-search
    def do_GET(self):
        if LOCAL and not self.local_ok(): return self.out(403, "forbidden", "text/plain")
        u = urlparse(self.path)
        if u.path == "/healthz": return self.out(200, '{"ok":true}')   # no login: for the host's health check / uptime pinger; reveals nothing
        if STOP.is_set():   # shut down from the dashboard: only a visit to the page itself, after the grace period, starts it again
            if u.path in ("/", "/index.html") and time.time() - STOPINFO["at"] >= STOP_GRACE: resume()
            elif u.path in ("/", "/index.html"): return self.page(STOPPED_PAGE % STOP_GRACE, 503)
            else: return self.out(503, '{"stopped":true}')
        if u.path == "/api/state":
            if not self.authed(): return self.out(401, '{"error":"auth"}')
            v = int(parse_qs(u.query).get("v", ["0"])[0] or 0)
            if v == STATE["v"]: return self.out(200, b'{"same":true}')
            if "gzip" in self.headers.get("Accept-Encoding", ""): return self.out(200, STATE["gz"], "application/json", {"Content-Encoding": "gzip"})
            return self.out(200, STATE["data"])
        if u.path == "/api/whoami":   # open /api/whoami in the browser once you are logged in: shows which address the server thinks you have (to calibrate SECDASH_TRUST_PROXY)
            if not self.authed(): return self.out(401, "{}")
            return self.out(200, json.dumps({"counted_as": self.ip(), "connection_from": self.client_address[0], "x_forwarded_for": self.headers.get("X-Forwarded-For", ""),
                                             "x_forwarded_proto": self.headers.get("X-Forwarded-Proto", ""), "trust_proxy": int(getattr(C, "TRUST_PROXY", 0) or 0)}, indent=1))
        if u.path == "/api/company":
            if not self.authed(): return self.out(401, "{}")
            if self.headers.get("X-Requested-With") != "secdash": return self.out(403, "{}")
            q = parse_qs(u.query)
            name, domain = CO.clean_name(q.get("name", [""])[0]), CO.clean_domain(q.get("domain", [""])[0])
            if len(name) < 3: return self.out(400, '{"error":"Type at least 3 characters of the company name."}')
            if not rate(COMPANYRATE, self.ip(), 12): return self.out(429, '{"error":"Slow down."}')
            return self.out(200, json.dumps(dossier(name, domain)))
        if u.path == "/api/search":
            if not self.authed(): return self.out(401, "{}")
            q = re.sub(r"[\x00-\x1f\x7f]", " ", parse_qs(u.query).get("q", [""])[0]).strip()[:300]
            if not (GEM and is_question(q)) and not EN.classify(q): q = q[:80]   # names and ids stay short; only a question (or an indicator such as a URL) may be long
            if len(q) < 2: return self.out(400, '{"error":"Type at least 2 characters."}')
            if not rate(RATE, self.ip(), 15): return self.out(429, '{"error":"Slow down: 15 searches per minute."}')
            return self.stream_search(q)
        if u.path == "/api/intel":   # the threat map on its own (the search page gets it as a part of the search stream)
            if not self.authed(): return self.out(401, "{}")
            q = re.sub(r"[\x00-\x1f\x7f]", " ", parse_qs(u.query).get("q", [""])[0]).strip()[:80]
            if len(q) < 2: return self.out(400, '{"error":"Type at least 2 characters."}')
            if not rate(RATE, self.ip(), 15): return self.out(429, '{"error":"Slow down: 15 searches per minute."}')
            cl = EN.classify(q)
            if cl and cl[0] != "cve": return self.out(400, '{"error":"The threat map takes a name or a CVE."}')
            try: return self.out(200, json.dumps(intel_for(cl[1] if cl else q)))
            except Exception: return self.out(502, '{"error":"The threat map could not be built right now."}')
        if u.path == "/api/campaign":   # a campaign name or CVE -> CVEs, reports and indicators
            if not self.authed(): return self.out(401, "{}")
            q = re.sub(r"[\x00-\x1f\x7f]", " ", parse_qs(u.query).get("q", [""])[0]).strip()[:80]
            if len(q) < 3: return self.out(400, '{"error":"Type at least 3 characters."}')
            if not rate(CAMPAIGNRATE, self.ip(), 10): return self.out(429, '{"error":"Slow down: 10 traces per minute."}')
            try: return self.out(200, json.dumps(campaign_for(q)))
            except Exception: return self.out(502, '{"error":"The trace could not be built right now."}')
        if u.path == "/api/rf":   # Recorded Future: your alerts and the documents behind them. Absent (404) when no RF_API_KEY is set.
            if not RFC: return self.out(404, "not found", "text/plain")
            if not self.authed(): return self.out(401, "{}")
            with RFS_LOCK: body = {"alerts": RFS["alerts"], "news": RFS["news"], "total": RFS["total"], "at": RFS["at"], "error": RFS["error"], "hours": int(C.RF.get("alert_hours", 168))}
            return self.out(200, json.dumps(body))
        if u.path == "/api/geo/news":
            if not self.authed(): return self.out(401, "{}")
            ccs = [c for c in dict.fromkeys(x.strip().upper() for x in parse_qs(u.query).get("cc", [""])[0].split(",")) if c in geo.COUNTRIES][:4]
            if not ccs: return self.out(400, '{"error":"Choose one to four countries."}')
            if not rate(GEORATE, self.ip(), 20): return self.out(429, '{"error":"Slow down: 20 country look-ups per minute."}')
            key = ",".join(sorted(ccs))
            with CACHE_LOCK: hit = GEO_CACHE.get(key)
            if hit is None:
                hit = run_source("Google News", lambda q: geo_news(ccs), key)
                if hit["ok"] == 1:   # a Google outage is not remembered
                    with CACHE_LOCK: GEO_CACHE[key] = hit
            return self.out(200, json.dumps({**hit, "cc": ccs}))
        if u.path == "/api/download/secdash.zip":   # the program itself (no keys, no data), so a hosted copy can be run on your own computer; behind the login like everything else
            if not self.authed(): return self.out(401, "{}")
            if LOCAL: return self.out(404, '{"error":"This already is the local copy."}')
            if not rate(SRCRATE, self.ip(), 6, 3600): return self.out(429, '{"error":"Downloads are limited to 6 per hour."}')
            try: z = source_zip()
            except Exception as e: return self.out(500, json.dumps({"error": "Could not build the zip: " + type(e).__name__}))
            return self.out(200, z, "application/zip", {"Content-Disposition": f'attachment; filename="secdash-{VERSION}.zip"', "Cache-Control": "no-store"})
        if u.path == "/api/ransom":
            if not self.authed(): return self.out(401, "{}")
            if not rate(RCRATE, self.ip(), 20): return self.out(429, '{"error":"Slow down: 20 case files a minute."}')
            iid = (parse_qs(u.query).get("id") or [""])[0][:20]
            it = next((i for i in (STATE["obj"] or {}).get("ransom", []) if i["id"] == iid), None)
            if not it: return self.out(404, '{"error":"That claim is no longer in the list."}')
            try:
                c = ransom_case(it)
                try: c["found"] = CR.case_sections(it, IntelCtx().items())   # what your own feeds hold about it; never allowed to break the case file
                except Exception: c["found"] = []
                return self.out(200, json.dumps(c))
            except Exception as e: return self.out(500, json.dumps({"error": "Could not build the case file: " + type(e).__name__}))
        if u.path == "/api/feeds":
            if not self.authed(): return self.out(401, "{}")
            return self.out(200, json.dumps(cfg_view()))
        if u.path == "/api/feeds/opml":
            if not self.authed(): return self.out(401, "{}")
            return self.out(200, opml(), "text/x-opml", {"Content-Disposition": f'attachment; filename="secdash-feeds-{time.strftime("%Y%m%d")}.opml"'})
        if u.path == "/api/store":
            if not self.authed(): return self.out(401, "{}")
            return self.out(200, json.dumps(store_view()))
        if u.path == "/api/ai":
            if not self.authed(): return self.out(401, "{}")
            st = GEM.status() if GEM else {"enabled": False}
            return self.out(200, json.dumps({**st, "queue": AI_STAT["queue"], "triage_error": AI_STAT["err"], "checked": len(AI_V), "triage_on": bool(GEM and C.GEMINI.get("triage", True)), "gate": gate_on(), "gate_min": int(C.GEMINI.get("gate_min_score", 20)), "gate_hours": int(C.GEMINI.get("gate_hours", 168))}))
        if u.path.startswith("/api/pkgdb"):
            if not self.authed(): return self.out(401, "{}")
            q = parse_qs(u.query)
            if not PKDB: return self.out(200, '{"enabled":false}') if u.path == "/api/pkgdb" else self.out(404, '{"error":"The package database is turned off (SECDASH_PKGDB=0)."}')
            eco = PK_ECOS.get(q.get("eco", [""])[0].lower())
            if u.path == "/api/pkgdb": return self.out(200, json.dumps(PKDB.status()))
            if u.path == "/api/pkgdb/recent":
                try: n = int(q.get("n", ["30"])[0])
                except ValueError: n = 30
                return self.out(200, json.dumps({"rows": PKDB.recent(n, eco)}))
            if u.path == "/api/pkgdb/search":
                if not rate(PKRATE_Q, self.ip(), 40): return self.out(429, '{"error":"Slow down: 40 lookups per minute."}')
                t = re.sub(r"[\x00-\x1f\x7f]", " ", q.get("q", [""])[0]).strip()[:100]
                if len(t) < 2: return self.out(400, '{"error":"Type at least 2 characters."}')
                return self.out(200, json.dumps({"rows": PKDB.search(t, eco, 50), "ready": PKDB.ready()}))
            if u.path == "/api/pkgdb/download":
                if not rate(PKRATE_DL, self.ip(), 6, 3600): return self.out(429, '{"error":"Downloads are limited to 6 per hour."}')
                fmt, day = q.get("fmt", ["sqlite"])[0], time.strftime("%Y%m%d")
                if not PKDB.ready(): return self.out(503, '{"error":"The database is still being built. Try again in a few minutes."}')
                if fmt == "csv":
                    self.cookies = []
                    self.head(200, "text/csv; charset=utf-8", {"Content-Disposition": f'attachment; filename="secdash-malicious-packages-{day}.csv"', "Connection": "close"})
                    try:
                        for chunk in PKDB.csv_rows(): self.wfile.write(chunk.encode())
                    except (BrokenPipeError, ConnectionResetError, ssl.SSLError, TimeoutError):
                        pass
                    return
                if fmt != "sqlite": return self.out(400, '{"error":"fmt must be sqlite or csv"}')
                path = PKDB.snapshot_path()
                if not path: return self.out(503, '{"error":"The download copy is still being prepared. Try again in a minute."}')
                try:
                    size = os.path.getsize(path)
                    self.cookies = []
                    self.head(200, "application/gzip", {"Content-Disposition": f'attachment; filename="secdash-pkgdb-{day}.sqlite.gz"'}, size)
                    with open(path, "rb") as f:
                        while True:
                            b = f.read(1 << 20)
                            if not b: break
                            self.wfile.write(b)
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError, TimeoutError):
                    pass
                except OSError:
                    pass   # the copy was replaced while it was being sent; the browser shows an incomplete download and the person retries
                return
            return self.out(404, "not found", "text/plain")
        if u.path == "/api/export":
            if not self.authed(): return self.out(401, "{}")
            P, q = STATE["obj"], parse_qs(u.query)
            if not P: return self.out(503, "still loading", "text/plain")
            f, dl, day = q.get("fmt", ["md"])[0], q.get("dl"), time.strftime("%Y%m%d")
            mk_body = {"md": lambda: (brief(P), "text/plain", "md"), "slack": lambda: (brief(P, True), "text/plain", "txt"), "csv": lambda: (to_csv(P), "text/csv", "csv"),
                       "stix": lambda: (json.dumps(stix_bundle(P, q.get("q", [""])[0]), indent=1), "application/stix+json;version=2.1", "json"),
                       "json": lambda: (json.dumps({k: P[k] for k in ("now", "hot", "news", "exploits", "repos", "triage")}, indent=1), "application/json", "json")}.get(f)
            body, ct, ext = mk_body() if mk_body else (None,) * 3
            if body is None: return self.out(400, "bad fmt", "text/plain")
            return self.out(200, body, ct, {"Content-Disposition": f'attachment; filename="threat-{day}.{ext}"'} if dl else None)
        if u.path == "/api/lookup":
            if not self.authed(): return self.out(401, "{}")
            ip = parse_qs(u.query).get("ip", [""])[0].strip()
            try:
                assert ipaddress.ip_address(ip).is_global
            except Exception:
                return self.out(400, '{"error":"Enter a valid PUBLIC IP address (private addresses are never sent to third parties)."}')
            if not rate(LOOKUPS, self.ip(), 20): return self.out(429, '{"error":"Slow down: 20 lookups per minute."}')
            return self.out(200, json.dumps(lookup(ip), indent=1))
        if u.path.startswith("/static/"):
            if not self.authed(): return self.out(401, "{}")
            return self.static(u.path[len("/static/"):])
        if u.path == "/favicon.ico": return self.out(204, b"", "image/x-icon")
        if u.path != "/": return self.out(404, "not found", "text/plain")
        code = parse_qs(u.query).get("code", [""])[0]
        if code:
            r = self.try_code(code)
            if r: return self.redirect(r)
        if self.authed():
            with open(os.path.join(STATIC, "index.html"), encoding="utf-8") as f: return self.page(f.read())
        self.page(login_html(f"Too many attempts. Wait {C.LOCKOUT_MINUTES} minutes." if code and r is None else ""))
    def do_POST(self):
        if LOCAL and not self.local_ok(): return self.out(403, "forbidden", "text/plain")
        if STOP.is_set(): return self.out(503, '{"stopped":true}')
        if self.path == "/api/shutdown":
            if not self.authed() or self.headers.get("X-Requested-With") != "secdash": return self.out(403, "{}")
            if not getattr(C, "SHUTDOWN", True): return self.out(404, '{"error":"The shut-down button is switched off on this server (SECDASH_SHUTDOWN=0)."}')
            if not rate(SHUTRATE, self.ip(), 3, 3600): return self.out(429, '{"error":"Too many shut-downs from this address."}')
            try:
                b = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0) or 0), 1024)) or b"{}")
            except Exception:
                b = {}
            if not isinstance(b, dict) or b.get("confirm") != "STOP": return self.out(400, '{"error":"Send {\"confirm\":\"STOP\"} to shut down."}')
            print(f"  shut-down requested from {self.ip()}", flush=True)
            return self.out(200, json.dumps({"ok": True, "mode": shut_down()}))
        if self.path == "/api/extract":   # indicators out of report pages and pasted text
            if not self.authed() or self.headers.get("X-Requested-With") != "secdash": return self.out(403, "{}")
            if not rate(EXTRACTRATE, self.ip(), 10): return self.out(429, '{"error":"Slow down: 10 reads per minute."}')
            try:
                n = int(self.headers.get("Content-Length", 0) or 0)
                if not 0 < n <= 600_000: return self.out(413, '{"error":"Paste at most about 500 KB at a time."}')
                b = json.loads(self.rfile.read(n))
                assert isinstance(b.get("urls", []), list) and isinstance(b.get("text", ""), str)
                urls = list(dict.fromkeys(str(x).strip()[:500] for x in b.get("urls", []) if str(x).strip()))
                text = b.get("text", "")
            except Exception:
                return self.out(400, '{"error":"bad request"}')
            if not (urls or text.strip()): return self.out(400, '{"error":"Tick a report, paste an address, or paste text."}')
            if len(urls) > MAX_URLS: return self.out(400, json.dumps({"error": f"At most {MAX_URLS} addresses at a time."}))
            try: return self.out(200, json.dumps(extract_for(urls, text)))
            except Exception as e: return self.out(500, json.dumps({"error": "Could not read them: " + type(e).__name__}))
        if self.path == "/api/refresh":
            if not self.authed() or self.headers.get("X-Requested-With") != "secdash": return self.out(403, "{}")
            for ev in KICK.values(): ev.set()
            return self.out(200, '{"ok":true}')
        if self.path == "/api/triage":
            if not self.authed() or self.headers.get("X-Requested-With") != "secdash": return self.out(403, "{}")
            try:
                b = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0) or 0), 4096)) or b"{}")
                key = str(b.get("key", ""))
                assert re.fullmatch(r"[A-Za-z0-9._-]{1,40}", key) and ("status" not in b or b["status"] in C.TRIAGE_STATUSES)
            except Exception:
                return self.out(400, '{"error":"bad request"}')
            with LOCK:
                cur = dict(TRIAGE.get(key, {}))
                if "status" in b: cur["status"] = b["status"]
                if "note" in b: cur["note"] = str(b["note"])[:500]
                if "pinned" in b: cur["pinned"] = bool(b["pinned"])
                cur["owner"], cur["ts"] = str(b.get("owner") or cur.get("owner", ""))[:40], int(time.time())
                if cur.get("status", "New") == "New" and not cur.get("note") and not cur.get("pinned"): TRIAGE.pop(key, None)
                elif len(TRIAGE) < 3000 or key in TRIAGE: TRIAGE[key] = cur
            save_state(); publish()
            return self.out(200, '{"ok":true}')
        if self.path == "/api/watch":
            if not self.authed() or self.headers.get("X-Requested-With") != "secdash": return self.out(403, "{}")
            if not rate(WATCHRATE, self.ip(), 30): return self.out(429, '{"error":"Slow down."}')
            try:
                b = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0) or 0), 4096)) or b"{}")
                assert isinstance(b, dict) and b.get("op") in ("add", "remove")
            except Exception:
                return self.out(400, '{"error":"bad request"}')
            try:
                if b["op"] == "add":
                    e = WATCH.add(b.get("name"), b.get("domain"))
                    threading.Thread(target=lambda: (check_company(e, True), publish()), daemon=True).start()   # look now, not at the next refresh
                else:
                    WATCH.remove(b.get("name"))
            except CO.WatchError as ex:
                return self.out(400, json.dumps({"error": str(ex)}))
            publish()
            return self.out(200, '{"ok":true}')
        if self.path in ("/api/prefs", "/api/feeds/test"):
            if not self.authed() or self.headers.get("X-Requested-With") != "secdash": return self.out(403, "{}")
            test = self.path == "/api/feeds/test"
            if not rate(FTESTRATE if test else PREFRATE, self.ip(), 10 if test else 90): return self.out(429, '{"error":"Slow down."}')
            try:
                b = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0) or 0), 65536)) or b"{}")
                assert isinstance(b, dict)
            except Exception:
                return self.out(400, '{"error":"bad request"}')
            if test: return self.out(200, json.dumps(test_feed(b.get("url"))))
            op, extra = str(b.get("op", "")), {}
            try:   # every change is validated in prefs.py; a refusal is a plain-words message for the person
                if op == "feed_on": PREFS.set_on(b.get("name"), bool(b.get("on")))
                elif op == "feed_edit": PREFS.edit(b.get("name"), b.get("url"), b.get("tags"), b.get("w"), b.get("newname"))
                elif op == "feed_add": PREFS.add(b.get("name"), b.get("url"), b.get("tags") or [], b.get("w") or 0)
                elif op == "feed_delete": PREFS.delete(b.get("name"))
                elif op == "feed_reset": PREFS.reset(b.get("name"))
                elif op == "feed_import":
                    fl = b.get("feeds")
                    if not isinstance(fl, list): raise PF.PrefError("No feeds to import.")
                    added, skipped = PREFS.import_feeds(fl); extra = {"added": added, "skipped": [{"name": n, "why": w} for n, w in skipped[:20]]}
                elif op == "kw_add": PREFS.kw_add(b.get("kw"))
                elif op == "kw_remove": PREFS.kw_remove(b.get("kw"))
                elif op == "hide": PREFS.hide(story_ids(str(b.get("id", "")), False))
                elif op == "unhide": PREFS.unhide(story_ids(str(b.get("id", "")), True))
                elif op == "unhide_all": PREFS.unhide_all()
                else: return self.out(400, '{"error":"unknown change"}')
            except PF.PrefError as e:
                return self.out(400, json.dumps({"error": str(e)}))
            PREFS_REV[0] = time.time()
            if REMOTE: PUSH_PREFS[0] = True
            prune_items(); save_state(); publish()
            if op.startswith("feed_"): KICK["news"].set()   # fetch the new / changed feed now, not in 15 minutes
            return self.out(200, json.dumps({"ok": True, **extra, "cfg": cfg_view()}))
        if self.path == "/api/pkgdb/sync":
            if not self.authed() or self.headers.get("X-Requested-With") != "secdash": return self.out(403, "{}")
            if not PKDB: return self.out(404, '{"error":"The package database is turned off (SECDASH_PKGDB=0)."}')
            if not rate(PKRATE_SYNC, self.ip(), 3, 600): return self.out(429, '{"error":"Slow down: 3 syncs per 10 minutes."}')
            PKDB.kick()
            return self.out(200, '{"ok":true}')
        if self.path == "/api/ai/check":
            if not self.authed() or self.headers.get("X-Requested-With") != "secdash": return self.out(403, "{}")
            if not GEM: return self.out(200, json.dumps({"rows": [], "advice": ["No Gemini key is set (GEMINI_API_KEY in config_local.py or the environment)."], "models": {}}))
            if not rate(AICHECK, self.ip(), 4, 3600): return self.out(429, '{"error":"The Gemini test can run 4 times an hour."}')
            try: GEM.location = (0.0, ""); res = GEM.diagnose(); GEM.refused.clear(); GEM.web_off = (0.0, "")   # a fresh look: forget earlier refusals
            except Exception as e: return self.out(500, json.dumps({"error": "Test failed: " + type(e).__name__}))
            return self.out(200, json.dumps(res))
        if self.path == "/api/ai/case":
            if not self.authed() or self.headers.get("X-Requested-With") != "secdash": return self.out(403, "{}")
            if not rate(AIRATE, self.ip(), 8): return self.out(429, '{"error":"Slow down: 8 AI summaries per minute."}')
            try:
                iid = str(json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0) or 0), 1024)) or b"{}").get("id", ""))[:20]
            except Exception: return self.out(400, '{"error":"bad request"}')
            it = next((i for i in (STATE["obj"] or {}).get("ransom", []) if i["id"] == iid), None)
            if not it: return self.out(404, '{"error":"That claim is no longer in the list."}')
            try: return self.out(200, json.dumps(ai_case(it)))
            except ai.AIBusy as e: return self.out(429, json.dumps({"error": f"The AI is busy or out of quota for now ({e})."}))
            except ai.AIError as e: return self.out(502, json.dumps({"error": f"AI error: {e}"}))
            except ValueError as e: return self.out(400, json.dumps({"error": str(e)}))
        if self.path in ("/api/ai/search", "/api/ai/brief"):
            if not self.authed() or self.headers.get("X-Requested-With") != "secdash": return self.out(403, "{}")
            if not rate(AIRATE, self.ip(), 8): return self.out(429, '{"error":"Slow down: 8 AI summaries per minute."}')
            try:
                b = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length", 0) or 0), 4096)) or b"{}")
                q = re.sub(r"[\x00-\x1f\x7f]", " ", str(b.get("q", ""))).strip()[:300]
                deep, mode = bool(b.get("deep")), str(b.get("mode", "auto"))
                expert = mode == "expert" or (mode == "auto" and is_question(q))
                if not expert: q = q[:80]
            except Exception:
                return self.out(400, '{"error":"bad request"}')
            try:
                if self.path == "/api/ai/brief": res = ai_brief(deep)
                else:
                    if len(q) < 2: return self.out(400, '{"error":"No search to summarise."}')
                    try:
                        ipaddress.ip_address(q); return self.out(400, '{"error":"IP addresses are never sent to the AI."}')
                    except ValueError:
                        pass
                    cl = EN.classify(q)
                    if cl and cl[0] in ("hash", "url"): return self.out(400, '{"error":"File hashes and URLs are never sent to the AI."}')
                    res = ai_expert(q, deep) if expert else ai_search(q, deep)
                return self.out(200, json.dumps(res))
            except ai.AIBusy as e:
                return self.out(429, json.dumps({"error": f"The AI is busy or out of quota for now ({e}). The dashboard works without it."}))
            except ai.AIError as e:
                return self.out(502, json.dumps({"error": f"AI error: {e}"}))
            except ValueError as e:
                return self.out(400, json.dumps({"error": str(e)}))
        if self.path == "/api/packages/scan":
            if not self.authed() or self.headers.get("X-Requested-With") != "secdash": return self.out(403, "{}")
            if not rate(PKRATE, self.ip(), 6): return self.out(429, '{"error":"Slow down: 6 package scans per minute."}')
            try:
                n = int(self.headers.get("Content-Length", 0) or 0)
                assert 0 < n <= 2_600_000
                b = json.loads(self.rfile.read(n))
                files = [{"name": str(f.get("name", ""))[:100], "text": str(f.get("text", ""))} for f in b.get("files", [])[:12] if isinstance(f, dict)]
                assert files and sum(len(f["text"]) for f in files) <= 2_500_000
                default = PK_ECOS.get(str(b.get("ecosystem", "npm")).lower(), "npm")
            except Exception:
                return self.out(400, '{"error":"Send up to 12 files (2.5 MB in total) as JSON."}')
            self.cookies = []
            self.head(200, "application/x-ndjson", {"X-Accel-Buffering": "no", "Connection": "close"})
            try:
                for ev in pk_scan(files, default):
                    self.wfile.write(json.dumps(ev).encode() + b"\n"); self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, ssl.SSLError, TimeoutError):
                pass
            except Exception as e:   # a bug in one source must not leave the page waiting forever
                print(f"  ! package scan failed: {type(e).__name__}: {e}", file=sys.stderr)
                traceback.print_exc()
                try:
                    self.wfile.write(json.dumps({"error": f"The scan stopped unexpectedly ({type(e).__name__}). See the server log."}).encode() + b"\n"); self.wfile.flush()
                except Exception:
                    pass
            return
        if self.path != "/login": return self.out(404, "not found", "text/plain")
        body = self.rfile.read(min(int(self.headers.get("Content-Length", 0) or 0), 512)).decode("utf-8", "ignore")
        r = self.try_code(parse_qs(body).get("code", [""])[0])
        if r: return self.redirect(r)
        self.page(login_html(f"Too many attempts. Wait {C.LOCKOUT_MINUTES} minutes." if r is None else "Wrong code."), 429 if r is None else 401)

def lan_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1)); return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"

def build_tls():
    global TLS_CTX
    if not TLS.get("cert"): return
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.load_cert_chain(TLS["cert"], TLS.get("key") or None, TLS.get("password") or None)
    except Exception as e:
        sys.exit(f"\n  ✕ Could not load your TLS certificate ({TLS['cert']}): {e}\n    Check TLS in config.py (cert = PEM file, key = PEM private key).")
    TLS_CTX = ctx

def doctor():
    """python run.py --doctor : which of the sites Secdash needs can this machine reach? Run it on the machine that will host the dashboard."""
    print(f"\n  Secdash {VERSION}: network check from this machine (proxy: {os.environ.get('HTTPS_PROXY') or os.environ.get('https_proxy') or 'none set'})\n")
    ok_all = [True]
    def probe(name, url, headers=None, params=None, note=""):
        t = time.time()
        try:
            r = SESSION.get(url, headers=headers, params=params, timeout=15, stream=True)
            code = r.status_code; r.close()
            good = code < 400 or code in (401, 403, 404, 429)   # the site answered: reachable (a 401/403 means "reachable, check the key")
            msg = f"HTTP {code}" + (" (reachable; check the key/permissions)" if code in (401, 403) else " (reachable; try again later)" if code == 429 else "")
        except requests.exceptions.SSLError as e:
            good, msg = False, "TLS error: " + str(e)[:110] + "  -> a proxy that re-signs HTTPS? set SECDASH_CA_BUNDLE to its root certificate (.pem)"
        except requests.exceptions.ProxyError as e:
            good, msg = False, "proxy refused: " + str(e)[:110] + "  -> set HTTPS_PROXY (and the proxy login if it needs one)"
        except requests.RequestException as e:
            good, msg = False, f"{type(e).__name__}: {str(e)[:110]}"
        ok_all[0] = ok_all[0] and good
        print(f"  {'OK  ' if good else 'FAIL'} {name:<22} {msg}  {int((time.time() - t) * 1000)} ms{('  ' + note) if note else ''}")
    probe("GitHub API", "https://api.github.com/rate_limit", {"Authorization": f"Bearer {TOKEN}"} if TOKEN else None)
    probe("CISA KEV", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    probe("OSV", "https://api.osv.dev/v1/vulns/GHSA-jfh8-c2jp-5v3q")
    probe("Aikido lists", (PK_CFG.get("aikido", {}).get("base") or "https://malware-list.aikido.dev").rstrip("/") + "/malware_pypi.json")
    for f in C.FEEDS[:3]: probe("Feed: " + f[0], f[1])
    if PKDB_CFG.get("enabled", True):
        ecos = list(PKDB_CFG.get("ecosystems") or ["PyPI", "npm"])
        probe("Package DB (OSV)", f'{str(PKDB_CFG.get("osv_base")).rstrip("/")}/{ecos[0]}/modified_id.csv', note="(the bulk export the malicious-package database is built from)")
    if GEM:
        GEM.discover()
        st = GEM.status()
        print(f"  {'OK  ' if st['discovered'] else 'FAIL'} {'Gemini (models)':<22} " + (", ".join(f"{t}: {m}" for t, m in st["models"].items()) if st["discovered"] else (st["error"] or "could not list models")))
        ok_all[0] = ok_all[0] and st["discovered"]
    else: print("  --   Gemini                 no GEMINI_API_KEY set (AI features off)")
    sk = PK_CFG.get("socket", {})
    if sk.get("token") and sk.get("org"): probe("Socket.dev", f"https://api.socket.dev/v0/orgs/{quote(sk['org'])}/purl", {"Authorization": "Bearer " + sk["token"]}, note="(GET is not a scan; 405/404 still proves the host is reachable)")
    else: print("  --   Socket.dev             no SOCKET_API_TOKEN + SOCKET_ORG set")
    om = PK_CFG.get("osm", {})
    if om.get("token"): probe("OpenSourceMalware", "https://api.opensourcemalware.com/functions/v1/check-malicious", {"Authorization": "Bearer " + om["token"]}, {"report_type": "package", "resource_identifier": "left-pad", "ecosystem": "npm"}, "(uses 1 of 2000 daily calls)")
    else: print("  --   OpenSourceMalware      no OSM_API_TOKEN set")
    print("\n  " + ("Everything the dashboard needs is reachable." if ok_all[0] else "Some sites are blocked from this machine. Those sources show as failed in the dashboard; the rest keep working.") + "\n")
    return 0 if ok_all[0] else 1


def typed_keys():
    """Names of keys that someone typed straight into config.py (not comments). Used for the start-up warning and tools/check_secrets.py."""
    try:
        with open(os.path.join(BASE, "config.py"), encoding="utf-8") as f: lines = f.read().splitlines()
    except OSError: return []
    return sorted({m.group(1) for ln in lines for m in [re.search(r'K\(\s*"([A-Z0-9_]*_(?:KEY|TOKEN|SECRET|CODE|PASS|PASSWORD))"\s*,\s*"[^"]+"\s*\)', ln.split("#", 1)[0])] if m})

def check_ai_cli():
    """python run.py --check-ai [--all] : what Google answers to each model, in plain words (no dashboard needed). --all asks every model of every pool once."""
    if not GEM:
        print("No Gemini key set (GEMINI_API_KEY in config_local.py or the environment)."); return 1
    full = "--all" in sys.argv
    print("Asking Google (" + ("one small request per model" if full else "about 10 small requests") + ")...\n")
    d = GEM.diagnose(full=full)
    for row in d["rows"]:
        print(f"  {'OK  ' if row['ok'] else 'FAIL'} {row['model']:<32} {row['test']:<19} HTTP {row['http'] or '-':<4} {row['ms']:>5} ms  {row['msg']}")
    st = GEM.status()
    print(f"\nYour pools (Google's day resets in {st['reset_min'] // 60} h {st['reset_min'] % 60} min, at midnight Pacific time):")
    for t, label in (("pro", "strong"), ("flash", "everyday"), ("lite", "fast")):
        print(f"  {label}:")
        for r in st["pools"][t]:
            print(f"    {r['model']:<32} {r['used']:>5} of {r['rpd']:<6} today  {r['rpm']}/min  {r['state']}{(': ' + r['why']) if r['why'] else ''}")
        for m in st["missing"].get(t, []): print(f"    {m:<32} not offered to this key (skipped)")
    print("\nWhat it means:")
    for line in d["advice"]: print("  - " + line)
    return 0 if any(r["ok"] for r in d["rows"]) else 1

def main():
    if "--version" in sys.argv: return print(f"secdash {VERSION}")
    if "--doctor" in sys.argv: sys.exit(doctor())
    if "--check-ai" in sys.argv: sys.exit(check_ai_cli())
    if any(a in sys.argv for a in ("-h", "--help")): return print(f"secdash {VERSION}\n  python run.py            start the dashboard (settings: config.py and SECDASH_* / *_TOKEN environment variables)\n  python run.py --doctor   check which sites this machine can reach\n  python run.py --version")
    if getattr(C, "PUBLIC", False) and (len(CODE) < 12 or not C.ACCESS_CODE):
        sys.exit("\n  ✕ SECDASH_PUBLIC=1 needs your own SECDASH_CODE of at least 12 characters (a long passphrase is best): the dashboard is reachable from the internet.\n")
    if LOCAL:
        if getattr(C, "PUBLIC", False): sys.exit("\n  ✕ SECDASH_LOCAL=1 (no password) cannot be combined with SECDASH_PUBLIC=1.\n")
        C.HOST = "127.0.0.1"   # no password, so only this computer may connect
    build_tls()
    srv = None
    for n in range(80):
        port = C.PORT or (8590 if LOCAL and n == 0 else random.randint(*C.PORT_RANGE))
        try:
            srv = Server((C.HOST, port), H); break
        except OSError:
            if C.PORT: sys.exit(f"Port {port} is busy.")
    if not srv: sys.exit("Could not find a free port.")
    for g in {x[0] for x in SOURCES}:
        threading.Thread(target=run_group, args=(g,), daemon=True).start()
    if PKDB: PKDB.start()
    if RFC: threading.Thread(target=rf_loop, daemon=True).start()
    if REMOTE: threading.Thread(target=remote_loop, daemon=True).start()
    if PKDB: PKDB.paused = STOP.is_set
    for _n in ("SIGTERM", "SIGBREAK"):   # the host stops an idle or replaced instance with SIGTERM: save everything first (the store's copy too)
        if hasattr(signal, _n):
            try: signal.signal(getattr(signal, _n), lambda *_: flush_and_stop())
            except (ValueError, OSError): pass
    if GEM: threading.Thread(target=ai_triage_loop if C.GEMINI.get("triage", True) else GEM.discover, daemon=True).start()
    sch, lan = ("https" if TLS_CTX else "http"), lan_ip()
    name = getattr(C, "ADVERTISE", "") or TLS.get("hostname") or lan
    exposed = C.HOST not in ("127.0.0.1", "localhost", "::1")
    head = f"\n  ┌─ SECDASH {VERSION} ─ live {'(first run: nothing is flagged NEW yet)' if FIRST_RUN else ''}"
    if getattr(C, "PUBLIC", False):   # logs of a hosting service are stored and may be shared: never print the code or a login link there
        print(f"{head}\n  │ Public mode  : listening on port {port}; the access code is the SECDASH_CODE you set (not printed)")
    elif LOCAL_LOCKED:
        print(f"{head}\n  │ Open         : {sch}://127.0.0.1:{port}/?code={CODE}    (local mode, LOCKED: only the browser this program opens knows this one-time link; other users of this computer cannot open the dashboard)")
    elif LOCAL:
        print(f"{head}\n  │ Open         : {sch}://127.0.0.1:{port}/    (local mode: no password; only this computer can open it)")
    else:
        print(f"{head}\n  │ This machine : {sch}://127.0.0.1:{port}/?code={CODE}")
        if exposed:
            print(f"  │ Share this   : {sch}://{name}:{port}/      access code: {CODE}")
            print(f"  │ By host name : {sch}://{socket.gethostname()}:{port}/   (set SECDASH_ADVERTISE to print the DNS name colleagues should use)")
    tk = typed_keys()
    if tk: print(f"  │ ! Keys typed into config.py: {', '.join(tk)}. Fine on this computer, but NEVER commit or push config.py with them (GitLab/GitHub/Render would publish them). Put keys in config_local.py instead: git ignores it.")
    print(f"  │ Recorded Future: {('ON: alerts every ' + str(C.RF.get('refresh_minutes', 10)) + ' min, enrichment on. Its data is never sent to Gemini') if RFC else 'off (set RF_API_KEY: the tab stays hidden until then)'}")
    print(f"  │ VirusTotal     : {'ON (IPs, domains, hashes, URLs)' if VT_KEY else 'off (set VT_API_KEY)'} | GreyNoise {'key set' if C.GREYNOISE_KEY else 'community (no key)'} | Shodan InternetDB (no key)")
    print(f"  │ GitHub token   : {'set' if TOKEN else 'not set (searches limited to 10/min; set GITHUB_TOKEN)'}")
    sk = PK_CFG.get("socket", {})
    print(f"  │ Package check  : OSV + Aikido lists on | Socket {'ON' if sk.get('token') and sk.get('org') else 'off (SOCKET_API_TOKEN + SOCKET_ORG)'} | OpenSourceMalware {'ON' if PK_CFG.get('osm', {}).get('token') else 'off (OSM_API_TOKEN)'}")
    print(f"  │ Package DB     : {'building / syncing in the background: ' + ', '.join(PKDB_CFG.get('ecosystems') or []) + ' malicious packages (downloadable)' if PKDB else 'off (SECDASH_PKGDB=0)'}")
    print(f"  │ Gemini AI      : {('ON: headline triage ' + ('on' if C.GEMINI.get('triage', True) else 'off') + ', search / brief summaries on request') if GEM else 'off (set GEMINI_API_KEY)'}")
    print(f"  │ Dashboard TLS  : {'ON (HTTPS)' if TLS_CTX else 'off (plain HTTP: keep it on a trusted network, or set TLS in config.py)'}")
    if exposed and len(CODE) < 10:
        print(f"  │ ! The access code is short ({len(CODE)} characters): fine on a trusted LAN, too weak for anything reachable from the internet. Set SECDASH_CODE to 16+ characters.")
    if int(getattr(C, "TRUST_PROXY", 0) or 0): print(f"  │ Reverse proxy  : trusting {C.TRUST_PROXY} proxy hop(s) for client addresses (X-Forwarded-For)")
    print(f"  └─ Outgoing TLS  : {'verified' + (' + custom CA' if CA_BUNDLE else '') if VERIFY_SSL else 'NOT VERIFIED (SECDASH_VERIFY_SSL=0)'}\n")
    if C.OPEN_BROWSER:
        threading.Timer(1.5, lambda: webbrowser.open(f"{sch}://127.0.0.1:{port}/" + ("" if LOCAL and not LOCAL_LOCKED else f"?code={CODE}"))).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n  bye")

LOGIN = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark"><meta name="theme-color" content="#0a090d"><title>Secdash</title><style>
:root{color-scheme:dark}*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;color:#ececf2;font:16px system-ui,-apple-system,"Segoe UI",sans-serif;
background:conic-gradient(from 200deg at 92% -12%,transparent 0 38%,#9b7be838 52%,transparent 66%),radial-gradient(900px 520px at 10% -8%,#7c5fcb30,transparent 70%),radial-gradient(800px 480px at 100% 0,#5b3fa526,transparent 72%),radial-gradient(#ffffff0b 1px,transparent 1px) 0 0/24px 24px,#0a090d}
form{position:relative;width:min(380px,90vw);background:linear-gradient(180deg,#19171f,#111016);border:1px solid #2e2a39;border-radius:20px;padding:34px 30px 28px;
box-shadow:0 34px 80px -34px #000,0 0 70px -26px #7c5fcb66,inset 0 1px 0 #ffffff12}
form:after{content:"";position:absolute;inset:-1px;border-radius:inherit;padding:1px;pointer-events:none;background:conic-gradient(from 120deg,transparent 0 10%,#9b7be8 20%,#c58bd8 27%,transparent 38%,transparent 62%,#4b3290 74%,#9b7be8 82%,transparent 92%);-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask:linear-gradient(#000 0 0) content-box exclude,linear-gradient(#000 0 0);opacity:.6}
.mark{width:46px;height:46px;border-radius:14px;display:grid;place-items:center;margin:0 auto 14px;background:linear-gradient(140deg,#1f1d28,#19171f);border:1px solid #2e2a39;box-shadow:0 8px 24px -10px #7c5fcb}
.mark svg{width:22px;height:22px;fill:none;stroke:#d2c3f5;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
h1{margin:0 0 6px;font-size:22px;letter-spacing:.24em;text-align:center;font-weight:800;background:linear-gradient(100deg,#d2c3f5,#b8a1ee 55%,#7c5fcb);-webkit-background-clip:text;background-clip:text;color:transparent}
p{margin:0 0 20px;color:#a2a0b0;font-size:14px;text-align:center;line-height:1.45}
input{width:100%;font:700 24px ui-monospace,Menlo,Consolas,monospace;letter-spacing:.4em;text-align:center;text-transform:uppercase;padding:13px;border-radius:11px;border:1px solid #2e2a39;background:#0a090d;color:#d2c3f5;transition:border-color .15s,box-shadow .15s}
input.long{font:600 17px ui-monospace,Menlo,Consolas,monospace;letter-spacing:.05em;text-transform:none}
input:focus{outline:0;border-color:#b8a1ee;box-shadow:0 0 0 3px #7c5fcb40}
button{margin-top:16px;width:100%;padding:13px;border:0;border-radius:11px;font:700 15px system-ui,sans-serif;letter-spacing:.04em;color:#fff;background:linear-gradient(135deg,#8467d6,#6445b8);cursor:pointer;box-shadow:0 10px 26px -12px #7c5fcb;transition:filter .15s,transform .05s}
button:hover{filter:brightness(1.08)}button:active{transform:translateY(1px)}button:focus-visible{outline:2px solid #d2c3f5;outline-offset:2px}
.e{color:#f07f92;min-height:20px;margin-top:12px;font-size:14px;text-align:center}</style></head><body>
<form method="post" action="/login"><div class="mark" aria-hidden="true"><svg viewBox="0 0 24 24"><rect x="5" y="11" width="14" height="9" rx="2.2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg></div><h1>◢ SECDASH</h1><p>__HINT__</p>
<input name="code" type="__ITYPE__" class="__CLS__" maxlength="128" autocomplete="__AC__" autofocus aria-label="Access code"><button>Unlock</button><div class="e">__MSG__</div></form></body></html>"""

def login_html(msg=""):
    """The sign-in page. On a public host the code is one you chose (long), so the box is a normal password field a password manager can fill."""
    pub = bool(getattr(C, "PUBLIC", False))
    return (LOGIN.replace("__HINT__", "Enter your access code (the SECDASH_CODE you set)." if pub else "Enter the access code shown in the terminal.")
                 .replace("__ITYPE__", "password" if pub else "text").replace("__CLS__", "long" if pub else "")
                 .replace("__AC__", "current-password" if pub else "off").replace("__MSG__", msg))

if __name__ == "__main__":
    main()
