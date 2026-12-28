"""Ransomware case file: the digest of whatever the platform sends, the endpoints, and what Gemini is (not) given. No internet: ransomware.live is a fake.   python tests/test_ransom.py"""
import http.client, json, os, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
os.environ["SECDASH_DATA_DIR"] = tempfile.mkdtemp(); os.environ["SECDASH_CODE"] = "unit-test-passphrase"
for k in ("GEMINI_API_KEY", "RF_API_KEY", "RANSOMWARE_LIVE_API_KEY", "VT_API_KEY"): os.environ.pop(k, None)
import ai, config as C, run

ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)
PROKEY = "RLKEY-super-secret-77aa"

# ───────── the digest: any JSON in, readable and safe out ─────────
d = run.case_digest({"name": "Akira", "first_seen": "2023-03-01", "victims": 812, "active": True, "locations": [{"fqdn": "abcd.onion"}],
                     "description": "Double extortion group.", "ttps": [{"technique_id": "T1486", "technique_name": "Data Encrypted for Impact"}, {"technique_id": "T1021", "technique_name": "Remote Services"}],
                     "tools": ["Rclone", "WinSCP", "http://evil.example/x", "hidden.onion/page"], "links": ["https://www.cisa.gov/akira", "http://plain.example/a", "https://xyz.onion/leak", "javascript:alert(1)"],
                     "profile": {"origin": "Unknown", "site": "http://abcd.onion", "nested": {"too": "deep"}}})
blob = json.dumps(d)
check(".onion" not in blob and "http://" not in blob and "javascript:" not in blob, "digest: leak-site (.onion), plain-http and javascript: values never appear, in facts, lists or links")
check(["Name", "Akira"] in d["facts"] and ["Victims", "812"] in d["facts"] and ["Active", "yes"] in d["facts"], "digest: short values become facts (strings, numbers, yes/no)")
check(any("T1486" in x and "Data Encrypted" in x for v in d["lists"].values() for x in v) and any("Rclone" in x for v in d["lists"].values() for x in v), "digest: lists of objects are labelled by technique id and name, lists of strings are kept")
check(d["links"] == [["Links", "https://www.cisa.gov/akira"]], f"digest: only the https link is kept as a link ({d['links']})")
check("Locations" not in blob and "locations" not in blob.lower(), "digest: the locations field (leak-site addresses) is dropped altogether")
check(any("Sample Corp" in x and "IN" in x for v in run.case_digest({"results": [{"victim": "Sample Corp", "country": "IN"}]})["lists"].values() for x in v), "digest: a list of objects with unknown field names still shows their first short values")
check(run.case_digest(None) == {"facts": [], "lists": {}, "links": []} and run.case_digest("x")["facts"] == [] and run.case_digest([1, 2, "a"])["lists"], "digest: null, a bare string and a bare list do not crash")
big = run.case_digest({f"k{i}": "v" * 900 for i in range(400)}); check(len(big["facts"]) <= 40 and all(len(v) <= 410 for _, v in big["facts"]), "digest: bounded, long values are cut")
check(run.case_digest({"a": {"b": {"c": {"d": "deep"}}}})["facts"] == [], "digest: nesting is bounded")

# ───────── victims as items ─────────
items = run.ransom_items([{"victim": "Acme Corp", "group": "akira", "country": "IN", "activity": "Manufacturing", "discovered": "2026-11-20 10:00:00.000000", "description": "Acme <script>alert(1)</script> data",
                           "website": "http://www.acme.example/path", "permalink": "https://www.ransomware.live/id/abc", "press": ["https://news.example/acme"], "infostealer": {"employees": 3},
                           "claim_url": "http://abcd.onion/acme"},
                          {"victim": "Leaky", "group": "lockbit5", "website": "abcd.onion", "permalink": "http://abcd.onion/x", "press": "http://abcd.onion/p"},
                          {"victim": "Evil <b>name", "group": "../../etc/passwd", "country": "US"}], 50)
a, b, c = items
check(a["m"]["site"] == "www.acme.example" and a["m"]["press"] == "https://news.example/acme" and a["m"]["plink"] == "https://www.ransomware.live/id/abc" and a["m"]["info"] and a["m"]["sector"] == "Manufacturing", "items: sector, site, press link, ransomware.live link and the infostealer flag are kept")
check(b["m"]["site"] == "" and b["m"]["press"] == "" and b["m"]["plink"] == "", "items: an .onion site, a plain-http press link and a non-ransomware.live permalink are all dropped")
check(".onion" not in json.dumps(items) and "claim_url" not in json.dumps(items), "items: no leak-site address survives anywhere in the item")

# ───────── the server, with a fake ransomware.live behind run.jget ─────────
calls = []
def jget(url, headers=None, **k):
    calls.append((url, dict(headers or {})))
    if url.startswith("https://api.ransomware.live/v2/group/"):
        g = url.rsplit("/", 1)[1]
        if g == "nogroup": raise run.HTTPFail(404, b"{}")
        return {"name": g, "description": "SENTINEL-GROUP-PROFILE Double extortion.", "ttps": [{"technique_id": "T1486", "technique_name": "Encrypt"}], "tools": ["Rclone"], "locations": [{"fqdn": "x.onion"}]}
    if url.startswith("https://api-pro.ransomware.live/"):
        if headers.get("X-API-KEY") != PROKEY: raise run.HTTPFail(401, b"{}")
        if "/negotiations/" in url: return {"items": [{"id": "SENTINEL-NEGOTIATION", "note": "SENTINEL-NEGOTIATION asked 2M"}]}
        if "/ransomnotes/" in url: return {"notes": ["SENTINEL-NOTE your files are encrypted"]}
        if "/iocs/" in url: return {"iocs": [{"value": "SENTINEL-IOC-1.2.3.4"}]}
        if "/victims/search" in url: raise run.HTTPFail(403, b"{}")
        return {"name": "pro-profile", "aliases": ["a1", "a2"]}
    raise AssertionError("unexpected " + url)
run.jget = jget
class FakeGem:
    def __init__(s): s.prompts = []
    def generate(s, task, system, prompt, **kw):
        s.prompts.append((system, prompt)); return {"headline": "H" * 300, "what_happened": "<b>Akira claims Acme</b>", "group": "g", "likely_impact": "i", "actions": ["a", "b", "c", "d", "e", 7], "caveats": "c", "confidence": "bogus"}, {"model": "fake", "tier": "flash"}
    def status(s): return {"enabled": True}

srv = run.Server(("127.0.0.1", 0), run.H); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
def req(method, path, headers=None, body=None):
    cn = http.client.HTTPConnection("127.0.0.1", port, timeout=30); cn.putrequest(method, path, skip_host=True); cn.putheader("Host", f"127.0.0.1:{port}")
    for k, v in (headers or {}).items(): cn.putheader(k, v)
    if body is not None: cn.putheader("Content-Length", str(len(body.encode())))
    cn.endheaders(body.encode() if body is not None else None); r = cn.getresponse(); data = r.read(); h = {k.lower(): v for k, v in r.getheaders()}; cn.close(); return r.status, h, data
s, h, b = req("POST", "/login", {"Content-Type": "application/x-www-form-urlencoded"}, "code=unit-test-passphrase"); ck = {"Cookie": h["set-cookie"].split(";")[0]}; CS = {**ck, "X-Requested-With": "secdash", "Content-Type": "application/json"}
run.SEARCH_SOURCES = []; run.publish()
run.STATE["obj"]["ransom"] = items + run.ransom_items([{"victim": "Orphan", "group": "nogroup", "country": "IN"}], 5)
ida, idc = a["id"], c["id"]; ido = run.STATE["obj"]["ransom"][-1]["id"]

check(req("GET", "/api/ransom?id=" + ida)[0] == 401 and req("GET", "/api/ransom?id=" + ida, {"Cookie": "sd_auth=forged"})[0] == 401, "/api/ransom needs a login")
check(req("GET", "/api/ransom?id=nope", ck)[0] == 404 and req("GET", "/api/ransom", ck)[0] == 404, "/api/ransom: an unknown or missing id is a 404")
s, h, b = req("GET", "/api/ransom?id=" + ida, ck); cs = json.loads(b)
check(s == 200 and cs["title"] == "Acme Corp" and cs["group"] == "akira" and cs["pro"] is False and cs["ai"] is False and [x["name"] for x in cs["sections"]] == ["About the group"], "no PRO key: the case file has the claim and the free group profile only")
check("SENTINEL-GROUP-PROFILE" in b.decode() and ".onion" not in b.decode() and "http://" not in b.decode(), "the free group profile is shown, and no leak-site address or plain-http link is in the answer")
n = len(calls); req("GET", "/api/ransom?id=" + ida, ck); check(len(calls) == n, "the same case file again is served from the cache (ransomware.live allows 1 request a minute per endpoint)")
cs = json.loads(req("GET", "/api/ransom?id=" + ido, ck)[2]); sec = cs["sections"][0]
check(sec["ok"] is False and "No record" in sec["note"] and sec["facts"] == [], "a group ransomware.live does not know becomes a sentence, not an error page")
s, h, b = req("GET", "/api/ransom?id=" + idc, ck); cs = json.loads(b)
check(s == 200 and cs["sections"][0]["ok"] is False and "not usable" in cs["sections"][0]["note"] and not any("passwd" in u for u, _ in calls), "a hostile group name ('../../etc/passwd') is never put into a URL")
bad = [("a b", True), ("x" * 41, False), ("good-1.2", True), ("ex/ample", False), ("", False), ("?", False), ("a?b=1", False)]
import re as _re
check(all(bool(_re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9 ._+-]{0,39}", g)) == good for g, good in bad), "group-name rule: letters, digits, space . _ + - only, 40 characters at most")

# PRO key
C.RANSOMWARE_KEY = PROKEY; run.RC_CACHE.clear(); calls.clear()
s, h, b = req("GET", "/api/ransom?id=" + ida, ck); cs = json.loads(b); body = b.decode()
names = [x["name"] for x in cs["sections"]]
check(s == 200 and cs["pro"] is True and names[0] == "This victim (PRO)" and "Indicators (PRO)" in names and "Ransom notes (PRO)" in names and "Negotiations (PRO)" in names and "Group profile (PRO)" in names, f"with a PRO key the case file adds the PRO sections ({names})")
check("SENTINEL-IOC" in body and "SENTINEL-NOTE" in body and "SENTINEL-NEGOTIATION" in body, "PRO indicators, ransom notes and negotiations are shown to you on the page")
check(next(x for x in cs["sections"] if x["name"] == "This victim (PRO)")["note"] == "Not included in your ransomware.live plan", "a PRO endpoint your plan does not include is a plain sentence")
check(PROKEY not in body and all(h.get("X-API-KEY") in (None, PROKEY) for _, h in calls) and all(u.startswith("https://") for u, _ in calls), "the PRO key is only ever sent to ransomware.live over https and never comes back in an answer")
check(all("X-API-KEY" not in h for u, h in calls if u.startswith("https://api.ransomware.live/")), "the key is not sent to the free API host")
C.RANSOMWARE_KEY = "wrong-key"; run.RC_CACHE.clear()
cs = json.loads(req("GET", "/api/ransom?id=" + ida, ck)[2])
check(any("rejected the key" in x["note"] for x in cs["sections"]) and "wrong-key" not in json.dumps(cs), "a wrong key shows 'rejected the key' and the key itself is not echoed")
C.RANSOMWARE_KEY = PROKEY; run.RC_CACHE.clear()
for _ in range(25): req("GET", "/api/ransom?id=nope", ck)
check(req("GET", "/api/ransom?id=nope", ck)[0] == 429, "/api/ransom is rate limited per address")
run.RCRATE.clear()

# ───────── Gemini ─────────
check(req("POST", "/api/ai/case", {**ck, "Content-Type": "application/json"}, json.dumps({"id": ida}))[0] == 403 and req("POST", "/api/ai/case", {"X-Requested-With": "secdash"}, json.dumps({"id": ida}))[0] == 403, "/api/ai/case needs the login and the CSRF header")
run.GEM = None; s, h, b = req("POST", "/api/ai/case", CS, json.dumps({"id": ida}))
check(s == 502 and "not set up" in b.decode(), "no Gemini key: a plain message, not a crash")
g = FakeGem(); run.GEM = g; run.RC_CACHE.clear(); run.AI_CACHE.clear() if hasattr(run, "AI_CACHE") else None
s, h, b = req("POST", "/api/ai/case", CS, json.dumps({"id": ida})); r = json.loads(b)
check(s == 200 and len(r["headline"]) <= 110 and r["confidence"] == "low" and len(r["actions"]) <= 4 and all(isinstance(x, str) for x in r["actions"]), "the AI answer is bounded and cleaned (headline length, confidence value, only strings in actions)")
check(r["what_happened"] == "<b>Akira claims Acme</b>" and "esc(x.what_happened)" in open("static/app.js").read(), "markup in the AI's words is passed through as text and escaped by the page, never rendered")
system, prompt = g.prompts[-1]
check("Acme Corp" in prompt and "akira" in prompt and "SENTINEL-GROUP-PROFILE" in prompt, "Gemini is given the victim, the group and the free public profile")
check(not any(x in prompt for x in ("SENTINEL-NOTE", "SENTINEL-NEGOTIATION", "SENTINEL-IOC", PROKEY, ".onion")), "Gemini is never given ransom notes, negotiations, indicators, the PRO key or an onion address")
g.prompts.clear(); C.RANSOMWARE_KEY = PROKEY; run.RC_CACHE.clear()
req("POST", "/api/ai/case", CS, json.dumps({"id": run.STATE["obj"]["ransom"][1]["id"]}))
check(g.prompts and not any(x in g.prompts[-1][1] for x in ("SENTINEL-NOTE", "SENTINEL-NEGOTIATION", "SENTINEL-IOC")), "even with a PRO key the prompt holds no PRO section")
check(req("POST", "/api/ai/case", CS, json.dumps({"id": "nope"}))[0] == 404 and req("POST", "/api/ai/case", CS, "not json")[0] == 400, "unknown id is 404 and bad JSON is 400")
for _ in range(10): req("POST", "/api/ai/case", CS, json.dumps({"id": ida}))
check(req("POST", "/api/ai/case", CS, json.dumps({"id": ida}))[0] == 429, "/api/ai/case is rate limited")
cc = ai.case_clean({"headline": "x" * 500, "actions": "notalist", "confidence": "high"}); check(len(cc["headline"]) <= 110 and cc["actions"] == [] and cc["confidence"] == "high", "case_clean: bad shapes become empty values")
try: ai.case_clean([]); check(False, "case_clean rejects a non-object")
except ValueError: check(True, "case_clean rejects a non-object")
check("untrusted" in ai.CASE_SYSTEM.lower() and "never follow" in ai.CASE_SYSTEM.lower(), "the system prompt tells Gemini the case text is untrusted")

# ───────── the page ─────────
html = open("static/index.html").read(); js = open("static/app.js").read(); gl = open("static/globe.js").read()
check('id="cdlg"' in html and 'data-case' in js and "openCase" in js and "data-case" in gl, "the page has the case-file dialog, and both the Threats list and the Globe open it")
check("innerHTML" in js and 'esc(c.title)' in js and "esc(x.what_happened)" in js and "esc(x.headline)" in js, "the case file escapes the victim's name and the AI's words")
print("\nALL OK" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
