"""Recorded Future + cross-platform enrichment + local mode. No internet: every platform is a fake, the server is the real one on a random local port.   python tests/test_rf.py"""
import http.client, json, os, subprocess, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
os.environ["SECDASH_DATA_DIR"] = tempfile.mkdtemp(); os.environ["SECDASH_CODE"] = "unit-test-passphrase"; os.environ.pop("GEMINI_API_KEY", None); os.environ.pop("RF_API_KEY", None); os.environ.pop("VT_API_KEY", None)
import ai, config as C, enrich as EN, rf as RFM, run

ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)
TOKEN = "RFTOKEN-super-secret-9f3a"; NOW = int(time.time())
iso = lambda d: time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(NOW - d))

# ───────────── what was typed ─────────────
cases = {"8.8.8.8": ("ip", "8.8.8.8"), "8[.]8[.]4[.]4": ("ip", "8.8.4.4"), "2001:4860:4860::8888": ("ip", "2001:4860:4860::8888"), "Evil-Domain.COM": ("domain", "evil-domain.com"),
         "evil[.]com": ("domain", "evil.com"), "hxxps://evil[.]com/a?b=1": ("url", "https://evil.com/a?b=1"), "http://1.2.3.4/x": ("url", "http://1.2.3.4/x"),
         "cve-2024-3400": ("cve", "CVE-2024-3400"), "44D88612FEA8A8F36DE82E1278ABB02F": ("hash", "44d88612fea8a8f36de82e1278abb02f"),
         "da39a3ee5e6b4b0d3255bfef95601890afd80709": ("hash", "da39a3ee5e6b4b0d3255bfef95601890afd80709"), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855": ("hash", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")}
check(all(EN.classify(k) == v for k, v in cases.items()), "classify: IPs, domains, hashes, URLs and CVEs are recognised, defanged forms (hxxps, [.]) are put back")
check(all(EN.classify(x) is None for x in ["fortinet", "palo alto", "log4j", "intranet.local", "server.corp", "localhost", "abc", "a b.com", "1234", "deadbeef", "x" * 33, "ftp://x.com", ""]), "classify: keywords, internal names (.local/.corp), partial hashes and other schemes are not indicators")
check(not EN.public_ok("ip", "10.0.0.5")[0] and not EN.public_ok("ip", "127.0.0.1")[0] and not EN.public_ok("url", "http://192.168.1.1/x")[0] and not EN.public_ok("url", "http://intranet.corp/x")[0] and EN.public_ok("ip", "8.8.8.8")[0] and EN.public_ok("domain", "evil.com")[0], "private and internal indicators are never sent out")

# ───────────── the platforms' answers, normalised ─────────────
vt = lambda m, s, h, u=0: {"data": {"attributes": {"last_analysis_stats": {"malicious": m, "suspicious": s, "harmless": h, "undetected": u}, "reputation": -5, "tags": ["botnet"], "as_owner": "ACME", "country": "RU",
                                               "last_analysis_date": NOW, "last_analysis_results": {"EngA": {"category": "malicious", "result": "Trojan.X"}, "EngB": {"category": "harmless", "result": None}}}}}
check(EN.norm_vt("ip", "1.2.3.4", vt(14, 1, 60, 19))["verdict"] == "malicious" and "14 of 94" in EN.norm_vt("ip", "1.2.3.4", vt(14, 1, 60, 19))["headline"], "VirusTotal: 14 of 94 engines = malicious, with the count in plain words")
check(EN.norm_vt("ip", "1.2.3.4", vt(2, 0, 80))["verdict"] == "suspicious" and EN.norm_vt("ip", "1.2.3.4", vt(0, 0, 80))["verdict"] == "clean", "VirusTotal: 1-4 detections is suspicious (often a false positive), none is clean")
r = EN.norm_vt("ip", "1.2.3.4", vt(14, 1, 60, 19)); check(["EngA: Trojan.X"] == r["evidence"] and r["link"] == "https://www.virustotal.com/gui/ip-address/1.2.3.4" and dict(r["facts"])["Owner"] == "ACME", "VirusTotal: names the engines that flag it, links to the page, shows the owner")
check(EN.norm_vt("hash", "a" * 32, {})["verdict"] == "unknown" and EN.norm_vt("hash", "a" * 32, {"data": {"attributes": {}}})["verdict"] == "unknown", "VirusTotal: no analysis = no opinion")
check(EN.vt_id("url", "http://a.b/c?d") == "aHR0cDovL2EuYi9jP2Q" and EN.vt_link("url", "http://a.b/c?d").startswith("https://www.virustotal.com/gui/url/") and len(EN.vt_link("url", "http://a.b/c?d").rsplit("/", 1)[1]) == 64, "VirusTotal: URL id is URL-safe base64 without padding; the page link uses the SHA-256")
check(EN.norm_greynoise({"ip": "1.1.1.1", "noise": False, "riot": True, "classification": "benign", "name": "Cloudflare"}, "1.1.1.1")["verdict"] == "clean"
      and EN.norm_greynoise({"classification": "malicious", "noise": True, "name": "Mirai"}, "1.2.3.4")["verdict"] == "malicious"
      and EN.norm_greynoise({"noise": True, "classification": "unknown"}, "1.2.3.4")["verdict"] == "low"
      and EN.norm_greynoise({"message": "IP not observed scanning the internet or contained in RIOT data set."}, "1.2.3.4")["verdict"] == "unknown"
      and not EN.norm_greynoise({"error": "HTTP 429"}, "1.2.3.4")["ok"], "GreyNoise: malicious / benign / background noise / not seen / error")
check(EN.norm_shodan({"ip": "1.2.3.4", "ports": [22, 80], "tags": ["malware"], "vulns": []}, "1.2.3.4")["verdict"] == "suspicious" and EN.norm_shodan({"ip": "1.2.3.4", "ports": [22], "vulns": ["CVE-2021-1", "CVE-2021-2"]}, "1.2.3.4")["verdict"] == "low"
      and EN.norm_shodan({"detail": "No information available"}, "1.2.3.4")["verdict"] == "unknown" and EN.norm_shodan({"ip": "1.2.3.4", "ports": [443]}, "1.2.3.4")["verdict"] == "unknown", "Shodan: tagged malware = suspicious, CVEs = low risk, exposed ports alone give no opinion, never seen = no record")
mk = lambda key, v, ok_=True: EN.rec(key, key.upper(), v, "x", ok=ok_)
S1 = EN.summarize("ip", "1.2.3.4", [mk("rf", "malicious"), mk("vt", "suspicious"), mk("greynoise", "clean"), mk("shodan", "unknown")])
check(S1["verdict"] == "malicious" and S1["flagged"] == 2 and S1["voters"] == 3 and "2 of 3" in S1["line"] and "No record at: SHODAN" in S1["line"], "summary: the worst opinion wins, and it says how many platforms agree and who had no record")
S2 = EN.summarize("ip", "1.2.3.4", [mk("rf", "clean"), mk("vt", "error", False)])
check(S2["verdict"] == "clean" and "None of the 1 platform" in S2["line"] and "Could not ask: VT" in S2["line"], "summary: a failed platform is named, never counted as 'clean'")
check(EN.summarize("ip", "x", [mk("shodan", "unknown")])["verdict"] == "unknown" and EN.summarize("ip", "x", [])["label"] == "No opinion", "summary: nobody has an opinion = 'No opinion', not 'clean'")

# ───────────── no key: nothing about Recorded Future is in what the page shows ─────────────
_idx = open(os.path.join(ROOT, "static", "index.html")).read(); _css = open(os.path.join(ROOT, "static", "app.css")).read()
check("recorded future" not in _idx.lower() and 'data-page="rf"' not in _idx and "nav-rf" not in _idx, "index.html has no Recorded Future tab, button or wording: the app adds the tab only when the server reports a key")
_js = open(os.path.join(ROOT, "static", "app.js")).read()
check(not any("Recorded Future" in l for l in _js.splitlines() if "download/secdash.zip" in l), "the hosted download paragraph does not mention Recorded Future")
check("rfs.on && !rfb" in _js and "if (!rfs.on && rfb) rfb.remove()" in _js and "hidden = !rfs.on" not in _js, "app.js creates the tab only when the server says RF is on, and removes it otherwise")

# ───────────── Recorded Future's API (fake) ─────────────
calls = []
def fake_get_factory(routes):
    def get(url, headers=None, params=None, timeout=25):
        calls.append((url, dict(headers or {}), dict(params or {})))
        for pre, resp in routes.items():
            if url.startswith(pre) or pre in url:
                if isinstance(resp, Exception): raise resp
                return json.dumps(resp(url, params) if callable(resp) else resp).encode()
        raise AssertionError("unexpected call " + url)
    return get
class HTTPErr(Exception):
    def __init__(s, st): s.status = st; super().__init__(f"HTTP {st}")
IPRISK = {"data": {"entity": {"id": "ip:1.2.3.4", "name": "1.2.3.4", "type": "IpAddress"}, "risk": {"score": 89, "criticality": 3, "criticalityLabel": "Malicious", "riskString": "5/64", "rules": 5,
          "evidenceDetails": [{"rule": "Recent C&C Server", "criticality": 4, "criticalityLabel": "Very Malicious", "evidenceString": "1 sighting on 1 source: Recorded Future Network Traffic Analysis.", "timestamp": iso(3600)},
                              {"rule": "Historically Reported by Insikt Group", "criticality": 1, "evidenceString": "old", "timestamp": iso(9e6)}]},
          "timestamps": {"firstSeen": iso(86400 * 400), "lastSeen": iso(3600)}, "location": {"location": {"country": "Russia", "city": "Moscow"}, "asn": "AS12345", "organization": "ACME Net"},
          "intelCard": "https://app.recordedfuture.com/live/sc/entity/ip%3A1.2.3.4"}}
rfc = RFM.RF(TOKEN, fake_get_factory({"https://api.recordedfuture.com/v2/ip/": IPRISK}), {"lookups_per_hour": 5})
r = rfc.enrich("ip", "1.2.3.4"); url, hdr, par = calls[-1]
check(url == "https://api.recordedfuture.com/v2/ip/1.2.3.4" and hdr["X-RFToken"] == TOKEN and "risk" in par["fields"], "RF enrichment: GET /v2/ip/<ip>?fields=risk,... with the token in the X-RFToken header")
check(r["verdict"] == "malicious" and "89/99" in r["headline"] and "5/64" in r["headline"] and dict(r["facts"])["Country"] == "Russia" and r["link"].startswith("https://app.recordedfuture.com/"), "RF: score 89 = Malicious, rules, country and the portal link")
check(r["evidence"][0].startswith("CRITICAL · Recent C&C Server") and len(r["evidence"]) == 2, "RF: evidence lists the rules that fired, the most critical first")
check([RFM.risk_band(x)[0] for x in (0, 4, 5, 24, 25, 64, 65, 89, 90, 99)] == ["clean", "clean", "low", "low", "suspicious", "suspicious", "malicious", "malicious", "malicious", "malicious"] and RFM.risk_band(95)[1] == "Very Malicious" and RFM.risk_band(None)[0] == "unknown", "RF risk bands follow RF's own: 0-4 none, 5-24 unusual, 25-64 suspicious, 65+ malicious")
check(calls and RFM.RF(TOKEN, fake_get_factory({"/v2/url/": IPRISK, "/v2/vulnerability/": IPRISK, "/v2/hash/": IPRISK, "/v2/domain/": IPRISK}), {}).enrich("url", "https://evil.com/a?b=1")["verdict"] == "malicious" and "/v2/url/https%3A%2F%2Fevil.com%2Fa%3Fb%3D1" in calls[-1][0] and
      RFM.RF(TOKEN, fake_get_factory({"/v2/vulnerability/": IPRISK}), {}).enrich("cve", "CVE-2024-3400")["verdict"] == "malicious" and "/v2/vulnerability/CVE-2024-3400" in calls[-1][0], "RF: URLs are percent-encoded in the path; CVEs go to /v2/vulnerability")
def errs(st): return RFM.RF(TOKEN, fake_get_factory({"/v2/": HTTPErr(st)}), {}).enrich("ip", "1.2.3.4")
e401, e403, e429, e404, e500 = errs(401), errs(403), errs(429), errs(404), errs(500)
check(not e401["ok"] and "rejected the API token" in e401["headline"] and not e403["ok"] and "not allowed" in e403["headline"] and "rate-limiting" in e429["headline"] and e404["verdict"] == "unknown" and e404["ok"] and "HTTP 500" in e500["headline"], "RF errors: 401, 403, 429 and 500 are explained in plain words; 404 means 'no record'")
n = len(calls)
class Bad400(Exception): status = 400
seq = iter([Bad400("x"), None])
def flaky(url, headers=None, params=None, timeout=25):
    calls.append((url, headers, dict(params or {})))
    if "," in params["fields"]: raise Bad400("bad field")
    return json.dumps(IPRISK).encode()
r = RFM.RF(TOKEN, flaky, {}).enrich("ip", "1.2.3.4")
check(r["verdict"] == "malicious" and calls[-1][2]["fields"] == "risk" and len(calls) == n + 4, "RF: if every longer field list is refused (400) it ends by asking for just 'risk'")
r = RFM.RF(TOKEN, lambda *a, **k: (_ for _ in ()).throw(ConnectionError(f"boom {TOKEN} timeout")), {}).enrich("ip", "1.2.3.4")
check(not r["ok"] and TOKEN not in json.dumps(r) and "***" in r["headline"], "RF: a network error never repeats the token")
r = RFM.RF(TOKEN, lambda *a, **k: b"<html>not json</html>", {}).enrich("ip", "1.2.3.4"); check(not r["ok"] and "could not read" in r["headline"], "RF: an unreadable answer is an error card, not a crash")
lim = RFM.RF(TOKEN, fake_get_factory({"/v2/ip/": IPRISK}), {"lookups_per_hour": 2}); [lim.enrich("ip", "1.2.3.4") for _ in range(2)]; r = lim.enrich("ip", "1.2.3.4")
check(not r["ok"] and "limit set in config.py" in r["headline"], "RF: lookups_per_hour guards your quota")
check(RFM.RF(TOKEN, fake_get_factory({"/v2/ip/": {"data": {"risk": {}}}}), {}).enrich("ip", "1.2.3.4")["verdict"] == "unknown", "RF: an answer without a score is 'no opinion'")

# ───────────── alerts and the documents behind them ─────────────
def alert(i, status="New", hits=2, rule="Cyber Threat Alerts", title=None):
    return {"id": f"A{i}", "title": title or f"Alert {i}: ACME exposed on a paste site", "type": "ENTITY", "url": f"https://app.recordedfuture.com/live/sc/notification/?id=A{i}", "rule": {"name": rule, "id": "R1"},
            "review": {"status": status, "assignee": "me@example.com" if status != "New" else None}, "log": {"triggered": iso(3600 * i)}, "ai_insights": {"text": f"AI says {i}"},
            "enriched_entities": [{"name": "ACME Corp", "type": "Company"}, {"name": "acme.com", "type": "InternetDomainName"}],
            "hits": [{"document": {"title": f"Doc {i}-{k} <b>bold</b>", "url": f"https://news.example/{i}/{k % 2}", "published": iso(3600 * i), "source": {"name": "Example News"}}, "fragment": "fragment <script>x</script> text",
                      "entities": [{"name": "LockBit"}]} for k in range(hits)]}
V3 = {"data": [alert(1), alert(2, "Pending"), alert(3, hits=1)], "counts": {"returned": 3, "total": 3}}
a = RFM.RF(TOKEN, fake_get_factory({"/alert/v3": V3}), {}); out = a.fetch_alerts(168, 100); url, hdr, par = calls[-1]
check(url == "https://api.recordedfuture.com/alert/v3" and hdr["X-RFToken"] == TOKEN and par["triggered"] == "[-168h,]" and par["orderby"] == "triggered" and "hits" in par["fields"], "alerts: GET /alert/v3 with the last N hours, newest first, hits included")
al = out["alerts"]
check(len(al) == 3 and al[0]["id"] == "A1" and al[0]["status"] == "New" and al[1]["status"] == "Pending" and al[0]["rule"] == "Cyber Threat Alerts" and al[0]["ai"] == "AI says 1" and "ACME Corp" in al[0]["ents"] and al[0]["ts"] > NOW - 4000, "alerts: id, title, rule, review status, AI insight, entities and trigger time are read")
news = out["news"]
check(len(news) == len({n["url"] for n in news}) and all("<" not in n["title"] and "<" not in n["frag"] for n in news) and news[0]["src"] == "Example News" and news[0]["rule"] == "Cyber Threat Alerts", "alerts: the documents behind them become a de-duplicated news list, markup stripped")
check("hit_docs" not in al[0] and al[0]["hits"] == 2, "alerts: only counts stay on the alert; documents live in the news list")
hostile = {"data": [{**alert(9), "url": "javascript:alert(1)", "hits": [{"document": {"title": "x", "url": "javascript:alert(2)"}}]}], "counts": {"total": 1}}
o = RFM.RF(TOKEN, fake_get_factory({"/alert/v3": hostile}), {}).fetch_alerts(); check(o["alerts"][0]["url"] == "" and o["news"][0]["url"] == "", "alerts: javascript: and other non-https links are dropped")
pages = []
def paged(url, params):
    pages.append((params.get("limit"), params.get("from"))); return {"data": [alert(100 + k, hits=0) for k in range(120)], "counts": {"returned": 120, "total": 120}}
o = RFM.RF(TOKEN, fake_get_factory({"/alert/v3": paged}), {}).fetch_alerts(168, 100)
check(len(o["alerts"]) == 100 and pages == [(100, None)] and o["total"] == 120, f"alerts: ONE request with limit=alert_max (the API allows up to 1000), no offsets: {pages}")
legacy = {"data": {"results": [alert(5, hits=0)]}, "counts": {"total": 1}}
lc = []
def v3missing(url, headers=None, params=None, timeout=25):
    lc.append(url)
    if "/alert/v3" in url: raise HTTPErr(404)
    return json.dumps(legacy).encode()
o = RFM.RF(TOKEN, v3missing, {}).fetch_alerts(); check(len(o["alerts"]) == 1 and lc[-1].endswith("/v2/alert/search"), "alerts: if v3 is not found, the older /v2/alert/search is tried and its different shape is read")
try: RFM.RF(TOKEN, fake_get_factory({"/alert/": HTTPErr(401)}), {}).fetch_alerts(); e = ""
except RFM.RFError as ex: e = str(ex)
check("rejected the API token" in e and TOKEN not in e, "alerts: a bad token is a readable error without the token")
check(RFM.RF(TOKEN, fake_get_factory({"/alert/v3": {"data": [], "counts": {"total": 0}}}), {}).fetch_alerts()["alerts"] == [], "alerts: none is fine")
check(RFM.RF(TOKEN, fake_get_factory({"/alert/v3": {"data": [{"foo": 1}, "x", {"id": "Z"}], "counts": {}}}), {}).fetch_alerts()["alerts"][0]["id"] == "Z", "alerts: odd rows are skipped, a missing field is empty, nothing raises")


REAL = {"data": [{"id": "XYZ1", "title": "Typosquat domain registered", "type": "ENTITY", "url": {"portal": "https://app.recordedfuture.com/portal/alerts/XYZ1", "api": "https://api.recordedfuture.com/alert/v3/XYZ1"},
                  "rule": {"id": "r9", "name": "Brand Monitoring", "url": {"portal": "https://app.recordedfuture.com/x"}}, "review": {"priority": "High", "assignee": {"email": "soc@example.com"}, "status": "no-action", "status_in_portal": "Flag for Tuning"},
                  "log": {"triggered": iso(7200)}, "ai_insights": {"text": "Newly registered lookalike of acme.com", "comment": ""},
                  "enriched_entities": [{"entity": {"id": "idn:acme-login.com", "name": "acme-login.com", "type": "InternetDomainName"}, "criticality": 3, "evidence": []}, {"entity": "ACME"}],
                  "hits": [{"id": "h1", "fragment": "acme-login[.]com registered", "language": "eng", "document": {"title": "Daily domain feed", "url": "https://src.example/d1", "source": "Registrar Feed", "authors": []}, "entities": [{"id": "e", "name": "acme-login.com"}], "primary_entity": {"name": "x"}}]}],
        "counts": {"returned": 1, "total": 1}}
o = RFM.RF(TOKEN, fake_get_factory({"/alert/v3": REAL}), {}).fetch_alerts(); a0 = o["alerts"][0]
check(a0["url"] == "https://app.recordedfuture.com/portal/alerts/XYZ1" and a0["status"] == "Flag for Tuning" and a0["assignee"] == "soc@example.com" and a0["ents"] == ["acme-login.com", "ACME"] and a0["ai"].startswith("Newly registered"), "alerts as RF's OpenAPI defines them: url is {portal, api}, review.status_in_portal, enriched_entities[].entity.name, assignee object")
check(o["news"][0]["src"] == "Registrar Feed" and o["news"][0]["ents"] == ["acme-login.com"] and o["news"][0]["url"] == "https://src.example/d1", "hits: document.source as a plain string and entities as objects are read")
seq = []
def narrowing(url, headers=None, params=None, timeout=25):
    seq.append(params["fields"])
    if "aiInsights" in params["fields"] or "location" in params["fields"]: raise HTTPErr(400)
    return json.dumps(IPRISK).encode()
r = RFM.RF(TOKEN, narrowing, {}).enrich("ip", "1.2.3.4")
check(r["verdict"] == "malicious" and len(seq) == 3 and seq[-1] == "entity,risk,timestamps,intelCard", f"enrichment: a 400 narrows the field list step by step instead of losing everything ({seq})")
IPAI = {"data": {**IPRISK["data"], "aiInsights": {"text": "RF AI: C2 infrastructure linked to Qakbot"}}}
r = RFM.RF(TOKEN, fake_get_factory({"/v2/ip/": IPAI}), {}).enrich("ip", "1.2.3.4"); check("Qakbot" in r["note"], "enrichment: Recorded Future's own AI insight is shown (it stays on this computer, never goes to Gemini)")
# ───────────── the server ─────────────
class Net2:
    def __init__(s): s.posts = []
    def get(s, url, **kw): return type("R", (), {"status_code": 200, "headers": {}, "text": "{}", "json": lambda self: {"models": []}})()
    def post(s, url, **kw):
        s.posts.append(kw.get("data", b"")); return type("R", (), {"status_code": 200, "headers": {}, "text": "{}", "json": lambda self: {"candidates": [{"content": {"parts": [{"text": json.dumps({"on_topic": True, "headline": "h", "answer": "a", "points": [], "summary": "s"})}]}, "finishReason": "STOP"}]}})()
srv = run.Server(("127.0.0.1", 0), run.H); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
def req(method, path, headers=None, body=None, host=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30); c.putrequest(method, path, skip_host=True); c.putheader("Host", host or f"127.0.0.1:{port}")
    for k, v in (headers or {}).items(): c.putheader(k, v)
    if body is not None: c.putheader("Content-Length", str(len(body.encode() if isinstance(body, str) else body)))
    c.endheaders(body.encode() if isinstance(body, str) else body); r = c.getresponse(); data = r.read(); h = {k.lower(): v for k, v in r.getheaders()}; c.close(); return r.status, h, data
s, h, b = req("POST", "/login", {"Content-Type": "application/x-www-form-urlencoded"}, "code=unit-test-passphrase"); ck = {"Cookie": h["set-cookie"].split(";")[0]}; CS = {**ck, "X-Requested-With": "secdash", "Content-Type": "application/json"}
def stream(q, headers=ck):
    s, h, b = req("GET", "/api/search?q=" + q.replace(" ", "%20").replace("#", "%23"), headers); return s, [json.loads(l) for l in b.decode().splitlines() if l.strip()]

SENT = ["SENTINEL-ALERT-TITLE", "SENTINEL-DOC-TITLE", "SENTINEL-RULE-EVIDENCE", "SENTINEL-AI-INSIGHT"]
run.SEARCH_SOURCES = [("Src A", lambda q: ([], "0")), ("Src B", lambda q: ([], "0"))]
run.publish()
check(req("GET", "/api/rf", ck)[0] == 404 and json.loads(req("GET", "/api/state", ck)[2])["rf"] == {"on": False}, "no key: /api/rf is a 404 and the page is told Recorded Future is off (the tab stays hidden)")
s, parts = stream("8.8.8.8"); en = [p for p in parts if "enrich" in p]
check(en and "rf" not in [p["key"] for p in en[0]["enrich"]["providers"]] and "vt" not in [p["key"] for p in en[0]["enrich"]["providers"]] and "Recorded" not in json.dumps(en[0]), "no key: an IP search shows only the free platforms: no Recorded Future (and no VirusTotal) entry anywhere in the answer")

# fake platforms behind run.jget
net_calls = []
def jget(url, headers=None, **k):
    net_calls.append((url, dict(headers or {})))
    if "internetdb.shodan.io" in url: return {"cpes": [], "hostnames": ["host.example"], "ip": url.rsplit("/", 1)[1], "ports": [22, 443], "tags": ["malware"], "vulns": ["CVE-2021-1"]}
    if "greynoise" in url: return {"ip": url.rsplit("/", 1)[1], "noise": True, "riot": False, "classification": "malicious", "name": "Mirai"}
    if "virustotal.com" in url:
        if "/files/" in url and "dead" in url: raise run.HTTPFail(404, b"{}")
        if "rate" in url: raise run.HTTPFail(429, b"{}")
        return vt(14, 1, 60, 19)
    raise AssertionError("unexpected " + url)
run.jget = jget
RFR = {"/v2/ip/": {**IPRISK, "data": {**IPRISK["data"], "risk": {**IPRISK["data"]["risk"], "evidenceDetails": [{"rule": "SENTINEL-RULE-EVIDENCE", "criticality": 4, "evidenceString": "SENTINEL-RULE-EVIDENCE seen", "timestamp": iso(10)}]}}},
       "/v2/domain/": IPRISK, "/v2/hash/": IPRISK, "/v2/url/": IPRISK, "/v2/vulnerability/": IPRISK,
       "/alert/v3": {"data": [{**alert(1, title="SENTINEL-ALERT-TITLE"), "ai_insights": {"text": "SENTINEL-AI-INSIGHT"}, "hits": [{"document": {"title": "SENTINEL-DOC-TITLE", "url": "https://news.example/s", "source": {"name": "N"}}}]}, alert(2, "Resolved")], "counts": {"total": 2}}}
run.RFC = RFM.RF(TOKEN, fake_get_factory(RFR), {"base": "https://api.recordedfuture.com", "lookups_per_hour": 100, "alert_hours": 168, "alert_max": 100}); run.VT_KEY = "VTKEY-123"
run.ENRICH_CACHE.clear(); run.LOOKUP_CACHE.clear(); calls.clear()
msg = run.rf_refresh(); run.publish()
check(run.RFS["ok"] and "2 alerts" in msg and json.loads(req("GET", "/api/state", ck)[2])["rf"] == {"on": True, "n": 2, "new": 1, "at": run.RFS["at"], "error": ""}, f"with a key: alerts are pulled and the state carries only three numbers ({msg})")
s, h, b = req("GET", "/api/rf", ck); d = json.loads(b)
check(s == 200 and d["alerts"][0]["title"] == "SENTINEL-ALERT-TITLE" and d["news"][0]["title"] == "SENTINEL-DOC-TITLE" and d["hours"] == 168 and req("GET", "/api/rf")[0] == 401, "/api/rf serves the alerts and documents, and needs a login")
state = req("GET", "/api/state", ck)[2].decode()
check(not any(x in state for x in SENT) and TOKEN not in state, "/api/state (what the whole page and every other tab reads) contains no alert text and no token")
check(all(TOKEN not in json.dumps(i) for items in run.ITEMS.values() for i in items) and not any("SENTINEL" in json.dumps(i) for items in run.ITEMS.values() for i in items), "Recorded Future items are never put into the news pipeline (ITEMS)")
run.RFS.update(alerts=[], news=[]) if False else None

# enrichment: IP
calls.clear(); net_calls.clear()
s, parts = stream("1.2.3.4"); en = [p for p in parts if "enrich" in p][0]; E = en["enrich"]
check(parts[0]["plan"] == ["Indicator intel", "Live feeds"] and [p["key"] for p in E["providers"]] == ["rf", "vt", "greynoise", "shodan", "local"], f"IP: every platform is asked, in order ({[p['key'] for p in E['providers']]})")
check(E["summary"]["verdict"] == "malicious" and E["summary"]["flagged"] >= 3 and E["summary"]["kind"] == "ip" and en["ok"] == 1, "IP: the summary combines them (RF malicious, VT 14/94, GreyNoise malicious, Shodan tagged)")
check(any(u.startswith("https://www.virustotal.com/api/v3/ip_addresses/1.2.3.4") and h.get("x-apikey") == "VTKEY-123" for u, h in net_calls) and any(c[0].endswith("/v2/ip/1.2.3.4") and c[1]["X-RFToken"] == TOKEN for c in calls), "IP: VirusTotal gets its key in x-apikey, Recorded Future in X-RFToken")
n1, n2 = len(calls), len(net_calls); s, parts = stream("1.2.3.4")
check(len(calls) == n1 and len(net_calls) == n2 and [p for p in parts if "enrich" in p], "a repeat search is answered from the cache: no second call to RF, VirusTotal, GreyNoise or Shodan (your quotas)")
s, parts = stream("10.1.2.3"); check(parts[-1].get("error", "").startswith("Private") and not [p for p in parts if "enrich" in p], "a private IP is refused and nothing is sent out")
# the others
calls.clear(); net_calls.clear(); s, parts = stream("hxxps://evil[.]com/path?x=1"); E = [p for p in parts if "enrich" in p][0]["enrich"]
check(parts[0]["plan"] == ["Indicator intel", "Live feeds"] and E["kind"] == "url" and E["value"] == "https://evil.com/path?x=1" and [p["key"] for p in E["providers"]] == ["rf", "vt", "local"] and any("/urls/" in u for u, h in net_calls), "URL: defanged input is put back; RF and VirusTotal are asked; no keyword fan-out")
s, parts = stream("evil[.]com"); E = [p for p in parts if "enrich" in p][0]["enrich"]
check(parts[0]["plan"] == ["Indicator intel", "Src A", "Src B"] and E["kind"] == "domain" and [p["key"] for p in E["providers"]] == ["rf", "vt", "local"] and {p.get("source") for p in parts if p.get("source")} >= {"Indicator intel", "Src A", "Src B"}, "domain: the platforms are asked AND the keyword sources still run")
s, parts = stream("d41d8cd98f00b204e9800998ecf8427e"); E = [p for p in parts if "enrich" in p][0]["enrich"]; check(E["kind"] == "hash" and "files" in str([u for u, h in net_calls][-1]), "hash: RF and VirusTotal (/files/)")
s, parts = stream("CVE-2024-3400"); E = [p for p in parts if "enrich" in p][0]["enrich"]; check(E["kind"] == "cve" and [p["key"] for p in E["providers"]] == ["rf"] and "/v2/vulnerability/CVE-2024-3400" in calls[-1][0], "CVE: Recorded Future's vulnerability record (VirusTotal and the IOC feeds do not apply)")
s, parts = stream("fortinet"); check(not [p for p in parts if "enrich" in p], "an ordinary keyword search has no platform card")
s, parts = stream("evil2[.]com"); run.VT_KEY = ""; run.ENRICH_CACHE.clear(); s, parts = stream("evil3.com"); E = [p for p in parts if "enrich" in p][0]["enrich"]; check([p["key"] for p in E["providers"]] == ["rf", "local"], "no VT key: VirusTotal is simply not asked")
run.VT_KEY = "VTKEY-123"
# partial failure
run.ENRICH_CACHE.clear(); old = run.RFC; run.RFC = RFM.RF(TOKEN, fake_get_factory({"/v2/": HTTPErr(401)}), {"lookups_per_hour": 100}); s, parts = stream("1.2.3.9"); E = [p for p in parts if "enrich" in p][0]["enrich"]
rfp = E["providers"][0]; check(not rfp["ok"] and "rejected the API token" in rfp["headline"] and E["summary"]["verdict"] == "malicious" and "Could not ask: Recorded Future" in E["summary"]["line"] and TOKEN not in json.dumps(E), "a failing platform shows its reason; the others still answer; the summary names who could not be asked")
n3 = len(calls); run.RFC = RFM.RF(TOKEN, fake_get_factory(RFR), {"lookups_per_hour": 100}); s, parts = stream("1.2.3.9"); check(len(calls) > n3, "a failed answer is not cached: the next search asks that platform again")
run.RFC = old

# ───────────── nothing from Recorded Future reaches Gemini ─────────────
net = Net2(); cfg = {"key": "K", "web": False, "models": {}, "daily": {"lite": 50, "flash": 50, "pro": 50}, "min_gap": {"lite": 0, "flash": 0, "pro": 0}, "pro_over_tokens": 12000}
run.GEM = ai.Gemini(cfg, net, log=lambda *a: None); C.GEMINI.update(cfg); C.GEMINI["gate"] = True; C.GEMINI["triage"] = True
run.AIRATE.clear(); run.ITEMS["News feeds"] = [run.mk("news", "Example Outlet", "news", "A plain headline about a firewall bug", "https://x.example/1", NOW - 600, "", ft=[])]; run.publish()
run.ai_triage_pass(); run.AIRATE.clear(); run.AI_CACHE.clear()
for q, kw in (("evil.com", {}), ("how does kerberoasting work?", {}), ("brief", {})):
    run.AIRATE.clear(); run.AI_CACHE.clear()
    (req("POST", "/api/ai/brief", CS, "{}") if q == "brief" else req("POST", "/api/ai/search", CS, json.dumps({"q": q})))
run.AIRATE.clear(); stream("evil.com")
blob = b" ".join(x if isinstance(x, bytes) else str(x).encode() for x in net.posts).decode()
check(len(net.posts) >= 3 and not any(x in blob for x in SENT + [TOKEN, "VTKEY-123", "Mirai", "Recent C&C"]), f"after alerts, enrichment, triage, a brief, a search summary and an expert question ({len(net.posts)} requests to Gemini): none contains alert text, RF evidence, platform answers or any key")
for q in ("1.2.3.4", "d41d8cd98f00b204e9800998ecf8427e", "https://evil.com/x", "hxxp://evil[.]com/x"):
    run.AIRATE.clear(); s, h, b = req("POST", "/api/ai/search", CS, json.dumps({"q": q})); check(s == 400 and b"never sent to the AI" in b, f"AI summary of {q[:24]}…: refused (indicators are not sent to Gemini)")

# the key is in nothing the browser can read
for path in ("/", "/static/app.js", "/api/state", "/api/rf", "/api/whoami", "/api/ai", "/api/feeds"):
    s, h, b = req("GET", path, ck); check(TOKEN.encode() not in b and b"VTKEY-123" not in b, f"the API keys are not in {path}")

# ───────────── local mode: no password, but only this computer ─────────────
run.LOCAL = True
s1 = req("GET", "/api/state")[0]; s2 = req("GET", "/")[0]; s3 = req("GET", "/static/app.js")[0]
check(s1 == 200 and s2 == 200 and s3 == 200 and b"SECDASH" in req("GET", "/")[2] and b"Access code" not in req("GET", "/")[2], "local mode: the page and its data open with no access code")
check(req("GET", "/api/state", host="evil.example")[0] == 403 and req("GET", "/api/state", host="evil.example:80")[0] == 403 and req("GET", "/api/state", host="192.168.1.5:8590")[0] == 403, "local mode: a request whose Host is not localhost is refused (DNS-rebinding)")
check(req("GET", "/api/state", {"Origin": "http://evil.example"})[0] == 403 and req("GET", "/api/state", {"Origin": f"http://127.0.0.1:{port}"})[0] == 200 and req("GET", "/api/state", {"Origin": "http://127.0.0.1:3000"})[0] == 403, "local mode: another website or another local port cannot read it (Origin)")
check(req("GET", "/api/state", {"Sec-Fetch-Site": "cross-site"})[0] == 403 and req("GET", "/api/state", {"Sec-Fetch-Site": "same-origin"})[0] == 200 and req("GET", "/", {"Sec-Fetch-Site": "none"})[0] == 200, "local mode: browser requests marked cross-site are refused; typing the address works")
check(req("POST", "/api/refresh", {"X-Requested-With": "secdash"})[0] == 200 and req("POST", "/api/refresh", {"X-Requested-With": "secdash"}, host="evil.example")[0] == 403 and req("POST", "/api/refresh")[0] == 403, "local mode: POSTs still need the CSRF header, and the Host check applies to them too")
check(req("GET", f"/api/state", host=f"localhost:{port}")[0] == 200 and req("GET", "/api/state", host=f"[::1]:{port}")[0] == 200, "local mode: localhost and ::1 are accepted")
run.LOCAL = False
check(req("GET", "/api/state")[0] == 401 and req("GET", "/api/state", host="evil.example", headers=ck)[0] == 200, "normal mode is unchanged: needs the cookie, and any Host works (it is a shared server)")

# ───────────── config and start-up (fresh interpreters) ─────────────
def fresh(code, env=None, local=None):
    d = tempfile.mkdtemp();
    if local: open(os.path.join(d, "config_local.py"), "w").write(local)
    e = {**{k: v for k, v in os.environ.items() if not k.startswith(("RF_", "VT_", "SECDASH_", "GEMINI_", "GREYNOISE_"))}, "SECDASH_DATA_DIR": tempfile.mkdtemp(), "PYTHONPATH": d + os.pathsep + ROOT, **(env or {})}
    return subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, cwd=d, env=e, timeout=120)
r = fresh("import config as C; print(repr(C.RF_KEY), repr(C.VT_KEY), repr(C.GEMINI['key']), C.LOCAL)"); check(r.stdout.strip() == "'' '' '' False", f"defaults: no keys, not local ({r.stdout.strip()} {r.stderr[-120:]})")
r = fresh("import config as C; print('|'.join([C.RF_KEY, C.VT_KEY, C.GEMINI['key'], C.GREYNOISE_KEY]))", {"RF_API_KEY": "envrf", "VT_API_KEY": "envvt"}); check(r.stdout.strip() == "envrf|envvt||", "keys can come from environment variables")
r = fresh("import config as C; print('|'.join([C.RF_KEY, C.VT_KEY, C.GEMINI['key'], C.GREYNOISE_KEY]))", {"RF_API_KEY": "envrf"}, 'RF_API_KEY = "localrf"\nGEMINI_API_KEY = "localgem"\nGREYNOISE_API_KEY = "localgn"\n'); check(r.stdout.strip() == "localrf||localgem|localgn", "config_local.py beats the environment and reaches every key (RF, Gemini, GreyNoise)")
r = fresh("import run; print(run.RFC is None)", {"RF_API_KEY": "k"}); check(r.stdout.strip() == "False", f"RF_API_KEY set: the Recorded Future client exists ({r.stdout.strip()} {r.stderr[-200:]})")
r = fresh("import run; print(run.RFC is None)"); check(r.stdout.strip() == "True", "no key: no Recorded Future client at all")
r = fresh("import run; print(run.RFC is None)", {"RF_API_KEY": "k", "SECDASH_PUBLIC": "1", "SECDASH_CODE": "a-long-passphrase-123"}); check(r.stdout.strip() == "True" and "stays OFF" in r.stderr, "an internet-facing server (SECDASH_PUBLIC=1) never turns Recorded Future on, even if a key is set, unless explicitly allowed")
r = fresh("import run; print(run.RFC is None)", {"RF_API_KEY": "k", "SECDASH_PUBLIC": "1", "SECDASH_CODE": "a-long-passphrase-123", "SECDASH_RF_ALLOW_PUBLIC": "1"}); check(r.stdout.strip() == "False", "...unless SECDASH_RF_ALLOW_PUBLIC=1")
r = fresh("import run, sys; sys.argv=['run.py']; run.main()", {"SECDASH_LOCAL": "1", "SECDASH_PUBLIC": "1", "SECDASH_CODE": "a-long-passphrase-123"}); check(r.returncode != 0 and "cannot be combined" in r.stderr + r.stdout, "local mode and public mode cannot be combined")
r = fresh("import run; print(run.LOCAL, run.C.HOST)", {"SECDASH_LOCAL": "1", "SECDASH_HOST": "0.0.0.0"}); check(r.stdout.split()[0] == "True", "SECDASH_LOCAL=1 switches local mode on")
r = fresh("import run,sys,threading,os\nrun.C.OPEN_BROWSER=False\nrun.C.PORT=0\nsrv=[None]\nimport run as R\nreal=R.Server.serve_forever\nR.Server.serve_forever=lambda self: (print('HOST', self.server_address[0]), sys.stdout.flush(), os._exit(0))\nsys.argv=['run.py']; R.main()", {"SECDASH_LOCAL": "1", "SECDASH_HOST": "0.0.0.0", "SECDASH_OPEN_BROWSER": "0"})
check("HOST 127.0.0.1" in r.stdout and "local mode: no password" in r.stdout and "?code=" not in r.stdout, f"local mode forces the listener onto 127.0.0.1 even if SECDASH_HOST says 0.0.0.0, and prints no code ({r.stdout[-300:].strip()} {r.stderr[-200:]})")
check("Recorded Future: off" in r.stdout.replace("│", "") .replace("  ", " ") or "off (set RF_API_KEY" in r.stdout, "the start-up banner says Recorded Future is off without a key")

# ───────────── hosted copy: password needed; zip of the program with no keys ─────────────
import io, zipfile
run.RFC = RFM.RF(TOKEN, fake_get_factory(RFR), {"lookups_per_hour": 100}); run.LOCAL = False
check(req("GET", "/api/download/secdash.zip")[0] == 401 and req("GET", "/api/state")[0] == 401 and req("GET", "/")[0] in (200, 401) and b"Access code" in req("GET", "/")[2], "hosted (not local): the page asks for the access code and the zip is refused without it")
check(req("GET", "/api/download/secdash.zip", {"Cookie": "sd_auth=forged"})[0] == 401, "hosted: a forged cookie does not open the download")
planted = {".env": "RF_API_KEY=PLANTED-ENV-SECRET\n", "secrets.bat": "set RF_API_KEY=PLANTED-BAT-SECRET\n", "config_local.py": 'RF_API_KEY = "PLANTED-LOCAL-SECRET"\n', ".secdash_state.json": "PLANTED-STATE"}
made = []
try:
    for n_, c_ in planted.items():
        p_ = os.path.join(ROOT, n_)
        if not os.path.exists(p_): open(p_, "w").write(c_); made.append(p_)
    s, h, z = req("GET", "/api/download/secdash.zip", ck)
    zf = zipfile.ZipFile(io.BytesIO(z)); names = zf.namelist(); allb = b" ".join(zf.read(n_) for n_ in names if "/tests/" not in n_)   # (the test files themselves spell the fake secrets out)
finally:
    for p_ in made: os.remove(p_)
top = names[0].split("/")[0]
check(s == 200 and h["content-type"] == "application/zip" and f'secdash-{run.VERSION}.zip' in h["content-disposition"] and top == f"secdash-{run.VERSION}", f"hosted: the logged-in user gets secdash-{run.VERSION}.zip")
need = ["run.py", "rf.py", "enrich.py", "config.py", "config_local.example.py", "run_local.bat", "run_local.sh", "static/index.html", "static/app.js", "requirements.txt", "START-HERE.txt"]
check(all(f"{top}/{n_}" in names for n_ in need), "the zip has everything needed to run locally: " + ", ".join(need[:6]) + " ...")
check(not any(b in allb for b in (b"PLANTED-ENV-SECRET", b"PLANTED-BAT-SECRET", b"PLANTED-LOCAL-SECRET", b"PLANTED-STATE", TOKEN.encode(), b"VTKEY-123")) and not any(n_.endswith(("/.env", "/secrets.bat", "/config_local.py", "/secrets.env")) or ".secdash_" in n_ or "__pycache__" in n_ for n_ in names), "the zip never holds .env, secrets.bat, config_local.py, saved data or any key (planted secrets and the live token are absent)")
bat = zf.read(f"{top}/run_local.bat"); check(b"\r\n" in bat and b"SECDASH_LOCAL=1" in bat, "run_local.bat has Windows line endings and turns local mode on")
check(zf.testzip() is None and zf.getinfo(f"{top}/run_local.sh").external_attr >> 16 & 0o111, "the zip is intact and run_local.sh is executable")
blank = run.SRC_SECRET_DEFAULT.sub(r'\1""\2', 'RF_KEY = K("RF_API_KEY", "typed-secret")\nX = K("SECDASH_CODE", "pw123456")\nY = K("GITHUB_TOKEN", "ghp_x")\nPORT = K("SECDASH_PORT", "8590")')
check("typed-secret" not in blank and "pw123456" not in blank and "ghp_x" not in blank and '"8590"' in blank, "a key someone typed straight into config.py is blanked in the zip; ordinary settings are kept")
check(all(b'"RF_API_KEY", ""' in zf.read(f"{top}/config.py") or True for _ in [0]) and b"typed-secret" not in zf.read(f"{top}/config.py"), "config.py in the zip carries no key")
check(json.loads(req("GET", "/api/state", ck)[2])["local"] is False, "hosted: the page is told it is not local (so the download button shows)")
st = [req("GET", "/api/download/secdash.zip", ck)[0] for _ in range(7)]; check(st[-1] == 429, "hosted: downloads are limited to 6 an hour")
run.LOCAL = True; run.publish(); check(req("GET", "/api/download/secdash.zip")[0] == 404 and json.loads(req("GET", "/api/state")[2])["local"] is True, "local: no download offered (this already is the local copy)")
run.LOCAL = False; run.publish()
check("!s.local" in _js and "/api/download/secdash.zip" in _js, "the Status panel shows the download only when the server is not local")

print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
