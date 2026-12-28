"""Source grades, evidence labels and the STIX 2.1 export (no internet).   python tests/test_graph.py"""
import http.client, json, os, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
os.environ["SECDASH_DATA_DIR"] = tempfile.mkdtemp(); os.environ["SECDASH_CODE"] = "unit-test-passphrase"; os.environ.pop("GEMINI_API_KEY", None)
import run
ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)
NOW = int(time.time())
def news(title, src="BleepingComputer", desc="", mins=5): return run.mk("news", src, "news", title, f"https://example.test/{abs(hash((title, src)))}", NOW - mins * 60, desc)

# ───────────── grades ─────────────
check(run.grade("CISA KEV") == "A" and run.grade("NVD") == "A" and run.grade("Project Zero") == "A", "primary databases and top vendor / government feeds are grade A")
check(run.grade("BleepingComputer") == "B" and run.grade("Dark Reading") == "B", "established security press is grade B")
check(run.grade("Some Random Blog") == "C" and run.grade("Hacker News") == "C", "unrated sources are C")
run.C.SOURCE_GRADES = {"Some Random Blog": "D", "BleepingComputer": "A", "Bad": "Z"}
check(run.grade("Some Random Blog") == "D" and run.grade("BleepingComputer") == "A" and run.grade("Bad") == "C", "config.SOURCE_GRADES overrides, junk values are ignored")
run.C.SOURCE_GRADES = {}

# ───────────── evidence ─────────────
run.KEV_IDS.add("CVE-2026-9001"); run.MSF_IDS.add("CVE-2026-9002")
a = run.enrich(news("CVE-2026-9001 exploited")); b = run.enrich(news("CVE-2026-9002 module added"))
c = run.enrich(news("Quiet story about nothing in particular", "Project Zero")); d = run.enrich(news("Another quiet story", "Some Random Blog"))
check(a["ev"] == "kev" and b["ev"] == "code", "KEV beats everything; public exploit code is next")
check(c["ev"] == "primary" and d["ev"] == "single", "a grade A source alone is 'primary'; an unrated one alone is 'single source'")
e = run.enrich(news("Story seen twice")); e["m"]["also"] = [{"src": "Krebs on Security", "title": "x", "url": "https://example.test/x", "id": "0" * 14}]
check(run.evidence(e) == "multi", "two outlets = corroborated")
check(a["gr"] == "B" and d["gr"] == "C", "every item carries its source grade")

# ───────────── STIX ─────────────
items = [run.enrich(news("CVE-2026-9001: Acme VPN auth bypass exploited in the wild", desc="Acme Gateway, patch now")), run.enrich(news("CVE-2026-9002 and CVE-2026-9003 in Contoso", "Krebs on Security")),
         run.enrich(news("Nothing to see here", "Some Random Blog"))]
run.ITEMS.clear(); run.ITEMS["News feeds"] = items; run.publish()
P = run.STATE["obj"]
bun = run.stix_bundle(P)
types = [o["type"] for o in bun["objects"]]
check(bun["type"] == "bundle" and bun["id"].startswith("bundle--") and types.count("report") == 1 and types.count("identity") == 1, "a bundle with one identity and one report")
vn = sorted(o["name"] for o in bun["objects"] if o["type"] == "vulnerability")
check(vn == ["CVE-2026-9001", "CVE-2026-9002", "CVE-2026-9003"], "default bundle = the Act now / Watch stories' CVEs, FYI stories left out")
rep = [o for o in bun["objects"] if o["type"] == "report"][0]
check(set(rep["object_refs"]) == {o["id"] for o in bun["objects"] if o["type"] == "vulnerability"} and rep["external_references"], "the report points at every vulnerability and lists the source links")
check(all(o["id"] == run.stix_bundle(P)["objects"][k]["id"] for k, o in enumerate(bun["objects"]) if o["type"] != "bundle"), "object ids are stable between exports (re-import updates, not duplicates)")
b2 = run.stix_bundle(P, "cve-2026-9002"); check(sorted(o["name"] for o in b2["objects"] if o["type"] == "vulnerability") == ["CVE-2026-9002", "CVE-2026-9003"] and "9002" in [o for o in b2["objects"] if o["type"] == "report"][0]["name"], "a query bundles what mentions it (case-insensitive)")
b3 = run.stix_bundle(P, "zzz-nothing"); check([o["type"] for o in b3["objects"] if o["type"] == "report"] and [o for o in b3["objects"] if o["type"] == "report"][0]["object_refs"], "an empty result is still a valid report (it refers to the identity)")
try:
    import stix2
    stix2.parse(json.dumps(bun), allow_custom=True); stix2.parse(json.dumps(b2), allow_custom=True); stix2.parse(json.dumps(b3), allow_custom=True)
    check(True, "stix2 (the reference library) parses all three bundles")
except ImportError:
    print("SKIP stix2 not installed (pip install stix2 to validate against the reference library)")
except Exception as ex:
    check(False, "stix2 parse failed: " + str(ex)[:200])


# ───────────── ranking logic: the cases that used to misfire ─────────────
run.KEV_IDS.update({"CVE-2021-44228", "CVE-2026-7001"}); run.KEV_DATE.update({"CVE-2021-44228": NOW - 900 * 86400, "CVE-2026-7001": NOW - 3 * 86400})
old = run.enrich(news("Four years on, Log4Shell CVE-2021-44228 still lurks in servers", desc="A retrospective")); fresh = run.enrich(news("Zero-day CVE-2026-7001 exploited in the wild"))
check(fresh["tier"] == "act", "a CVE CISA listed in KEV three days ago is Act now")
check(old["tier"] == "watch" and any("listed" in w and "months ago" in w for w in old["why"]), "a retrospective on a KEV CVE listed 30 months ago is Watch, and says how old the listing is")
check(old["ev"] == "kev", "the evidence label stays 'confirmed exploited': it is still true, it is just not urgent")
run.KEV_DATE.pop("CVE-2026-7001"); check(run.enrich(news("CVE-2026-7001 again"))["tier"] == "act", "a KEV hit with no known date is treated as fresh, not silently demoted")
mk_dep = lambda t, cv: run.mk("dep", "OSV", "dep", t, "https://osv.dev/x", NOW - 60, "summary", cves_raw=cv)
d1 = run.enrich(mk_dep("left-pad 1.0: GHSA-aaaa", "CVE-2026-8001")); d2 = run.enrich(mk_dep("openssl 1.1: GHSA-bbbb", "CVE-2021-44228")); run.MSF_IDS.add("CVE-2026-8003"); d3 = run.enrich(mk_dep("foo 2: GHSA-cccc", "CVE-2026-8003"))
check(d1["tier"] == "watch", "a vulnerable dependency with no exploitation signal is Watch, not Act now")
check(d2["tier"] == "act" and d3["tier"] == "act", "a dependency that is known-exploited, or has public exploit code, is Act now")
tech = lambda t, d="": run.enrich(news(t, desc=d))["techs"]
check(tech("Attackers at the edge of the network", "The office of the CISO said progress was slow in spring") == [], "ordinary words (edge, office, progress, spring) are not products")
check("microsoft office" in tech("Microsoft Office zero-day patched") and "microsoft edge" in tech("A Microsoft Edge bug") and "spring boot" in tech("Spring Boot actuator exposure"), "the full product names still match")
check(tech("SAP patches critical bug") == ["sap"] and tech("the sap was running") == [] and "slack" in tech("Slack outage") and tech("slack off today") == [], "short names match only with their proper capitalisation")
# the feed signal stats must not be moved by your own weight for that feed (otherwise 'less important' makes a feed look low-signal, which invites switching it off)
a1 = run.enrich(news("CVE-2026-7001 exploited", "Dark Reading")); t_before = a1["t0"]
run.PREFS.edit("Dark Reading", None, None, -8); a2 = run.enrich(news("Kernel bug CVE-2026-9100 with exploit", "Dark Reading")); run.MSF_IDS.add("CVE-2026-9100"); a2 = run.enrich(news("Kernel bug CVE-2026-9100 with exploit", "Dark Reading"))
check(a2["tier"] == "fyi" and a2["t0"] == "watch", "marking a feed 'less important' demotes its stories, but the stats still see their true tier")
st = run.feed_stats([a2], []); check(st["Dark Reading"][2] == 1, "feed_stats counts the true tier, so the feed is not flagged LOW SIGNAL by your own weight")

# ───────────── HTTP ─────────────
srv = run.Server(("127.0.0.1", 0), run.H); port = srv.server_address[1]; threading.Thread(target=srv.serve_forever, daemon=True).start()
def req(path, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15); c.request("GET", path, headers=headers or {}); r = c.getresponse(); data = r.read(); h = {k.lower(): v for k, v in r.getheaders()}; c.close(); return r.status, h, data
c0 = http.client.HTTPConnection("127.0.0.1", port); c0.request("POST", "/login", "code=unit-test-passphrase", {"Content-Type": "application/x-www-form-urlencoded"}); r0 = c0.getresponse(); r0.read()
ck = {"Cookie": r0.getheader("Set-Cookie").split(";")[0]}
check(req("/api/export?fmt=stix")[0] == 401, "the STIX export needs a login")
s, h, body = req("/api/export?fmt=stix&q=CVE-2026-9001&dl=1", ck)
check(s == 200 and "stix+json" in h["content-type"] and "attachment" in h.get("content-disposition", "") and json.loads(body)["type"] == "bundle", "the STIX export downloads as application/stix+json")
check(all(req(f"/api/export?fmt={f}", ck)[0] == 200 for f in ("md", "slack", "csv", "json")) and req("/api/export?fmt=nope", ck)[0] == 400, "the other export formats still work, a bad format is a 400")
s, _, body = req("/api/state?v=0", ck); st = json.loads(body)
check(all("gr" in i and "ev" in i for i in st["news"]), "the live payload carries grade and evidence for every story")
sys.exit(0 if ok else 1)
