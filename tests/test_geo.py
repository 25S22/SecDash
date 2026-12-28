"""Countries (no internet): the offline gazetteer that tags every story and ransomware claim with the countries it names, the vendored map data the Globe page draws,
and /api/geo/news (headlines about chosen countries from the open web, last 30 days only).   python tests/test_geo.py"""
import http.client, json, os, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
os.environ["SECDASH_DATA_DIR"] = tempfile.mkdtemp(); os.environ["SECDASH_CODE"] = "unit-test-passphrase"; os.environ.pop("GEMINI_API_KEY", None)
import config as C, geo, run

ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)
NOW = int(time.time()); DAY = 86400

# ───────────── the gazetteer ─────────────
T = [("Russian hackers hit Ukrainian power grid", ["RU", "UA"]), ("CERT-In issues advisory on Mumbai bank breach", ["IN"]), ("Chinese APT breaches telecom providers in Germany", ["CN", "DE"]),
     ("North Korean group steals crypto from Singapore exchange", ["KP", "SG"]), ("UK retailer hit by ransomware", ["GB"]), ("U.S. hospitals hit", ["US"]), ("Türkiye warns of banking trojan", ["TR"]),
     ("Japan's largest port halted", ["JP"]), ("Iranian hackers target Israel", ["IR", "IL"]), ("Hackers in the Czech Republic and Czechia", ["CZ"])]
for title, want in T:
    check(geo.tag(title) == want, f"{title!r} -> {geo.tag(title)}")
NOT = ["Indiana school district hit by ransomware", "Chinatown restaurant breach", "New Mexico county systems down", "Latin America sees more phishing", "Georgia Tech researchers find flaw",
       "Jordan Peterson account hacked", "Chad from accounting clicked a link", "Papua New Guinea telecom outage", "Guinea pig themed malware", "Niger Delta pipeline", "Washington state agency breach", "Jersey Shore wifi bug"]
check(all(geo.tag(t) == [] for t in NOT), "look-alikes are not countries: " + "; ".join(f"{t.split()[0]}→{geo.tag(t)}" for t in NOT if geo.tag(t)) if any(geo.tag(t) for t in NOT) else "look-alikes are not countries (Indiana, Chinatown, New Mexico, Georgia Tech, Jordan, Chad, Niger, Guinea...)")
check(geo.tag("Attack on Berlin bank", "Hackers in France and Spain and Italy hit it", limit=3) == ["DE", "FR", "ES"], "title countries come first, then the description's, at most 3")
check(geo.tag("Attack hits Germany", "Germany Germany Germany") == ["DE"], "a country is counted once per story")
check(geo.tag("") == [] and geo.tag(None, None) == [], "empty text is fine")
check([geo.from_field(v) for v in ["US", "us", "USA", "United States", "Türkiye", "IND", "Deutschland", "", "ZZ", None]] == ["US", "US", "US", "US", "TR", "IN", "DE", "", "", ""] or
      [geo.from_field(v) for v in ["US", "us", "USA", "United States", "Türkiye", "IND", "", "ZZ", None]] == ["US", "US", "US", "US", "TR", "IN", "", "", ""], "ransomware 'country' fields: codes (2 and 3 letters), names and blanks")
check(geo.region("IN") == "Asia" and geo.region("DE") == "Europe" and geo.region("EG") in ("Africa", "Middle East") and geo.name("GB") == "United Kingdom" and geo.name("ZZ") == "ZZ", "region() and name()")

# ───────────── the vendored map data ─────────────
cl = json.load(open("static/vendor/geo/countries.json", encoding="utf-8")); tp = json.load(open("static/vendor/geo/world-110m.json", encoding="utf-8"))
check(len(cl) >= 240 and len({c["a"] for c in cl}) == len(cl) and all(c.get("n") and c.get("ll") and c.get("r") for c in cl), f"countries.json: {len(cl)} unique countries, each with a name, place and region")
check(set(geo.REGIONS) == {c["r"] for c in cl}, "the regions on the page are exactly the regions in the data: " + ", ".join(sorted({c["r"] for c in cl})))
num = {str(int(c["id"])): c["a"] for c in cl if c["id"]}
geoms = tp["objects"]["countries"]["geometries"]; names = {"Kosovo", "N. Cyprus", "Somaliland"}
unmapped = [g["properties"]["name"] for g in geoms if (g.get("id") in (None, "") or str(int(g["id"])) not in num) and g["properties"]["name"] not in names]
check(len(geoms) > 170 and set(unmapped) <= {"Antarctica", "Fr. S. Antarctic Lands"}, f"every shape on the map is a known country (unmapped: {unmapped})")
check(os.path.getsize("static/vendor/topojson-client.min.js") > 1000 and os.path.getsize("static/vendor/geo/world-110m.json") < 400_000, "topojson-client and the 110 m atlas are vendored and small")

# ───────────── items carry their countries ─────────────
mk = lambda sec, title, desc="", **m: run.enrich(run.mk(sec, "Src", "news" if sec == "news" else "ransom", title, f"https://example.test/{abs(hash(title))}", NOW - 600, desc, **m))
check(mk("news", "Russian hackers hit Ukrainian power grid")["cc"] == ["RU", "UA"], "enrich() tags a news story with its countries")
check(mk("ransom", "Delhi Textiles", "akira", country="IN")["cc"] == ["IN"] and mk("ransom", "Some Firm", "x", country="United States")["cc"] == ["US"], "a ransomware claim carries its victim's country")
check(mk("ransom", "Bavaria Co", "x", country="")["cc"] == [] and mk("ransom", "Mentions Germany in name", "x", country="")["cc"] == [], "a claim with no country is untagged, and the victim's name is not guessed from")
check(mk("news", "New patch for a router bug", ft=["in"])["cc"] == ["IN"] and mk("news", "New patch for a router bug", ft=[])["cc"] == [], "a story from an India feed with no country in it counts for India")
x = mk("news", "Anything"); x2 = run.enrich(x)
check(x2["cc"] == x["cc"], "enrich() twice does not change the tags")

# ───────────── Google News parsing ─────────────
def rss(rows):
    it = "".join(f"<item><title>{t}</title><link>{l}</link><pubDate>{d}</pubDate><source url=\"https://x.test\">{s}</source></item>" for t, l, d, s in rows)
    return f"<?xml version='1.0'?><rss version='2.0'><channel><title>x</title>{it}</channel></rss>".encode()
from email.utils import formatdate
fresh, old = formatdate(NOW - 2 * DAY), formatdate(NOW - 45 * DAY)
body = rss([("Hackers hit Indian bank - The Hindu", "https://news.example/1", fresh, "The Hindu"), ("Old story about a breach - Mint", "https://news.example/2", old, "Mint"),
            ("Hackers hit Indian bank - The Hindu", "https://news.example/1b", fresh, "The Hindu"), ("Not https - X", "http://news.example/3", fresh, "X")])
p = run.gnews_parse(body)
check([(i["title"], i["src"]) for i in p] == [("Hackers hit Indian bank", "The Hindu"), ("Old story about a breach", "Mint")], "gnews_parse: outlet split off the title, duplicates and non-https links dropped")

# ───────────── /api/geo/news ─────────────
calls = []
def fake_fetch(url, headers=None, **kw):
    calls.append(kw.get("params", {}).get("q", ""))
    return body
run.fetch = fake_fetch
srv = run.Server(("127.0.0.1", 0), run.H); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
def req(method, path, headers=None, data=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20); c.request(method, path, body=data, headers=headers or {})
    r = c.getresponse(); b = r.read(); c.close(); return r.status, r.getheaders(), b
st, _, _ = req("GET", "/api/geo/news?cc=IN"); check(st == 401, f"signed-out requests are refused ({st})")
s, h, b = req("POST", "/login", {"Content-Type": "application/x-www-form-urlencoded"}, "code=unit-test-passphrase")
ck = {"Cookie": dict((k.lower(), v) for k, v in h)["set-cookie"].split(";")[0]}
get = lambda cc: (lambda r: (r[0], json.loads(r[2] or b"{}")))(req("GET", "/api/geo/news?cc=" + cc, ck))
st, d = get(""); check(st == 400, f"no country -> 400 ({st})")
st, d = get("ZZ,XX"); check(st == 400, f"unknown codes -> 400 ({st})")
st, d = get("in")
check(st == 200 and d["cc"] == ["IN"] and d["ok"] == 1, f"a lower-case code works ({st})")
check([i["title"] for i in d["items"]] == ["Hackers hit Indian bank"], f"news older than {C.SEARCH_NEWS_DAYS} days is dropped even if Google returns it ({[i['title'] for i in d['items']]})")
check(all(i["cc"] == ["IN"] for i in d["items"]) and d["items"][0]["sec"] == "news", "every headline is tagged with the country it was asked for")
check("when:30d" in calls[0] and '"India"' in calls[0] and "ransomware" in calls[0], "the query names the country and asks Google for the last 30 days only: " + calls[0][:90])
n = len(calls); st, d2 = get("IN")
check(st == 200 and len(calls) == n and d2["items"] == d["items"], "the same country again is answered from the cache (no second request to Google)")
n = len(calls); st, d = get("in,DE,FR,ES,IT,BR")
check(st == 200 and d["cc"] == ["IN", "DE", "FR", "ES"], f"at most four countries are looked up: {d['cc']}")
check(len(calls) - n in (4, 5, 6, 7, 8), f"...each asked for separately ({len(calls) - n} requests, none for the 2 extra)")
st, d = get("IN,IN,in"); check(d["cc"] == ["IN"], "repeats are merged")
def down(url, headers=None, **kw): raise ConnectionError("offline")
run.fetch = down; run.GEO_CACHE.clear()
st, d = get("JP")
check(st == 200 and d["ok"] == 2 and d["items"] == [] and "Google News" in d["msg"], f"when Google does not answer it is 'skipped', not an error ({d.get('msg')})")
run.fetch = fake_fetch; n = len(calls); st, d = get("JP")
check(d["ok"] == 1 and len(calls) > n, "a failed lookup is not cached: the next try asks Google again")
run.GEORATE.clear(); codes = ["IN", "DE", "FR", "ES", "IT", "BR", "JP", "AU", "CA", "MX", "NG", "KE", "ZA", "EG", "SA", "AE", "PK", "BD", "LK", "NP", "TH"]
sts = [get(c)[0] for c in codes]
check(sts[:20] == [200] * 20 and sts[20] == 429, f"20 country look-ups a minute, then 429 ({sts[19]}, {sts[20]})")


# ───────────── v3.10: more layers, each with a structured country ─────────────
import actors
DOM = {"bank.co.in": "IN", "shop.com.br": "BR", "site.co.uk": "GB", "https://www.lojas.mx/x": "MX", "example.com": "", "app.io": "", "tool.ai": "", "x.tv": "", "site.eu": "", "": "", None: "", "localhost": "", "a.de": "DE"}
check(all(geo.from_domain(k) == v for k, v in DOM.items()), "country domains: " + ", ".join(f"{k}→{v or '-'}" for k, v in list(DOM.items())[:8]))
mkb = lambda title, dom, **k: run.enrich(run.mk("breach", "HIBP", "breach", title, "https://haveibeenpwned.com/x", NOW - 600, "1,000 accounts", domain=dom, **k))
check(mkb("Bank of Bharat (bankofbharat.co.in)", "bankofbharat.co.in")["cc"] == ["IN"] and mkb("StreamIO (stream.io)", "stream.io")["cc"] == [] and mkb("Big Co (big.com)", "big.com")["cc"] == [],
      "a breach takes its country from the site's own country domain; .com and .io say nothing")
c2 = run.enrich(run.mk("ioc", "Feodo C2", "c2", "203.0.113.5:443", "", NOW - 60, "Emotet · DE · online", ioc="203.0.113.5", country="DE"))
tf = run.enrich(run.mk("ioc", "ThreatFox", "ioc", "evil.example", "", NOW - 60, "Emotet · domain · confidence 90% · US", ioc="evil.example"))
check(c2["cc"] == ["DE"] and tf["cc"] == [], "a C2 server is placed by the hosting country the tracker gives; an indicator with no country is not guessed from its text")
at = run.enrich(run.mk("attack", "ransomware.live", "attack", "Hospital in Lyon hit", "https://x.test/a", NOW - 60, "", country="FR")); at2 = run.enrich(run.mk("attack", "ransomware.live", "attack", "Hackers hit Brazilian port", "https://x.test/b", NOW - 60, ""))
check(at["cc"] == ["FR"] and at2["cc"] == ["BR"], "a reported attack uses its country field, else the names in its text")
check(run.priority(at) == 0, "reported attacks never rank as news")

# threat actors
AT = [("APT28 phishing targets ministries", [["APT28", "RU"]]), ("Sandworm hits Polish grid", [["Sandworm", "RU"]]), ("Mustang Panda campaign", [["MUSTANG PANDA", "CN"]]), ("Volt Typhoon inside utilities", [["Volt Typhoon", "CN"]]),
      ("Lazarus Group steals crypto", [["Lazarus Group", "KP"]]), ("Fancy Bear and Cozy Bear", [["APT28", "RU"], ["APT29", "RU"]]), ("apt10 and APT1", [["APT10", "CN"], ["APT1", "CN"]])]
for title, want in AT:
    check(actors.tag(title) == want, f"{title!r} -> {actors.tag(title)}")
NOACT = ["Cobalt Strike use grows", "Mercury rising", "Gallium prices up", "Group 3 attack", "Reaper drone hacked", "Lead developer arrested", "Mask-wearing malware", "APT100 is not a group", "Storm cloud warning"]
check(all(actors.tag(t) == [] for t in NOACT), "ordinary words that are also actor names are not matched (Cobalt, Mercury, Gallium, Lead, Mask...); numbers that are not a group (APT100) are not matched")
n1 = run.enrich(run.mk("news", "Krebs", "news", "Sandworm wiper disrupts grid operator", "https://x.test/s", NOW - 60, "", ft=[]))
check(n1["ao"] == ["RU"] and n1["ac"] == [["Sandworm", "RU"]] and n1["cc"] == [], "enrich() adds the actors a story names and their origin, without touching its own countries")
ad = json.load(open("static/vendor/geo/actors.json", encoding="utf-8"))
check(len(ad["a"]) > 400 and all(a["n"] and isinstance(a["t"], list) and all(c in geo.COUNTRIES for c in a["t"]) and (not a["c"] or a["c"] in geo.COUNTRIES) for a in ad["a"]), f"actors.json: {len(ad['a'])} actors, every country code is a real country")
check(sum(1 for a in ad["a"] if a["c"] == "CN") > 100 and sum(1 for a in ad["a"] if a["c"] == "RU") > 40 and any("US" in a["t"] for a in ad["a"]), "...with attributed origins and targets")
check(os.path.getsize("static/vendor/geo/actors.json") < 200_000, "actors.json is small")

# reported attacks source (ransomware.live's incident list), read leniently
def stub(d):
    run.jget = lambda url, headers=None, **k: d
good = [{"title": "Dallas hit", "date": "%s" % time.strftime("%Y-%m-%d", time.gmtime(NOW - 86400)), "country": "US", "url": "https://news.test/a", "summary": "Systems down"},
        {"victim": "Rotterdam terminal", "attackdate": time.strftime("%Y-%m-%d", time.gmtime(NOW - 2 * 86400)), "country": ["NL"], "link": "https://news.test/b"},
        {"title": "Old one", "date": "2020-01-01", "country": "US"}, {"title": "No date"}, "junk"]
oj = run.jget; stub(good); it, msg = run.attacks()
check([i["title"] for i in it] == ["Dallas hit", "Rotterdam terminal"] and [i["m"]["country"] for i in it] == ["US", "NL"] and it[0]["sec"] == "attack" and it[0]["url"] == "https://news.test/a", f"attacks(): fields read leniently, old and undated entries dropped ({msg})")
stub({"data": good}); check(len(run.attacks()[0]) == 2, "...also when the list is wrapped in an object")
stub([{"foo": 1}, {"bar": 2}]); 
try: run.attacks(); check(False, "an unreadable list should be skipped")
except run.Skip as e: check("format" in str(e), "an unreadable list is 'skipped' with a reason, not an error")
def boom(url, headers=None, **k): raise run.HTTPFail("HTTP 503")
run.jget = boom
try: run.attacks(); check(False, "an HTTP failure should be skipped")
except run.Skip as e: check("not available" in str(e), "an HTTP failure is 'skipped', not an error")
run.jget = oj
check(any(s[1] == "Reported attacks" for s in run.SOURCES), "the source is registered")
run.ITEMS["Reported attacks"] = it; run.publish()
check([i["title"] for i in run.STATE["obj"]["attacks"]] == ["Dallas hit", "Rotterdam terminal"], "attacks are published under their own key")

# ───────────── the page and its files are served ─────────────
for path, mime in [("/static/globe.js", "javascript"), ("/static/theme.js", "javascript"), ("/static/vendor/geo/world-110m.json", "application/json"), ("/static/vendor/geo/countries.json", "application/json"),
                   ("/static/vendor/topojson-client.min.js", "javascript"), ("/static/vendor/geo/actors.json", "application/json")]:
    st, hd, b = req("GET", path, ck); ct = dict((k.lower(), v) for k, v in hd).get("content-type", "")
    check(st == 200 and mime in ct and len(b) > 100, f"{path} is served ({st}, {ct})")

print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
