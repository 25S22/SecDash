"""Ransomware archive, company watchlist and research.   python tests/test_watch.py
Every outside service is faked: no internet needed."""
import http.client, json, os, sys, tempfile, threading, time
from datetime import datetime, timedelta, timezone
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
os.environ["SECDASH_DATA_DIR"] = tempfile.mkdtemp(); os.environ["SECDASH_CODE"] = "unit-test-passphrase"; os.environ.pop("SECDASH_WATCH", None)
import run, victims as VC, companies as CO
ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)

iso = lambda days: (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S.%f")

# ── archive ──
a = VC.Archive(os.path.join(tempfile.mkdtemp(), "v.sqlite"))
now = int(time.time())
claim = lambda name, grp="grp", ago=0, src="ransomware.live", **kw: {"name": name, "grp": grp, "ts": now - ago * 86400, "source": src, **kw}
check(a.add([claim(f"Victim {n} Traders", ago=n % 20) for n in range(450)]) == 450 and len(a.recent(30, 2000)) == 450, "the archive holds far more than the 100 a 'recent' list returns")
check(a.add([claim("Victim 1 Traders", ago=1)]) == 0, "seeing a claim again does not duplicate it")
a.add([claim("Dentons Sirote", "RX", 3, site="www.sirote.com", country="US")])
check(a.add([claim("sirote.com", "rx", 1, "RansomLook")]) == 0, "a second tracker naming the website instead of the company is the same claim")
m = a.search(lambda n, s: "Sirote" in n)[0]
check(m["sources"] == ["ransomware.live", "RansomLook"] and m["ts"] == now - 3 * 86400 and m["country"] == "US", "sources merge, the first sighting is kept, known fields stay")
a.add([claim("Acme Inc.", "one"), claim("acme.com", "two")])
check(len(a.search(lambda n, s: "acme" in n.lower())) == 2, "two groups claiming one company are two claims")
check(a.add([claim("Ancient Co Ltd", ago=900)]) == 0, "claims older than the archive keeps are not stored")
check(VC.no_onion("see http://abc234.onion/x now") == "see [link removed] now", "onion addresses are removed from descriptions")

# ── matching and the list ──
in_text, is_victim = CO.matcher("Arc", "arc.example")
check(in_text("Arc confirms breach") and not in_text("search for monarch") and in_text("mail.arc.example exposed") and not in_text("notarc.example"), "whole words and real domains only")
check(is_victim("Something Else", "https://shop.arc.example/") and not is_victim("Marc Group", "marc.example"), "a victim is matched by its website too")
check(CO.clean_domain("HTTPS://www.Example.com/path") == "example.com" and not CO.clean_domain("x.onion") and not CO.clean_domain("not a domain"), "domains are normalised, onion refused")
wp = os.path.join(tempfile.mkdtemp(), "w.json")
w = CO.Watch(wp, "Acme:acme.com; Initech; x")
check([e["name"] for e in w.all()] == ["Acme", "Initech"], "the first list comes from config, junk entries skipped")
def refused(*a_):
    try: w.add(*a_); return False
    except CO.WatchError: return True
check(refused("acme") and refused("ab") and refused("Globex", "not a domain"), "duplicates, short names and bad domains are refused")
w.remove("initech"); check([e["name"] for e in CO.Watch(wp, "Other").all()] == ["Acme"], "the list is saved and the seed is not applied again")
check(all(p["url"].startswith("https://") for p in CO.pivots('A "B" & C', "a.example")) and '"' not in CO.pivots('x"y')[0]["url"], "research links are https and encoded")

# ── collectors with faked services ──
def post(n, days=1, **kw): return {"post_title": n, "discovered": iso(days), "group_name": "lockbit5", "description": "leak at http://zzz.onion/a", "link": "http://zzz.onion/p", "screen": "s.png", **kw}
month = [{"victim": f"Month Victim {n}", "group": "akira", "discovered": iso(2), "domain": "", "claim_url": "http://q.onion/c", "url": "https://www.ransomware.live/id/abc"} for n in range(700)]
def fake_jget(url, headers=None, **kw):
    if "/v2/recentvictims" in url: return month[:100]
    if "/v2/victims/" in url: return month
    if "/api/recent/" in url: return [post("Globex Corporation", website="globex.example"), post("Month Victim 1", group_name="akira")]
    if "/api/search" in url: return {"posts": [post("Globex Corporation", website="globex.example"), post("Unrelated Pty", description="mentions Globex")]}
    if "searchvictims" in url: return []
    raise AssertionError("unexpected address " + url)
RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel><item><title>Globex hit by cyberattack - The Paper</title><link>https://news.google.com/a</link>
<pubDate>%s</pubDate></item><item><title>Markets close higher - The Paper</title><link>https://news.google.com/b</link></item></channel></rss>""" % datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT").encode()
run.jget, run.fetch = fake_jget, lambda url, headers=None, **kw: RSS
run.ransomlook(); run.ransom_history()
items, note = run.ransomware()
check(len(items) == 701 and len({i["id"] for i in items}) == 701, f"all trackers merged, well past 100, ids unique ({len(items)})")
blob = json.dumps(items)
check(".onion" not in blob and "s.png" not in blob, "no leak-site address or screenshot is kept")
check(any(i["m"]["trackers"] == ["RansomLook", "ransomware.live"] for i in items) and any(i["m"]["plink"].startswith("https://www.ransomware.live/") for i in items), "cross-tracker merge and the victim page link")
run.jget = lambda *a_, **k: (_ for _ in ()).throw(ConnectionError("down"))
items2, note2 = run.ransomware()
check(len(items2) == 701 and "did not answer" in note2, "when ransomware.live is down the archive still answers")
run.jget = fake_jget

run.WATCH.add("Globex", "globex.example")
run.HIBP_ALL[:] = [{"Title": "Globex", "Domain": "globex.example", "Name": "Globex", "AddedDate": "2020-01-02T00:00:00Z", "BreachDate": "2019-12-01", "PwnCount": 1234}]
run.watch_run()
v = run.watch_view([], [])
c = v["companies"][0]
check((c["claims"], c["breaches"], c["news"]) == (1, 1, 1), f"claim, breach and headline found without searching by hand ({c})")
check(all("Unrelated" not in h["title"] and "Markets" not in h["title"] for h in v["hits"]), "unrelated results are left out")
d = run.dossier("Globex", "globex.example")
check({h["kind"] for h in d["hits"]} == {"claim", "breach", "news"} and d["pivots"], "the research view gathers all three plus links")
run.ITEMS["Ransomware victims"] = items; run.publish(); payload = run.STATE["obj"]
check(len(payload["ransom"]) > 150 and payload["watch"]["companies"][0]["name"] == "Globex", "the browser receives the long list and the watchlist")

# ── web routes ──
srv = run.Server(("127.0.0.1", 0), run.H); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
def req(method, path, headers=None, body=None):
    h = http.client.HTTPConnection("127.0.0.1", port, timeout=20)
    h.request(method, path, body=body, headers=headers or {})
    r = h.getresponse(); return r.status, r.read(), r
st, _, r = req("POST", "/login", {"Content-Type": "application/x-www-form-urlencoded"}, "code=unit-test-passphrase")
cookie = (r.getheader("Set-Cookie") or "").split(";")[0]
X = {"X-Requested-With": "secdash", "Cookie": cookie}
add = json.dumps({"op": "add", "name": "Initech", "domain": "initech.example"})
check(req("GET", "/api/company?name=Globex", {"X-Requested-With": "secdash"})[0] == 401 and req("POST", "/api/watch", {"X-Requested-With": "secdash"}, add)[0] == 403, "research and watchlist need the access code")
check(req("GET", "/api/company?name=Globex", {"Cookie": cookie})[0] == 403 and req("POST", "/api/watch", {"Cookie": cookie}, add)[0] == 403, "and the request header other websites cannot send")
check(req("POST", "/api/watch", X, add)[0] == 200 and any(e["name"] == "Initech" for e in run.WATCH.all()), "a company can be added")
check(req("POST", "/api/watch", X, add)[0] == 400 and req("POST", "/api/watch", X, "[1]")[0] == 400 and req("GET", "/api/company?name=ab", X)[0] == 400, "bad requests are refused")
st, body, _ = req("GET", "/api/company?name=Globex&domain=globex.example", X)
check(st == 200 and json.loads(body)["hits"], "the research route answers")
check(req("POST", "/api/watch", X, json.dumps({"op": "remove", "name": "Initech"}))[0] == 200 and len(run.WATCH.all()) == 1, "and removed again")
srv.shutdown()
print("\nALL PASS" if ok else "\nSOMETHING FAILED"); sys.exit(0 if ok else 1)
