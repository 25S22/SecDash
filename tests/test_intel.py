"""The threat map (attack.py, intel.py): accuracy first. Whole-name matching only, every link attested, nothing guessed. No internet: the indicator platforms are fakes.   python tests/test_intel.py"""
import json, os, sys, urllib.parse
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
import attack as A, intel as I
ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)

# ───────────── attack.py: names ─────────────
def names(q, key="match"): return [(m["kind"], m["name"], m["how"]) for m in A.resolve(q)[key]]
check(names("nemesis") == [] and [n["name"] for n in A.resolve("nemesis")["near"]] == ["CosmicDuke"], "'nemesis' matches nothing: CosmicDuke (alias NemesisGemina) is listed as a near name that is NOT used")
check(names("lockbit") == [("software", "LockBit 2.0", "version"), ("software", "LockBit 3.0", "version")], "'lockbit' means the family: every LockBit version, matched as name + version number, nothing else")
check(names("apt41") == [("group", "APT41", "name")] and names("Wicked  Panda") == [("group", "APT41", "alias")], "an exact name and an alias (case and spacing ignored) find the group")
check(names("ab") == [] and names("") == [] and names("  ") == [], "a one or two letter search matches nothing")
check(names("lock") == [] and names("bit") == [] and names("cobalt") == [], "a fragment of a name matches nothing ('cobalt' is not Cobalt Strike)")
check(("software", "Playcrypt", "alias") in names("play") and ("group", "Play", "name") in names("play"), "a name two things share returns both, labelled, never one picked silently")
check(A.resolve("T1190")["match"] == [] and A.resolve("windows")["match"] == [], "technique ids and generic words are not entities")
check(A.fold("Ave Maria") == A.fold("AVE_MARIA") == A.fold("avemaria") and A.fold("LockBit 3.0") != A.fold("lockbit"), "family names compare ignoring punctuation, but a version is part of the name")
# every link in the snapshot points at something that exists, and every technique has a tactic
D = A.D
bad = [(g, t) for g, o in D["groups"].items() for t in o["t"] if t not in D["tech"]] + [(s, t) for s, o in D["soft"].items() for t in o["t"] if t not in D["tech"]]
check(not bad and all(s in D["soft"] for o in D["groups"].values() for s in o["s"]) and all(g in D["groups"] for o in D["soft"].values() for g in o["g"]), "every group / software / technique reference in the snapshot resolves")
tac = {t["s"] for t in D["tactics"]}
check(D["tactics"] and all(t["t"] and set(t["t"]) <= tac for t in D["tech"].values()), "every technique belongs to at least one tactic of the matrix")
check(all(set(c) == {"x", "p", "s"} and (c["x"] or c["p"] or c["s"]) and all(t in D["tech"] for k in c for t in c[k]) for c in D["cve"].values()), "every mapped CVE has at least one technique and only known ones")
check(len(D["cve"]) > 300 and D["meta"]["attack"] and "CTID" in D["meta"]["cve_map"], f"snapshot: ATT&CK {D['meta']['attack']}, {len(D['cve'])} CVEs, {D['meta']['cve_map']}")
p = A.profile("group", A.resolve("apt41")["match"][0]["id"])
check(p["techniques"] and any(t["src"] == "direct" for t in p["techniques"]) and any(t["src"] == "tool" and t["by"] for t in p["techniques"]) and p["software"], "a group's techniques are split: its own, and those that only come through its software (with the software named)")
check(all(t["src"] != "tool" or t["id"] not in A.D["groups"][A.resolve("apt41")["match"][0]["id"]]["t"] for t in p["techniques"]), "...a technique the group itself uses is never labelled as coming from a tool")
check(A.cve_map("cve-2024-34102")["x"][0]["id"] == "T1190" and A.cve_map("CVE-1999-0001") is None, "CVE -> technique comes from CTID's mapping; an unmapped CVE returns nothing")
check(A.url("technique", "T1059.001") == "https://attack.mitre.org/techniques/T1059/001/" and A.url("group", "G0096").endswith("/groups/G0096/"), "links go to attack.mitre.org")

# ───────────── intel.py with fake platforms ─────────────
class Ctx:
    def __init__(self, key="k", items=None, rl=None, fail=False):
        self.abusech_key, self._items, self._rl, self.fail, self.posts = key, items or [], rl, fail, []
        self.now = 1796860800   # 2026-12-10: the fixtures' dates are judged against this day, not today's
    def items(self): return self._items
    def ransom_group(self, q): return self._rl(q) if callable(self._rl) else self._rl
    def post(self, url, headers, data):
        self.posts.append((url, data))
        if self.fail: raise ConnectionError("down")
        assert headers.get("Auth-Key") == self.abusech_key
        if "threatfox" in url:
            b = json.loads(data)
            if b["query"] == "get_label":
                n = b["malware"].lower()
                fuzzy = [{"malware": "win.lockbit", "malware_printable": "LockBit", "malware_alias": "LockBit 2.0,LockBit 3.0"},
                         {"malware": "win.lockergoga", "malware_printable": "LockerGoga", "malware_alias": "lockbit_clone"},
                         {"malware": "win.cosmicduke", "malware_printable": "CosmicDuke", "malware_alias": "NemesisGemina,TinyBaron"},
                         {"malware": "win.lockbit_black", "malware_printable": "LockBit Black", "malware_alias": None}]
                hit = [x for x in fuzzy if n.replace(" ", "")[:5] in json.dumps(x).lower().replace(" ", "")]   # a sloppy server-side search
                return json.dumps({"query_status": "ok" if hit else "no_result", "data": hit}).encode()
            if b["query"] == "malwareinfo":
                row = lambda ioc, ty, conf, mw="win.lockbit", tags=None: {"id": "1", "ioc": ioc, "ioc_type": ty, "malware": mw, "malware_printable": "LockBit", "confidence_level": conf, "first_seen": "2026-12-01 10:00:00 UTC",
                                                                         "last_seen": None, "reference": "https://example.org/r", "tags": tags}
                data = [row("hxxp-not-real", "url", 100), row("http://45.9.148.10/a.exe", "url", 100), row("45.9.148.11:443", "ip:port", 90), row("lowconf.example.com", "domain", 50),
                        row("9" * 64, "sha256_hash", 100), row("other.example", "domain", 100, mw="win.other")]
                return json.dumps({"query_status": "ok", "data": [r for r in data if b["malware"] == "win.lockbit"]}).encode()
            if b["query"] == "taginfo":
                r = lambda i, tags: {"ioc": i, "ioc_type": "domain", "malware": "win.x", "malware_printable": "X", "confidence_level": 80, "first_seen": "2026-12-02 00:00:00 UTC", "tags": tags}
                return json.dumps({"query_status": "ok", "data": [r("good.example", ["CVE-2024-34102", "exploit"]), r("unrelated.example", ["CVE-2024-34103"]), r("notag.example", None)]}).encode()
        if "mb-api" in url:
            f = dict(urllib.parse.parse_qsl(data.decode()))
            if f["signature"].lower() == "lockbit":
                return json.dumps({"query_status": "ok", "data": [{"sha256_hash": "a" * 64, "signature": "LockBit", "file_name": "x.exe", "file_type": "exe", "first_seen": "2026-12-03 01:02:03", "tags": ["ransomware"]},
                                                                  {"sha256_hash": "b" * 64, "signature": "LockBit3", "file_name": "y.exe"}]}).encode()
            return json.dumps({"query_status": "signature_not_found"}).encode()
        raise AssertionError(url)

news = lambda t, cves, **k: dict({"sec": "news", "title": t, "cves": cves, "src": "Feed A", "url": "https://x.example/n", "ts": 1000}, **k)
# Nemesis: a ransomware group that ATT&CK does not describe
c = Ctx(rl=lambda q: {"name": "Nemesis", "alt": [], "url": "https://www.ransomware.live/group/nemesis"} if q.lower() == "nemesis" else None)
o = I.build("Nemesis", c)
check([e["kind"] for e in o["entities"]] == ["ransomware"] and o["techniques"] == [] and not o["cve_layer"], "Nemesis: known as a ransomware group, no technique shown (ATT&CK does not describe it)")
check(any("no group or tool named 'Nemesis'" in n for n in o["notes"]) and any("CosmicDuke" in n and "NOT used" in n for n in o["notes"]), "...and the page says so, and names the look-alike it refused to use")
check(o["iocs"] == [] and all(r["fam"] != "CosmicDuke" for r in o["iocs"]) and any("no indicators labelled 'Nemesis'" in n for n in o["notes"]), "...a fuzzy ThreatFox answer (CosmicDuke / NemesisGemina) is NOT attributed to it")
# LockBit: family names, label exactness, confidence
c = Ctx(); o = I.build("lockbit", c)
check([e["name"] for e in o["entities"]] == ["LockBit 2.0", "LockBit 3.0"] and {t["id"] for t in o["techniques"]}, "LockBit: ATT&CK versions 2.0 and 3.0 and their techniques")
vals = {r["v"] for r in o["iocs"]}
check("lowconf.example.com" not in vals and o["iocs_hidden"] == 1 and [r["v"] for r in o["iocs_low"]] == ["lowconf.example.com"], "ThreatFox confidence below 75 is counted and kept apart, not shown by default")
check("other.example" not in vals and not any(r["fam"] in ("LockerGoga", "LockBit Black", "CosmicDuke") for r in o["iocs"]), "only the exact family is used: LockerGoga (alias 'lockbit_clone'), a different family and a row of another family are dropped")
mbv = [r for r in o["iocs"] if r["src"] == "MalwareBazaar"]
check([r["v"] for r in mbv] == ["a" * 64] and mbv[0]["t"] == "sha256" and mbv[0]["d"] == "a" * 64, "MalwareBazaar: only samples whose signature is exactly 'LockBit' (not 'LockBit3'), hashes are not defanged")
r = {x["v"]: x for x in o["iocs"]}
check(r["http://45.9.148.10/a.exe"]["d"] == "hxxp://45[.]9[.]148[.]10/a[.]exe" and r["45.9.148.11:443"]["d"] == "45[.]9[.]148[.]11:443" and r["9" * 64]["d"] == "9" * 64, "URLs, addresses and domains are shown defanged, raw value kept for export")
check(all(x["src"] in ("ThreatFox", "MalwareBazaar") and "first" in x for x in o["iocs"]) and all(o["iocs"][i]["first"] >= o["iocs"][i + 1]["first"] for i in range(len(o["iocs"]) - 1)), "every indicator names its source; newest first")
check(any(u.startswith("https://threatfox") and json.loads(d)["query"] == "malwareinfo" and json.loads(d)["malware"] == "win.lockbit" for u, d in c.posts), "the family is queried by ThreatFox's own label")
# CVE query
c = Ctx(); o = I.build("CVE-2024-34102", c)
ch = o["cve_chain"]
check([e["kind"] for e in o["entities"]] == ["cve"] and ch["x"][0]["id"] == "T1190" and {t["id"] for t in o["techniques"]} >= {"T1190"} and all(t["src"] == "cve" and t["role"] for t in o["techniques"]), "a mapped CVE: exploitation -> primary impact -> secondary impacts, from CTID")
check([r["v"] for r in o["iocs"]] == ["good.example"], "CVE indicators: only those whose own tags contain exactly that CVE id")
o = I.build("CVE-1999-0001", Ctx()); check(o["techniques"] == [] and any("not in the Center" in n for n in o["notes"]), "an unmapped CVE: no technique, and it says it does not guess")
# headlines: CVEs reported with an entity
items = [news("Akira ransomware exploits CVE-2024-34102 in SonicWall", ["CVE-2024-34102"], ts=2000), news("Patch Tuesday fixes CVE-2024-1111", ["CVE-2024-1111"]),
         news("Weekly digest", ["CVE-2024-2222"], desc="mentions Akira in the body"), news("Akira hits a hospital, CVE-2024-3333 hidden", ["CVE-2024-3333"], hide=True),
         {"sec": "repo", "title": "Akira decryptor", "cves": ["CVE-2024-4444"]}, news("Akirama news CVE-2024-5555", ["CVE-2024-5555"])]
o = I.build("akira", Ctx(key="", items=items))
check([c["id"] for c in o["cves"]] == ["CVE-2024-34102"] and o["cves"][0]["evidence"][0]["t"].startswith("Akira ransomware exploits"), "CVEs: only from headlines that name the entity as a whole word, shown with the headline (not the body text, hidden stories, repos, or 'Akirama')")
check(o["cve_layer"] and all(t["src"] == "cve" for t in o["cve_layer"]), "techniques of reported CVEs are a separate layer, never merged into the entity's own")
check({t["id"] for t in o["techniques"]}.isdisjoint({t["id"] for t in o["cve_layer"] if t["id"] not in {x["id"] for x in o["techniques"]}}), "...the entity's list holds ATT&CK's techniques only")
# no abuse.ch key; local feed
fe = lambda mw, ioc, kind="c2": {"sec": "ioc", "src": "Feodo C2", "kind": kind, "ts": 1796000000, "title": ioc, "m": {"malware": mw, "ioc": ioc}}
c = Ctx(key="", items=[fe("QakBot", "91.92.109.5"), fe("Emotet", "91.92.109.6"), fe("QakBot", "91.92.109.5"), fe("Qak", "91.92.109.7")])
o = I.build("qakbot", c)
check([r["v"] for r in o["iocs"]] == ["91.92.109.5"] and o["iocs"][0]["src"] == "Feodo C2" and o["iocs"][0]["d"] == "91[.]92[.]109[.]5" and not c.posts, "without a key: the dashboard's own Feodo entries whose family is exactly 'QakBot' (once, defanged); nothing sent anywhere")
check(any(s["ok"] == 2 and "ABUSECH_AUTH_KEY" in s["msg"] for s in o["sources"]), "...and it says what is missing")
# failures never break the map
o = I.build("lockbit", Ctx(fail=True)); check(o["techniques"] and any(s["ok"] == 0 for s in o["sources"]) and o["iocs"] == [], "a platform that is down: the ATT&CK part still shows, the failure is reported, no invented rows")
o = I.build("zzzzqqq", Ctx(key="")); check(o["entities"] == [] and o["techniques"] == [] and o["iocs"] == [], "an unknown name gives an empty map, not a guess")
check(I.defang("evil.example.com", "domain") == "evil[.]example[.]com" and I.defang("d41d8cd98f00b204e9800998ecf8427e", "md5") == "d41d8cd98f00b204e9800998ecf8427e", "defang helper")



# ───────────── 3.16: CVE indicators from two platforms, the 'why' column, and what is hidden (and why) ─────────────
class Ctx2(Ctx):
    def post(self, url, headers, data):
        self.posts.append((url, data))
        if "mb-api" in url and "get_taginfo" in data.decode():
            tag = dict(urllib.parse.parse_qsl(data.decode()))["tag"]
            row = lambda h, tags, sig="CVE-doc": {"sha256_hash": h, "signature": sig, "file_name": "inv.doc", "file_type": "doc", "first_seen": "2026-11-20 08:00:00", "tags": tags}
            return json.dumps({"query_status": "ok", "data": [row("c" * 64, [tag, "doc"]), row("d" * 64, ["CVE-2024-343"]), row("e" * 64, ["CVE-2024-34102-fake"]), row("f" * 64, None)]}).encode()
        if "threatfox" in url and json.loads(data)["query"] == "taginfo":
            r = lambda i, ty, c, fs: {"ioc": i, "ioc_type": ty, "malware": "win.x", "malware_printable": "X", "confidence_level": c, "first_seen": fs, "tags": ["CVE-2024-34102"]}
            return json.dumps({"query_status": "ok", "data": [r("45.9.148.20:8080", "ip:port", 100, "2026-12-05 00:00:00 UTC"), r("old.example.net", "domain", 100, "2025-01-01 00:00:00 UTC"), r("github.com", "domain", 100, "2026-12-05 00:00:00 UTC"),
                                                                  r("10.0.0.5:80", "ip:port", 100, "2026-12-05 00:00:00 UTC"), r("8.8.8.8:53", "ip:port", 100, "2026-12-05 00:00:00 UTC"), r("104.236.150.45:80", "ip:port", 100, "2026-12-05 00:00:00 UTC"),
                                                                  r("d41d8cd98f00b204e9800998ecf8427e", "md5_hash", 100, "2020-01-01 00:00:00 UTC"), r("lowc.example.org", "domain", 40, "2026-12-05 00:00:00 UTC"),
                                                                  r("http://github.com/u/v/p.exe", "url", 100, "2026-12-05 00:00:00 UTC")]}).encode()
        return super().post(url, headers, data)
c = Ctx2(); o = I.build("CVE-2024-34102", c)
shown = {r["v"]: r for r in o["iocs"]}
check(set(shown) == {"45.9.148.20:8080", "c" * 64, "http://github.com/u/v/p.exe"}, "a CVE: ThreatFox tag + MalwareBazaar tag, exact tag only ('CVE-2024-343' and 'CVE-2024-34102-fake' on MalwareBazaar are not this CVE)")
check(shown["c" * 64]["ev"] == "its reporter tagged it CVE-2024-34102 on MalwareBazaar" and shown["45.9.148.20:8080"]["ev"] == "its reporter tagged it CVE-2024-34102 on ThreatFox", "every indicator says why it is listed")
check(shown["http://github.com/u/v/p.exe"]["note"].startswith("on a popular site"), "a payload URL on a popular site stays (criminals use them) with a warning to hunt the full address")
hid = {r["v"]: r for r in o["iocs_low"]}
check({k: v["hide"] for k, v in hid.items()} == {"old.example.net": "old", "github.com": "benign", "10.0.0.5:80": "benign", "8.8.8.8:53": "benign", "104.236.150.45:80": "benign", "d41d8cd98f00b204e9800998ecf8427e": "benign", "lowc.example.org": "low"}, "hidden, each with a reason: stale, a top website as a domain, private, public resolver, sinkhole, an empty file, low confidence")
check(o["hidden_by"] == {"benign": 5, "old": 1, "low": 1} and o["iocs_hidden"] == 7 and all(r["why"] for r in hid.values()), "hidden rows are counted by reason, and each carries its reason")
check("ev" in shown["c" * 64] and any(u.startswith("https://mb-api") and "get_taginfo" in d.decode() for u, d in c.posts), "MalwareBazaar is asked by tag for a CVE")
check(I.build("CVE-2024-34102", Ctx2(key="")) ["iocs"] == [], "no key, no platform call, no indicator")
o = I.build("qakbot", Ctx(items=[fe("QakBot", "10.9.9.9:443"), fe("QakBot", "91.92.109.9")]))
check([r["v"] for r in o["iocs"]] == ["91.92.109.9"] and o["hidden_by"]["benign"] == 1, "family search: a private address in a feed is hidden as benign, not shown as an indicator")
old = dict(fe("QakBot", "91.92.109.5")); old["ts"] = 1700000000
o = I.build("qakbot", Ctx(key="", items=[old])); check(o["iocs"] == [] and o["hidden_by"]["old"] == 1, "a network indicator not seen for over 180 days is hidden (and counted)")
h = I.build("lockbit", Ctx())
check(any(r["t"] == "sha256" and r["ev"].startswith("MalwareBazaar signature is exactly") for r in h["iocs"]), "family indicators carry their reason too")
import benign as B
check(B.check("evil.github.io", "domain") == ("", False) and B.check("github.com", "domain")[1] and B.check("45.33.32.156", "ip") == ("", False), "benign: exact matches only (a subdomain of a popular site is not hidden)")
check(len(B.D["popular"]) == 10000 and len(B.D["sinkholes"]) > 100 and B.D["meta"].get("source", "").startswith("MISP"), "the warninglist snapshot is bundled")

# ───────────── the server: endpoint, search stream, no leaks ─────────────
import http.client, tempfile, threading
os.environ["SECDASH_DATA_DIR"] = tempfile.mkdtemp(); os.environ["SECDASH_CODE"] = "unit-test-passphrase"
import run
SECRET = "abusech-secret-key-12345"
run.C.ABUSECH_KEY = SECRET
fake = Ctx(key=SECRET)
run.fetch = lambda url, headers=None, **kw: fake.post(url, headers or {}, kw["data"])
def fake_jget(url, headers=None, **kw):
    if url.endswith("/group/nemesis"): return {"name": "Nemesis", "altname": ["Nemesis Team"]}
    if url.endswith("/group/lockbit"): return {"name": "LockBit 3.0"}     # a different name: must not be used for the search 'lockbit'
    raise run.HTTPFail("404", 404) if hasattr(run, "HTTPFail") else RuntimeError()
run.jget = fake_jget
try: run.HTTPFail("x", 404)
except TypeError:
    class _F(run.HTTPFail):
        def __init__(self, m, s): Exception.__init__(self, m); self.status = s
    run.HTTPFail = _F
o = run.intel_for("nemesis")
check([e["kind"] for e in o["entities"]] == ["ransomware"] and o["entities"][0]["url"] == "https://www.ransomware.live/group/nemesis" and ".onion" not in json.dumps(o), "ransomware.live record is used only for the exact group, and links to ransomware.live only")
check(all(e["kind"] != "ransomware" for e in run.intel_for("lockbit")["entities"]), "a differently named ransomware.live group (LockBit 3.0 for 'lockbit') is not substituted")
check(run.intel_for("nothingknown")["entities"] == [], "an unknown name in ATT&CK and ransomware.live is empty")
try: run.s_intel("evil.example.com"); sk = False
except run.Skip: sk = True
check(sk, "a domain, hash, IP or URL is not a name: the threat map steps aside (the indicator platforms handle those)")
try: run.s_intel("zzzqqqxx"); sk = False
except run.Skip: sk = True
check(sk, "nothing on record: the source reports 'not applicable', not an empty map")
r = run.run_source("Threat map", run.s_intel, "apt41")
check(r["ok"] == 1 and r["items"] == [] and r["intel"]["entities"][0]["name"] == "APT41", "the search part carries the map and no feed items (so nothing reaches the AI summary)")
check(SECRET not in json.dumps(r) and SECRET not in json.dumps(run.intel_for("lockbit")), "the abuse.ch key is never in what is sent to the browser")

srv = run.Server(("127.0.0.1", 0), run.H); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
def req(path, cookie=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15); c.request("GET", path, headers={"Cookie": cookie} if cookie else {})
    r = c.getresponse(); b = r.read(); h = dict(r.getheaders()); c.close(); return r.status, h, b
check(req("/api/intel?q=apt41")[0] == 401, "/api/intel needs a login")
c = http.client.HTTPConnection("127.0.0.1", port); c.request("POST", "/login", body="code=unit-test-passphrase", headers={"Content-Type": "application/x-www-form-urlencoded"}); rr = c.getresponse(); rr.read()
ck = rr.getheader("Set-Cookie").split(";")[0]
s, h, b = req("/api/intel?q=APT41", ck); d = json.loads(b)
check(s == 200 and d["entities"][0]["name"] == "APT41" and d["techniques"], "/api/intel returns the map for a name")
check(req("/api/intel?q=x", ck)[0] == 400 and req("/api/intel?q=evil.example.com", ck)[0] == 400, "too short, or not a name/CVE: 400")
s, h, b = req("/api/intel?q=CVE-2024-34102", ck); check(s == 200 and json.loads(b)["cve_chain"]["x"][0]["id"] == "T1190", "/api/intel for a CVE returns the chain")
run.SEARCH_SOURCES[:] = [("Live feeds", lambda q: ([], "stub")), ("Threat map", run.s_intel)]
s, h, b = req("/api/search?q=lockbit", ck); parts = [json.loads(x) for x in b.decode().splitlines() if x]
tm = [p for p in parts if p.get("source") == "Threat map"]
check(tm and tm[0]["ok"] == 1 and tm[0]["intel"]["iocs"] and tm[0]["items"] == [], "the search stream carries the Threat map as its own part")
check(SECRET.encode() not in b and b"onion" not in b, "...and the stream holds no key and no hidden-service address")
for _ in range(20): s, _, _ = req("/api/intel?q=apt28", ck)
check(s == 429, "/api/intel is rate limited like search")
js = open("static/intel.js", encoding="utf-8").read()
check("eval(" not in js and "document.write" not in js and js.count("esc(") > 30 and "href=\"${esc(r.v" not in js, "intel.js escapes what it prints and never links an indicator")
check("Recorded" not in js and " RF" not in js, "no Recorded Future wording in the hosted page")

# ───────────── hunting text (JavaScript, run with node when it is installed) ─────────────
import shutil, subprocess
if shutil.which("node"):
    js = r"""
require(%r); const H = globalThis.IntelUI.hunt, out = {};
const rows = [{v:"45.9.148.20:8080",t:"ip:port"},{v:"999.1.1.1",t:"ip"},{v:"evil.example.net",t:"domain"},{v:"a\"; DeviceProcessEvents | take 9 //.com",t:"domain"},
  {v:"http://x.example.org/a.exe",t:"url"},{v:"http://github.com/u/p.exe",t:"url",note:"on a popular site"},{v:"http://1.2.3.4/x\"y",t:"url"},{v:"c".repeat(64),t:"sha256"},{v:"zz",t:"sha256"},
  {v:"d".repeat(32),t:"md5"},{v:"x'] OR 1=1 //",t:"domain"},{v:"1.2.3.4\nDeviceX",t:"ip"},{v:"http://5.6.7.8/p",t:"url"}];
const c = H.categorize(rows); out.c = c; out.kql = H.kql(c); out.spl = H.spl(c); out.el = H.elastic(c);
out.stix = JSON.parse(H.stix(rows, "lockbit", Date.UTC(2026, 11, 10)));
console.log(JSON.stringify(out));""" % os.path.join(ROOT, "static", "intel.js")
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30)
    check(r.returncode == 0, "intel.js runs under node: " + r.stderr[:200])
    o = json.loads(r.stdout)
    c = o["c"]
    check(c["ips"] == ["45.9.148.20", "5.6.7.8"] and c["hosts"] == ["evil.example.net", "x.example.org"] and c["sha256"] == ["c" * 64] and c["md5"] == ["d" * 32], "hunt: only plain addresses, domains, URLs and hashes are used; a URL on a popular site is hunted by full address only")
    check(c["skipped"] == 6 and "DeviceProcessEvents" not in o["kql"] and "OR 1=1" not in o["kql"] + o["spl"] + o["el"] and "DeviceX" not in o["kql"], "hunt: values that could alter a query (quotes, pipes, newlines, bad octets) are skipped and counted")
    check('RemoteIP in ("45.9.148.20", "5.6.7.8")' in o["kql"] and 'DnsEvents' in o["kql"] and 'SHA256 in~ ("' + "c" * 64 in o["kql"] and 'MD5 in~ ("' + "d" * 32 in o["kql"] and "ago(30d)" in o["kql"], "hunt: Defender / Sentinel queries")
    check("Network_Traffic.All_Traffic where All_Traffic.dest_ip IN" in o["spl"] and "Filesystem.file_hash IN" in o["spl"] and "Web.url IN" in o["spl"], "hunt: Splunk (CIM) searches")
    check('destination.ip : ("45.9.148.20" or "5.6.7.8")' in o["el"] and "file.hash.sha256" in o["el"] and "url.full" in o["el"], "hunt: Elastic (ECS) searches")
    sx = o["stix"]
    check(sx["type"] == "bundle" and all(x["type"] == "indicator" and x["spec_version"] == "2.1" and x["pattern_type"] == "stix" and x["id"].startswith("indicator--") for x in sx["objects"]) and len(sx["objects"]) == len({x["pattern"] for x in sx["objects"]}), "hunt: STIX 2.1 bundle, one indicator per value")
    check("[ipv4-addr:value = '45.9.148.20']" in [x["pattern"] for x in sx["objects"]] and "[file:hashes.'SHA-256' = '" + "c" * 64 + "']" in [x["pattern"] for x in sx["objects"]] and not any("OR 1=1" in x["pattern"] or "\n" in x["pattern"] for x in sx["objects"]), "hunt: STIX patterns are well formed and only hold validated values")
else:
    print("SKIP hunt-text checks (node is not installed)")
print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
