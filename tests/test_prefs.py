"""Feeds manager and noise-control tests (no internet): prefs validation and SSRF guard, redirects, feed list after your edits, Act now / Watch / FYI tiers and their reasons,
hidden stories and muted words, per-feed statistics, repo categories, persistence, OPML, and the HTTP endpoints.   python tests/test_prefs.py"""
import http.client, json, os, sys, tempfile, threading, time, xml.etree.ElementTree as ET
from email.utils import formatdate
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
DATA = tempfile.mkdtemp()
os.environ["SECDASH_DATA_DIR"] = DATA; os.environ["SECDASH_CODE"] = "unit-test-passphrase"; os.environ.pop("GEMINI_API_KEY", None)
import prefs as PF, run
REAL_REQUEST_CHECKED = run.request_checked   # the tests below swap the network functions for fakes

ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)
def refuses(fn, *a, **k):
    try: fn(*a, **k); return False
    except PF.PrefError: return True

NOW = int(time.time())
BUILTIN = {"Feed A": {"url": "https://8.8.8.8/a.xml", "tags": []}, "Feed B": {"url": "https://8.8.4.4/b.xml", "tags": ["in", "fin"]}}
def fresh(data=None): return PF.Prefs(data, BUILTIN, ["Hacker News"])
def news(title, desc="", src="Feed A", t=None, ft=(), url=None):
    return run.mk("news", src, "news", title, url or f"https://example.test/{abs(hash((title, src)))}", t or NOW - 60, desc, ft=list(ft))
def enr(it): return run.enrich(it)

# ───────────── addresses: the server fetches what a person types, so private ones are refused ─────────────
bad = ["http://127.0.0.1/x", "http://[::1]/x", "http://10.0.0.5/f", "http://192.168.1.1/f", "http://169.254.169.254/latest/meta-data/", "http://[::ffff:127.0.0.1]/x",
       "http://0.0.0.0/x", "http://100.64.0.1/x", "http://localhost/x", "http://127.1/x", "http://2130706433/x"]
check(all(refuses(PF.check_url, u) for u in bad), "private, loopback, link-local, metadata and 'odd spelling' addresses are refused (with a lookup)")
check(all(refuses(PF.check_url, u, False, False) for u in bad[:8]), "...literal private addresses are refused even without a lookup (the import path)")
check(all(refuses(PF.check_url, u) for u in ["ftp://8.8.8.8/x", "javascript:alert(1)", "https://user:pw@8.8.8.8/x", "https://8.8.8.8:99999/x", "https://8.8.8.8/a b", "", "   ", "http://", "x" * 600]),
      "other schemes, credentials in the address, a bad port, spaces, empty and over-long addresses are refused")
check(PF.check_url("https://8.8.8.8:8443/feed.xml") == "https://8.8.8.8:8443/feed.xml", "a public address passes")
check(PF.check_url("http://127.0.0.1:9000/feed", allow_private=True) == "http://127.0.0.1:9000/feed", "SECDASH_FEEDS_ALLOW_PRIVATE lets an intranet feed through")

# ───────────── prefs: changes ─────────────
p = fresh()
p.add("My feed", "https://8.8.8.8/f.xml", ["in"], 4)
check(refuses(p.add, "my FEED", "https://8.8.4.4/g.xml"), "a name is unique, ignoring case")
check(refuses(p.add, "Other", "https://8.8.8.8/f.xml"), "...and so is an address (also against the built-in feeds)")
check(refuses(p.add, "Third", "https://8.8.4.4/b.xml"), "...built-in addresses count too")
check(refuses(p.add, "Feed A", "https://1.1.1.1/x"), "a custom feed cannot reuse a built-in name")
check(refuses(p.add, "Bad", "https://1.1.1.1/x", ["nope"]) and refuses(p.add, "Bad", "https://1.1.1.1/x", [], 99) and refuses(p.add, "Bad", "https://1.1.1.1/x", [], True) and refuses(p.add, "", "https://1.1.1.1/x"),
      "unknown tags, a weight out of range (or a boolean) and an empty name are refused")
p.edit("Feed A", url="https://1.1.1.1/new.xml", tags=["gen"], w=-4)
check(p.to_json()["edit"]["Feed A"] == {"url": "https://1.1.1.1/new.xml", "tags": ["gen"], "w": -4} and p.weight("Feed A") == -4, "a built-in feed's address, tags and weight can be changed")
p.edit("Feed A", url="https://8.8.8.8/a.xml", tags=[], w=0)
check("Feed A" not in p.to_json()["edit"], "putting every field back to the default removes the override")
check(refuses(p.edit, "Feed A", newname="Renamed"), "a built-in feed keeps its name")
p.edit("My feed", newname="Renamed", w=8); p.set_on("Renamed", False); p.edit("Renamed", newname="Again")
check([c["name"] for c in p.to_json()["custom"]] == ["Again"] and p.is_off("Again") and not p.is_off("Renamed") and p.weight("Again") == 8, "a custom feed can be renamed; its on/off state and weight follow")
check(refuses(p.edit, "Nope", w=1) and refuses(p.edit, "Hacker News", w=1), "unknown feeds and non-RSS sources cannot be edited")
p.set_on("Hacker News", False); p.set_on("Feed B", False)
check(p.off_set() == {"Hacker News", "Feed B", "Again"} and refuses(p.set_on, "Nope", False), "feeds (and Hacker News) can be switched off; unknown names are refused")
p.set_on("Feed B", True)
check(refuses(p.delete, "Feed B") and refuses(p.delete, "Hacker News") and refuses(p.delete, "Nope"), "built-in feeds cannot be deleted")
p.delete("Again")
check(p.to_json()["custom"] == [] and "Again" not in p.off_set(), "a custom feed can be deleted (and forgotten everywhere)")
p.edit("Feed A", w=4); p.reset("Feed A")
check(p.weight("Feed A") == 0 and refuses(p.reset, "Nope"), "reset puts a built-in feed back to its default")

added, skipped = p.import_feeds([{"name": "One", "url": "https://1.1.1.1/1"}, {"name": "One", "url": "https://1.1.1.1/2"}, {"name": "Priv", "url": "http://10.0.0.1/x"},
                                 {"name": "Dup", "url": "https://1.1.1.1/1"}, "junk", {"url": "https://1.1.1.1/3"}, {"name": "Scheme", "url": "file:///etc/passwd"}])
names = [c["name"] for c in p.to_json()["custom"]]
check(added == 3 and names == ["One", "One (2)", "Imported feed"] and {n for n, _ in skipped} == {"Priv", "Dup", "Scheme"}, f"OPML import: duplicates renamed, private / duplicate / non-http addresses skipped ({names}, skipped {[n for n, _ in skipped]})")

p = fresh()
p.kw_add("  Crypto "); p.kw_add("crypto"); p.kw_add("Black Friday")
check(p.to_json()["kw"] == ["crypto", "black friday"] and refuses(p.kw_add, "x") and refuses(p.kw_add, "  "), "muted words: trimmed, lower-cased, no duplicates, at least 2 characters")
rx = p.kw_regex()
check(rx.search("Crypto exchange hacked") and rx.search("Black Friday deals") and not rx.search("Cryptography flaw in OpenSSL") and not rx.search("cryptocurrency scam"), "a muted word matches whole words only (not 'cryptography')")
p.kw_remove("CRYPTO"); check(p.kw_regex().search("crypto") is None and p.kw_regex().search("black friday deals"), "a word can be un-muted")
p.hide(["0123456789abcd", "zz", 5]); check(p.is_hidden("0123456789abcd") and not p.is_hidden("zz") and p.hidden_count() == 1, "hidden stories: only valid ids are kept")
p.unhide(["0123456789abcd"]); check(p.hidden_count() == 0, "...and can be restored")
big = fresh(); big.hide([f"{i:014x}" for i in range(PF.LIMIT["hide"] + 50)])
check(big.hidden_count() == PF.LIMIT["hide"], f"the hidden list is capped at {PF.LIMIT['hide']} (oldest forgotten)")

# the state file may be damaged or hand-edited: bad values are dropped, never trusted
dmg = fresh({"custom": [{"name": "Good", "url": "https://8.8.8.8/g", "tags": ["in"], "w": 3}, {"name": "Priv", "url": "http://127.0.0.1/x"}, {"name": "Feed A", "url": "https://1.1.1.1/z"}, {"name": "Bad", "url": "ftp://x"}, "junk", None],
             "off": ["Good", "Nope", 5, "Feed B"], "kw": ["Crypto ", "x", "crypto", 7, "a" * 80], "hide": {"0123456789abcd": NOW, "zz": NOW, "00000000000000": 1}, "edit": {"Feed A": {"url": "javascript:x", "w": 99}, "Gone": {"w": 1}, "Feed B": {"w": 4, "tags": ["in"]}}})
j = dmg.to_json()
check([c["name"] for c in j["custom"]] == ["Good"] and j["off"] == ["Feed B", "Good"] and j["kw"][0] == "crypto" and len(j["kw"]) == 2 and list(j["hide"]) == ["0123456789abcd"] and list(j["edit"]) == ["Feed B"],
      f"a damaged state file loads what is valid and drops the rest ({j['custom']}, {j['off']}, {j['kw'][:2]}, {list(j['hide'])}, {list(j['edit'])})")
check(fresh("garbage").to_json() == PF._empty() and fresh(None).to_json() == PF._empty(), "no data, or nonsense, gives an empty list")
check(fresh(dmg.to_json()).to_json() == j, "what is saved loads back identical")

# ───────────── the feed list after your changes, and how feeds are fetched ─────────────
run.PREFS = PF.Prefs(None, {f[0]: {"url": f[1], "tags": [t for t in (f[2].split() if len(f) > 2 else []) if t in PF.TAGS]} for f in [("Feed A", "https://8.8.8.8/a.xml"), ("Feed B", "https://8.8.4.4/b.xml", "in fin opt")]}, ["Hacker News"])
run.C.FEEDS = [("Feed A", "https://8.8.8.8/a.xml"), ("Feed B", "https://8.8.4.4/b.xml", "in fin opt")]; run.C.FEEDS_OFF = []
ef = {f[0]: f for f in run.effective_feeds()}
check(set(ef) == {"Feed A", "Feed B"} and ef["Feed B"][2] == "in fin opt" and not ef["Feed A"][3] and not ef["Feed B"][3], "untouched built-in feeds come through unchanged, with the trusted (config) fetch")
run.PREFS.edit("Feed B", url="https://1.1.1.1/b2.xml", tags=["gen"]); run.PREFS.add("Mine", "https://1.1.1.1/m.xml", ["in"]); run.PREFS.set_on("Feed A", False)
ef = {f[0]: f for f in run.effective_feeds()}
check(set(ef) == {"Feed B", "Mine"} and ef["Feed B"][1] == "https://1.1.1.1/b2.xml" and ef["Feed B"][2].split() == ["opt", "gen"] and ef["Feed B"][3] and ef["Mine"][3] and ef["Mine"][2] == "in",
      "switched-off feeds are gone, edited ones use the new address and tags (the built-in 'opt' flag is kept), typed-in addresses get the strict fetch")
run.C.FEEDS_OFF = ["Mine"]
check("Mine" not in {f[0] for f in run.effective_feeds()}, "FEEDS_OFF in config still applies")
run.C.FEEDS_OFF = []

RSS = lambda title: ('<?xml version="1.0"?><rss version="2.0"><channel><title>T</title>' + "".join(f"<item><title>{title} {i}</title><link>https://example.test/{title.replace(' ', '-')}-{i}</link><pubDate>{formatdate(NOW - 60 * i)}</pubDate><description>d</description></item>" for i in range(2)) + "</channel></rss>").encode()
calls = []
def fake(kind):
    def f(url, headers=None, **kw):
        calls.append((kind, url)); return 200, {}, RSS("Story from " + url.split("/")[-1])
    return f
run.request, run.request_checked = fake("trusted"), fake("strict")
run.FEED_CACHE.clear(); run.FEED_HEALTH.clear(); run.FEED_HEALTH["Feed A"] = {"ok": 0, "n": 0, "opt": False, "tags": [], "msg": "stale error", "ts": 1}
items, note = run.feeds()
check(sorted(calls) == [("strict", "https://1.1.1.1/b2.xml"), ("strict", "https://1.1.1.1/m.xml")] and len(items) == 4, f"only the active feeds are fetched, typed-in addresses with the strict fetch ({calls})")
check("Feed A" not in run.FEED_HEALTH, "a feed you switched off is no longer reported as failing")
# a 'not modified' answer reuses cached items: your tag edit must still apply
run.request_checked = lambda url, headers=None, **kw: (304, {}, b"")
run.PREFS.edit("Mine", tags=["gen"], newname="Mine2")
items, note = run.feeds()
m2 = [i for i in items if i["src"] == "Mine2"]
check(m2 and all(i["m"]["ft"] == ["gen"] for i in m2) and not any(i["src"] == "Mine" for i in items), "a tag edit and a rename apply at once, even when the feed answers 'not modified'")

# redirects: a public address that redirects to an internal one must not be followed
class Resp:
    def __init__(s, code, loc=None): s.status_code, s.headers = code, ({"Location": loc} if loc else {})
    def iter_content(s, n): yield b"<rss/>"
    def close(s): pass
hops = []
class FakeSession:
    def get(s, url, **kw):
        hops.append(url); assert kw.get("allow_redirects") is False
        return {"https://8.8.8.8/a": Resp(302, "http://127.0.0.1:8080/secret"), "https://8.8.8.8/b": Resp(302, "/c"), "https://8.8.8.8/c": Resp(200), "https://8.8.8.8/loop": Resp(302, "/loop")}[url]
real = run.SESSION; run.SESSION = FakeSession(); rc = REAL_REQUEST_CHECKED
def r_err(url):
    try: rc(url); return None
    except Exception as e: return e
e1 = r_err("https://8.8.8.8/a")
check(isinstance(e1, PF.PrefError) and hops == ["https://8.8.8.8/a"], "a redirect to an internal address is refused before it is requested")
hops.clear(); st, _, body = rc("https://8.8.8.8/b")
check(st == 200 and hops == ["https://8.8.8.8/b", "https://8.8.8.8/c"], "a normal (relative) redirect is followed")
hops.clear(); e3 = r_err("https://8.8.8.8/loop")
check(isinstance(e3, ConnectionError) and len(hops) == 5, "a redirect loop stops after five hops")
run.SESSION = real

# ───────────── Act now / Watch / FYI, and why ─────────────
run.PREFS = fresh(); run.AI_V.clear(); old_kw = run.KW_RE; run.KW_RE = run._alt(["fortinet"]); run.KEV_IDS.add("CVE-2026-7777")
a = enr(news("Zero-day CVE-2026-7777 exploited in attacks", "", "BleepingComputer"))
check(a["tier"] == "act" and "Exploited in the wild (CISA KEV)" in a["why"], f"a known-exploited CVE is Act now, with the reason ({a['tier']}, {a['why']})")
b = enr(news("Fortinet FortiOS bug CVE-2026-1111 patched", "", "Feed A"))
check(b["tier"] == "act" and any(w.startswith("Matches your stack: fortinet") for w in b["why"]), "your stack + a CVE is Act now and says which keyword matched")
c = enr(news("Fortinet announces a new firewall line", "", "Feed A"))
check(c["tier"] == "watch" and any("stack" in w for w in c["why"]), "your stack without a CVE is Watch")
d = enr(news("A pleasant essay about passwords", "", "Feed A"))
check(d["tier"] == "fyi" and d["why"] == [], "nothing notable is FYI, with no reasons")
e = enr(news("Ransomware gang claims retailer", "", "Feed A")); e["m"]["ransom"] = True; e["tier"], e["why"] = run.tiering(e)
check(e["tier"] == "watch" and "Ransomware" in e["why"], "ransomware is Watch")
f = enr(news("Bank circular on payments", "notice to banks", "RBI Press Releases", ft=["in", "fin"]))
check(f["sx"] is False and f["tier"] == "fyi" and f["why"] == [], "a headline with no security angle is always FYI")
run.AI_V[(g := news("Important thing", "", "Feed A"))["id"]] = {"k": True, "cyber": True, "in": False, "sc": [], "s": 90, "w": "big", "t": NOW}
enr(g); check(g["tier"] == "watch" and "Rated important by the AI" in g["why"], "the AI's importance score can lift a story to Watch")
run.PREFS.edit("Feed A", w=-4); enr(g)
check(g["tier"] == "fyi" and g["why"] == ["You marked Feed A as less important"], "a feed you marked 'less important' drops its Watch stories to FYI")
enr(b); enr(a); check(b["tier"] == "act" and a["tier"] == "act", "...but never an Act now story")
run.PREFS.edit("Feed A", w=4); enr(d); check(d["tier"] == "watch" and d["why"] == ["You marked Feed A as important"], "a feed you marked 'more important' lifts its stories to Watch")
run.PREFS.edit("Feed A", w=0)
dep = run.mk("dep", "OSV", "dep", "django 4.2.1 has a known vulnerability", "https://example.test/dep", NOW, "", cves_raw="CVE-2026-5555")
dep["sec"] = "dep"; enr(dep)
check(dep["tier"] == "watch" and dep["why"][0].startswith("A known vulnerability in one of your dependencies"), "a vulnerable dependency of yours with no exploitation signal is Watch")
run.KEV_IDS.add("CVE-2026-5555"); dep2 = run.mk("dep", "OSV", "dep", "django 4.2.1 is under attack", "https://example.test/dep2", NOW, "", cves_raw="CVE-2026-5555"); dep2["sec"] = "dep"; enr(dep2)
check(dep2["tier"] == "act", "a vulnerable dependency of yours that is known-exploited is Act now")
check("tier" not in enr(run.mk("ioc", "Feodo", "ioc", "1.2.3.4", "", NOW)), "indicators have no tier (they are not news)")
x1 = news("Google fixes actively exploited Chrome zero-day vulnerability", "", "Feed A", t=NOW - 300); x2 = news("Google fixes actively exploited Chrome zero-day flaw", "", "Feed B", t=NOW - 200)
run.ITEMS.clear(); run.ITEMS["News feeds"] = [x1, x2]; run.publish(); P = run.STATE["obj"]
lead = [i for i in P["news"] if i["id"] in (x1["id"], x2["id"])]
check(len(lead) == 1 and lead[0]["tier"] == "watch" and "Reported by 2 outlets" in lead[0]["why"], f"a story carried by two outlets becomes Watch ({[i['why'] for i in lead]})")
run.ITEMS["News feeds"] = [x1]; run.publish()
check(x1["tier"] == "fyi" and "also" not in x1["m"], "...and goes back to FYI when the other outlet's copy has gone (no stale corroboration)")

# ───────────── hidden stories, muted words, switched-off feeds, statistics ─────────────
run.PREFS = PF.Prefs(None, {**BUILTIN, "Off Feed": {"url": "https://1.1.1.1/o", "tags": []}}, ["Hacker News"]); run.C.FINANCE_NEWS_MAX = 150
a1 = news("Fortinet warns of FortiOS zero-day CVE-2026-1111 exploited", "", "Feed A", t=NOW - 600)
a2 = news("Fortinet patches actively exploited FortiOS zero-day CVE-2026-1111", "", "Feed B", t=NOW - 300, ft=["in"])
cr = news("Crypto exchange loses five million to hackers", "", "Feed A", t=NOW - 100)
crk = news("Crypto library flaw CVE-2026-7777 under attack", "", "Feed A", t=NOW - 90)
crm = news("Crypto theft group also hit Fortinet gear", "", "Feed A", t=NOW - 80)
hid = news("Story I do not care about", "", "Feed A", t=NOW - 70)
off = news("From a feed I switched off", "", "Off Feed", t=NOW - 60)
hn_ = news("Hacker News thread about CVE-2026-8888", "", "Hacker News", t=NOW - 50)
run.ITEMS.clear(); run.ITEMS["News feeds"] = [a1, a2, cr, crk, crm, hid, off]; run.ITEMS["Hacker News"] = [hn_]
run.PREFS.kw_add("crypto"); run.PREFS.hide(run.story_ids(hid["id"], False)); run.PREFS.set_on("Off Feed", False)
run.publish(); P = run.STATE["obj"]; shown = {i["id"] for i in P["news"]}; mut = {i["id"]: i["mu"] for i in P["muted"]}
check(cr["id"] not in shown and mut.get(cr["id"]) == "word:crypto", "a muted word hides a story whose headline has it")
check(crk["id"] in shown and "KEV" in crk["flags"], "...but not a story about an actively exploited CVE")
check(crm["id"] in shown and crm["mine"], "...nor one that matches your stack")
check(hid["id"] not in shown and mut.get(hid["id"]) == "item", "a story you hid is gone, and listed as hidden by you")
check(off["id"] not in shown and off["id"] not in mut, "a switched-off source's stories are gone entirely")
check(P["prefs"]["kw"] == ["crypto"] and P["prefs"]["hidden"] == 1 and P["prefs"]["muted_n"] == 2, f"the payload says what is muted ({P['prefs']})")
run.PREFS.set_on("Hacker News", False); run.prune_items(); run.publish()
check(hn_["id"] not in {i["id"] for i in run.STATE["obj"]["news"]} and run.ITEMS["Hacker News"] == [], "Hacker News can be switched off like a feed")
run.PREFS.set_on("Hacker News", True)

# hiding a story hides it for every outlet that carries it: another outlet's copy must not take its place
lead = a1 if a1["id"] in {i["id"] for i in P["news"]} else a2
ids = run.story_ids(lead["id"], False)
check(set(ids) == {a1["id"], a2["id"]}, "hiding a story stores the ids of every outlet carrying it")
run.PREFS.hide(ids); run.ITEMS["News feeds"] = [a2, cr, crk, crm, hid, off]; run.publish()   # a1 (the lead) ages out; a2 would now lead
check(a2["id"] in {i["id"] for i in run.STATE["obj"]["muted"]} and a2["id"] not in {i["id"] for i in run.STATE["obj"]["news"]}, "...so the story stays hidden when its lead outlet drops out")
run.ITEMS["News feeds"] = [a1, a2, cr, crk, crm, hid, off]; run.publish()
mu = [i for i in run.STATE["obj"]["muted"] if i["id"] in (a1["id"], a2["id"])]
back = run.story_ids(mu[0]["id"], True); run.PREFS.unhide(back); run.publish()
check(len(mu) == 1 and {a1["id"], a2["id"]} <= set(back) and any(i["id"] == mu[0]["id"] for i in run.STATE["obj"]["news"]), "restoring the story from the hidden list brings it back")

fs = run.STATE["obj"]["feedstats"]
check(fs["Feed A"][0] >= 3 and fs["Feed A"][4] == 2 and fs["Feed B"][3] == 1, f"per-feed statistics: stories, hidden by you, and repeats of another outlet's story ({fs})")
check(fs["Feed A"][1] >= 1, "...and how many reached Act now")
csv_text = run.to_csv(run.STATE["obj"]); check(csv_text.splitlines()[0].endswith("tier,why") and ",act," in csv_text, "the CSV export carries tier and reasons")
check("Act now" in run.brief(run.STATE["obj"]), "the brief starts with an Act now section")
run.KW_RE = old_kw; run.KEV_IDS.discard("CVE-2026-7777")

# ───────────── repos: categories and 'vet it' hints ─────────────
r1 = run.mk("repo", "GitHub", "rising", "someone/nuclei-templates-rce", "https://github.com/someone/nuclei-templates-rce", NOW, "Exploit PoC collection for CVE hunting", stars=900, created=NOW - 5 * 86400, topics=["rce"])
r2 = run.mk("repo", "GitHub", "trending", "org/llm-guard", "https://github.com/org/llm-guard", NOW, "Prompt injection guardrails for LLM apps", stars=40, today=12)
r3 = run.mk("repo", "GitHub", "active", "old/volatility", "https://github.com/old/volatility", NOW, "Memory forensics framework", stars=5000, created=NOW - 3000 * 86400)
for r in (r1, r2, r3): enr(r)
check({"exploit", "recon"} <= set(r1["cat"]) and r1["vet"]["young"] and r1["vet"]["hype"] and r1["vet"]["age"] == 5, f"a 5-day-old repo with 900 stars is categorised and marked young + hyped ({r1['cat']}, {r1['vet']})")
check(r2["cat"] == ["ai"] and r2["vet"]["age"] is None and not r2["vet"]["young"], "a repo of unknown age is categorised and not accused of anything")
check(r3["cat"] == ["malware"] and not r3["vet"]["young"] and not r3["vet"]["hype"], "an old, well-known repo gets no warning")

# ───────────── persistence ─────────────
run.PREFS = fresh(); run.PREFS.add("Persisted", "https://1.1.1.1/p", ["in"], 4); run.PREFS.kw_add("webinar"); run.PREFS.set_on("Feed B", False); run.save_state()
saved = json.load(open(run.STATE_FILE))
check(saved["prefs"]["custom"][0]["name"] == "Persisted" and saved["prefs"]["kw"] == ["webinar"] and saved["prefs"]["off"] == ["Feed B"], "everything is saved in the state file")
check(oct(os.stat(run.STATE_FILE).st_mode & 0o777) == "0o600", "...which stays private to the server's user (0600)")
check(PF.Prefs(saved["prefs"], BUILTIN, ["Hacker News"]).to_json() == run.PREFS.to_json(), "...and loads back identical at the next start")

# ───────────── HTTP: login and CSRF, every operation, bad input, OPML, feed test ─────────────
run.PREFS = fresh(); run.ITEMS.clear(); run.publish()
srv = run.Server(("127.0.0.1", 0), run.H); port = srv.server_address[1]; threading.Thread(target=srv.serve_forever, daemon=True).start()
def req(method, path, headers=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15); c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse(); data = r.read(); h = {k.lower(): v for k, v in r.getheaders()}; c.close(); return r.status, h, data
s, h, _ = req("POST", "/login", {"Content-Type": "application/x-www-form-urlencoded"}, "code=unit-test-passphrase")
ck = {"Cookie": h["set-cookie"].split(";")[0]}; X = {**ck, "X-Requested-With": "secdash", "Content-Type": "application/json"}
def op(o, **kw): s, _, b = req("POST", "/api/prefs", X, json.dumps({"op": o, **kw})); return s, json.loads(b)
check(req("GET", "/api/feeds")[0] == 401 and req("GET", "/api/feeds/opml")[0] == 401, "the feed list and OPML need a login")
check(req("POST", "/api/prefs", {}, "{}")[0] == 403 and req("POST", "/api/prefs", ck, "{}")[0] == 403 and req("POST", "/api/feeds/test", ck, "{}")[0] == 403, "changes and tests need a login AND the X-Requested-With header (CSRF)")
check(req("POST", "/api/prefs", X, "not json")[0] == 400 and req("POST", "/api/prefs", X, "[1]")[0] == 400 and op("nope")[0] == 400, "garbage bodies and unknown operations are a 400, not a crash")
s, j = op("feed_add", name="Added", url="https://8.8.8.8/added.xml", tags=["in", "fin"], w=4)
row = [r for r in j["cfg"]["feeds"] if r["name"] == "Added"]
check(s == 200 and row and row[0]["kind"] == "custom" and row[0]["tags"] == ["in", "fin"] and row[0]["w"] == 4 and row[0]["on"], "add a feed over HTTP: the reply is the new list")
s, j = op("feed_add", name="Evil", url="http://169.254.169.254/latest/meta-data/"); check(s == 400 and "private or internal" in j["error"], "adding an internal address is refused with a plain message")
s, j = op("feed_add", name="Evil2", url="http://localhost:8080/x"); check(s == 400, "...including a name that resolves to this machine")
s, j = op("feed_add", name="Added", url="https://1.1.1.1/x"); check(s == 400 and "already" in j["error"], "a duplicate name is refused")
s, j = op("feed_on", name="Added", on=False)
check(s == 200 and not [r for r in j["cfg"]["feeds"] if r["name"] == "Added"][0]["on"], "switch a feed off")
s, j = op("feed_edit", name="Added", url="https://8.8.4.4/added2.xml", tags=["gen"], w=-4, newname="Added 2")
row = [r for r in j["cfg"]["feeds"] if r["name"] == "Added 2"]
check(s == 200 and row and row[0]["url"].endswith("added2.xml") and row[0]["tags"] == ["gen"] and row[0]["w"] == -4 and not row[0]["on"], "edit a feed (address, tags, weight, name)")
bi = run.C.FEEDS[0][0]
s, j = op("feed_edit", name=bi, w=8, tags=["in"]); row = [r for r in j["cfg"]["feeds"] if r["name"] == bi][0]
check(s == 200 and row["edited"] and row["w"] == 8 and row["default"]["url"] == run.C.FEEDS[0][1], "edit a built-in feed: it is marked edited and remembers its default")
s, j = op("feed_reset", name=bi); row = [r for r in j["cfg"]["feeds"] if r["name"] == bi][0]; check(s == 200 and not row["edited"] and row["w"] == 0, "reset it")
s, j = op("feed_delete", name=bi); check(s == 400, "a built-in feed cannot be deleted")
s, j = op("feed_delete", name="Added 2"); check(s == 200 and not [r for r in j["cfg"]["feeds"] if r["name"] == "Added 2"], "a custom feed can be deleted")
s, j = op("kw_add", kw="Webinar"); check(s == 200 and j["cfg"]["kw"] == ["webinar"], "mute a word")
s, j = op("kw_add", kw="x"); check(s == 400, "...at least two characters")
s, j = op("kw_remove", kw="webinar"); check(s == 200 and j["cfg"]["kw"] == [], "un-mute it")
s, j = op("feed_import", feeds=[{"name": "Imp 1", "url": "https://1.1.1.1/i1"}, {"name": "Imp 2", "url": "http://10.1.1.1/i2"}])
check(s == 200 and j["added"] == 1 and j["skipped"][0]["name"] == "Imp 2", "import: valid feeds are added, private ones reported")
s, j = op("feed_import", feeds="x"); check(s == 400, "import: a non-list is a 400")
# hide / unhide over HTTP
t1 = news("A story to hide", "", "Feed A", t=NOW - 10); run.ITEMS["News feeds"] = [t1]; run.publish()
s, j = op("hide", id=t1["id"]); check(s == 200 and j["cfg"]["hidden"] == 1 and t1["id"] in {i["id"] for i in run.STATE["obj"]["muted"]}, "hide a story over HTTP")
s, j = op("unhide", id=t1["id"]); check(s == 200 and j["cfg"]["hidden"] == 0 and t1["id"] in {i["id"] for i in run.STATE["obj"]["news"]}, "restore it")
op("hide", id=t1["id"]); s, j = op("unhide_all"); check(s == 200 and j["cfg"]["hidden"] == 0, "restore everything")
s, j = op("hide", id="not-an-id"); check(s == 200 and j["cfg"]["hidden"] == 0, "a malformed story id is ignored")
# OPML
s, h, b = req("GET", "/api/feeds/opml", ck)
root = ET.fromstring(b); urls = [o.get("xmlUrl") for o in root.iter("outline")]
check(s == 200 and "opml" in h["content-type"] and "attachment" in h["content-disposition"] and root.tag == "opml" and len(urls) >= len(run.C.FEEDS) and "https://1.1.1.1/i1" in urls, f"OPML export is well-formed and lists the active feeds ({len(urls)})")
op("feed_add", name='Tricky "name" & <b>', url="https://1.1.1.1/t?a=1&b=2")
root = ET.fromstring(req("GET", "/api/feeds/opml", ck)[2]); tr = [o for o in root.iter("outline") if o.get("xmlUrl", "").startswith("https://1.1.1.1/t?")]
check(tr and tr[0].get("xmlUrl") == "https://1.1.1.1/t?a=1&b=2" and "<" not in tr[0].get("text"), "...and survives quotes, ampersands and markup in names and addresses")
# the feed tester
run.request_checked = lambda url, headers=None, **kw: (200, {}, RSS("Test story"))
s, _, b = req("POST", "/api/feeds/test", X, json.dumps({"url": "https://8.8.8.8/x"})); j = json.loads(b)
check(s == 200 and j["ok"] and j["n"] == 2 and j["title"] == "T" and j["sample"][0].startswith("Test story") and j["newest"] > NOW - 600, f"Test shows the feed's title, story count and first headlines ({j})")
s, _, b = req("POST", "/api/feeds/test", X, json.dumps({"url": "http://127.0.0.1:9/x"})); j = json.loads(b); check(s == 200 and not j["ok"] and "private" in j["error"], "Test refuses internal addresses")
run.request_checked = lambda url, headers=None, **kw: (200, {}, b"<html><body>not a feed</body></html>")
j = json.loads(req("POST", "/api/feeds/test", X, json.dumps({"url": "https://8.8.8.8/page"}))[2]); check(not j["ok"] and "RSS" in j["error"], "Test says so when the address is a web page, not a feed")
run.request_checked = lambda url, headers=None, **kw: (200, {}, b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><rss/>')
j = json.loads(req("POST", "/api/feeds/test", X, json.dumps({"url": "https://8.8.8.8/xxe"}))[2]); check(not j["ok"], "...and refuses XML entity tricks")
def boom(url, headers=None, **kw): raise run.HTTPFail(404, b"nope")
run.request_checked = boom; j = json.loads(req("POST", "/api/feeds/test", X, json.dumps({"url": "https://8.8.8.8/gone"}))[2]); check(not j["ok"] and "404" in j["error"], "...and reports an HTTP error plainly")
for _ in range(12): s, _, _ = req("POST", "/api/feeds/test", X, json.dumps({"url": "https://8.8.8.8/x"}))
check(s == 429, "the tester is rate-limited (it makes the server fetch an address)")
# the payload and the page
P = json.loads(req("GET", "/api/state", ck)[2]); check({"muted", "feedstats", "repo_cats", "prefs"} <= set(P) and P["repo_cats"][0][0] == "exploit", "the live state carries muted stories, feed statistics, repo categories and the prefs summary")
srv.shutdown()
print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
