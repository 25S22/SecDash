"""The Gemini gate and the 7-day window (no internet, fake Gemini): a story is shown only after Gemini judged it, a low score keeps it out, only a known-exploited flag or your own
stack overrides a "no", nothing older than NEWS_DAYS is in the feed, and the removed feeds are gone.   python tests/test_gate.py"""
import json, os, sys, tempfile, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
os.environ["SECDASH_DATA_DIR"] = tempfile.mkdtemp(); os.environ["SECDASH_CODE"] = "unit-test-passphrase"; os.environ.pop("GEMINI_API_KEY", None)
import ai, config as C, run

ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)

NOW = int(time.time())
def news(title, desc="", src="Example Outlet", ft=(), t=None):
    return run.mk("news", src, "news", title, f"https://example.test/{abs(hash((title, src)))}", t or NOW - 600, desc, ft=list(ft))
def verdict(k=True, s=70, w="why"): return {"k": k, "cyber": True, "in": False, "sc": [], "s": s, "w": w, "t": NOW}
def reset(items):
    run.ITEMS.clear(); run.AI_V.clear(); run.AI_TRIED.clear(); run.ITEMS["News feeds"] = items; run.publish(); return run.STATE["obj"]

# ───────────── the feeds you asked to remove ─────────────
names = {f[0] for f in C.FEEDS}
check(not ({"Ars Technica Security", "Sophos News", "The420.in", "RBI Notifications", "RBI Speeches", "Financial Express Banking"} & names), "the six removed feeds are not in the built-in list")
check({"RBI Press Releases", "SEBI", "BleepingComputer", "The Hacker News"} <= names, "the other feeds are still there")
check(not ({f[0] for f in run.effective_feeds()} & {"Ars Technica Security", "Sophos News", "The420.in", "RBI Notifications", "RBI Speeches", "Financial Express Banking"}), "...and not in the live feed list")
check(C.BACKGROUND_FEEDS == ["RBI Press Releases", "SEBI"] and "Ars Technica Security" not in C.SOURCE_WEIGHT and "RBI Notifications" not in C.FEED_SKIP, "no leftover settings point at them")

# ───────────── no key: nothing to wait for ─────────────
run.GEM = None
check(not run.gate_on(), "no Gemini key: the gate is off")
a, b = news("Fresh malware campaign hits banks"), news("Another vulnerability disclosed")
P = reset([a, b])
check(len(P["news"]) == 2 and P["ai"]["gate"] is False and P["ai"]["waiting"] == 0, "...and the feed is shown unfiltered, with no 'waiting' count")

# ───────────── key present: the gate holds everything until judged ─────────────
class Fake:   # stand-in for the Gemini client: publish() asks whether it exists and whether it is down
    def down(self): return ""
run.GEM = Fake(); C.GEMINI["gate"] = True; C.GEMINI["triage"] = True; C.GEMINI["gate_min_score"] = 40
check(run.gate_on(), "key + gate + headline checks on: the gate is on")
items = [news(f"Story {i} about a new exploit") for i in range(5)]
P = reset(items)
check(P["news"] == [] and P["ai"]["waiting"] == 5 and P["ai"]["gate"], "nothing is shown before Gemini has judged it, and the waiting stories are counted")
check(all(i["wait"] for i in items), "...each held story is marked as waiting")

run.AI_V[items[0]["id"]] = verdict(True, 75, "actively exploited bug")
run.AI_V[items[1]["id"]] = verdict(True, 40, "useful, minor")
run.AI_V[items[2]["id"]] = verdict(True, 39, "minor")
run.AI_V[items[3]["id"]] = verdict(False, 90, "vendor marketing")
run.publish(); P = run.STATE["obj"]
shown = {i["id"] for i in P["news"] if not i["hide"]}; hidden = {i["id"] for i in P["news"] if i["hide"]}
check(shown == {items[0]["id"], items[1]["id"]}, "kept and scoring at or above the minimum (40): shown")
check(hidden == {items[2]["id"], items[3]["id"]}, "a score under 40, or k=no even with a high score: kept out of the list, but still listed as 'AI hid' with the reason")
check(items[4]["id"] not in shown | hidden and P["ai"]["waiting"] == 1, "the one not judged yet still waits")
check(P["ai"]["kept"] == 2 and P["ai"]["hidden"] == 2 and P["ai"]["min"] == 40, "the counts the banner shows are right")
check(next(i for i in P["news"] if i["id"] == items[3]["id"])["ai"]["w"] == "vendor marketing", "Gemini's reason travels with the hidden story")

C.GEMINI["gate_min_score"] = 70; run.publish(); P = run.STATE["obj"]
check({i["id"] for i in P["news"] if not i["hide"]} == {items[0]["id"]}, "raising the minimum score makes the feed stricter at once")
C.GEMINI["gate_min_score"] = 40

# ───────────── what may override a "no" ─────────────
kev = news("Fortinet CVE-2026-9911 exploited", "", "Blog"); cve_only = news("Researchers disclose CVE-2026-9912 in a niche plugin", "", "Blog")
mine = news("Acme-Billing patch released", "", "Blog")
old_kw = run.KW_RE; import re; run.KW_RE = re.compile("acme-billing", re.I); run.KEV_IDS.add("CVE-2026-9911")
for it in (kev, cve_only, mine): run.AI_V[it["id"]] = verdict(False, 10, "no")
P = reset([kev, cve_only, mine])
for it in (kev, cve_only, mine): run.AI_V[it["id"]] = verdict(False, 10, "no")
run.publish(); P = run.STATE["obj"]; by = {i["id"]: i for i in P["news"]}
check(by[kev["id"]]["hide"] is False, "a known-exploited (KEV) story is shown even if Gemini says no")
check(by[mine["id"]]["hide"] is False, "a story about your own stack is shown even if Gemini says no")
check(by[cve_only["id"]]["hide"] is True, "a CVE number alone no longer overrides Gemini's no (that was the old rule)")
run.KW_RE = old_kw; run.KEV_IDS.discard("CVE-2026-9911")

# ───────────── gate switched off or headline checks off ─────────────
C.GEMINI["gate"] = False
x = news("Unjudged but visible")
P = reset([x])
check(not run.gate_on() and len(P["news"]) == 1 and P["ai"]["waiting"] == 0, "gate off: stories are shown as before, Gemini may still hide")
C.GEMINI["gate"] = True; C.GEMINI["triage"] = False
P = reset([x])
check(not run.gate_on() and len(P["news"]) == 1, "headline checks off: the gate switches itself off instead of hiding everything for ever")
C.GEMINI["triage"] = True

# ───────────── the last 7 days only ─────────────
run.GEM = None
fresh, edge, old = news("Six days old story", "", t=NOW - 6 * 86400), news("Seven and a half days old", "", t=NOW - int(7.5 * 86400)), news("A month old story", "", t=NOW - 30 * 86400)
P = reset([fresh, edge, old])
titles = [i["title"] for i in P["news"]]
check(titles == ["Six days old story"] and C.NEWS_DAYS == 7, f"only the last 7 days are in the feed ({titles})")
check(P["news_days"] == 7, "the payload says how many days the feed covers")
run.GEM = Fake(); C.GEMINI["gate_hours"] = 48   # (the default window is the whole 7 days since 3.11; 48 here keeps the old-story cases below meaningful)
y, mid = news("Judge me, ten hours old", "", t=NOW - 10 * 3600), news("Three days old and never judged", "", t=NOW - 3 * 86400)
run.ITEMS.clear(); run.AI_V.clear(); run.ITEMS["News feeds"] = [y, mid, fresh, edge, old]; run.publish(); P = run.STATE["obj"]
check({i["id"] for i in run.ai_pending()} == {y["id"]}, "Gemini only judges the last 48 hours: nothing older is sent (no tokens spent)")
check(P["ai"]["waiting"] == 1 and P["ai"]["hours"] == 48 and [i for i in P["news"] if not i["hide"]] == [], "...only the fresh one is 'waiting'; unjudged older stories are not in the ranked list and not counted as waiting")
check(mid["skip"] and mid["hide"] and not mid["wait"] and P["ai"]["unjudged"] == 2 and mid["id"] in {i["id"] for i in P["news"]}, "...an unjudged 3-day-old story is not ranked but is still listed (it appears under Unfiltered), not dropped")
run.AI_V[mid["id"]] = verdict(True, 70, "judged earlier"); run.publish(); P = run.STATE["obj"]
check([i["title"] for i in P["news"] if not i["hide"]] == ["Three days old and never judged"], "a story Gemini already kept stays ranked after 48 h, until the 7-day limit")
C.GEMINI["gate_hours"] = 24 * 7; run.AI_V.clear(); run.publish()
check({i["id"] for i in run.ai_pending()} == {y["id"], mid["id"], fresh["id"]}, "gate_hours is configurable (set to 7 days: the 3-day and 6-day stories are judged too, the 7.5-day one still is not)")
C.GEMINI["gate_hours"] = 48

# hacker news: older stories are not collected
old_j = run.jget
run.jget = lambda url, **kw: {"hits": [{"objectID": "1", "url": "https://x.test/a", "title": "Fresh HN story", "created_at_i": NOW - 3600, "points": 50, "num_comments": 3},
                                       {"objectID": "2", "url": "https://x.test/b", "title": "Old HN story", "created_at_i": NOW - 20 * 86400, "points": 500, "num_comments": 30}]}
run.PREFS.is_off = lambda n: False
out, _ = run.hn(); run.jget = old_j
check([o["title"] for o in out] == ["Fresh HN story"], "Hacker News: the 20-day-old story is not collected")

# ───────────── judging order ─────────────
plain = [news(f"Plain story {i}", "", t=NOW - 100 - i) for i in range(3)]
run.KEV_IDS.add("CVE-2026-9920"); urgent = news("Old by a day but CVE-2026-9920 exploited", "", t=NOW - 3600 * 20)
run.ITEMS.clear(); run.AI_V.clear(); run.ITEMS["News feeds"] = plain + [urgent]; run.publish()
check(run.ai_pending()[0]["id"] == urgent["id"], "a known-exploited story is judged first even when newer plain ones are waiting")
run.KEV_IDS.discard("CVE-2026-9920")

# ───────────── end to end with a fake Gemini: judged in a batch, then shown ─────────────
class R:
    def __init__(s, body): s.status_code, s._b, s.headers, s.text = 200, body, {}, json.dumps(body)
    def json(s): return s._b
class Net:
    def __init__(s): s.posts = []; s.verdicts = {}
    def get(s, url, **kw): return R({"models": []})
    def post(s, url, **kw):
        body = json.loads(kw["data"]); s.posts.append(body)
        text = body["contents"][0]["parts"][0]["text"]
        ids = [l.split("|")[0] for l in text.splitlines() if "|" in l]
        rows = [dict(i=i, **s.verdicts.get(i, {"k": 1, "c": 1, "in": 0, "sc": [], "s": 65, "w": "ok"})) for i in ids]
        return R({"candidates": [{"content": {"parts": [{"text": json.dumps({"r": rows})}]}, "finishReason": "STOP"}], "usageMetadata": {"promptTokenCount": 100, "candidatesTokenCount": 40}})
net = Net(); cfg = {"key": "K", "web": False, "models": {}, "daily": {"lite": 50, "flash": 50, "pro": 50}, "min_gap": {"lite": 0, "flash": 0, "pro": 0}, "pro_over_tokens": 12000, "triage_batch": 30, "triage_backlog": 400, "triage_min_batch": 1}
run.GEM = ai.Gemini(cfg, net, log=lambda *a: None); C.GEMINI.update(cfg); C.GEMINI["gate"] = True; C.GEMINI["gate_min_score"] = 40
batch = [news(f"Real story {i}") for i in range(4)] + [news("Sponsored product launch")]
net.verdicts[batch[4]["id"]] = {"k": 0, "c": 0, "in": 0, "sc": [], "s": 5, "w": "marketing"}
P = reset(batch)
check(P["news"] == [] and P["ai"]["waiting"] == 5, "before the check: empty feed, 5 waiting")
run.AI_STAT["last_run"] = 0; run.ai_triage_pass(); P = run.STATE["obj"]
check(len(net.posts) == 1 and "editor of a cybersecurity news dashboard" in net.posts[0]["systemInstruction"]["parts"][0]["text"], "one request judged all five")
check(P["ai"]["waiting"] == 0 and P["ai"]["kept"] == 4 and P["ai"]["hidden"] == 1, "after it: 4 shown, 1 kept out, none waiting")
check(len([i for i in P["news"] if not i["hide"]]) == 4, "the feed shows exactly the four Gemini kept")

# Gemini unreachable: stories wait, the dashboard does not break
class Down(Net):
    def post(s, url, **kw): return type("X", (), {"status_code": 500, "text": "boom", "headers": {}, "json": lambda self: {}})()
run.GEM = ai.Gemini(cfg, Down(), log=lambda *a: None); run.AI_V.clear(); run.AI_TRIED.clear(); run.AI_STAT["last_run"] = 0
P = reset(batch); run.ai_triage_pass(); P = run.STATE["obj"]
check(P["news"] == [] and P["ai"]["waiting"] == 5 and P["ai"]["error"], f"Gemini down: stories keep waiting, the error is reported, nothing crashes ({P['ai']['error'][:40]})")

# ───────────── trusted outlets skip the gate ─────────────
check(C.GEMINI["trusted"] == ["The Hacker News", "BleepingComputer", "Krebs on Security"], f"the trusted outlets are The Hacker News, BleepingComputer and Krebs on Security ({C.GEMINI['trusted']})")
run.GEM = Fake(); C.GEMINI["gate"] = True; C.GEMINI["triage"] = True; C.GEMINI["gate_hours"] = 48
t1, t2, t3 = news("BC story: ransomware gang claims hospital", "", "BleepingComputer"), news("THN story: new botnet found", "", "The Hacker News"), news("Krebs story: carding shop breached", "", "Krebs on Security")
old = news("BC story from five days ago", "", "BleepingComputer", t=NOW - 5 * 86400); other = news("Unknown blog post about a bug", "", "Some Blog"); low = news("THN promo: vendor report", "", "The Hacker News")
P = reset([t1, t2, t3, old, other, low])
shown = {i["title"] for i in P["news"] if not i["hide"]}
check({t1["title"], t2["title"], t3["title"], old["title"], low["title"]} <= shown and other["title"] not in shown, "the three outlets are shown at once, with no Gemini check; any other outlet still waits")
check(not any(i["wait"] or i["skip"] for i in (t1, t2, t3, old, low)) and other["wait"] and all(i["tr"] for i in (t1, t2, t3)), "...they are never held back, and a trusted story older than the Gemini window is not dropped either")
check(P["ai"]["waiting"] == 1 and P["ai"]["trusted_n"] == 5 and P["ai"]["trusted"] == ["BleepingComputer", "Krebs on Security", "The Hacker News"] and P["ai"]["kept"] == 0, "the banner counts them apart from what Gemini kept")
run.AI_V[low["id"]] = verdict(False, 5, "promo")
run.publish(); P = run.STATE["obj"]
check(low["title"] in {i["title"] for i in P["news"] if not i["hide"]}, "even a low score from Gemini does not hide a trusted outlet's story")
pend = {i["id"] for i in run.ai_pending()}
check(other["id"] in pend and {t1["id"], t2["id"], t3["id"]} <= pend and old["id"] not in pend, "trusted stories are sent to Gemini for a SCORE (so they rank fairly), within the same window as every other story")
C.GEMINI["trusted_score"] = False; pend = {i["id"] for i in run.ai_pending()}
check(other["id"] in pend and not ({t1["id"], t2["id"], t3["id"]} & pend), "with trusted_score off they are not sent at all (no tokens spent)")
C.GEMINI["trusted_score"] = True
C.GEMINI["trusted"] = []; P = reset([t1, other])
check(P["news"] == [] and P["ai"]["trusted_n"] == 0, "with the list emptied, every outlet is behind the gate again")
C.GEMINI["trusted"] = ["The Hacker News", "BleepingComputer", "Krebs on Security"]
run.GEM = None; P = reset([t1]); check(len(P["news"]) == 1 and P["ai"]["trusted_n"] == 0, "with no key there is no gate, so nothing is counted as trusted")

# ───────────── 3.11: ranking, the day's top list and the relaxed rubric ─────────────
check("Unfiltered" in ai.TRIAGE_SYSTEM and "be strict" not in ai.TRIAGE_SYSTEM.lower() and "0-100" in ai.TRIAGE_SYSTEM and "USE THE WHOLE RANGE" in ai.TRIAGE_SYSTEM, "the prompt asks Gemini to RANK (use the whole 0-100 range) and to reject only clear non-news, instead of being strict")
check(ai.triage_clean({"r": [{"i": "a", "k": 1, "s": 55}]}, {"a"}, [])["a"]["pv"] == ai.TRIAGE_PV == 2, "every new verdict carries the rubric version")
import subprocess
d = subprocess.run([sys.executable, "-c", "import config as C; print(C.TOP_PER_DAY, C.GEMINI['gate_min_score'], C.GEMINI['gate_hours'], C.GEMINI['trusted_score'], C.FEED_MAX_PER_FEED, C.NEWS_DAYS)"], capture_output=True, text=True, cwd=ROOT, env={**os.environ, "SECDASH_DATA_DIR": tempfile.mkdtemp()}).stdout.split()
check(d == ["15", "20", "168", "True", "30", "7"], f"defaults: 15 a day, hold-back score 20, Gemini window 168 h, trusted outlets scored, 30 per feed, 7 days ({d})")
run.GEM = Fake(); C.GEMINI["gate"] = True; C.GEMINI["triage"] = True; C.GEMINI["gate_min_score"] = 20; C.GEMINI["gate_hours"] = 168
hi, mdl, lo, junk = (news(f"Ranked story {n}", "", t=NOW - 600 * (k + 1)) for k, n in enumerate(("high", "mid", "low", "junk")))
tru = news("Router firmware backdoor found in 40 models", "", "BleepingComputer"); trh = news("Zero-day patched in popular VPN appliance", "", "The Hacker News")
P = reset([hi, mdl, lo, junk, tru, trh])
for it, (k, sc) in ((hi, (True, 92)), (mdl, (True, 55)), (lo, (True, 30)), (junk, (False, 6)), (trh, (False, 85))): run.AI_V[it["id"]] = verdict(k, sc, "x")
run.publish(); P = run.STATE["obj"]; by = {i["title"]: i for i in P["news"]}
check(P["top_n"] == 15 and by[hi["title"]]["rk"] > by[mdl["title"]]["rk"] > by[lo["title"]]["rk"], "the payload says how many to list a day, and every story carries a rank that follows Gemini's score")
check(by[junk["title"]]["hide"] and by[junk["title"]]["rk"] < 20 and not by[lo["title"]]["hide"], "a clear reject is marked held back; a low but real story (score 30, above the hold-back score of 20) is not")
check(not by[trh["title"]]["hide"] and by[trh["title"]]["rk"] >= 85, "a trusted outlet's story Gemini scored 85 is never held back and ranks at its score, even when Gemini said keep=0")
check(not by[tru["title"]]["hide"] and by[tru["title"]]["rk"] <= 60, "a trusted story not scored yet is shown, and ranks by the local rules only (capped at 60 until Gemini scores it)")
check(run.rank({"m": {"also": [1, 2]}, "ai": {"s": 60}, "tier": "act", "mine": True}) == 60 + 15 + 10 + 6 and run.rank({"m": {}, "ai": None, "p": 80, "tier": "fyi"}) == 60, "rank = Gemini score + local nudges (act 15, your stack 10, 3 per extra outlet); unscored stories are capped at 60")
# the stricter rubric of 3.10 rejected these: look again once, with the new one
old_rej, old_ok = news("Rejected by the strict rubric"), news("Kept by the strict rubric")
run.ITEMS.clear(); run.AI_V.clear(); run.ITEMS["News feeds"] = [old_rej, old_ok]; run.AI_V[old_rej["id"]] = verdict(False, 15); run.AI_V[old_ok["id"]] = verdict(True, 70); run.publish()
check({i["id"] for i in run.ai_pending()} == {old_rej["id"]}, "a story the old, stricter rubric rejected is sent to Gemini again; one it kept is not")
run.AI_V[old_rej["id"]]["pv"] = ai.TRIAGE_PV
check(run.ai_pending() == [], "...and once judged under the new rubric it is not sent again")

print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
