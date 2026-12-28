"""Search rules (no internet, fake Gemini): nothing older than 30 days is ever fetched as news, and a general question or a topic with no recent news goes to Gemini as a security expert.
Starts the real server on a random local port.   python tests/test_expert.py"""
import http.client, json, os, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
os.environ["SECDASH_DATA_DIR"] = tempfile.mkdtemp(); os.environ["SECDASH_CODE"] = "unit-test-passphrase"; os.environ.pop("GEMINI_API_KEY", None)
import ai, config as C, run

ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)
NOW = int(time.time()); DAY = 86400

# ───────────── what counts as a question ─────────────
Q = ["how does kerberoasting work", "What is the difference between EDR and XDR?", "explain zero trust", "should we block RDP on the internet", "is lockbit still active?",
     "tell me about supply chain attacks", "best way to rotate leaked AWS keys", "what should a small bank do after a ransomware attack on a vendor and who must be told"]
N = ["fortinet", "CVE-2024-3400", "cve-2021-44228", "8.8.8.8", "AU small finance bank", "lockbit", "log4j", "palo alto", "2001:db8::1", "citrix netscaler"]
check(all(run.is_question(q) for q in Q), "questions and wide topics are recognised: " + ", ".join(q[:22] for q in Q[:3]) + "…")
check(not any(run.is_question(q) for q in N), "names, CVE ids and IP addresses are not: " + ", ".join(N[:5]) + "…")

# ───────────── nothing older than a month as news ─────────────
def item(sec, title, days): return run.mk(sec, "Src", "news" if sec == "news" else "public", title, f"https://example.test/{abs(hash(title))}", NOW - int(days * DAY), "")
mixed = lambda q: ([item("news", "Fresh story", 3), item("news", "Story from 29 days ago", 29), item("news", "Story from 31 days ago", 31), item("news", "Four-year-old story", 1500),
                    item("exploit", "Old exploit record CVE-2021-44228", 1800)], "5")
r = run.run_source("Any source", mixed, "x")
titles = [i["title"] for i in r["items"]]
check(titles == ["Fresh story", "Story from 29 days ago", "Old exploit record CVE-2021-44228"], f"search drops news older than {C.SEARCH_NEWS_DAYS} days from any source, keeps a record of any age ({titles})")
check(C.SEARCH_NEWS_DAYS == 30, "the limit is 30 days")
seen = {}
old_j = run.jget; run.jget = lambda url, headers=None, params=None, **k: seen.update(p=params) or {"hits": []}
run.s_hn("ransomware"); run.jget = old_j
check(seen["p"]["numericFilters"].startswith("created_at_i>") and abs(int(seen["p"]["numericFilters"].split(">")[1]) - (NOW - 30 * DAY)) < 60, "Hacker News is asked only for the last 30 days (older ones are never even fetched)")

# ───────────── a fake Gemini ─────────────
class R:
    def __init__(s, code=200, body=None): s.status_code, s._b, s.headers, s.text = code, body, {}, json.dumps(body)
    def json(s): return s._b
class Net:
    def __init__(s): s.posts, s.queue = [], []
    def get(s, url, **kw): return R(200, {"models": []})
    def post(s, url, **kw):
        s.posts.append(json.loads(kw["data"]))
        return s.queue.pop(0) if s.queue else R(200, {"candidates": [{"content": {"parts": [{"text": "{}"}]}}]})
def reply(o): return R(200, {"candidates": [{"content": {"parts": [{"text": json.dumps(o)}]}, "finishReason": "STOP"}], "usageMetadata": {"promptTokenCount": 120, "candidatesTokenCount": 300}})
EXPERT = {"on_topic": True, "headline": "Kerberoasting abuses service tickets", "answer": "Any domain user can request a service ticket for an account with an SPN and crack it offline.",
          "points": ["Needs only a normal domain account", "Weak passwords fall quickly"], "steps": ["Use gMSA or 25+ character passwords", "Alert on bursts of TGS requests"], "pitfalls": ["Relying on RC4 being disabled by default"],
          "terms": ["MITRE T1558.003"], "follow_ups": ["How do I detect it in Windows event logs?"], "freshness": "evergreen", "confidence": "high"}
net = Net(); cfg = {"key": "K", "web": False, "models": {}, "daily": {"lite": 50, "flash": 50, "pro": 50}, "min_gap": {"lite": 0, "flash": 0, "pro": 0}, "pro_over_tokens": 12000}
run.GEM = ai.Gemini(cfg, net, log=lambda *a: None); C.GEMINI.update(cfg); C.GEMINI["gate"] = False

srv = run.Server(("127.0.0.1", 0), run.H); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
def req(method, path, headers=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20); c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse(); data = r.read(); c.close(); return r.status, r.getheaders(), data
s, h, b = req("POST", "/login", {"Content-Type": "application/x-www-form-urlencoded"}, "code=unit-test-passphrase")
ck = {"Cookie": dict((k.lower(), v) for k, v in h)["set-cookie"].split(";")[0]}; CS = {**ck, "X-Requested-With": "secdash", "Content-Type": "application/json"}
ask = lambda q, **kw: (lambda r: (r[0], json.loads(r[2])))(req("POST", "/api/ai/search", CS, json.dumps({"q": q, **kw})))

# ───────────── a question is answered by Gemini as an expert, with no feeds ─────────────
net.queue.append(reply(EXPERT))
st, d = ask("how does kerberoasting work?")
sysmsg = net.posts[-1]["systemInstruction"]["parts"][0]["text"]
check(st == 200 and d["mode"] == "expert" and d["headline"].startswith("Kerberoasting") and d["steps"] and d["terms"] == ["MITRE T1558.003"], "a question gets an expert answer (headline, answer, steps, terms)")
check("senior security expert" in sysmsg and "kerberoasting" in net.posts[-1]["contents"][0]["parts"][0]["text"] and "tools" not in net.posts[-1], "...sent to Gemini as an expert prompt, with the question and no web-search tool")
check(d["items"] == [] and d["freshness"] == "evergreen", "...with no news items attached")
n = len(net.posts); st, d2 = ask("how does kerberoasting work?")
check(st == 200 and len(net.posts) == n and d2.get("cached"), "the same question again is a saved answer (no second request, no tokens)")
net.queue.append(reply(EXPERT)); st, d = ask("kerberoasting", mode="expert")
check(st == 200 and d["mode"] == "expert", "'Ask as expert' forces expert mode even for a plain keyword")
net.queue.append(reply({"headline": "x", "summary": "feed summary [1]", "points": [], "exploited": "no", "products": [], "actions": [], "off_topic": [], "related": [], "confidence": "low"}))
run.AI_CACHE.clear(); run.SEARCH_ITEMS.clear(); run.ITEMS["News feeds"] = [run.mk("news", "Krebs", "news", "Fortinet bug", "https://x.test/a", NOW - 3600, "", ft=[])]; run.publish()
run.fetch = lambda *a, **k: (_ for _ in ()).throw(ConnectionError("offline"))
run.SEARCH_ITEMS["fortinet"] = [run.run_source("Live feeds", run.s_local, "fortinet")]   # the page runs the search first, then asks for the summary
st, d = ask("fortinet", mode="summary")
check(st == 200 and d.get("mode") != "expert" and "summary" in d, "mode 'summary' keeps the normal feed summary for a keyword")
long_q = "what should a small bank do after a ransomware attack on a vendor " + "and who must be told " * 5
net.queue.append(reply(EXPERT)); st, d = ask(long_q)
check(st == 200 and long_q[:150] in net.posts[-1]["contents"][0]["parts"][0]["text"], "a long question is sent in full (the 80-character limit is for names and ids only)")

# a bad answer is an error, not a blank card
net.queue.append(reply({})); st, d = ask("how do I harden a linux server?")
check(st in (429, 502) and "error" in d, f"an empty answer from Gemini is reported as an AI error ({st})")
net.queue.append(reply({"on_topic": False, "headline": "Security questions only", "answer": "I only answer security questions.", "points": [], "steps": [], "pitfalls": [], "terms": [], "follow_ups": [], "freshness": "evergreen", "confidence": "high"}))
st, d = ask("what is the best pizza topping?")
check(st == 200 and d["on_topic"] is False, "a non-security question comes back flagged as off-topic")
check(ai.expert_clean({"answer": "a" * 5000, "points": ["p"] * 20, "freshness": "bogus", "confidence": "bogus"})["answer"].__len__() == 1800 and len(ai.expert_clean({"answer": "x", "points": ["p"] * 20})["points"]) == 6
      and ai.expert_clean({"answer": "x", "confidence": "bogus"})["confidence"] == "low", "the answer is length-limited and its fields are clamped")

# ───────────── nothing recent found: Gemini answers from its own knowledge ─────────────
run.ITEMS.clear(); run.AI_CACHE.clear(); run.SEARCH_ITEMS.clear(); run.publish()
net.queue.append(reply(EXPERT)); st, d = ask("equifax")
check(st == 200 and d["mode"] == "expert" and "last 30 days" in d["note"] and "own knowledge" in d["note"], "a topic with no news from the last month falls back to Gemini's own knowledge, and says so")


# ───────────── 3.11.1: expert mode searches the live web (Google Search grounding) ─────────────
GR = {"webSearchQueries": ["kerberoasting latest advisory 2026"], "groundingChunks": [{"web": {"uri": "https://vertexaisearch.cloud.google.com/grounding-api-redirect/zzz", "title": "CISA advisory"}}]}
def reply_g(o, g=GR): return R(200, {"candidates": [{"content": {"parts": [{"text": "```json\n" + json.dumps(o) + "\n```"}]}, "finishReason": "STOP", "groundingMetadata": g}], "usageMetadata": {"promptTokenCount": 120, "candidatesTokenCount": 300}})
WEBX = {**EXPERT, "latest": ["CISA warned of a new Kerberoasting campaign on 3 Nov (cisa.gov)", "x" * 900] + ["more"] * 8, "freshness": "live"}
cfg_w = {**cfg, "web": True, "web_daily": 5}
run.GEM = ai.Gemini(cfg_w, net, log=lambda *a: None); C.GEMINI.update(cfg_w); run.AI_CACHE.clear()
run.AIRATE.clear(); net.queue.append(reply_g(WEBX)); n0 = len(net.posts)
st, d = ask("how does kerberoasting work?")
body = net.posts[n0]; sysmsg = body["systemInstruction"]["parts"][0]["text"]; usr = body["contents"][0]["parts"][0]["text"]
check(st == 200 and body.get("tools") == [{"google_search": {}}] and "USE GOOGLE SEARCH" in sysmsg and usr.startswith("Today: " + time.strftime("%Y-%m-%d")), "with web on, an expert question is sent WITH the Google Search tool, and today's date")
check(d["grounded"] is True and d["web_sources"] and d["web_sources"][0]["url"].startswith("https://") and d["web_queries"] == ["kerberoasting latest advisory 2026"], "...and the answer carries the pages and queries Google reports")
check(len(d["latest"]) == 5 and d["latest"][0].endswith("(cisa.gov)") and all(len(x) <= 360 for x in d["latest"]) and d["freshness"] == "live", "...with a bounded 'latest' list (5 at most) and freshness 'live'")
n = len(net.posts); st, d2 = ask("how does kerberoasting work?")
check(len(net.posts) == n and d2.get("cached") and d2["grounded"], "a repeated web-searched question is a saved answer")
used = len(run.GEM.tcalls["web"]); check(used == 1, "it counts against the daily web-search allowance")
# no grounding metadata came back: it must not claim a web search
run.AIRATE.clear(); run.AI_CACHE.clear(); net.queue.append(reply_g(WEBX, {})); st, d = ask("how does kerberoasting work?")
check(st == 200 and d["grounded"] is False and "did not search" in d["web_note"], "if Google reports no search, the answer does not claim one")
# Google refuses the search tool (no billing): the SAME question is answered without it, and says why
run.AIRATE.clear(); run.AI_CACHE.clear(); net.queue.append(R(403, {"error": {"status": "PERMISSION_DENIED", "message": "Search grounding is not supported for this API key"}})); net.queue.append(reply(EXPERT)); n0 = len(net.posts)
st, d = ask("how does kerberoasting work?")
check(st == 200 and len(net.posts) == n0 + 2 and "tools" in net.posts[n0] and "tools" not in net.posts[n0 + 1] and d["grounded"] is False and d["web_sources"] == [], "a refused search tool falls back to the plain expert answer in the same request")
check("Google refused" in d["web_note"] and d["headline"].startswith("Kerberoasting"), "...and the card says why there was no web search")
run.AIRATE.clear(); st, d = ask("how does kerberoasting work?", deep=True)
check("tools" not in net.posts[-1], "while the refusal lasts the web is not asked again (no wasted request)")
# the allowance is used up: plain expert, with the reason
run.GEM = ai.Gemini({**cfg_w, "web_daily": 0}, net, log=lambda *a: None); run.AIRATE.clear(); run.AI_CACHE.clear(); net.queue.append(reply(EXPERT))
st, d = ask("how does kerberoasting work?")
check(st == 200 and "tools" not in net.posts[-1] and d["grounded"] is False and "allowance" in d["web_note"], "with web_daily used up it answers without the web and names the allowance")
# 'nothing found' fallback from a keyword search does not search twice
run.GEM = ai.Gemini(cfg_w, net, log=lambda *a: None); run.AIRATE.clear(); run.AI_CACHE.clear(); run.SEARCH_ITEMS.clear(); run.ITEMS.clear(); run.publish()
net.queue.append(reply_g({"headline": "x", "summary": "", "points": [], "web": [], "exploited": "unclear", "products": [], "actions": [], "off_topic": [], "related": [], "confidence": "low"}, {}))
net.queue.append(R(400, {"error": {"status": "INVALID_ARGUMENT", "message": "bad"}})); net.queue.append(reply(EXPERT)); n0 = len(net.posts)
st, d = ask("equifax", mode="summary")
check(st in (200, 429, 502), f"a keyword search whose web call failed still ends cleanly ({st})")
check(ai.expert_clean({"answer": "x", "freshness": "live"})["freshness"] == "live" and ai.expert_clean({"answer": "x"})["latest"] == [], "expert_clean: 'live' is a valid freshness; latest defaults to empty")
check("Today: 2026-11-16" == ai.expert_prompt("q", "2026-11-16").splitlines()[0] and ai.expert_prompt("q") == "Question: 'q'", "the expert prompt carries the date only when given one")

# ───────────── the search page: a question skips the feeds ─────────────
def stream(q):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20); c.request("GET", "/api/search?q=" + q.replace(" ", "%20"), headers=ck); r = c.getresponse()
    out = [json.loads(l) for l in r.read().decode().splitlines() if l.strip()]; c.close(); return r.status, out
st, out = stream("how does kerberoasting work?")
check(st == 200 and out[0] == {"plan": [], "question": True} and out[-1].get("done") and not any("source" in o for o in out), "a question: no source is searched, the page is told to ask Gemini")
run.SEARCH_SOURCES = [(f"Source {i}", lambda q: ([], "0 results")) for i in range(6)]   # no network in tests
st, out = stream("fortinet")
check(st == 200 and "question" not in out[0] and len(out[0]["plan"]) > 5, "a keyword still fans out to every source")
run.GEM = None
st, out = stream("how does kerberoasting work?")
check("question" not in out[0] and len(out[0]["plan"]) > 5, "with no Gemini key a question is searched as before (otherwise the page would be empty)")

print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
