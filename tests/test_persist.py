"""Durable settings (remote.py + start-up / push / pull in run.py), the Shut down button, and the Gemini gate opening when the AI is down. No internet: the store is a fake.   python tests/test_persist.py"""
import http.client, json, os, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
DATA = tempfile.mkdtemp()
os.environ["SECDASH_DATA_DIR"] = DATA; os.environ["SECDASH_CODE"] = "unit-test-passphrase"; os.environ.pop("GEMINI_API_KEY", None)
import remote as RM, run
ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)

class Resp:
    def __init__(s, code=200, body=None, text=None): s.status_code, s._b, s.text, s.headers = code, body, text if text is not None else json.dumps(body), {}
    def json(s):
        if s._b is None: raise ValueError("no json")
        return s._b

TOKEN = "tok-SECRET-123456"
class FakeStore:
    """Upstash-like (POST [CMD, key, value]) and gist-like (GET / PATCH api.github.com/gists/<id>) in one fake."""
    def __init__(s): s.kv, s.files, s.calls, s.fail, s.redirect, s.code = {}, {}, [], None, False, None
    def request(s, method, url, **kw):
        s.calls.append((method, url, kw))
        if s.fail: raise s.fail
        if s.redirect: return Resp(302, {})
        if s.code: return Resp(s.code, {"message": "nope"})
        if kw["headers"].get("Authorization") != "Bearer " + TOKEN: return Resp(401, {"error": "bad token"})
        if "upstash" in url:
            cmd = kw["json"]
            if cmd[0] == "GET": return Resp(200, {"result": s.kv.get(cmd[1])})
            if cmd[0] == "SET": s.kv[cmd[1]] = cmd[2]; return Resp(200, {"result": "OK"})
        if "api.github.com/gists/" in url:
            if method == "GET": return Resp(200, {"files": {k: {"content": v, "truncated": False} for k, v in s.files.items()}})
            if method == "PATCH":
                for k, v in kw["json"]["files"].items(): s.files[k] = v["content"]
                return Resp(200, {})
        return Resp(404, {})

# ───────────── remote.py ─────────────
obj = {"prefs": {"kw": ["abc"]}, "n": [1, 2, 3]}
check(RM.unpack(RM.pack(obj)) == obj and RM.unpack("") is None and RM.unpack("not base64 !!") is None and RM.unpack(RM.pack(obj)[:-6]) is None, "pack/unpack round-trips; empty, damaged or cut-off values are ignored, never trusted")
fs = FakeStore()
up = RM.from_config({"kind": "upstash", "url": "https://abc.upstash.io/", "token": TOKEN}, fs)
check(up and up.ok() and up.get("prefs") is None, "Upstash: nothing stored yet reads as None")
up.put("prefs", "hello"); check(up.get("prefs") == "hello" and fs.kv == {"secdash:prefs": "hello"}, "Upstash: put then get (a prefixed key, command sent as JSON, token only in the header)")
check(all(TOKEN not in json.dumps({k: v for k, v in c[2].items() if k != "headers"}) and TOKEN not in c[1] for c in fs.calls) and all(c[2].get("allow_redirects") is False for c in fs.calls), "the token is never in the address or the body, and redirects are not followed")
gs = RM.from_config({"kind": "gist", "url": "https://gist.github.com/someone/0123456789abcdef0123456789abcdef", "token": TOKEN}, fs)
check(gs and gs.gist == "0123456789abcdef0123456789abcdef" and gs.get("state") is None, "gist: the id is found in a pasted address; an empty gist reads as None")
gs.put("state", "xyz"); check(gs.get("state") == "xyz" and "secdash-state.txt" in fs.files, "gist: put then get (one file per document)")
check(RM.from_config({}, fs) is None and RM.from_config({"kind": "upstash", "url": "http://insecure.example", "token": TOKEN}, fs) is None and RM.from_config({"kind": "upstash", "url": "https://a.upstash.io", "token": ""}, fs) is None
      and RM.from_config({"kind": "gist", "url": "nonsense", "token": TOKEN}, fs) is None and RM.from_config({"kind": "mystery", "url": "https://x", "token": TOKEN}, fs) is None, "nothing configured, plain http, no token, no gist id or an unknown kind: off")
def err_of(fn):
    try: fn(); return ""
    except RM.RemoteError as e: return str(e)
bad = RM.Remote(fs, "upstash", "https://abc.upstash.io", "wrong-token")
check("refused the token" in err_of(lambda: bad.get("x")) and "wrong-token" not in err_of(lambda: bad.get("x")), "a wrong token: a plain message, token not echoed")
fs.fail = ConnectionError("connect failed using " + TOKEN)
m = err_of(lambda: up.get("x")); check(m and TOKEN not in m, f"a network error never repeats the token ({m[:60]})"); fs.fail = None
fs.redirect = True; check("redirected" in err_of(lambda: up.get("x")), "a redirect is refused"); fs.redirect = False
check("too large" in err_of(lambda: up.put("x", "a" * (RM.MAX_CHARS + 1))), "an over-size value is refused before it is sent")
fs.code = 404; check("404" in err_of(lambda: up.get("x")), "404 says the address is wrong"); fs.code = None

# ───────────── start-up, push and pull in run.py (a fake store; the real server) ─────────────
store = FakeStore()
run.REMOTE = RM.Remote(store, "upstash", "https://abc.upstash.io", TOKEN)
srv = run.Server(("127.0.0.1", 0), run.H); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
def req(method, path, headers=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=15); c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse(); data = r.read(); h = {k.lower(): v for k, v in r.getheaders()}; c.close(); return r.status, h, data
def login():
    s, h, _ = req("POST", "/login", {"Content-Type": "application/x-www-form-urlencoded"}, "code=unit-test-passphrase")
    ck = {"Cookie": h["set-cookie"].split(";")[0]}; return ck, {**ck, "X-Requested-With": "secdash", "Content-Type": "application/json"}
ck, X = login()
def op(o, **kw): s, _, b = req("POST", "/api/prefs", X, json.dumps({"op": o, **kw})); return s, json.loads(b)
check(req("GET", "/api/store")[0] == 401, "/api/store needs a login")
s, _, b = req("GET", "/api/store", ck); sv = json.loads(b)
check(s == 200 and sv["remote"] and "Upstash" in sv["kind"] and TOKEN not in b.decode(), "Status can show where the settings are kept (and never the token)")
s, r = op("kw_add", kw="zzmuteword"); check(s == 200 and run.PUSH_PREFS[0] and run.PREFS_REV[0] > 0, "a settings change marks the store copy as out of date")
run.remote_push()
doc = RM.unpack(store.kv.get("secdash:prefs"))
check(doc and doc["prefs"]["kw"] == ["zzmuteword"] and doc["rev"] == run.PREFS_REV[0] and not run.PUSH_PREFS[0] and run.RSTAT["ok"] is True, "the change is written to the store, with its revision")
st = RM.unpack(store.kv.get("secdash:state"))
check(st and st["prefs"]["kw"] == ["zzmuteword"] and "saved" in st and TOKEN not in json.dumps(st), "the whole state is copied too (and holds no secret)")
# a restart on a server with no disk: the file is gone, the store has everything
os.remove(run.STATE_FILE) if os.path.exists(run.STATE_FILE) else None
boot = run._boot_state()
check(boot and boot["prefs"]["kw"] == ["zzmuteword"] and boot["prefs_rev"] == doc["rev"], "a restart with no file on disk gets the settings back from the store")
# the file is newer than the store's state: the file wins for the state; the store's settings still win when newer
json.dump({"saved": time.time() + 100, "prefs": {"kw": ["fromfile"]}, "prefs_rev": 5, "seen": {}}, open(run.STATE_FILE, "w"))
boot = run._boot_state()
check(boot["saved"] > time.time() + 50 and boot["prefs"]["kw"] == ["zzmuteword"], "the newer state wins, and the newer SETTINGS win separately (the store's settings are newer than the file's)")
os.remove(run.STATE_FILE)
# another copy of Secdash changes the feed settings: this one adopts them
other = {"rev": time.time() + 50, "prefs": {"off": ["Hacker News"], "custom": [], "edit": {}, "kw": ["fromother"], "hide": {}}}
store.kv["secdash:prefs"] = RM.pack(other)
run.remote_pull()
check(run.PREFS.to_json()["kw"] == ["fromother"] and run.PREFS.is_off("Hacker News") and run.PREFS_REV[0] == other["rev"] and run.RSTAT["pulled"] == 1, "settings another copy saved are adopted (the minute-by-minute pull)")
run.remote_pull(); check(run.RSTAT["pulled"] == 1, "...once: an unchanged store is not adopted again")
run.PUSH_PREFS[0] = True; store.kv["secdash:prefs"] = RM.pack({"rev": time.time() + 500, "prefs": {"kw": ["late"]}}); run.remote_pull()
check(run.PREFS.to_json()["kw"] == ["fromother"], "while this copy has a change waiting to be sent, it is not overwritten by the pull"); run.PUSH_PREFS[0] = False
store.kv["secdash:prefs"] = "garbage"; run.remote_pull()
check(run.PREFS.to_json()["kw"] == ["fromother"], "a damaged store value changes nothing")
store.kv["secdash:prefs"] = RM.pack({"rev": time.time() + 900, "prefs": {"kw": ["xx"], "custom": [{"name": "Evil", "url": "http://127.0.0.1/x", "tags": [], "w": 0}], "edit": {"nope": {"url": "file:///etc/passwd"}}, "hide": {"zz": 1}}})
run.remote_pull(); pj = run.PREFS.to_json()
check(pj["kw"] == ["xx"] and pj["custom"] == [] and pj["edit"] == {} and pj["hide"] == {}, "adopted settings are validated like a state file: a private address, an unknown feed and a bad id are dropped")
store.fail = ConnectionError("down " + TOKEN); run.PUSH_PREFS[0] = True; run.remote_push()
check(run.RSTAT["ok"] is False and TOKEN not in run.RSTAT["msg"] and "could not save" in run.RSTAT["msg"] and run.PUSH_PREFS[0], "a store that cannot be reached is reported (without the token) and the change stays queued for the next minute")
store.fail = None; run.remote_push(); check(run.RSTAT["ok"] is True and not run.PUSH_PREFS[0], "...and is sent when the store is back")
# no store configured: nothing breaks, Status says what that means
real = run.REMOTE; run.REMOTE = None
run.remote_push(); run.remote_pull()
C_PUB = run.C.PUBLIC; run.C.PUBLIC = True; os.environ.pop("SECDASH_DATA_DIR", None)
check(run.store_view()["ephemeral"] and not run.store_view()["remote"], "hosted with no store and no disk: Status warns that the choices are lost at every sleep")
os.environ["SECDASH_DATA_DIR"] = DATA; run.C.PUBLIC = C_PUB; run.REMOTE = real

# ───────────── Shut down ─────────────
check(req("POST", "/api/shutdown", {"X-Requested-With": "secdash"}, "{}")[0] == 403 and req("POST", "/api/shutdown", ck, "{}")[0] == 403, "shutting down needs a login AND the request header")
s, _, b = req("POST", "/api/shutdown", X, "{}"); check(s == 400 and not run.STOP.is_set(), "...and a confirmation in the body")
run.C.SHUTDOWN = False; check(req("POST", "/api/shutdown", X, json.dumps({"confirm": "STOP"}))[0] == 404 and not run.STOP.is_set(), "SECDASH_SHUTDOWN=0 switches the button off on the server too"); run.C.SHUTDOWN = True
stopped_threads = []
t = threading.Thread(target=lambda: (run.idle(), stopped_threads.append(1)), daemon=True)
s, _, b = req("POST", "/api/shutdown", X, json.dumps({"confirm": "STOP"}))
check(s == 200 and json.loads(b) == {"ok": True, "mode": "stopped"} and run.STOP.is_set(), "a confirmed shut down on the hosted copy stops it (it does not exit)")
t.start(); time.sleep(0.5); check(t.is_alive() and not stopped_threads, "background loops wait while it is shut down")
s, _, b = req("GET", "/api/state", ck); check(s == 503 and json.loads(b) == {"stopped": True}, "every connected browser is told it is stopped (503 {stopped: true})")
check(req("GET", "/api/search?q=x", ck)[0] == 503 and req("POST", "/api/prefs", X, "{}")[0] == 503 and req("POST", "/api/refresh", X, "{}")[0] == 503, "searches and changes are refused while it is stopped")
check(req("GET", "/healthz")[0] == 200, "/healthz still answers (the host's health check must not restart it)")
s, h, b = req("GET", "/"); check(s == 503 and b"shut down" in b and run.STOP.is_set(), "the page itself says it is shut down during the first seconds (no instant restart from a stray reload)")
run.STOPINFO["at"] -= 30
s, h, b = req("GET", "/"); check(s == 200 and not run.STOP.is_set() and b"Access code" in b, "opening the address again starts it (here: the login page)")
t.join(3); check(stopped_threads == [1], "...and the background loops continue")
check(req("GET", "/api/state", ck)[0] == 200, "connected sessions work again without logging in again")
# rate limit and local mode
run.SHUTRATE.clear(); res = []
for _ in range(4): res.append(req("POST", "/api/shutdown", X, json.dumps({"confirm": "STOP"}))[0]); run.STOP.clear()
check(res == [200, 200, 200, 429], f"at most 3 shut-downs an hour from one address ({res})")
calls = []; real_fs, real_local = run.flush_and_stop, run.LOCAL
run.flush_and_stop = lambda code=0: calls.append(code); run.LOCAL = True
check(run.shut_down() == "exit", "local copy: the button ends the program (it is not a 'stopped' state)")
time.sleep(1.3); check(calls == [0] and not run.STOP.is_set(), "...after saving (the program exits with code 0)")
run.flush_and_stop, run.LOCAL = real_fs, real_local
# the page's flag
run.publish(); P = run.STATE["obj"] or {}
check(P.get("shutdown") is True, "the page learns whether to show the button")
src = open(os.path.join(ROOT, "static", "app.js"), encoding="utf-8").read()
check("showStopped" in src and 'id="shutdown"' in open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8").read() and "r.status === 503" in src, "the page has the button, the stopped screen and handles the 503")

# ───────────── the Gemini gate must not hold stories back for an AI that is not answering ─────────────
class G:
    def __init__(s, d): s.d = d
    def down(s): return s.d
real_gem = run.GEM
run.GEM = G("Google does not serve requests from where this server runs"); a = run.gate_on()
run.GEM = G(""); b2 = run.gate_on(); run.GEM = None; c2 = run.gate_on(); run.GEM = real_gem
check(a is False and b2 is True and c2 is False, "while Gemini is down the gate is open (stories are shown unrated); when it works the gate is back; with no key there is no gate")

print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
