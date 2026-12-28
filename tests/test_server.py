"""Server tests: login, lockout, CSRF header, reverse-proxy address handling, static-file safety, health check.   python tests/test_server.py
Starts the real server on a random local port; no internet needed."""
import http.client, json, os, sys, tempfile, threading
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
os.environ["SECDASH_DATA_DIR"] = tempfile.mkdtemp(); os.environ["SECDASH_CODE"] = "unit-test-passphrase"
import run
ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and c
srv = run.Server(("127.0.0.1", 0), run.H); port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
def req(method, path, headers=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse(); data = r.read(); h = {k.lower(): v for k, v in r.getheaders()}; c.close()
    return r.status, h, data
def login(code, extra=None):
    return req("POST", "/login", {"Content-Type": "application/x-www-form-urlencoded", **(extra or {})}, "code=" + code)

s, h, b = req("GET", "/healthz")
check(s == 200 and json.loads(b) == {"ok": True}, "/healthz answers without a login and reveals nothing")
s, h, b = req("GET", "/")
check(s == 200 and b"Access code" in b and "content-security-policy" in h, "/ shows the login page with a CSP header")
check(all(req("GET", p)[0] == 401 for p in ("/api/state", "/api/search?q=test", "/api/whoami", "/static/app.js", "/api/export")), "every data and static route needs a login")
check(req("POST", "/api/refresh", {"X-Requested-With": "secdash"})[0] == 403 and req("POST", "/api/packages/scan", {"X-Requested-With": "secdash"}, "{}")[0] == 403, "POST routes refuse anonymous callers")

# ── no proxy: one address for everyone ──
run.C.TRUST_PROXY = 0
for i in range(5): s, _, _ = login("wrong" + str(i), {"X-Forwarded-For": f"9.9.9.{i}"})
check(s == 401 and login("unit-test-passphrase", {"X-Forwarded-For": "1.2.3.4"})[0] == 429, "TRUST_PROXY=0: X-Forwarded-For is ignored (cannot be used to dodge the lockout)")
run.FAILS.clear()

# ── behind one trusted proxy ──
run.C.TRUST_PROXY = 1
for i in range(5): s, _, _ = login("wrong" + str(i), {"X-Forwarded-For": "8.8.8.8"})
check(login("unit-test-passphrase", {"X-Forwarded-For": "8.8.8.8"})[0] == 429, "TRUST_PROXY=1: the guessing client is locked out")
s, h, b = login("unit-test-passphrase", {"X-Forwarded-For": "7.7.7.7", "X-Forwarded-Proto": "https"})
cookie = h.get("set-cookie", "")
check(s == 303 and "Secure" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie and "strict-transport-security" in h, "another client still logs in; cookie is HttpOnly + SameSite + Secure over forwarded HTTPS, HSTS sent")
s, h, b = login("unit-test-passphrase", {"X-Forwarded-For": "6.6.6.6"})
check(s == 303 and "Secure" not in h.get("set-cookie", ""), "plain HTTP behind the proxy: no Secure flag (the browser would drop the cookie)")
ck = {"Cookie": cookie.split(";")[0]}
s, h, b = req("GET", "/api/whoami", {**ck, "X-Forwarded-For": "5.5.5.5, 10.0.0.9"})
w = json.loads(b)
check(s == 200 and w["counted_as"] == "10.0.0.9" and w["connection_from"] == "127.0.0.1" and w["trust_proxy"] == 1, "whoami: the address the proxy appended is used, a client-supplied first entry is not: " + b.decode().replace("\n", " "))
s, h, b = req("GET", "/api/whoami", {**ck, "X-Forwarded-For": "not-an-ip"})
check(json.loads(b)["counted_as"] == "127.0.0.1", "garbage X-Forwarded-For falls back to the socket address")
run.C.TRUST_PROXY = 0
run.FAILS.clear(); run.C.HTTPS = True   # SECDASH_HTTPS=1: the host serves HTTPS even though the app itself sees plain HTTP
s, h, b = login("unit-test-passphrase")
check(s == 303 and "Secure" in h.get("set-cookie", "") and "strict-transport-security" in h, "SECDASH_HTTPS=1: Secure cookie and HSTS without any proxy headers")
run.C.HTTPS = False

# ── logged in ──
check(req("GET", "/", ck)[0] == 200 and b"SECDASH" in req("GET", "/", ck)[2], "index page after login")
s, h, b = req("GET", "/static/app.js", ck)
check(s == 200 and h["content-type"].startswith("text/javascript"), "static files served")
check(all(req("GET", p, ck)[0] == 404 for p in ("/static/../run.py", "/static/..%2frun.py", "/static/%2e%2e/config.py", "/static/vendor/", "/static/app.js.bak", "/nope")), "path traversal and unknown paths give 404")
check(req("POST", "/api/refresh", ck)[0] == 403, "POST without the X-Requested-With header is refused (CSRF)")
check(req("POST", "/api/packages/scan", {**ck, "X-Requested-With": "secdash"}, "not json")[0] == 400, "package scan: bad body is a 400, not a crash")
s, h, b = req("GET", "/api/search?q=a", ck); check(s == 400, "search: too-short query refused")
s, h, b = req("GET", "/api/lookup?ip=10.0.0.1", ck); check(s == 400 and b"PUBLIC" in b, "private IPs are never looked up")
check(req("GET", "/api/rf", ck)[0] == 404, "with no RF_API_KEY there is no Recorded Future endpoint (the tab is hidden too: see test_rf.py)")
run.publish()
check(json.loads(req("GET", "/api/state", ck)[2]).get("rf") == {"on": False}, "...and the state tells the page only that it is off")
s, h, b = req("GET", "/")
check(s == 200 and b"shown in the terminal" in b and b'type="text"' in b, "login page (local mode): says the code is in the terminal")
_was = getattr(run.C, "PUBLIC", False)
run.C.PUBLIC = True
try: pub = run.login_html("Wrong code.")
finally: run.C.PUBLIC = _was
check('type="password"' in pub and "SECDASH_CODE" in pub and "terminal" not in pub and "__" not in pub and "Wrong code." in pub, "login page (public mode): password field, no mention of a terminal, every placeholder filled")
srv.shutdown()

# ── start-up output in public mode must not contain the access code (hosting services keep and share logs) ──
import subprocess, time as _t
secret = "zebra-quartz-secret-4711"
env = dict(os.environ, SECDASH_PUBLIC="1", SECDASH_CODE=secret, SECDASH_PORT="0", SECDASH_OPEN_BROWSER="0", SECDASH_HOST="127.0.0.1", SECDASH_DATA_DIR=tempfile.mkdtemp())
env["SECDASH_PORT"] = str(20000 + os.getpid() % 20000)
p = subprocess.Popen([sys.executable, os.path.join(ROOT, "run.py")], cwd=ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
_t.sleep(5); p.terminate()
try: out = p.communicate(timeout=10)[0]
except subprocess.TimeoutExpired: p.kill(); out = p.communicate()[0]
check("Public mode" in out and secret.lower() not in out.lower(), "public mode: start-up banner and logs never contain the access code")
p = subprocess.Popen([sys.executable, os.path.join(ROOT, "run.py")], cwd=ROOT, env={**env, "SECDASH_CODE": "short"}, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
out2 = p.communicate(timeout=15)[0]
check(p.returncode != 0 and "at least 12 characters" in out2, "public mode refuses to start with a short code")
print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
