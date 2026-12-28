"""Settings from environment variables, the ransomware.live fallback, and API keys never following a redirect to another site.   python tests/test_misc.py"""
import http.server, importlib, os, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
os.environ["SECDASH_DATA_DIR"] = tempfile.mkdtemp()
ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and c

# ── settings from the environment (needed on hosts where you cannot edit config.py) ──
os.environ.update(SECDASH_KEYWORDS=" Fortinet, ivanti ,,Linux Kernel", SECDASH_SOURCES_OFF="Exploit-DB, Sigma rules",
                  SECDASH_PACKAGES="PyPI:django@4.2.1, npm:@scope/pkg@1.0.0 ,Maven:org.apache.logging.log4j:log4j-core@2.14.1,npm:noversion,@bad,PyPI:")
import config as C
importlib.reload(C)
check(C.KEYWORDS == ["fortinet", "ivanti", "linux kernel"], "SECDASH_KEYWORDS: trimmed, lower-cased, empty items dropped: " + str(C.KEYWORDS))
check(C.SOURCES_OFF == ["Exploit-DB", "Sigma rules"], "SECDASH_SOURCES_OFF parsed: " + str(C.SOURCES_OFF))
check(C.PACKAGES == [{"name": "django", "ecosystem": "PyPI", "version": "4.2.1"}, {"name": "@scope/pkg", "ecosystem": "npm", "version": "1.0.0"},
                     {"name": "org.apache.logging.log4j:log4j-core", "ecosystem": "Maven", "version": "2.14.1"}], "SECDASH_PACKAGES: scoped npm and Maven names handled, entries without a version skipped: " + str(C.PACKAGES))
for k in ("SECDASH_KEYWORDS", "SECDASH_SOURCES_OFF", "SECDASH_PACKAGES"): del os.environ[k]
importlib.reload(C)
check(C.PACKAGES == [] and "fortinet" in C.KEYWORDS and C.SOURCES_OFF == ["Metasploit", "Nuclei templates"], "defaults unchanged when the variables are absent")
import run

# ── ransomware.live: keyless by default, PRO first when a key is set, falls back when PRO refuses ──
rows = [{"victim": "Acme", "group": "lockbit", "discovered": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(time.time() - 3600)), "country": "US", "activity": "Manufacturing"}]
calls = []
def fake_jget(url, headers=None, **kw):
    calls.append((url, dict(headers or {})))
    if "api-pro" in url:
        if PRO["mode"] == "403": raise run.HTTPFail(403, b"{}")
        return {"data": rows}
    return rows
PRO = {"mode": "ok"}
run.jget = fake_jget
run.C.RANSOMWARE_KEY = ""
items, msg = run.ransomware()
check(len(items) == 1 and calls == [("https://api.ransomware.live/v2/recentvictims", {"Accept": "application/json"})] and "1 victim" in msg, "no key: the keyless v2 API is used, and no key header is sent")
calls.clear(); run.C.RANSOMWARE_KEY = "pro-key-123"
items, _ = run.ransomware()
check(len(items) == 1 and len(calls) == 1 and calls[0][0].startswith("https://api-pro.") and calls[0][1]["X-API-KEY"] == "pro-key-123", "with a key: the PRO API is tried first, key sent only there")
calls.clear(); PRO["mode"] = "403"
items, _ = run.ransomware()
check(len(items) == 1 and [c[0].split("/")[2] for c in calls] == ["api-pro.ransomware.live", "api.ransomware.live"] and "X-API-KEY" not in calls[1][1], "PRO refuses -> falls back to the keyless API without sending the key to it")
def always_fail(url, headers=None, **kw): raise run.HTTPFail(500, b"{}")
run.jget = always_fail
items, msg = run.ransomware()
check(len(items) == 1 and "did not answer" in msg, "both fail -> the archive is served and the status says so")
run.VICTIMS = run.VC.Archive(os.path.join(tempfile.mkdtemp(), "empty.sqlite"))
try: run.ransomware(); good = False
except run.HTTPFail: good = True
check(good, "both fail with nothing archived -> the error is reported, not swallowed")

# ── API keys must not follow a redirect to another site ──
seen = {}
class B(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        seen["b"] = {k.lower(): v for k, v in self.headers.items()}
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
class A(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        seen["a"] = {k.lower(): v for k, v in self.headers.items()}
        self.send_response(302); self.send_header("Location", self.server.target); self.end_headers()
sb = http.server.HTTPServer(("127.0.0.1", 0), B); sa = http.server.HTTPServer(("127.0.0.1", 0), A)
sa.target = f"http://127.0.0.1:{sb.server_address[1]}/x"      # same host name, different port = different site for requests
for s in (sa, sb): threading.Thread(target=s.serve_forever, daemon=True).start()
hdrs = {"Auth-Key": "SECRET1", "X-API-KEY": "SECRET2", "apiKey": "SECRET3", "key": "SECRET4", "Authorization": "Bearer SECRET5", "X-Other": "keep-me"}
body = run.fetch(f"http://127.0.0.1:{sa.server_address[1]}/start", hdrs)
leaked = [v for v in seen["b"].values() if "SECRET" in v]
check(body == b"ok" and all(k in seen["a"] for k in ("auth-key", "x-api-key", "apikey", "key")) and not leaked and seen["b"].get("x-other") == "keep-me",
      "same-site request carries every key header; after a redirect to another site none of them is sent (other headers are kept): leaked=" + str(leaked))
# same-site redirect keeps the keys
class A2(A):
    def do_GET(self):
        if self.path == "/start":
            self.send_response(302); self.send_header("Location", "/next"); self.end_headers()
        else:
            seen["a2"] = {k.lower(): v for k, v in self.headers.items()}; self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
s2 = http.server.HTTPServer(("127.0.0.1", 0), A2); threading.Thread(target=s2.serve_forever, daemon=True).start()
run.fetch(f"http://127.0.0.1:{s2.server_address[1]}/start", {"Auth-Key": "SECRET1"})
check(seen["a2"].get("auth-key") == "SECRET1", "a redirect inside the same site keeps the key (normal API behaviour)")
print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
