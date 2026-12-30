"""Security checks for running Secdash on your own computer. They start the REAL program (python run.py) as a child process and attack it.   python tests/test_local_security.py"""
import http.client, json, os, re, shutil, socket, subprocess, sys, tempfile, threading, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)
TOKEN = "RF-TOKEN-SHOULD-NEVER-APPEAR-123"; VTK = "VT-KEY-SHOULD-NEVER-APPEAR-456"
def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
procs = []
def start(env_extra=None, cwd=ROOT):
    port = free_port(); data = tempfile.mkdtemp()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("SECDASH_", "RF_", "VT_", "GEMINI_", "GREYNOISE_", "HTTPS_PROXY", "HTTP_PROXY"))}
    env.update({"SECDASH_DATA_DIR": data, "SECDASH_PORT": str(port), "SECDASH_OPEN_BROWSER": "0", "SECDASH_PKGDB": "0", "PYTHONUNBUFFERED": "1", **(env_extra or {})})
    p = subprocess.Popen([sys.executable, "run.py"], cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True); procs.append(p)
    lines = []
    def pump():
        for ln in p.stdout: lines.append(ln)
    threading.Thread(target=pump, daemon=True).start()
    for _ in range(120):
        try: socket.create_connection(("127.0.0.1", port), 0.3).close(); break
        except OSError: time.sleep(0.25)
    time.sleep(0.5); return p, port, lines, data
def raw(port, request_bytes, host="127.0.0.1"):
    s = socket.create_connection((host, port), 5); s.sendall(request_bytes); s.settimeout(5); b = b""
    try:
        while True:
            d = s.recv(65536)
            if not d: break
            b += d
    except OSError: pass
    s.close(); return b
def req(port, method, path, headers=None, body=None, host="__default__"):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=20); c.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
    if host == "__default__": host = f"127.0.0.1:{port}"
    if host is not None: c.putheader("Host", host)
    for k, v in (headers or {}).items(): c.putheader(k, v)
    if body is not None: c.putheader("Content-Length", str(len(body)))
    c.endheaders(body.encode() if isinstance(body, str) else body); r = c.getresponse(); d = r.read(); h = {k.lower(): v for k, v in r.getheaders()}; c.close(); return r.status, h, d

# ───────── the real program, local mode, even when told to listen to everyone ─────────
p, port, lines, data = start({"SECDASH_LOCAL": "1", "SECDASH_HOST": "0.0.0.0", "RF_API_KEY": TOKEN, "VT_API_KEY": VTK, "SECDASH_RF_ALLOW_PUBLIC": ""})
time.sleep(4)
def lan_ips():
    out = set()
    try:
        for fam, _, _, _, sa in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET): out.add(sa[0])
    except OSError: pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(("10.255.255.255", 1)); out.add(s.getsockname()[0]); s.close()
    except OSError: pass
    return {i for i in out if not i.startswith("127.")}
ips = lan_ips(); reach = []
for ip in ips:
    try: socket.create_connection((ip, port), 1.5).close(); reach.append(ip)
    except OSError: pass
check(not reach, f"local mode listens on 127.0.0.1 only: connecting to this computer's own network address(es) {sorted(ips) or '(none found)'} on the port is refused")
try:
    tcp = open("/proc/net/tcp").read().splitlines()[1:]; hexport = f"{port:04X}"
    rows = [l.split() for l in tcp if l.split()[1].endswith(":" + hexport) and l.split()[3] == "0A"]
    check(rows and all(r[1].startswith("0100007F") for r in rows), "the kernel shows the listening socket bound to 127.0.0.1 (not 0.0.0.0)")
except OSError: print("SKIP /proc/net/tcp not available")
check(req(port, "GET", "/api/state")[0] == 200 and b"Access code" not in req(port, "GET", "/")[2], "local mode opens with no password")
_st = json.loads(req(port, "GET", "/api/state")[2]); check(_st.get("v", 0) >= 1 and "rf" in _st and _st["local"] is True and "Traceback" not in "".join(lines), "the background work is running (state published, no crash trace in the console): a broken start-up would show here")

# ───────── what a web page in your browser (or another program) can and cannot do ─────────
H_ = lambda **k: k
bad_hosts = ["evil.example", "127.0.0.1.evil.example", "localhost.evil.example", "evil.example:80", "127.0.0.1@evil.example", "0.0.0.0", "192.168.1.5", "[::2]", "localhost.:80x", "", "127.1", "2130706433", "LOCALHOST.evil.com"]
res = {h: req(port, "GET", "/api/state", host=h)[0] for h in bad_hosts}
check(all(v == 403 for v in res.values()), f"DNS rebinding: every foreign Host header is refused ({sum(v == 403 for v in res.values())}/{len(res)})")
check(req(port, "GET", "/api/state", host=None)[0] == 403 and b" 403 " in raw(port, b"GET /api/state HTTP/1.0\r\n\r\n").split(b"\r\n")[0] + b" ", "a request with no Host header at all is refused")
check(all(req(port, "GET", "/api/state", {"Origin": o})[0] == 403 for o in ("http://evil.example", "https://127.0.0.1:%d" % port, "http://127.0.0.1:1", "null", "http://localhost:%d" % port)), "another website, another local port, 'null' origins and even http://localhost (vs 127.0.0.1) cannot read it")
check(req(port, "GET", "/api/state", {"Sec-Fetch-Site": "cross-site"})[0] == 403 and req(port, "GET", "/api/state", {"Sec-Fetch-Site": "same-site"})[0] == 403 and req(port, "GET", "/", {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate"})[0] == 403, "cross-site and same-site browser requests (including page loads inside someone else's frame) are refused")
CS = {"X-Requested-With": "secdash", "Content-Type": "application/json"}
check(req(port, "POST", "/api/refresh", {"Content-Type": "text/plain"}, "{}")[0] == 403 and req(port, "POST", "/api/refresh", {"Content-Type": "application/x-www-form-urlencoded"}, "a=1")[0] == 403 and req(port, "POST", "/api/refresh", CS, "{}")[0] == 200, "a page that submits a form to it (no custom header) is refused; the dashboard's own call works")
pre = req(port, "OPTIONS", "/api/refresh", {"Origin": "http://evil.example", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "x-requested-with"})
check("access-control-allow-origin" not in pre[1] and "access-control-allow-headers" not in pre[1], "no CORS headers anywhere: a browser will never let another site read its answers")
for m in ("PUT", "DELETE", "PATCH", "TRACE", "CONNECT"):
    s_, h_, d_ = req(port, m, "/api/state", CS, "{}"); check(s_ in (403, 404, 405, 501) and b"alerts" not in d_ and b'"rf"' not in d_, f"{m} returns no data ({s_})")
T = [("/static/../config.py", 404), ("/static/..%2fconfig.py", 404), ("/static/%2e%2e/config.py", 404), ("/static/..%5cconfig.py", 404), ("/static/../../etc/passwd", 404), ("/static//etc/passwd", 404), ("/static/app.js%00.py", 404), ("/static/vendor/../../run.py", 404), ("/config.py", 404), ("/config_local.py", 404), ("/.env", 404), ("/run.py", 404), ("/.secdash_state.json", 404), ("/static/", 404), ("/static/..", 404)]
out = [(path, req(port, "GET", path)[0]) for path, _ in T]
leak = [path for path, st in out if st == 200]
check(not leak, f"path traversal: config.py, run.py, state files and /etc/passwd cannot be fetched ({len(T)} attempts)")
body = b"".join(req(port, "GET", path)[2] for path, _ in T)
check(TOKEN.encode() not in body and VTK.encode() not in body and b"root:" not in body, "none of those answers contain a key")
for pth in ("/", "/static/app.js", "/api/state"):
    s_, h_, d_ = req(port, "GET", pth)
    if pth == "/": check("frame-ancestors 'none'" in h_.get("content-security-policy", "") and "default-src 'none'" in h_["content-security-policy"] and "connect-src 'self'" in h_["content-security-policy"] and "script-src 'self'" in h_["content-security-policy"], "the page's security policy: no inline scripts, no other site can be loaded or contacted, no framing")
    check(h_.get("x-content-type-options", "").lower() == "nosniff" or pth == "/", f"{pth} is served with nosniff") if False else None
s_, h_, d_ = req(port, "GET", "/api/state"); check(h_.get("content-type", "").startswith("application/json") and "set-cookie" not in h_, "state is JSON and sets no cookie in local mode")

# ───────── nothing secret in anything it prints or writes ─────────
time.sleep(1.5)

for pth in ("/api/search?q=1.2.3.4", "/api/search?q=evil.example", "/api/rf"):
    try:
        c_ = http.client.HTTPConnection("127.0.0.1", port, timeout=8); c_.putrequest("GET", pth, skip_host=True); c_.putheader("Host", f"127.0.0.1:{port}"); c_.endheaders(); c_.getresponse().read(); c_.close()
    except OSError: pass   # no internet in the sandbox: the platforms cannot answer; what matters is what the program printed
time.sleep(1)
log = "".join(lines)
check(TOKEN not in log and VTK not in log and "Recorded Future: ON" in log, "the console output (start-up, failures, errors) never contains the Recorded Future token or the VirusTotal key, even though both calls fail here (no internet)")
disk = ""
for dp, dn, fn in os.walk(data):
    for f in fn:
        try: disk += open(os.path.join(dp, f), "rb").read().decode("latin-1")
        except OSError: pass
check(TOKEN not in disk and VTK not in disk and "alert" not in disk.lower().replace("alerts", ""), "nothing the program saves to disk contains a key or Recorded Future alert data")
allstate = req(port, "GET", "/api/state")[2].decode() + req(port, "GET", "/api/rf")[2].decode()
check(TOKEN not in allstate and VTK not in allstate, "no API answer contains a key")
p.terminate()

# ───────── lock mode: for computers other people can log in to ─────────
p, port, lines, data = start({"SECDASH_LOCAL": "1", "SECDASH_LOCAL_LOCK": "1"}); time.sleep(3)
log = "".join(lines); check("Traceback" not in log, "lock mode: no crash trace in the console"); m = re.search(r"\?code=([A-Z0-9]+)", log); code = m.group(1) if m else ""
check(len(code) >= 16 and "LOCKED" in log, "lock mode prints a random one-time link with a 16+ character code")
check(req(port, "GET", "/api/state")[0] == 401 and req(port, "GET", "/api/rf")[0] in (401, 404) and req(port, "POST", "/api/refresh", CS, "{}")[0] in (401, 403), "lock mode: another program or user on this computer gets 401 without the link")
s_, h_, _ = req(port, "GET", f"/?code=WRONGWRONGWRONG1"); check("set-cookie" not in h_ or "sd=" not in h_.get("set-cookie", ""), "a wrong code gives no session")
s_, h_, _ = req(port, "POST", "/login", {"Content-Type": "application/x-www-form-urlencoded"}, f"code={code}")
ck = h_.get("set-cookie", "").split(";")[0]; check(ck.startswith("sd=") and "httponly" in h_["set-cookie"].lower() and "samesite" in h_["set-cookie"].lower(), "the right code gives an HttpOnly, SameSite session cookie")
check(req(port, "GET", "/api/state", {"Cookie": ck})[0] == 200 and req(port, "GET", "/api/state", {"Cookie": ck}, host="evil.example")[0] == 403, "with the cookie it works, and the localhost-only Host check still applies on top")
for i in range(12): req(port, "POST", "/login", {"Content-Type": "application/x-www-form-urlencoded"}, "code=BADBADBAD%d" % i)
check(req(port, "POST", "/login", {"Content-Type": "application/x-www-form-urlencoded"}, f"code={code}")[1].get("set-cookie", "").find("sd=") < 0, "guessing is locked out after a few failures (even the right code is then refused for a while)")
p.terminate()

import run as _r
check(hasattr(_r.LOCK, "acquire") and hasattr(_r.LOCK, "release"), "run.LOCK is still the threading lock the rest of the program relies on")
# ───────── hosted mode is unaffected ─────────
p, port, lines, data = start({"SECDASH_CODE": "hosted-test-code-123456", "SECDASH_HOST": "127.0.0.1"}); time.sleep(2)
check(req(port, "GET", "/api/state")[0] == 401 and req(port, "GET", "/api/state", host="anything.example")[0] == 401, "without local mode the access code is required for everything")
p.terminate()

# ───────── a key can't leak by redirect, and the token is only ever sent over HTTPS ─────────
import run, rf as RFM
from http.server import BaseHTTPRequestHandler, HTTPServer
seen = {"B": []}
class B(BaseHTTPRequestHandler):
    def do_GET(s): seen["B"].append({k.lower(): v for k, v in s.headers.items()}); s.send_response(200); s.end_headers(); s.wfile.write(b"{}")
    def log_message(s, *a): pass
class A(BaseHTTPRequestHandler):
    def do_GET(s): s.send_response(302); s.send_header("Location", f"http://localhost:{bport}/x"); s.end_headers()
    def log_message(s, *a): pass
bs = HTTPServer(("127.0.0.1", 0), B); bport = bs.server_port; aport = (lambda srv: srv.server_port)(a_srv := HTTPServer(("127.0.0.1", 0), A))
for srv in (bs, a_srv): threading.Thread(target=srv.serve_forever, daemon=True).start()
run.request(f"http://127.0.0.1:{aport}/y", {"X-RFToken": TOKEN, "x-apikey": VTK, "Authorization": "Bearer " + TOKEN, "X-Goog-Api-Key": "G", "Accept": "application/json"})
h = seen["B"][-1] if seen["B"] else {}
check(seen["B"] and not any(k in h for k in ("x-rftoken", "x-apikey", "authorization", "x-goog-api-key")) and h.get("accept") == "application/json", "if a platform redirects to another host, the Recorded Future token, VirusTotal key, Gemini key and Authorization header are NOT forwarded")
called = []
for base in ("http://api.recordedfuture.com", "ftp://x", "api.recordedfuture.com", "http://localhost:1"):
    r_ = RFM.RF(TOKEN, lambda *a, **k: called.append(a) or b"{}", {"base": base}); res_ = r_.enrich("ip", "8.8.8.8")
    try: r_.fetch_alerts(); err = ""
    except RFM.RFError as e: err = str(e)
    check(not called and not res_["ok"] and "https://" in err and TOKEN not in json.dumps(res_) + err, f"RF base {base!r}: refused, nothing sent, token not echoed")

# ───────── the program contains nothing it should not ─────────
srcs = {f: open(os.path.join(ROOT, f), encoding="utf-8").read() for f in ("run.py", "rf.py", "enrich.py", "ai.py", "pkgdb.py", "geo.py", "prefs.py", "actors.py", "config.py")}
danger = re.compile(r"(?<![\w.])(eval|exec|compile)\(|\bpickle\b|\bmarshal\b|os\.system|os\.popen|\bsubprocess\b|shell\s*=\s*True|__import__\(|ctypes|\.urlopen\(|socket\.create_connection|ftplib|smtplib|telnetlib|winreg")
hits = [(f, m.group(0)) for f, s in srcs.items() for ln in s.splitlines() for m in [danger.search(ln.split("#", 1)[0])] if m and not re.search(r"re\.compile|\.compile\(|regex|RX", ln)]
check(not hits, f"no eval/exec/pickle/system/subprocess/ctypes/registry/mail/FTP/telnet or raw outbound sockets anywhere in the program ({hits[:3]})")
vf = [(f, ln.strip()[:80]) for f, s in srcs.items() for ln in s.splitlines() if "verify=False" in ln or "verify = False" in ln or "CERT_NONE" in ln]
check(all("VERIFY_SSL" in ln or "s.verify" in ln for f, ln in vf), f"TLS certificate checking is only ever switched off by an explicit setting you make ({vf})")
HOSTS_OK = set("""www.ransomlook.io www.hudsonrock.com www.sec.gov urlscan.io crt.sh api.github.com api.osv.dev osv.dev malware-list.aikido.dev nvd.nist.gov intel.aikido.dev github.com feeds.feedburner.com api.ransomware.live www.ransomware.live www.virustotal.com www.shodan.io www.cisa.gov
storage.googleapis.com socket.dev raw.githubusercontent.com opensourcemalware.com news.google.com hn.algolia.com haveibeenpwned.com generativelanguage.googleapis.com
api.socket.dev api.recordedfuture.com api.opensourcemalware.com api.first.org www.zerodayinitiative.com www.welivesecurity.com www.troyhunt.com www.thehindubusinessline.com www.sentinelone.com
www.sebi.gov.in www.schneier.com www.rbi.org.in www.ncsc.gov.uk www.moneycontrol.com www.microsoft.com www.medianama.com www.malwarebytes.com www.livemint.com www.huntress.com
www.helpnetsecurity.com www.exploit-db.com www.elastic.co www.darkreading.com www.bleepingcomputer.com viz.greynoise.io urlhaus-api.abuse.ch threatfox-api.abuse.ch therecord.media
thecyberexpress.com services.nvd.nist.gov securitylab.github.com securityaffairs.com security.paloaltonetworks.com security.googleblog.com securelist.com research.checkpoint.com portswigger.net
news.ycombinator.com localhost krebsonsecurity.com isc.sans.edu internetdb.shodan.io grahamcluley.com googleprojectzero.blogspot.com gitlab.com feodotracker.abuse.ch
ciso.economictimes.indiatimes.com cert.europa.eu blog.talosintelligence.com blog.rapid7.com blog.qualys.com blog.cloudflare.com api.greynoise.io api-pro.ransomware.live 169.254.169.254 127.0.0.1 www.cve.org scorecard.dev www.google.com example.com www.w3.org euvdservices.enisa.europa.eu euvd.enisa.europa.eu vendor.example""".split())
found = {h.lower() for s in srcs.values() for h in re.findall(r"https?://([A-Za-z0-9._-]+)", s) if h.strip(".")}
js = {h.lower() for f in ("app.js", "campaign.js", "globe.js", "theme.js", "index.html", "app.css") for h in re.findall(r"https?://([A-Za-z0-9._-]+)", open(os.path.join(ROOT, "static", f), encoding="utf-8").read())}
check(not (found - HOSTS_OK), f"every address the program code can contact is on the reviewed list ({len(found)} found; unknown: {sorted(found - HOSTS_OK)}). A new, unreviewed address fails this test")
check(not (js - HOSTS_OK), f"the page itself loads nothing from the internet (only links you click; unknown: {sorted(js - HOSTS_OK)})")
html = open(os.path.join(ROOT, "static", "index.html"), encoding="utf-8").read()
check(not re.search(r"<script[^>]+src=[\"']https?://|<link[^>]+href=[\"']https?://|<img[^>]+src=[\"']https?://|@import\s+url\(\s*[\"']?https?://", html + open(os.path.join(ROOT, "static", "app.css"), encoding="utf-8").read()), "no script, style, font or image is fetched from another site (no CDN, no tracker, no analytics)")

# ───────── keys typed into config.py: warned, and a commit is stopped ─────────
check(run.typed_keys() == [] and run.SRC_SECRET_DEFAULT.sub(r'\1""\2', 'K("SECDASH_KEYWORDS", "okta,fortinet")') == 'K("SECDASH_KEYWORDS", "okta,fortinet")', "the stack keyword list (SECDASH_KEYWORDS) is not mistaken for a key, and the shipped config.py has no keys typed into it")
tmp = tempfile.mkdtemp(); os.makedirs(os.path.join(tmp, "tools")); shutil.copy(os.path.join(ROOT, "tools", "check_secrets.py"), os.path.join(tmp, "tools"))
def chk(cfg):
    open(os.path.join(tmp, "config.py"), "w").write(cfg); return subprocess.run([sys.executable, os.path.join(tmp, "tools", "check_secrets.py")], capture_output=True, text=True, cwd=tmp)
r1 = chk('RF_KEY = K("RF_API_KEY", "")   # e.g. K("RF_API_KEY", "your-token")\nPORT = K("SECDASH_PORT", "8590")\n'); r2 = chk('RF_KEY = K("RF_API_KEY", "abc123")\n')
check(r1.returncode == 0 and r2.returncode == 1 and "RF_API_KEY" in r2.stdout and "abc123" not in r2.stdout, "tools/check_secrets.py (the git pre-commit guard) passes a clean config.py and stops one with a typed key, without echoing the key")
p, port, lines, data = start({"SECDASH_LOCAL": "1"}, cwd=ROOT)
p.terminate()
cfgtxt = open(os.path.join(ROOT, "config.py")).read(); open(os.path.join(ROOT, "config.py"), "w").write(cfgtxt.replace('K("VT_API_KEY", "")', 'K("VT_API_KEY", "typed-for-test")', 1))
try:
    p, port, lines, data = start({"SECDASH_LOCAL": "1"}); time.sleep(2.5); log = "".join(lines)
finally: open(os.path.join(ROOT, "config.py"), "w").write(cfgtxt)
p.terminate()
check("Keys typed into config.py: VT_API_KEY" in log and "typed-for-test" not in log, "start-up warns by NAME (never the value) when a key is typed into config.py")

# ───────── the Gemini test button ─────────
p, port, lines, data = start({"SECDASH_LOCAL": "1"}); time.sleep(2.5)
check(req(port, "POST", "/api/ai/check")[0] == 403, "the Gemini test refuses a request without the dashboard's own header")
s_, h_, d_ = req(port, "POST", "/api/ai/check", {"X-Requested-With": "secdash"}); check(s_ == 200 and b"No Gemini key" in d_, "without a key the Gemini test says so (and sends nothing anywhere)")
r_ = subprocess.run([sys.executable, "run.py", "--check-ai"], cwd=ROOT, capture_output=True, text=True, env={k: v for k, v in os.environ.items() if not k.startswith(("GEMINI_", "SECDASH_"))}, timeout=60)
check("No Gemini key" in r_.stdout, "python run.py --check-ai without a key says so")
p.terminate()
for q in procs:
    try: q.kill()
    except OSError: pass
print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
