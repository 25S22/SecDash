"""The few-files version (tools/make_bundle.py): fidelity, a real launch, and every way a copy-and-paste can go wrong.   python tests/test_bundle.py"""
import hashlib, http.client, os, re, shutil, subprocess, sys, tempfile, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, os.path.join(ROOT, "tools"))
import make_bundle as MB
ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)
TMP = tempfile.mkdtemp(); DIST = os.path.join(TMP, "dist")
ver, sizes = MB.build(DIST)
check(sorted(os.listdir(DIST)) == [".gitignore", "README.md", "secdash.py", "secdash_data.txt", "secdash_web.txt"], f"the bundle is 3 files plus README.md and .gitignore (sizes KB: {sizes})")
check(all(v < 700 for v in sizes.values()), "each of the three files stays under 700 KB (comfortable for a browser copy-and-paste)")
check(ver == re.search(r'VERSION = "([^"]+)"', open(os.path.join(ROOT, "run.py")).read()).group(1), f"the bundle carries the program's version ({ver})")
txt = {n: open(os.path.join(DIST, n), encoding="utf-8").read() for n in os.listdir(DIST)}
check(all(len(l) <= 3010 for t in txt.values() for l in t.split("\n")), "no line is longer than about 3000 characters (a 280 KB minified line would choke editors)")
check(not any("\r" in t for t in txt.values()), "the bundle itself has plain LF line endings")
check("config_local.py" not in " ".join(os.listdir(DIST)) and "config_local.py" in txt[".gitignore"] and ".secdash/" in txt[".gitignore"], "no config_local.py is shipped, and .gitignore keeps it and the .secdash folder out of Git")
check(not re.search(r'(?i)(api_key|token)\s*=\s*"[A-Za-z0-9_\-]{12,}"', "".join(txt.values())), "no key-looking assignment anywhere in the bundle")
check(not re.search(r"(?i)base64|zlib\.decompress|lzma|marshal|b85decode|exec\(", txt["secdash.py"].split("# ---- the program's own files")[0]), "the launcher contains no decoding or exec step: it only writes the plain text files out")

def run(d, *args, env=None, timeout=60):
    e = dict(os.environ, **(env or {})); e.pop("SECDASH_CONFIG_DIR", None)
    return subprocess.run([sys.executable, "secdash.py", *args], cwd=d, env=e, capture_output=True, text=True, timeout=timeout)
def fresh(name):
    d = os.path.join(TMP, name); os.makedirs(d)
    for n in ("secdash.py", "secdash_web.txt", "secdash_data.txt"): shutil.copy(os.path.join(DIST, n), d)
    return d
def edit(d, n, fn):
    p = os.path.join(d, n); b = open(p, "rb").read(); open(p, "wb").write(fn(b))

# ───────── damage and tolerance ─────────
d = fresh("ok"); r = run(d, "--verify"); check(r.returncode == 0 and "All 29 files" in r.stdout, "--verify: an untouched copy passes")
d = fresh("crlf"); [edit(d, n, lambda b: b"\xef\xbb\xbf" + b.replace(b"\n", b"\r\n")) for n in ("secdash.py", "secdash_web.txt", "secdash_data.txt")]; r = run(d, "--verify")
check(r.returncode == 0, "Windows line endings and a BOM (what Notepad adds) are fine")
d = fresh("trail"); [edit(d, n, lambda b: re.sub(rb"[ \t]+\n", b"\n", b)) for n in ("secdash.py", "secdash_web.txt", "secdash_data.txt")]; check(run(d, "--verify").returncode == 0, "trailing spaces removed by an editor are fine")
d = fresh("cut"); edit(d, "secdash_web.txt", lambda b: b"\n".join(b.split(b"\n")[:-40])); r = run(d, "--verify")
check(r.returncode == 2 and "secdash_web.txt" in r.stdout and ("cut off" in r.stdout or "damaged" in r.stdout), f"a cut-off copy is refused and the file is named ({r.stdout.strip()[:100]!r})")
d = fresh("flip"); edit(d, "secdash_web.txt", lambda b: b.replace(b"#|const ", b"#|cnost ", 1)); r = run(d, "--verify")
check(r.returncode == 2 and "static/" in r.stdout and "damaged" in r.stdout, f"one changed character is caught and the damaged file is named ({r.stdout.strip()[:90]!r})")
d = fresh("lost"); os.remove(os.path.join(d, "secdash_data.txt")); r = run(d)
check(r.returncode == 2 and "secdash_data.txt is missing" in r.stdout and not os.path.exists(os.path.join(d, ".secdash", "app")), "a missing file is named, and nothing is started or written")
d = fresh("enc"); edit(d, "secdash_data.txt", lambda b: b + b"\n\xe9\xe9"); r = run(d, "--verify"); check(r.returncode == 2 and "UTF-8" in r.stdout, "a wrong text encoding says to save as UTF-8")
d = fresh("wrongfile"); open(os.path.join(d, "secdash_web.txt"), "w").write("hello"); r = run(d, "--verify"); check(r.returncode == 2 and "PART" in r.stdout, "a file that is not a Secdash file is refused")
def forge(name, rel):
    d = fresh("forge_" + name); body = "x = 1\n"; sha = hashlib.sha256(body.encode()).hexdigest()
    p = os.path.join(d, "secdash_data.txt"); t = open(p, encoding="utf-8").read()
    t = t.replace("#@ ENDPART", f"#@ FILE {rel} {sha} 1 1\n#|x = 1\n#@ ENDFILE\n#@ ENDPART", 1).replace("secdash_data.txt 5", "secdash_data.txt 6", 1); open(p, "w", encoding="utf-8").write(t)
    return d
for nm, rel in (("dots", "../evil.py"), ("abs", "/etc/evil.py"), ("exe", "static/evil.exe"), ("win", "..\\evil.py")):
    d = forge(nm, rel); r = run(d, "--verify")
    check(r.returncode == 2 and not os.path.exists(os.path.join(d, "evil.py")), f"a forged file name ({rel}) is refused by the launcher, nothing is written")

# ───────── a real start ─────────
import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
d = fresh("run"); env = dict(os.environ, SECDASH_OPEN_BROWSER="0", SECDASH_PORT=str(port)); env.pop("SECDASH_CONFIG_DIR", None)
p = subprocess.Popen([sys.executable, "secdash.py"], cwd=d, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
def get(path):
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5); c.request("GET", path); r = c.getresponse(); b = r.read(); c.close(); return r.status, b
    except OSError: return 0, b""
t0 = time.time(); st = (0, b"")
while time.time() - t0 < 60 and st[0] != 200:
    time.sleep(0.5); st = get("/api/state")
check(st[0] == 200, "secdash.py starts the dashboard from the three files alone (state answered)")
src_ok = True
for rel in MB.PY + MB.WEB + MB.DATA:
    if open(os.path.join(d, ".secdash", "app", *rel.split("/")), "rb").read() != open(os.path.join(ROOT, *rel.split("/")), "rb").read(): src_ok = False; print("   differs:", rel)
check(src_ok, "all 27 unpacked files are byte-for-byte the real source files")
check(all(get(u)[0] == 200 for u in ("/", "/static/app.js", "/static/app.css", "/static/globe.js", "/static/vendor/d3.min.js", "/static/vendor/geo/world-110m.json", "/static/vendor/geo/actors.json")), "the page, its scripts and the map data are all served")
check(b"Recorded" not in get("/")[1] and get("/api/rf")[0] in (404, 401, 403), "no key: the page has no Recorded Future wording and the RF endpoint is not there")
cfg = os.path.join(d, "config_local.py"); c1 = open(cfg).read()
check(os.path.exists(cfg) and re.search(r'^RF_API_KEY = ""', c1, re.M) and not re.search(r'(?m)^[A-Z_]+_(KEY|TOKEN)\s*=\s*"[^"]+"', c1), "config_local.py was created next to secdash.py with every key empty")
check(not [x for x in os.listdir(d) if x not in ("secdash.py", "secdash_web.txt", "secdash_data.txt", "config_local.py", ".secdash")] and not any("pycache" in x for x in os.listdir(d)), "nothing else is written beside the three files (compiled caches go into .secdash)")
p.terminate()
try: p.wait(15)
except subprocess.TimeoutExpired: p.kill()
time.sleep(1.5); check(get("/api/state")[0] == 0, "stopping secdash.py also stops the dashboard (the port is free again, no orphan process)")
open(cfg, "w").write(c1.replace('RF_API_KEY = ""', 'RF_API_KEY = "my-own-edit"'))
r = run(d, "--verify")
p = subprocess.Popen([sys.executable, "secdash.py"], cwd=d, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
t0 = time.time(); st = (0, b"")
while time.time() - t0 < 60 and st[0] != 200:
    time.sleep(0.5); st = get("/api/state")
seen = b"".join(get(u)[1] for u in ("/api/state", "/", "/api/rf", "/static/app.js", "/api/status"))
check(st[0] == 200 and get("/api/rf")[0] == 200, "with a key in config_local.py the Recorded Future endpoint appears")
check(b"my-own-edit" not in seen, "the key itself is not in anything the server sends")
p.terminate()
try: out = p.communicate(timeout=10)[0]
except subprocess.TimeoutExpired: p.kill(); out = p.communicate()[0]
check("my-own-edit" not in out, "the key is not printed in the console either")
check("my-own-edit" in open(cfg).read(), "your edited config_local.py is never overwritten")
# the keys file is found, and can never shadow the standard library
out = subprocess.run([sys.executable, "-c", "import os,sys; os.environ['SECDASH_CONFIG_DIR']=sys.argv[1]; sys.path.insert(0, sys.argv[2]); import config; print(config.RF_KEY); print(sys.path.index(sys.argv[1]) > sys.path.index(sys.argv[2]))", d, os.path.join(d, ".secdash", "app")], capture_output=True, text=True, cwd=os.path.join(d, ".secdash", "app"))
check(out.stdout.split() == ["my-own-edit", "True"], f"config_local.py is read from the launcher's folder, which is searched last ({out.stdout.split()}{out.stderr[-120:]})")
open(os.path.join(d, "json.py"), "w").write("raise SystemExit('shadowed!')")
out = subprocess.run([sys.executable, "-c", "import os,sys; os.environ['SECDASH_CONFIG_DIR']=sys.argv[1]; sys.path.insert(0, sys.argv[2]); import config, json; print(json.__file__)", d, os.path.join(d, ".secdash", "app")], capture_output=True, text=True)
check("shadowed" not in out.stdout + out.stderr and out.returncode == 0, "a stray json.py in the keys folder does not shadow the standard library")
print("\nALL OK" if ok else "\nFAILURES"); shutil.rmtree(TMP, ignore_errors=True); sys.exit(0 if ok else 1)
