"""pkgdb tests with a simulated OSV bulk export (no network): full build, versions, Aikido, incremental sync, failures, exports, offline CLI."""
import gzip, io, json, os, sqlite3, sys, tempfile, zipfile
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import pkgdb

ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and bool(c)

def mal(vid, eco, name, versions=None, ranges=None, summary="Malicious code in x", pub="2026-10-01T00:00:00Z", mod="2026-10-02T10:00:00.123Z", withdrawn=None):
    a = {"package": {"ecosystem": eco, "name": name}}
    if versions is not None: a["versions"] = versions
    if ranges is not None: a["ranges"] = ranges
    d = {"id": vid, "summary": summary, "published": pub, "modified": mod, "affected": [a]}
    if withdrawn: d["withdrawn"] = withdrawn
    return d

ALL0 = [{"type": "SEMVER", "events": [{"introduced": "0"}]}]
FIXED = [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}]

def zip_bytes(docs, extra=None):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED) as z:
        for d in docs: z.writestr(d["id"] + ".json", json.dumps(d))
        z.writestr("GHSA-aaaa-bbbb-cccc.json", json.dumps({"id": "GHSA-aaaa-bbbb-cccc", "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}}]}))   # a normal vulnerability: must be ignored
        z.writestr("MAL-bad.json", "{not json")   # a broken entry: counted, not fatal
        for k, v in (extra or {}).items(): z.writestr(k, v)
    return b.getvalue()

class Resp:
    def __init__(s, body=b"", code=200, headers=None): s.content, s.status_code, s.headers = body, code, headers or {"Content-Length": str(len(body))}
    def iter_content(s, n):
        for i in range(0, len(s.content), n): yield s.content[i:i + n]
    def iter_lines(s):
        yield from s.content.split(b"\n")
    def raise_for_status(s):
        if s.status_code >= 400:
            import requests
            e = requests.HTTPError(f"HTTP {s.status_code}"); e.response = s; raise e
    def close(s): pass

class Fake:
    def __init__(s): s.files, s.calls = {}, []
    def get(s, url, stream=True, timeout=None, **kw):
        s.calls.append(url)
        if url not in s.files: return Resp(b"", 404)
        v = s.files[url]
        if isinstance(v, Exception): raise v
        return Resp(v)

B = "http://osv.test"
def csvlist(items): return "\n".join(f"{t},{p}" for t, p in items).encode()

fk = Fake()
npm_docs = [mal("MAL-2026-1", "npm", "evil-pkg", ["1.0.0", "1.0.1"]), mal("MAL-2026-2", "npm", "Everything-Bad", ranges=ALL0), mal("MAL-2026-3", "npm", "ranged", ranges=FIXED),
            mal("MAL-2026-4", "npm", "gone", ["1.0.0"], withdrawn="2026-10-05T00:00:00Z"), mal("MAL-2026-5", "Maven", "org.x:y", ["1.0"])]
py_docs = [mal("MAL-2026-10", "PyPI", "Evil_Py.Pkg", ["0.1"]), mal("MAL-2026-11", "PyPI", "novers")]
fk.files[f"{B}/npm/all.zip"] = zip_bytes(npm_docs)
fk.files[f"{B}/PyPI/all.zip"] = zip_bytes(py_docs)
fk.files[f"{B}/npm/modified_id.csv"] = csvlist([("2026-10-02T10:00:00Z", "npm/MAL-2026-1"), ("2026-10-01T00:00:00Z", "npm/GHSA-x")])
fk.files[f"{B}/PyPI/modified_id.csv"] = csvlist([("2026-10-02T09:00:00Z", "PyPI/MAL-2026-10")])
AIK = [("npm", "aik-evil", "2.0.0", "MALWARE"), ("npm", "aik-evil", "2.0.1", "MALWARE"), ("PyPI", "aik-py", "1.0", "TELEMETRY")]
tmp = tempfile.mkdtemp()
path = os.path.join(tmp, "p.sqlite")
cfg = {"ecosystems": ["PyPI", "npm"], "osv_base": B, "aikido": True, "duty": 1, "check_hours": 6, "full_days": 7}
db = pkgdb.PkDb(path, cfg, fk, aikido_iter=lambda: iter(AIK), log=lambda *a: None)
check(not db.ready() and db.lookup_many([("npm", "evil-pkg")]) == {}, "before the first build: not ready, lookups return nothing (callers fall back to live APIs)")
db.sync()
st = db.status()
check(db.ready() and st["state"] == "idle" and not st["error"], f"full build finishes cleanly ({st['error']})")
check(st["bad"] == 2, "broken / unreadable entries are counted, not fatal (one bad file in each ecosystem export)")
s = st["stats"]
check(s["npm"]["osv_packages"] == 3 and s["PyPI"]["osv_packages"] == 2, f"only live MAL- advisories for wanted ecosystems are stored (withdrawn + Maven + GHSA skipped): {s}")
check(s["npm"]["aikido_packages"] == 1 and s["npm"]["aikido_entries"] == 2 and s["npm"]["packages"] == 4, "Aikido rows are stored and counted once per package")
r = db.lookup_many([("npm", "evil-pkg"), ("npm", "Everything-Bad"), ("npm", "ranged"), ("PyPI", "evil.py_pkg"), ("PyPI", "novers"), ("npm", "lodash"), ("npm", "gone"), ("npm", "aik-evil"), ("PyPI", "aik-py")])
check(("npm", "lodash") not in r and ("npm", "gone") not in r, "normal advisories and withdrawn ones are not 'malicious'")
lv = lambda eco, n, v: [(x[0], x[2]) for x in pkgdb.verdict(r.get((eco, pkgdb.norm(eco, n))) or {}, v)]
check(lv("npm", "evil-pkg", "1.0.1") == [("Local DB", "malware")], "explicit version list: the exact version is MALWARE")
check(lv("npm", "evil-pkg", "9.9.9") == [("Local DB", "medium")] and lv("npm", "evil-pkg", "") == [("Local DB", "medium")], "other / unknown version of a listed package: medium, not malware")
check(lv("npm", "Everything-Bad", "3.1.4") == [("Local DB", "malware")], "introduced=0 with no fix: every version is MALWARE")
check(lv("npm", "ranged", "1.5") == [("Local DB", "medium")], "a version range this tool does not evaluate: medium ('some versions')")
check(lv("PyPI", "Evil_Py.Pkg", "0.1") == [("Local DB", "malware")], "PyPI names are normalised (case, - _ .)")
check(lv("PyPI", "novers", "5") == [("Local DB", "malware")], "an advisory with no version info means the whole package")
check(lv("npm", "aik-evil", "2.0.1") == [("Aikido", "malware")] and lv("npm", "aik-evil", "1.0.0") == [("Aikido", "medium")], "Aikido: exact version malware, other versions medium")
check(lv("PyPI", "aik-py", "1.0") == [("Aikido", "medium")], "Aikido reason other than MALWARE is medium")
check(r[("PyPI", "evil-py-pkg")]["mal"][0]["pub"] > 0, "published time stored")
rec = db.recent(5)
check(rec and rec[0]["id"] in ("MAL-2026-1", "MAL-2026-2", "MAL-2026-3", "MAL-2026-10", "MAL-2026-11") and all("name" in x for x in rec), "recent list works")
check([x["name"] for x in db.search("evil")][:2] != [] and any(x["src"] == "Aikido" for x in db.search("aik")) and db.search("%") == [] and db.search("e") == [], "name search: substring, includes Aikido, wildcards are literal, 1-char refused")
csv_text = "".join(db.csv_rows())
check(csv_text.splitlines()[0].startswith("ecosystem,package,versions") and "evil-pkg" in csv_text and "Aikido" in csv_text and "range" in csv_text and "all" in csv_text, "CSV export has OSV and Aikido rows")
snap = db.snapshot_path()
check(snap and os.path.getsize(snap) > 0, "gzip snapshot is built")
chk = os.path.join(tmp, "check.sqlite")
with gzip.open(snap, "rb") as g, open(chk, "wb") as f: f.write(g.read())
check(sqlite3.connect(chk).execute("SELECT COUNT(*) FROM mal").fetchone()[0] == 5, "the downloaded snapshot is a valid SQLite file with the data")

# incremental: a new advisory, a changed one and a removed one; nothing else is downloaded
fk.calls.clear()
new = mal("MAL-2026-20", "npm", "fresh-evil", ["3.0.0"], mod="2026-10-03T00:00:00Z")
chg = mal("MAL-2026-1", "npm", "evil-pkg", ["1.0.0", "1.0.1", "1.0.2"], mod="2026-10-03T01:00:00Z")
fk.files[f"{B}/npm/MAL-2026-20.json"], fk.files[f"{B}/npm/MAL-2026-1.json"] = json.dumps(new).encode(), json.dumps(chg).encode()
fk.files[f"{B}/npm/modified_id.csv"] = csvlist([("2026-10-03T01:00:00Z", "npm/MAL-2026-1"), ("2026-10-03T00:00:00Z", "npm/MAL-2026-20"), ("2026-10-03T00:00:00Z", "npm/GHSA-zzz"), ("2026-10-02T10:00:00Z", "npm/MAL-2026-1"), ("2026-10-01T00:00:00Z", "npm/GHSA-x")])
db.sync()
check(db.status()["state"] == "idle" and not db.status()["error"], "incremental sync finishes cleanly")
check(not any(u.endswith("all.zip") for u in fk.calls) and f"{B}/npm/MAL-2026-20.json" in fk.calls and not any("GHSA" in u for u in fk.calls), "incremental sync fetched only the changed MAL- advisories, no full export, no GHSA")
r = db.lookup_many([("npm", "fresh-evil"), ("npm", "evil-pkg")])
check(("npm", "fresh-evil") in r and "1.0.2" in r[("npm", "evil-pkg")]["mal"][0]["vers"], "new advisory added, changed advisory updated")
check(db.status()["stats"]["npm"]["osv_packages"] == 4, "statistics refreshed after the change")
fk.calls.clear(); db.sync()
check(not any(u.endswith(".json") and "/MAL-" in u for u in fk.calls), "nothing new: no advisory is fetched")

# upstream removal (404) deletes the row
fk.files[f"{B}/npm/modified_id.csv"] = csvlist([("2026-10-04T00:00:00Z", "npm/MAL-2026-20")] + [(a, b) for a, b in [("2026-10-03T01:00:00Z", "npm/MAL-2026-1")]])
del fk.files[f"{B}/npm/MAL-2026-20.json"]
db.sync()
check(("npm", "fresh-evil") not in db.lookup_many([("npm", "fresh-evil")]), "an advisory that disappears upstream (404) is removed")

# failures never destroy a good database
good = db.lookup_many([("npm", "evil-pkg")])
fk.files[f"{B}/npm/all.zip"] = b"this is not a zip"
db.sync(force_full=True)
check(db.status()["state"] == "error" and "previous database was kept" in db.status()["error"] and db.ready() and db.lookup_many([("npm", "evil-pkg")]) == good, "a failed full rebuild keeps the old database and says so")
fk.files[f"{B}/npm/all.zip"] = zip_bytes(npm_docs); fk.files[f"{B}/npm/modified_id.csv"] = csvlist([("2026-10-02T10:00:00Z", "npm/MAL-2026-1")])
tiny = dict(cfg, max_download_mb=0)
db2 = pkgdb.PkDb(os.path.join(tmp, "q.sqlite"), tiny, fk, log=lambda *a: None); db2.sync()
check(db2.status()["state"] == "error" and not db2.ready() and not os.path.exists(os.path.join(tmp, "q.sqlite")), "download size limit: refused, no half-built database is left behind")
fk.files[f"{B}/PyPI/all.zip"] = OSError("network down")
db3 = pkgdb.PkDb(os.path.join(tmp, "r.sqlite"), cfg, fk, log=lambda *a: None); db3.sync()
check(db3.ready() and "PyPI" in db3.status()["error"] and db3.status()["stats"].get("npm"), "first build with one ecosystem down: the other one is usable and the error is shown")
bad_aik = lambda: (_ for _ in ()).throw(RuntimeError("aikido down"))
fk.files[f"{B}/PyPI/all.zip"] = zip_bytes(py_docs)
db4 = pkgdb.PkDb(os.path.join(tmp, "s.sqlite"), cfg, fk, aikido_iter=bad_aik, log=lambda *a: None); db4.sync()
check(db4.ready() and not db4.status()["error"] and db4.status()["sources"]["Aikido"]["ok"] == 0 and db4.status()["stats"]["npm"]["osv_packages"] == 3, "Aikido failing does not fail the build, and OSV data is intact")
def half():
    yield ("npm", "x-1", "1", "MALWARE"); raise RuntimeError("cut off")
db4.aik = half
fk.files[f"{B}/npm/modified_id.csv"] = csvlist([("2026-10-02T10:00:00Z", "npm/MAL-2026-1")])
db5 = pkgdb.PkDb(os.path.join(tmp, "t.sqlite"), cfg, fk, aikido_iter=lambda: iter(AIK), log=lambda *a: None); db5.sync()
db5.aik = half; db5.cfg = dict(cfg, full_days=7); con = sqlite3.connect(db5.path); db5._load_aikido(con, False); con.commit()
check(con.execute("SELECT COUNT(*) FROM aik").fetchone()[0] == 3, "an Aikido download that stops half-way leaves the previous Aikido rows untouched")
con.close()

# unreadable file: lookups return nothing and a rebuild is requested
junk = os.path.join(tmp, "junk.sqlite"); open(junk, "wb").write(b"garbage" * 500)
dj = pkgdb.PkDb(junk, cfg, fk, log=lambda *a: None)
check(not dj.ready() and dj.lookup_many([("npm", "a")]) == {}, "a damaged file is treated as 'no database'")
dj.sync()
check(dj.ready(), "...and is replaced by a fresh build")

# offline command line
out = io.StringIO(); so = sys.stdout; sys.stdout = out
try:
    req = os.path.join(tmp, "requirements.txt"); open(req, "w").write("evil.py-pkg==0.1\nrequests==2.31.0\n")
    code = pkgdb.cli(["check", snap, "npm:evil-pkg@1.0.0", "pypi:fine==1.0", req])
    code_info = pkgdb.cli(["info", snap])
finally:
    sys.stdout = so
t = out.getvalue()
check(code == 1 and "MALWARE" in t and "npm:evil-pkg@1.0.0" in t and "not listed" in t, "command line: flags malicious packages, says 'not listed' for the rest, exit code 1")
check(code_info == 0 and "malicious packages" in t, "command line: info prints the counts")

# csv cells cannot be spreadsheet formulas
db6 = pkgdb.PkDb(os.path.join(tmp, "u.sqlite"), cfg, fk, log=lambda *a: None)
fk.files[f"{B}/npm/all.zip"] = zip_bytes([mal("MAL-2026-30", "npm", "=cmd|calc", ["1"], summary="=HYPERLINK(\"http://x\")")])
db6.sync()
rows = list(__import__("csv").reader(io.StringIO("".join(db6.csv_rows()))))
check(any(r[1] == "'=cmd|calc" for r in rows) and all(not c.startswith("=") for r in rows for c in r), "CSV export neutralises formula-looking cells")
print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
