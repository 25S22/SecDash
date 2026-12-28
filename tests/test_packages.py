"""Package-check tests: parsers, CVSS, Aikido / OSV / Socket / OpenSourceMalware logic and quota guards, all against mocked networks.   python tests/test_packages.py"""
import sys, json, os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT); os.chdir(ROOT)
os.environ.setdefault("SECDASH_DATA_DIR", __import__("tempfile").mkdtemp())
import run
ok = True
def check(c, m):
    global ok; print(("PASS " if c else "FAIL ") + m); ok = ok and c
def names(pk): return sorted((p["eco"], p["name"], p["ver"], p["inferred"]) for p in pk)

# ── parsers ──
pj = json.dumps({"dependencies": {"lodash": "^4.17.20", "express": "4.18.2", "left-pad": "latest", "mylib": "github:me/mylib", "@scope/x": "~1.2.3"}, "devDependencies": {"jest": ">=29.0.0 <30"}})
p, n = run.pk_parse([{"name": "package.json", "text": pj}], "npm")
check(("npm", "lodash", "4.17.20", True) in names(p) and ("npm", "express", "4.18.2", False) in names(p), "package.json: exact pin kept, range -> lowest bound flagged inferred")
check(("npm", "left-pad", None, False) in names(p) and ("npm", "mylib", None, False) in names(p), "package.json: latest / github spec -> version unknown")
check(("npm", "@scope/x", "1.2.3", True) in names(p) and ("npm", "jest", "29.0.0", True) in names(p), "package.json: scoped name and devDependencies")
check(any("version ranges" in x for x in n) and any("no usable version" in x for x in n), "notes explain ranges and missing versions")

lock3 = json.dumps({"lockfileVersion": 3, "packages": {"": {"name": "app"}, "node_modules/lodash": {"version": "4.17.21"}, "node_modules/a/node_modules/@s/b": {"version": "2.0.0"}, "node_modules/linked": {"link": True, "version": "1.0.0"}, "node_modules/git": {"version": "git+https://x"}}})
p, _ = run.pk_parse([{"name": "package-lock.json", "text": lock3}], "npm")
check(names(p) == [("npm", "@s/b", "2.0.0", False), ("npm", "lodash", "4.17.21", False)], "package-lock v3: nested node_modules path, skips root/link/git: " + str(names(p)))
lock1 = json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}})
p, _ = run.pk_parse([{"name": "x.json", "text": lock1}], "npm")
check(names(p) == [("npm", "a", "1.0.0", False), ("npm", "b", "2.0.0", False)], "package-lock v1: nested dependencies")
pf = json.dumps({"_meta": {}, "default": {"Django": {"version": "==4.2.1"}}, "develop": {"pytest": {"version": "==7.0.0"}}})
p, _ = run.pk_parse([{"name": "Pipfile.lock", "text": pf}], "npm")
check(names(p) == [("PyPI", "django", "4.2.1", False), ("PyPI", "pytest", "7.0.0", False)], "Pipfile.lock (names PEP 503-normalised)")
poetry = '[[package]]\nname = "Flask_Login"\nversion = "0.6.3"\ndescription = "x"\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\n'
p, _ = run.pk_parse([{"name": "poetry.lock", "text": poetry}], "npm")
check(names(p) == [("PyPI", "flask-login", "0.6.3", False), ("PyPI", "requests", "2.31.0", False)], "poetry.lock")
req = "# comment\nrequests==2.31.0  # pinned\nflask[async]>=2.0\nurllib3~=1.26.0\nnumpy<2\n-r other.txt\ngit+https://x/y.git\nPyYAML===6.0\nplainname\n"
p, _ = run.pk_parse([{"name": "requirements.txt", "text": req}], "npm")
check(names(p) == [("PyPI", "flask", "2.0", True), ("PyPI", "numpy", None, False), ("PyPI", "plainname", None, False), ("PyPI", "pyyaml", "6.0", False), ("PyPI", "requests", "2.31.0", False), ("PyPI", "urllib3", "1.26.0", True)], "requirements.txt: pins, extras, ranges, comments, -r/git skipped: " + str(names(p)))
lst = "pkg:npm/%40scope/name@1.0.0\npkg:maven/org.apache.logging.log4j/log4j-core@2.14.1\nnpm:lodash@4.17.21\npypi:requests==2.0.0\n@a/b@3.0.0\nexpress@4.0.0\nbarename\ngo,github.com/x/y,1.2.3\nnuget,Newtonsoft.Json,12.0.1\nname,version\nrubygems:rails@6.0.0"
p, _ = run.pk_parse([{"name": "list.txt", "text": lst}], "npm")
got = names(p)
for want in [("npm", "@scope/name", "1.0.0", False), ("Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", False), ("npm", "lodash", "4.17.21", False), ("PyPI", "requests", "2.0.0", False),
             ("npm", "@a/b", "3.0.0", False), ("npm", "express", "4.0.0", False), ("npm", "barename", None, False), ("Go", "github.com/x/y", "1.2.3", False), ("NuGet", "Newtonsoft.Json", "12.0.1", False), ("RubyGems", "rails", "6.0.0", False)]:
    check(want in got, f"plain/CSV/purl list: {want}")
check(len(got) == 10, f"no duplicates or junk rows ({len(got)})")
p, n = run.pk_parse([{"name": "bad.json", "text": "{not json"}, {"name": "p.json", "text": "[1,2]"}], "npm")
check(p == [] and len(n) == 2 and all("could not be read" in x for x in n), "invalid JSON reported, not crashed")
p, _ = run.pk_parse([{"name": "l.txt", "text": "a;rm -rf /\n$(x)@1.0\n" + "x" * 300}], "npm")
check(p == [], "hostile names are rejected")
check(run.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8 and run.cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1, "CVSS 3.1 calculator matches reference scores (9.8, 6.1)")

# ── scan with mocked network ──
CALLS = {"osv_batch": 0, "osv_detail": 0, "socket": 0, "aikido": 0}
SOCKET_MODE = {"mode": "ok"}
OSM_MODE = {"mode": "ok"}
def fake_jget(url, headers=None, **kw):
    if "opensourcemalware.com/functions/v1/check-malicious" in url:
        CALLS["osm"] = CALLS.get("osm", 0) + 1
        assert kw["headers"] if "headers" in kw else headers, "bearer header missing"
        assert (headers or kw.get("headers"))["Authorization"] == "Bearer osm_test"
        q = kw["params"]; assert q["report_type"] == "package", q
        n, e = q["resource_identifier"], q["ecosystem"]
        if OSM_MODE["mode"] in ("401", "429", "500"): raise run.HTTPFail(int(OSM_MODE["mode"]), b"{}")
        if n == "osm-bad" and e == "npm": return {"malicious": True, "details": {"version_info": "2.0.0, 2.0.1", "severity_level": "critical", "description": "Credential stealer in postinstall"}, "osm_url": "https://opensourcemalware.com/threat/abc"}
        if n == "osm-other" and e == "npm": return {"malicious": True, "details": {"version_info": "3.0.0"}, "osm_url": "https://evil.example/x"}
        if n == "osm-all" and e == "pypi": return {"malicious": True, "details": {"version_info": "all", "severity_level": "high"}, "osm_url": "https://opensourcemalware.com/threat/def"}
        if n == "gone": raise run.HTTPFail(404, b"{}")
        return {"malicious": False}
    if "/v1/vulns/" in url:
        CALLS["osv_detail"] += 1
        vid = url.rsplit("/", 1)[1]
        if vid == "MAL-2025-1": return {"id": vid, "summary": "Malicious code in evil-pkg", "aliases": []}
        if vid == "GHSA-aaaa": return {"id": vid, "summary": "Prototype pollution in lodash", "database_specific": {"severity": "HIGH"}, "aliases": ["CVE-2021-23337"], "affected": [{"ranges": [{"events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}
        if vid == "PYSEC-1": return {"id": vid, "summary": "Some flask issue", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}], "aliases": []}
    raise run.HTTPFail(404, b"{}")
def fake_fetch(url, headers=None, **kw):
    if "malware-list.aikido.dev" in url:
        CALLS["aikido"] += 1
        return json.dumps([{"package_name": "evil-pkg", "version": "1.0.0", "reason": "MALWARE"}, {"package_name": "sneaky", "version": "9.9.9", "reason": "PROTESTWARE"}, {"package_name": "Bad_Py", "version": "0.1", "reason": "MALWARE"}] if "predictions" in url else [{"package_name": "bad-py", "version": "0.1", "reason": "MALWARE"}]).encode()
    if "querybatch" in url:
        CALLS["osv_batch"] += 1
        qs = json.loads(kw["data"])["queries"]
        def vulns(q):
            n, v = q["package"]["name"], q["version"]
            return {"vulns": [{"id": "GHSA-aaaa"}]} if (n, v) == ("lodash", "4.17.20") else {"vulns": [{"id": "MAL-2025-1"}]} if n == "evil-pkg" else {"vulns": [{"id": "PYSEC-1"}]} if n == "flask" else {}
        return json.dumps({"results": [vulns(q) for q in qs]}).encode()
    if "api.socket.dev" in url:
        CALLS["socket"] += 1
        m = SOCKET_MODE["mode"]
        if m == "403": raise run.HTTPFail(403, b"{}")
        comps = json.loads(kw["data"])["components"]
        assert "/v0/orgs/myorg/purl" in url and kw["params"]["alerts"] == "true", (url, kw.get("params"))
        lines = []
        for c in comps:
            p = c["purl"]
            if p == "pkg:npm/express@4.18.2": lines.append({"type": "npm", "name": "express", "version": "4.18.2", "alerts": [{"type": "networkAccess", "severity": "middle", "category": "supplyChainRisk"}, {"type": "installScripts", "severity": "low"}]})
            elif p == "pkg:npm/%40scope/name@1.0.0": lines.append({"type": "npm", "namespace": "@scope", "name": "name", "version": "1.0.0", "alerts": [{"type": "gptMalware", "severity": "critical", "category": "supplyChainRisk"}]})
            elif p == "pkg:npm/lodash@4.17.21": lines.append({"type": "npm", "name": "lodash", "version": "4.17.21", "alerts": []})
            elif p == "pkg:pypi/requests@2.31.0": lines.append({"type": "pypi", "name": "requests", "version": "2.31.0", "alerts": [{"type": "pendingScan"}]})
        return ("\n".join(json.dumps(l) for l in lines)).encode()
    raise AssertionError(url)
run.jget, run.fetch = fake_jget, fake_fetch
run.PK_CFG["socket"] = {"token": "tok", "org": "myorg", "calls_per_hour": 2, "min_severity": "high"}
files = [{"name": "list.txt", "text": "npm:lodash@4.17.20\nnpm:lodash@4.17.21\nnpm:evil-pkg@1.0.0\nnpm:sneaky@1.0.0\nnpm:express@4.18.2\npkg:npm/%40scope/name@1.0.0\npypi:flask==2.0.0\npypi:requests==2.31.0\npypi:bad_py==0.1\nnpm:novers"}]
ev = list(run.pk_scan(files, "npm"))
fin = ev[-1]; R = {(r["eco"], r["name"], r["ver"]): r for r in fin["results"]}
check([e.get("stage") for e in ev if e.get("stage")] == ["Reading the uploaded files", "Aikido malware lists", "OSV: vulnerabilities and malicious-package advisories", "Socket.dev", "OpenSourceMalware (free plan: 60 requests/min, so this one is paced)"], "progress stages stream in order")
check(R[("npm", "evil-pkg", "1.0.0")]["verdict"] == "malware" and {f["src"] for f in R[("npm", "evil-pkg", "1.0.0")]["findings"]} == {"Aikido", "OSV"}, "evil-pkg: MALWARE from both Aikido (exact version) and OSV MAL- advisory")
check(R[("npm", "sneaky", "1.0.0")]["verdict"] == "medium" and "other version" in R[("npm", "sneaky", "1.0.0")]["findings"][0]["title"], "sneaky: other versions flagged -> medium")
l = R[("npm", "lodash", "4.17.20")]
check(l["verdict"] == "high" and l["findings"][0]["fixed"] == "4.17.21" and "CVE-2021-23337" in l["findings"][0]["aliases"], "lodash 4.17.20: HIGH, fixed in 4.17.21, CVE alias")
check(R[("npm", "lodash", "4.17.21")]["verdict"] == "clean", "lodash 4.17.21 (Socket: no alerts) = clean")
check(R[("PyPI", "flask", "2.0.0")]["verdict"] == "medium" and R[("PyPI", "flask", "2.0.0")]["findings"][0]["score"] == 6.1, "flask: severity derived from CVSS vector 6.1 -> MODERATE -> medium")
check(R[("PyPI", "bad-py", "0.1")]["verdict"] == "malware", "PyPI name normalisation: bad_py matched Aikido's Bad_Py/bad-py")
check(R[("npm", "@scope/name", "1.0.0")]["verdict"] == "malware" and R[("npm", "@scope/name", "1.0.0")]["findings"][0]["src"] == "Socket", "scoped npm purl round-trips; Socket gptMalware -> MALWARE")
ex = R[("npm", "express", "4.18.2")]
check(ex["verdict"] == "clean" and {f["level"] for f in ex["findings"]} == {"info"}, "express: Socket middle/low alerts stay informational below min_severity=high")
check("Socket has not analysed" in " ".join(R[("PyPI", "requests", "2.31.0")].get("notes", [])), "pendingScan surfaced as a note")
check(R[("npm", "novers", None)]["verdict"] == "unknown", "no version -> unknown")
check(fin["summary"]["malware"] == 3 and fin["summary"]["high"] == 1 and [r["verdict"] for r in fin["results"]][:3] == ["malware"] * 3, "summary counts and malware-first ordering: " + str(fin["summary"]))
check(all(fin["sources"][k]["ok"] == 1 for k in ("Aikido", "OSV", "Socket")), "all three sources report OK: " + str({k: v["msg"] for k, v in fin["sources"].items()}))
c1 = dict(CALLS)
ev = list(run.pk_scan(files, "npm")); fin2 = ev[-1]
check(CALLS["socket"] == c1["socket"] and CALLS["osv_detail"] == c1["osv_detail"] and CALLS["aikido"] == c1["aikido"], "second scan of the same list: zero Socket calls, zero OSV detail calls, Aikido list cached")
check("from cache" in fin2["sources"]["Socket"]["msg"], "Socket answered from cache: " + fin2["sources"]["Socket"]["msg"])
# quota guard
run.SOCKET_CACHE.clear(); run.SOCKET_CALLS[:] = [__import__("time").time()] * 2
ev = list(run.pk_scan(files, "npm")); fin3 = ev[-1]
check(fin3["sources"]["Socket"]["ok"] == 2 and "quota guard" in fin3["sources"]["Socket"]["msg"] and CALLS["socket"] == c1["socket"], "quota guard blocks the call when the hourly budget is spent: " + fin3["sources"]["Socket"]["msg"])
check(fin3["sources"]["OSV"]["ok"] == 1 and R[("npm", "evil-pkg", "1.0.0")]["verdict"] == "malware", "OSV + Aikido still work when Socket is skipped")
# socket errors
run.SOCKET_CALLS[:] = []; SOCKET_MODE["mode"] = "403"
fin4 = list(run.pk_scan(files, "npm"))[-1]
check(fin4["sources"]["Socket"]["ok"] == 0 and "packages:list" in fin4["sources"]["Socket"]["msg"], "Socket 403 -> clear message: " + fin4["sources"]["Socket"]["msg"])
# not configured + aikido down
run.PK_CFG["socket"] = {}; run.AIKIDO.update(t=0, data=None)
orig = run.fetch
def fx2(url, headers=None, **kw):
    if "aikido" in url: raise ConnectionError("blocked by proxy")
    return orig(url, headers, **kw)
run.fetch = fx2
fin5 = list(run.pk_scan(files, "npm"))[-1]
check(fin5["sources"]["Socket"]["ok"] == 2 and fin5["sources"]["Aikido"]["ok"] == 0 and fin5["sources"]["OSV"]["ok"] == 1, "unconfigured Socket = skipped; Aikido blocked = failed; OSV still OK")
check({r["name"]: r["verdict"] for r in fin5["results"]}["evil-pkg"] == "malware", "OSV alone still catches evil-pkg when Aikido is unreachable")

# ── streaming JSON array reader and the Aikido memory guard ──
check(list(run.iter_json_array(b'\xef\xbb\xbf [ {"a": [1, 2, "]"]}, 3 ,\n "x,]" , {"b": {"c": []}} ]')) == [{"a": [1, 2, "]"]}, 3, "x,]", {"b": {"c": []}}], "iter_json_array: BOM, whitespace, brackets inside strings, nesting")
check(list(run.iter_json_array(b"[]")) == [] and list(run.iter_json_array(" [ ] ")) == [], "iter_json_array: empty array")
for bad in (b'{"a": 1}', b"", b'[{"a": 1}, {"b"'):
    try: list(run.iter_json_array(bad)); good = False
    except ValueError: good = True   # JSONDecodeError is a ValueError
    check(good, f"iter_json_array: {bad[:12]!r} raises instead of returning partial data")
big = json.dumps([{"package_name": f"p{i}", "version": "1", "reason": "MALWARE"} for i in range(50)]).encode()
orig_fetch, orig_cfg = run.fetch, dict(run.PK_CFG.get("aikido", {}))
run.fetch = lambda url, headers=None, **kw: big; run.AIKIDO.update(t=0, data=None)
run.PK_CFG["aikido"] = {"enabled": True, "base": "https://x", "max_entries": 100}
run.aikido_load(); check(len(run.AIKIDO["data"]["npm"]) == 50, "Aikido: lists totalling exactly the limit load (50 npm names)")
run.AIKIDO.update(t=0, data=None); run.PK_CFG["aikido"]["max_entries"] = 80   # npm 50 + PyPI 50 = 100 > 80
try: run.aikido_load(); good = False
except RuntimeError as e: good = "too big" in str(e) and run.AIKIDO["data"] is None
check(good, "Aikido: over the memory guard -> clear error, nothing half-loaded")
run.fetch, run.AIKIDO["t"], run.AIKIDO["data"] = orig_fetch, 0, None; run.PK_CFG["aikido"] = orig_cfg

# ── OpenSourceMalware ──
import time as _t
run.PK_CFG["socket"] = {}
fin6 = list(run.pk_scan(files, "npm"))[-1]
check(fin6["sources"]["OpenSourceMalware"]["ok"] == 2 and "not configured" in fin6["sources"]["OpenSourceMalware"]["msg"] and "osm" not in CALLS, "OSM without a token: skipped, no calls: " + fin6["sources"]["OpenSourceMalware"]["msg"])
run.PK_CFG["osm"] = {"token": "osm_test", "max_per_scan": 150, "daily_budget": 1800, "per_minute": 6000}
of = [{"name": "o.txt", "text": "npm:osm-bad@2.0.0\nnpm:osm-bad@1.0.0\nnpm:osm-other@1.0.0\nnpm:osm-other\npypi:osm-all==0.5\npypi:clean-one==1.0\nnpm:gone@1.0.0\nnpm:evil-pkg@1.0.0\ngo,github.com/x/y,1.0\n"}]
CALLS["osm"] = 0
fin7 = list(run.pk_scan(of, "npm"))[-1]
O = {(r["eco"], r["name"], r["ver"]): r for r in fin7["results"]}
check(O[("npm", "osm-bad", "2.0.0")]["verdict"] == "malware" and O[("npm", "osm-bad", "2.0.0")]["findings"][0]["src"] == "OpenSourceMalware" and O[("npm", "osm-bad", "2.0.0")]["findings"][0]["sev"] == "CRITICAL", "OSM: listed version -> malware, severity carried")
check(O[("npm", "osm-bad", "2.0.0")]["findings"][0]["url"] == "https://opensourcemalware.com/threat/abc", "OSM: report link kept")
check(O[("npm", "osm-bad", "1.0.0")]["verdict"] == "medium" and "other versions" in O[("npm", "osm-bad", "1.0.0")]["findings"][0]["title"], "OSM: a different version of a flagged package -> medium only")
check(O[("npm", "osm-other", "1.0.0")]["verdict"] == "medium" and O[("npm", "osm-other", None)]["verdict"] == "medium" and "version is unknown" in O[("npm", "osm-other", None)]["findings"][0]["title"], "OSM: unknown version -> medium with caveat")
check(O[("npm", "osm-other", "1.0.0")]["findings"][0]["url"] == "https://opensourcemalware.com", "OSM: off-site report URL is not trusted")
check(O[("PyPI", "osm-all", "0.5")]["verdict"] == "malware", "OSM: version_info 'all' -> malware")
check(O[("PyPI", "clean-one", "1.0")]["verdict"] == "clean" and "OpenSourceMalware" in O[("PyPI", "clean-one", "1.0")]["checked"], "OSM: not listed + checked -> clean")
check(O[("npm", "gone", "1.0.0")]["verdict"] == "clean", "OSM: 404 treated as no report")
check(CALLS["osm"] == 5, "OSM: one call per unique package name, not per version, none for a package OSV/Aikido already condemned or unsupported ecosystem: " + str(CALLS["osm"]))
check(fin7["sources"]["OpenSourceMalware"]["ok"] == 1 and "5 looked up" in fin7["sources"]["OpenSourceMalware"]["msg"], "OSM: status line: " + fin7["sources"]["OpenSourceMalware"]["msg"])
n0 = CALLS["osm"]; fin8 = list(run.pk_scan(of, "npm"))[-1]
check(CALLS["osm"] == n0 and "5 from cache" in fin8["sources"]["OpenSourceMalware"]["msg"], "OSM: second scan fully cached: " + fin8["sources"]["OpenSourceMalware"]["msg"])
# per-scan cap -> partial, then continues from cache
run.OSM_CACHE.clear(); run.OSM_CALLS[:] = []; run.PK_CFG["osm"]["max_per_scan"] = 2; CALLS["osm"] = 0
fin9 = list(run.pk_scan(of, "npm"))[-1]
check(CALLS["osm"] == 2 and fin9["sources"]["OpenSourceMalware"]["ok"] == 1 and "3 not checked" in fin9["sources"]["OpenSourceMalware"]["msg"], "OSM: per-scan cap leaves the rest for the next scan: " + fin9["sources"]["OpenSourceMalware"]["msg"])
fin9b = list(run.pk_scan(of, "npm"))[-1]
check(CALLS["osm"] == 4 and "from cache" in fin9b["sources"]["OpenSourceMalware"]["msg"], "OSM: next scan continues where it stopped")
# daily budget
run.OSM_CACHE.clear(); run.PK_CFG["osm"].update(max_per_scan=150, daily_budget=3); run.OSM_CALLS[:] = [_t.time()] * 3; n0 = CALLS["osm"]
fin10 = list(run.pk_scan(of, "npm"))[-1]
check(CALLS["osm"] == n0 and fin10["sources"]["OpenSourceMalware"]["ok"] == 2 and "daily budget" in fin10["sources"]["OpenSourceMalware"]["msg"], "OSM: daily budget guard: " + fin10["sources"]["OpenSourceMalware"]["msg"])
check(fin10["sources"]["OSV"]["ok"] == 1, "OSM skipped does not disturb the other sources")
# old calls fall out of the 24 h window
run.OSM_CALLS[:] = [_t.time() - 90000] * 3; run.PK_CFG["osm"]["daily_budget"] = 1800
fin11 = list(run.pk_scan(of, "npm"))[-1]
check(fin11["sources"]["OpenSourceMalware"]["ok"] == 1, "OSM: calls older than 24 h are forgotten")
# auth / limit errors
for code, want in (("401", "token rejected"), ("429", "rate limit")):
    run.OSM_CACHE.clear(); run.OSM_CALLS[:] = []; OSM_MODE["mode"] = code
    f = list(run.pk_scan(of, "npm"))[-1]
    check(f["sources"]["OpenSourceMalware"]["ok"] == 0 and want in f["sources"]["OpenSourceMalware"]["msg"], f"OSM HTTP {code}: " + f["sources"]["OpenSourceMalware"]["msg"])
    check(f["sources"]["OSV"]["ok"] == 1 and O and {r["name"]: r["verdict"] for r in f["results"]}["evil-pkg"] == "malware", f"OSM HTTP {code}: other sources unaffected")
OSM_MODE["mode"] = "ok"
check(not run.OSM_CACHE, "OSM: errors are not cached as 'clean'")

print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
