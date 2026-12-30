"""3.20: search relevance, indicators out of reports, campaign and case-file links, CrowdStrike queries, one row per flaw.   python tests/test_v320.py"""
import hashlib, json, os, shutil, subprocess, sys, tempfile, time
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
os.environ["SECDASH_DATA_DIR"] = tempfile.mkdtemp(); os.environ["SECDASH_CODE"] = "unit-test-passphrase"
import correlate as C, extract as E, relevance as R, run
ok = True
def check(c, what):
    global ok; ok = ok and bool(c); print("PASS" if c else "FAIL", what)

# relevance
q = R.parse('"palo alto" -shares')
check(R.level(q, "Palo Alto firewall flaw exploited")[0] == 3, "a headline about the thing ranks highest")
check(R.level(q, "Palo Alto shares rise")[0] == 0, "-word leaves a result out")
check(R.level(R.parse("fortinet"), "Weekly recap", "one line mentions fortinet")[0] < 3, "a passing mention ranks lower")

# indicators out of a report
h1, h2 = hashlib.sha256(b"bad").hexdigest(), hashlib.sha256(b"good").hexdigest()
page = f"""<html><body><nav>8[.]9[.]9[.]9</nav><p>CVE-2026-142748. IIS 10.0.20348.1, w3wp.exe, web.config. Resolver 8.8.8.8. Docs https://www.microsoft.com/x and https://vendor.example/blog.</p>
<p>It called 45.77.10.9 once.</p><table><tr><td>{h1}</td><td>backdoor</td></tr><tr><td>{h2}</td><td>legitimate Microsoft file</td></tr>
<tr><td>103.56.53[.]46<br>192.168.1.1</td><td>C2</td></tr></table><ul><li>hxxp://185.234.72[.]19/a.exe</li><li>update[.]bad-domain[.]top</li></ul></body></html>"""
d = E.from_html(page, "https://vendor.example/r"); got = {r["v"]: r for r in d["rows"]}
check(got[h1]["sel"] and got["103.56.53.46"]["sel"] and got["http://185.234.72.19/a.exe"]["sel"] and got["update.bad-domain.top"]["sel"], "defanged and table indicators are ticked")
check(not got[h2]["sel"] and "legitimate" in got[h2]["note"], "what the report calls legitimate is never ticked")
check("45.77.10.9" in got and not got["45.77.10.9"]["sel"], "an address in a sentence is listed but not ticked")
check(not [v for v in got if v in ("8.9.9.9", "8.8.8.8", "192.168.1.1", "10.0.20348.1", "w3wp.exe", "web.config") or "microsoft" in v or "vendor.example" in v], "menus, resolvers, private addresses, file names and reference links are not indicators")
check([c["id"] for c in d["cves"]] == ["CVE-2026-142748"], "six digit CVE ids are read")

# one report page is only ever fetched from the public internet over https
for u in ("http://example.com/a", "https://127.0.0.1/a", "https://169.254.169.254/latest", "https://[::1]/a", "https://abcdefgh.onion/a", "file:///etc/passwd"):
    check("error" in run._read_report(u), "refused: " + u)
run.request_checked = lambda *a, **k: (200, {"Content-Type": "application/pdf"}, b"%PDF-1.7")
check("PDF" in run._read_report("https://example.com/a.pdf")["error"], "a PDF is refused with advice")
run.request_checked = lambda *a, **k: (200, {"Content-Type": "text/html; charset=utf-8"}, page.encode())
o = run.extract_for(["https://vendor.example/r"], "103.56.53[.]46")
check(len([r for r in o["rows"] if r["v"] == "103.56.53.46"]) == 1 and o["docs"][0]["n"] >= 4, "pages and pasted text merge into one table without repeats")

# campaign and case file links
now = time.time()
def it(sec, src, title, cves=(), kind="news", **m): return {"id": title, "sec": sec, "src": src, "title": title, "desc": "", "cves": list(cves), "url": "https://www.acronis.com/" + str(len(title)), "kind": kind, "ts": now, "m": m}
items = [it("news", "A", "NemesIIS campaign exploits CVE-2026-142748", ["CVE-2026-142748"]), it("news", "B", "Weekly recap: NemesIIS and more", [f"CVE-2026-{n}" for n in range(1000, 1009)]),
         it("exploit", "CISA KEV", "CVE-2026-142748: IIS", ["CVE-2026-142748"], "itw"), it("news", "C", "How to play with Docker", ["CVE-2026-9999"]), it("news", "D", "Acme Widgets confirms data breach"),
         it("ransom", "rl", "Beta Corp", grp="play"), it("ransom", "rl", "Acme Widgets", grp="play")]
c = C.campaign("NemesIIS", items)
check([x["id"] for x in c["cves"]] == ["CVE-2026-142748"] and c["cves"][0]["kev"], "a campaign links only CVEs a headline names with it (not a round-up's), with KEV status")
s = C.case_sections(items[-1], items)
check("1 in" in s[0]["facts"][0][1] and s[1]["facts"][0][1] == "0", "a case file finds news about the victim, and an ordinary word ('play') is not a ransomware group")

# one flaw, one row
kev = run.kev_item({"cveID": "CVE-2026-142748", "vendorProject": "Microsoft", "product": ".NET", "vulnerabilityName": "x", "dateAdded": "2026-12-09", "shortDescription": "d", "dueDate": "2026-12-30"})
eu = run.euvd_item({"id": "EUVD-2026-149816", "description": ".NET code injection", "datePublished": "Dec 8, 2026, 5:59:34 PM", "exploitedSince": "Dec 9, 2026, 12:00:00 AM", "baseScore": 9.8, "aliases": "CVE-2026-142748\n", "epss": 99.8}, "itw")
for i in (kev, eu): run.enrich(i, False)
m = run.merge_exploits([eu, kev])
check(len(m) == 1 and m[0]["src"] == "CISA KEV" and m[0]["m"]["also"][0]["src"] == "ENISA EUVD" and "also" not in kev["m"], "KEV and EUVD for one CVE are one row that names both; originals untouched")
check(run.euvd_item({"id": "<x>", "datePublished": "bad"}, "adv") is None, "a malformed EUVD record is dropped")

# the server: both new routes need a sign-in
import http.client, threading
srv = run.Server(("127.0.0.1", 0), run.H); threading.Thread(target=srv.serve_forever, daemon=True).start()
def req(method, path, body=None, headers={}):
    h = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10); h.request(method, path, body, headers); return h.getresponse().status
check(req("GET", "/api/campaign?q=nemesiis") == 401 and req("POST", "/api/extract", '{"text":"x"}', {"X-Requested-With": "secdash"}) in (401, 403), "without the access code: refused")
srv.shutdown()

# CrowdStrike queries
if shutil.which("node"):
    js = """require(%r); require(%r); const H = globalThis.IntelUI.hunt, rows = [{v:"45.9.148.20:8080",t:"ip:port"},{v:"evil.example.net",t:"domain"},{v:"a\\"b.com",t:"domain"},{v:"http://5.6.7.8/a*b",t:"url"},{v:"c".repeat(64),t:"sha256"}];
const U = globalThis.CampaignUI, st = Object.assign(U.fresh(), {data: {iocs: [{v:"evil.example.net",t:"domain",sel:true,src:"x",note:""}]}, ex: {rows: [{v:"evil.example.net",t:"domain",sel:false,src:"y",note:"the source calls this legitimate"}]}});
console.log(JSON.stringify({q: H.cql(H.categorize(rows)), merged: U.rows(st)}));""" % (os.path.join(ROOT, "static", "intel.js"), os.path.join(ROOT, "static", "campaign.js"))
    r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=30)
    check(r.returncode == 0, "intel.js and campaign.js run under node " + r.stderr[:200])
    o = json.loads(r.stdout)
    check('in(field="RemoteAddressIP4", values=["45.9.148.20", "5.6.7.8"])' in o["q"] and '"*.evil.example.net"' in o["q"] and "SHA256HashData" in o["q"] and 'a"b' not in o["q"] and "a*b" not in o["q"], "CQL: lists per field; values that could change the query are left out")
    check(len(o["merged"]) == 1 and o["merged"][0]["sel"] is False and o["merged"][0]["sources"] == ["x", "y"], "one row per indicator; a 'legitimate' warning from any source wins")
else:
    print("SKIP CQL checks (node is not installed)")
print("\nALL PASS" if ok else "\nFAILURES"); sys.exit(0 if ok else 1)
