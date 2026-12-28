"""Rebuilds static/vendor/geo/actors.json from the MISP galaxy "threat-actor" cluster (CC0 / public domain, https://github.com/MISP/misp-galaxy).
Keeps what the Globe page needs: each actor's name, a few other names, the country researchers attribute it to (ISO alpha-2), the countries the Council on Foreign Relations tracker says
it targeted (the galaxy's `cfr-suspected-victims`, turned into ISO codes) and one reference link.
    python tools/build_actors.py                      # downloads the current file from GitHub
    python tools/build_actors.py path/to/threat-actor.json"""
import json, os, sys, urllib.request
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, ROOT)
import geo
URL = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"
SPECIAL = {"Hong Kong": "HK", "Macau": "MO", "Palestine": "PS", "Burma": "MM", "Czech Republic": "CZ", "UAE": "AE", "Russia": "RU", "South Korea": "KR", "North Korea": "KP", "Vatican": "", "Georgia": "GE", "Jordan": "JO", "Lebonon": "LB"}

def main(src=None):
    raw = open(src, "rb").read() if src else urllib.request.urlopen(URL, timeout=60).read()
    d = json.loads(raw); out, unmapped = [], set()
    for a in d["values"]:
        m = a.get("meta", {}); c = m.get("country") if m.get("country") in geo.COUNTRIES else ""
        t = []
        for v in m.get("cfr-suspected-victims", []):
            cc = SPECIAL.get(v) if v in SPECIAL else geo.from_field(v)
            if cc and cc not in t: t.append(cc)
            elif not cc: unmapped.add(v)
        if not (c or t): continue
        refs = [r for r in m.get("refs", []) if str(r).startswith("https://")]
        names = []
        for n in m.get("synonyms", []):
            if n != a["value"] and n not in names: names.append(n)
        e = {"n": a["value"], "s": names[:8], "c": c, "t": t}
        if refs: e["u"] = refs[0]
        out.append(e)
    path = os.path.join(ROOT, "static", "vendor", "geo", "actors.json")
    with open(path, "w", encoding="utf-8") as f: json.dump({"v": d.get("version"), "src": "MISP galaxy threat-actor (CC0)", "a": out}, f, ensure_ascii=False, separators=(",", ":"))
    print(len(out), "actors,", os.path.getsize(path) // 1024, "KB; victim names not mapped to a country:", sorted(unmapped))

if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
