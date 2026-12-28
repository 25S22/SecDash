"""Builds static/vendor/benign/benign.json: the 'is this indicator really harmless or already neutralised?' lists, taken from the MISP warninglists project (github.com/MISP/misp-warninglists, CC0).

    python tools/build_benign.py --download            # fetches the four lists from GitHub (needs internet)
    python tools/build_benign.py DIR                   # DIR holds tranco10k.json, sinkholes.json, empty-hashes.json, common-ioc-false-positive.json

What is kept, and why only this much (a warninglist hit is a reason to look, not proof of harmlessness, so nothing broad is used):
  popular    the 10,000 most-used websites (Tranco). An indicator that is exactly one of these domains is not a malicious domain.
  sinkholes  addresses known to be research sinkholes: the criminals' server was taken over, so the address is no longer attacker infrastructure.
  hashes     hashes of empty files and of well-known harmless files.
Cloud and CDN ranges are deliberately NOT used: criminals rent from them, so dropping those addresses would hide real indicators."""
import json, os, sys, time, urllib.request

BASE = "https://raw.githubusercontent.com/MISP/misp-warninglists/main/lists/%s/list.json"
NAMES = ["tranco10k", "sinkholes", "empty-hashes", "common-ioc-false-positive"]
OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static", "vendor", "benign", "benign.json")


def load(n, src):
    if src == "--download":
        with urllib.request.urlopen(BASE % n, timeout=60) as r:
            return json.loads(r.read())
    with open(os.path.join(src, n + ".json"), encoding="utf-8") as f:
        return json.load(f)


def main(src):
    d = {n: load(n, src) for n in NAMES}
    hashes = sorted({h.lower() for n in ("empty-hashes", "common-ioc-false-positive") for h in d[n]["list"] if len(h) in (32, 40, 56, 64, 128) and all(c in "0123456789abcdefABCDEF" for c in h)})
    out = {"meta": {"built": time.strftime("%Y-%m-%d", time.gmtime()), "source": "MISP warninglists (CC0)", "versions": {n: d[n].get("version") for n in NAMES}},
           "popular": sorted({h.lower() for h in d["tranco10k"]["list"] if "." in h}),
           "sinkholes": sorted(set(d["sinkholes"]["list"])), "hashes": hashes}
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(out, f, separators=(",", ":"))
    print(f"wrote {OUT}: {len(out['popular'])} popular sites, {len(out['sinkholes'])} sinkholes, {len(hashes)} hashes, {os.path.getsize(OUT) // 1024} KB")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
