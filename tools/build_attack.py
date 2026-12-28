#!/usr/bin/env python3
"""Build static/vendor/attack/attack.json: a compact snapshot of MITRE ATT&CK (Enterprise) and of the Center for Threat-Informed Defense's CVE-to-ATT&CK ("KEV") mapping.

    python tools/build_attack.py --download            fetch both from GitHub (raw.githubusercontent.com) and build
    python tools/build_attack.py ea.json kev.json      build from two files you already have

Nothing is inferred: every group / software / technique / CVE link in the output is a relationship or mapping that MITRE or CTID published. Revoked and deprecated objects are dropped.
The file is meant to be refreshed by re-running this script (ATT&CK is released twice a year).
"""
import json, os, re, sys, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "static", "vendor", "attack", "attack.json")
EA_URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
KEV_URL = "https://raw.githubusercontent.com/center-for-threat-informed-defense/mappings-explorer/main/mappings/kev/attack-16.1/kev-07.28.2025/enterprise/kev-07.28.2025_attack-16.1-enterprise.json"
TID = re.compile(r"^T\d{4}(?:\.\d{3})?$")


def ext_id(o):
    for r in o.get("external_references") or []:
        if r.get("source_name") == "mitre-attack" and r.get("external_id"):
            return r["external_id"]
    return ""


def live(o):
    return not (o.get("revoked") or o.get("x_mitre_deprecated"))


def build(ea, kev):
    objs = [o for o in ea["objects"] if isinstance(o, dict)]
    by = {o["id"]: o for o in objs}
    coll = next((o for o in objs if o.get("type") == "x-mitre-collection"), {})
    matrix = next((o for o in objs if o.get("type") == "x-mitre-matrix"), {})
    tac = {o["id"]: o for o in objs if o.get("type") == "x-mitre-tactic"}
    tactics = [{"id": ext_id(tac[r]), "s": tac[r]["x_mitre_shortname"], "n": tac[r]["name"]} for r in matrix.get("tactic_refs", []) if r in tac]
    order = [t["s"] for t in tactics]
    tech, sid = {}, {}
    for o in objs:
        if o.get("type") == "attack-pattern" and live(o) and TID.match(ext_id(o)):
            phases = [p["phase_name"] for p in o.get("kill_chain_phases") or [] if p.get("kill_chain_name") == "mitre-attack" and p["phase_name"] in order]
            tech[ext_id(o)] = {"n": o["name"], "t": sorted(set(phases), key=order.index)}
            sid[o["id"]] = ext_id(o)
    groups, soft = {}, {}
    for o in objs:
        t = o.get("type")
        if not live(o) or not ext_id(o):
            continue
        if t == "intrusion-set":
            al = [a for a in (o.get("aliases") or []) if a != o["name"]]
            groups[ext_id(o)] = {"n": o["name"], "a": al, "t": [], "s": []}
            sid[o["id"]] = ext_id(o)
        elif t in ("malware", "tool"):
            al = [a for a in (o.get("x_mitre_aliases") or []) if a != o["name"]]
            soft[ext_id(o)] = {"n": o["name"], "a": al, "y": "malware" if t == "malware" else "tool", "t": [], "g": []}
            sid[o["id"]] = ext_id(o)
    for o in objs:
        if o.get("type") != "relationship" or o.get("relationship_type") != "uses" or not live(o):
            continue
        a, b = sid.get(o["source_ref"]), sid.get(o["target_ref"])
        if not a or not b:
            continue
        if a in groups and b in tech:
            groups[a]["t"].append(b)
        elif a in groups and b in soft:
            groups[a]["s"].append(b); soft[b]["g"].append(a)
        elif a in soft and b in tech:
            soft[a]["t"].append(b)
    for d in list(groups.values()) + list(soft.values()):
        for k in ("t", "s", "g"):
            if k in d:
                d[k] = sorted(set(d[k]))
    cves = {}
    for m in kev["mapping_objects"]:
        cid, tid, ty = str(m.get("capability_id") or "").upper(), m.get("attack_object_id"), m.get("mapping_type")
        if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cid) or tid not in tech or ty not in ("exploitation_technique", "primary_impact", "secondary_impact") or m.get("status") not in (None, "complete"):
            continue
        c = cves.setdefault(cid, {"x": [], "p": [], "s": []})
        k = {"exploitation_technique": "x", "primary_impact": "p", "secondary_impact": "s"}[ty]
        if tid not in c[k]:
            c[k].append(tid)
    km = kev.get("metadata") or {}
    return {"meta": {"attack": f'{coll.get("x_mitre_version", "")}', "attack_modified": (coll.get("modified") or "")[:10], "domain": "enterprise",
                     "cve_map": f'CTID KEV mapping {km.get("mapping_framework_version", "")} (ATT&CK {km.get("attack_version", "")}), last update {km.get("last_update", "")}',
                     "built": time.strftime("%Y-%m-%d", time.gmtime()),
                     "sources": [EA_URL.split("/master/")[0].replace("raw.githubusercontent.com", "github.com"), "https://ctid.mitre.org/mappings/external/kev/"]},
            "tactics": tactics, "tech": tech, "groups": groups, "soft": soft, "cve": cves}


def main():
    a = sys.argv[1:]
    if a[:1] == ["--download"]:
        import requests
        ea = requests.get(EA_URL, timeout=180).json(); kev = requests.get(KEV_URL, timeout=60).json()
    elif len(a) == 2:
        ea, kev = json.load(open(a[0], encoding="utf-8")), json.load(open(a[1], encoding="utf-8"))
    else:
        raise SystemExit(__doc__)
    d = build(ea, kev)
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(d, fh, ensure_ascii=False, separators=(",", ":"), sort_keys=True); fh.write("\n")
    print(f'{OUT}: {os.path.getsize(OUT) // 1024} KB · ATT&CK {d["meta"]["attack"]}: {len(d["tactics"])} tactics, {len(d["tech"])} techniques, {len(d["groups"])} groups, {len(d["soft"])} software · {len(d["cve"])} CVEs mapped')


if __name__ == "__main__":
    main()
