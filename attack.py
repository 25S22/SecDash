"""MITRE ATT&CK (Enterprise) look-ups from the compact snapshot static/vendor/attack/attack.json (built by tools/build_attack.py from MITRE's STIX data and the Center for
Threat-Informed Defense's CVE-to-ATT&CK mapping). No network. Nothing here is inferred: a link exists only where MITRE (group / software "uses" technique, group "uses" software)
or CTID (CVE -> exploitation technique, primary impact, secondary impacts) published it.

Names are matched WHOLE, never as a fragment: "lockbit" finds "LockBit 2.0" and "LockBit 3.0" (the name plus a version number), "apt41" finds APT41 and "wicked panda" finds it by alias,
but "nemesis" does NOT find CosmicDuke just because one of its aliases is "NemesisGemina". Such near names are returned separately, for display only."""
import json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
D = {"meta": {}, "tactics": [], "tech": {}, "groups": {}, "soft": {}, "cve": {}}
_EXACT, _BASE = {}, {}
_VER = re.compile(r"^(.+?)\s+v?\d+(?:\.\d+){0,2}$")


def norm(s):
    return " ".join(str(s).casefold().split())


def fold(s):
    """For comparing a family name across spellings: letters and digits only ('Ave Maria' = 'AVE_MARIA' = 'avemaria')."""
    return re.sub(r"[^a-z0-9]", "", str(s).casefold())


def load(path=None):
    global _EXACT, _BASE
    path = path or os.path.join(HERE, "static", "vendor", "attack", "attack.json")
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    D.clear(); D.update(d)
    _EXACT, _BASE = {}, {}
    for kind, tbl in (("group", D["groups"]), ("software", D["soft"])):
        for i, o in tbl.items():
            for n, alias in [(o["n"], "")] + [(a, a) for a in o.get("a", [])]:
                k = norm(n)
                _EXACT.setdefault(k, []).append((kind, i, alias))
                m = _VER.match(k)
                if m:
                    _BASE.setdefault(m.group(1), []).append((kind, i, alias))


def ready():
    return bool(D["tech"])


def url(kind, i):
    if kind == "technique":
        return "https://attack.mitre.org/techniques/" + i.replace(".", "/") + "/"
    return "https://attack.mitre.org/" + {"group": "groups", "software": "software"}[kind] + "/" + i + "/"


def _rec(kind, i, how, alias):
    o = (D["groups"] if kind == "group" else D["soft"])[i]
    return {"kind": kind, "id": i, "name": o["n"], "how": how, "alias": alias, "aliases": o.get("a", [])[:8], "type": o.get("y", ""), "url": url(kind, i)}


def resolve(q):
    """-> {"match": [entities whose WHOLE name or alias is the query (or the query plus a version number)], "near": [names that merely contain it: shown, never used]}"""
    n = norm(q)
    out = {"match": [], "near": []}
    if len(n) < 3 or not ready():
        return out
    seen = set()
    for how, tbl in (("name", _EXACT), ("version", _BASE)):
        for kind, i, alias in tbl.get(n, []):
            if (kind, i) in seen:
                continue
            seen.add((kind, i))
            out["match"].append(_rec(kind, i, ("alias" if alias else "name") if how == "name" else "version", alias))
    if len(n) >= 4:
        for k, ents in _EXACT.items():
            if n in k and k != n:
                for kind, i, alias in ents:
                    if (kind, i) not in seen and len(out["near"]) < 5:
                        seen.add((kind, i))
                        r = _rec(kind, i, "near", alias)
                        r["via"] = alias or r["name"]
                        out["near"].append(r)
    return out


def tinfo(tid):
    t = D["tech"].get(tid)
    return {"id": tid, "name": t["n"], "tactics": t["t"], "url": url("technique", tid)} if t else None


def profile(kind, i):
    """The techniques MITRE attributes to one group or software, split by how: 'direct' (the group / the software itself) and 'tool' (a group's software)."""
    techs = {}
    def add(tid, src, by):
        t = tinfo(tid)
        if not t:
            return
        e = techs.setdefault(tid, dict(t, src=src, by=[]))
        if src == "direct":
            e["src"] = "direct"
        if by and by not in e["by"]:
            e["by"].append(by)
    if kind == "group":
        g = D["groups"][i]
        for tid in g["t"]:
            add(tid, "direct", "")
        soft = []
        for sid in g["s"]:
            s = D["soft"].get(sid)
            if s:
                soft.append({"id": sid, "name": s["n"], "type": s.get("y", ""), "techniques": len(s["t"]), "url": url("software", sid)})
                for tid in s["t"]:
                    if tid not in g["t"]:
                        add(tid, "tool", s["n"])
        return {"techniques": list(techs.values()), "software": soft, "groups": []}
    s = D["soft"][i]
    for tid in s["t"]:
        add(tid, "direct", "")
    groups = [{"id": gid, "name": D["groups"][gid]["n"], "url": url("group", gid)} for gid in s["g"] if gid in D["groups"]]
    return {"techniques": list(techs.values()), "software": [], "groups": groups}


def cve_map(cve):
    """CTID's reading of one CVE: how it is exploited, what it does first, what it enables. None when CTID did not map it (nothing is guessed)."""
    c = D["cve"].get(str(cve).upper())
    if not c:
        return None
    return {k: [x for x in (tinfo(t) for t in c[k]) if x] for k in ("x", "p", "s")}


load()
