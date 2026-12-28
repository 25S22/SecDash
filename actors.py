"""Which threat actors does a story name, and which country do researchers attribute them to? Built from static/vendor/geo/actors.json (derived from the MISP galaxy, CC0, which
carries the Council on Foreign Relations "cyber operations tracker" attributions). Only names that are unmistakable are matched: those with a digit (APT28, UNC2452, TA505, FIN7, Storm-0558),
the vendor naming families (…Panda, …Bear, …Kitten, …Typhoon, …Blizzard, …Sandstorm, …Sleet, …Chollima, …Spider, …Tiger) and a short list of famous plain names (Lazarus, Turla, Sandworm...).
Everything else (Cobalt, Mercury, Lead, Gallium, Mask, Reaper... all real actor names, all ordinary words) is left out on purpose. A name two actors share is dropped unless they
share the origin too. No network."""
import json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
ACTORS = []   # {"n", "s", "c", "t", "u"}
_RX, _MAP = None, {}
FAMILY = re.compile(r"\b(?:PANDA|BEAR|KITTEN|CHOLLIMA|SPIDER|TIGER|TYPHOON|BLIZZARD|SANDSTORM|SLEET|TEMPEST|TSUNAMI|JACKAL|LEOPARD|BUFFALO|LIBRA|HOUND)$", re.I)
FAMOUS = {"lazarus", "lazarus group", "turla", "sandworm", "kimsuky", "gamaredon", "andariel", "konni", "winnti", "oilrig", "muddywater", "darkhotel", "hafnium", "nobelium", "bluenoroff",
          "carbanak", "naikon", "blacktech", "killnet", "handala", "agrius", "lyceum", "equation group", "transparent tribe", "sidewinder", "scarcruft", "sofacy", "tonto team", "ghostwriter",
          "dragonfly", "volt typhoon", "salt typhoon", "cyberav3ngers", "charming kitten", "fancy bear", "cozy bear", "energetic bear", "lapsus$", "scattered spider"}
NO = ("group ", "operation ", "team ", "unit ")
NUMBERED = re.compile(r"^(?:apt|unc|ta|tg|fin|dev|storm|uat|tag|temp|unk|cl-[a-z]+|apt-[a-z])[-. ]?\d{1,4}$")   # APT28, UNC2452, TA505, FIN7, Storm-0558, DEV-0537, APT-C-23


def _distinct(n):
    k = n.strip().lower()
    if NUMBERED.match(k): return True
    if len(k) < 5 or k.startswith(NO) or not re.search(r"[a-z]", k): return False
    return k in FAMOUS or bool(FAMILY.search(n.strip()))


def load(path=None):
    global _RX, _MAP
    path = path or os.path.join(HERE, "static", "vendor", "geo", "actors.json")
    with open(path, encoding="utf-8") as f: ACTORS[:] = json.load(f)["a"]
    own = {}
    for i, a in enumerate(ACTORS):
        if not a.get("c"): continue   # without a country there is nothing for the globe to show
        for n in [a["n"]] + list(a.get("s", [])):
            n = " ".join(str(n).split())
            if _distinct(n): own.setdefault(n.lower(), set()).add(i)
    _MAP = {}
    for n, ids in own.items():
        if len({ACTORS[i]["c"] for i in ids}) == 1: _MAP[n] = min(ids)
    alt = "|".join(re.escape(n) for n in sorted(_MAP, key=lambda x: (-len(x), x)))
    _RX = re.compile(r"(?<![\w-])(?:" + alt + r")(?![\w])", re.I) if alt else None


def tag(title, desc="", limit=3):
    """-> [[actor name, origin country], ...] for the actors named in the story, the title's first."""
    out, seen = [], set()
    if not _RX: return out
    for text in (title or "", (desc or "")[:300]):
        for m in _RX.finditer(text):
            i = _MAP.get(m.group(0).lower())
            if i is not None and i not in seen:
                seen.add(i); out.append([ACTORS[i]["n"], ACTORS[i]["c"]])
                if len(out) >= limit: return out
    return out


load()
