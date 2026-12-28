"""Which countries does a story or a ransomware claim concern? A small, offline gazetteer built from open country data (static/vendor/geo/countries.json, derived from
mledoze/countries, ODbL): names, alternative spellings, demonyms ("Russian", "Iranian") and capitals, matched as whole words and case-sensitively so "Indiana", "Chinatown",
"New Mexico" and "Latin America" do not count. Ambiguous words (Georgia, Jordan, Chad, Niger, Guinea, Jersey...) are left out on purpose: a missed tag is better than a wrong one.
No network, no keys."""
import json, os, re

HERE = os.path.dirname(os.path.abspath(__file__))
COUNTRIES = {}      # ISO alpha-2 -> {"n", "a", "id", "r", "ll", ...}
REGIONS = ["Africa", "Asia", "Europe", "Middle East", "North America", "South America", "Oceania"]
_RX, _MAP = None, {}

# words that are real country names but far more often something else in security news
BAN = {"Georgia", "Jordan", "Chad", "Niger", "Guinea", "Jersey", "Washington", "Washington D.C.", "Kingston", "Victoria", "City of Victoria", "Georgetown", "Santiago", "Lima", "Male", "Hamilton",
       "Nassau", "San Jose", "San José", "American", "Hong Konger", "Dominican", "Congolese", "Korean", "Georgian", "Guinean", "Tbilisi", "Vatican", "Vatican City", "Palau", "Turkey Hill", "Mali Dhoom"}
ADD = {   # extra names, by country: everything here is matched exactly as written
    "US": ["United States", "U.S.", "USA", "US", "America"], "GB": ["Britain", "British", "England", "Scotland", "Wales", "UK", "Northern Ireland", "Great Britain"],
    "RU": ["Kremlin"], "CN": ["PRC"], "KP": ["DPRK", "Pyongyang"], "KR": ["Korea"], "AE": ["UAE", "Dubai", "Abu Dhabi", "Emirati"], "SA": ["Saudi"], "IL": ["Tel Aviv"],
    "IR": ["Tehran"], "UA": ["Kyiv", "Kiev"], "TR": ["Turkey", "Türkiye"], "CD": ["Congo", "DRC"], "CZ": ["Czech Republic"], "MM": ["Burma"], "MK": ["Macedonia"], "SZ": ["Swaziland"],
    "IN": ["CERT-In", "Mumbai", "Delhi", "Bengaluru", "Bangalore", "Hyderabad", "Chennai", "Kolkata", "Pune", "Noida", "Gurugram", "Gurgaon"], "PK": ["Karachi", "Lahore"],
    "PS": ["Gaza", "Palestinian", "West Bank"], "TW": ["Taiwanese"], "NL": ["Dutch"], "CH": ["Swiss"], "FR": ["French"], "ES": ["Spanish"], "DE": ["German"], "IT": ["Italian"],
}
NULL = ["New Mexico", "Latin America", "South America", "North America", "Central America", "Indian Ocean", "Papua New Guinea", "New Guinea", "British Columbia", "New England", "Georgia Tech",
        "Northern Territory", "West Africa", "East Africa", "North Africa", "Southeast Asia", "South Asia", "East Asia", "Central Asia", "Middle East", "Western Europe", "Eastern Europe"]
ALLOW_SHORT = {"UK", "US", "USA", "UAE", "DRC", "DPRK", "PRC", "Rome", "Bern", "Oslo", "Doha", "Riga", "Baku", "Kyiv", "Kiev", "Apia", "Suva", "Peru", "Cuba", "Iran", "Iraq", "Mali", "Oman", "Togo", "Laos", "Fiji", "Chad"}


def _latin(s):
    return bool(s) and all(ord(ch) < 0x250 for ch in s)


def load(path=None):
    """Read the country table and build the matcher. Called once at import."""
    global _RX, _MAP
    path = path or os.path.join(HERE, "static", "vendor", "geo", "countries.json")
    with open(path, encoding="utf-8") as f:
        COUNTRIES.clear()
        COUNTRIES.update({c["a"]: c for c in json.load(f)})
    names = {}
    for a, c in COUNTRIES.items():
        cands = [c["n"], c.get("d", ""), c.get("cap", "")] + list(c.get("alt", [])) + ADD.get(a, [])
        for s in cands:
            s = " ".join(str(s or "").split())
            if not s or "," in s or s in BAN or not _latin(s) or (len(s) < 4 and s not in ALLOW_SHORT and s not in ADD.get(a, [])):
                continue
            names.setdefault(s, set()).add(a)
    # a word that belongs to two countries ("Congolese", "Dominican", ...) is dropped unless ADD says which one it means
    mp = {}
    for s, ccs in names.items():
        if len(ccs) == 1:
            mp[s] = next(iter(ccs))
        else:
            owner = [a for a in ccs if s in ADD.get(a, [])]
            if len(owner) == 1:
                mp[s] = owner[0]
    for s in NULL:
        mp[s] = ""   # matched so that it is consumed, but counts for nobody
    _MAP = mp
    alt = "|".join(re.escape(s) for s in sorted(mp, key=lambda x: (-len(x), x)))
    _RX = re.compile(r"(?<![\w])(?:" + alt + r")(?![\w])")


def tag(title, desc="", limit=3):
    """-> up to `limit` ISO alpha-2 codes, the ones named in the title first (in order of appearance), then the ones only the description names."""
    out = []
    for text in (title or "", (desc or "")[:300]):
        for m in _RX.finditer(text):
            cc = _MAP.get(m.group(0))
            if cc and cc not in out:
                out.append(cc)
                if len(out) >= limit:
                    return out
    return out


def from_field(v):
    """A country as a ransomware or breach feed writes it: 'US', 'United States', 'Türkiye' -> alpha-2, or ''."""
    v = " ".join(str(v or "").split())
    if len(v) == 2 and v.upper() in COUNTRIES:
        return v.upper()
    if len(v) == 3 and v.isalpha():
        for a, c in COUNTRIES.items():
            if c["a3"] == v.upper():
                return a
    hit = tag(v) or tag(v.title())
    return hit[0] if hit else ""


# country-code domains that the whole world uses as ordinary names (.io, .ai, .tv, .me ...): never evidence of a country
GENERIC_TLD = {"io", "ai", "tv", "me", "co", "cc", "ly", "fm", "to", "gg", "im", "ws", "la", "vc", "sh", "ac", "cx", "nu", "tk", "ml", "ga", "cf", "gq", "pw", "ms", "gl", "ag", "sx", "md", "gs", "st", "tl", "so", "ps", "ph"}


def from_domain(domain):
    """'bank.co.in' -> 'IN', 'shop.com.br' -> 'BR', 'site.co.uk' -> 'GB'. '.com', '.io', '.ai' and the like say nothing, so -> ''."""
    d = str(domain or "").strip().lower().rstrip(".")
    if "/" in d: d = d.split("/")[2] if "://" in d else d.split("/")[0]
    tld = d.rsplit(".", 1)[-1] if "." in d else ""
    if tld == "uk": return "GB"
    return tld.upper() if len(tld) == 2 and tld not in GENERIC_TLD and tld.upper() in COUNTRIES else ""


def region(cc):
    return (COUNTRIES.get(cc) or {}).get("r", "")


def name(cc):
    return (COUNTRIES.get(cc) or {}).get("n", cc)


load()
