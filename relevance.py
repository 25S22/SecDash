"""Is a search result really about what was asked? Plain rules: no AI, no network.

The sources match loosely (a word anywhere in a long text, or a search engine's own idea of "close"). This module looks at each result again
and gives it a level, with the reason:
  3  about it      the words are in the headline (or it is the exact CVE)
  2  good match    every word is there and close together
  1  loose         only part of a word, words scattered through the text, or not in the headline at all. Kept, but the page hides it until asked.
What can be typed:  fortinet vpn     "small finance bank" (exact phrase)     lockbit -decryptor (leave these out)"""
import re
from collections import namedtuple

Query = namedtuple("Query", "text terms phrases exclude cve")
_TOKEN = re.compile(r'(?<!\S)-"([^"]*)"|(?<!\S)-([^\s"-][^\s"]*)|"([^"]*)"|([^\s"]+)')
_CVE = re.compile(r"cve-\d{4}-\d{4,7}", re.I)
NEAR = 200          # characters: words further apart than this are probably not about the same thing

# products that headlines name instead of the vendor. Only unambiguous ones.
ALIASES = {
    "fortinet": ("fortios", "fortigate", "fortiweb", "fortimanager", "forticlient", "fortiproxy", "fortisiem", "fortimail", "fortisandbox", "fortiswitch", "fortinac", "fortivoice"),
    "citrix": ("netscaler",),
    "vmware": ("vcenter", "esxi"),
    "palo alto": ("pan-os", "globalprotect", "paloalto"),
    "ivanti": ("epmm",),
    "f5": ("big-ip",),
}


def parse(q):
    """Split what was typed. `text` is what the sources are asked (no quotes, no excluded words)."""
    text, terms, phrases, exclude = [], [], [], []
    for m in _TOKEN.finditer(str(q)):
        neg = m.group(1) if m.group(1) is not None else m.group(2)
        if neg is not None:
            if neg.strip(): exclude.append(" ".join(neg.lower().split()))
        elif m.group(3) is not None:
            p = " ".join(m.group(3).split())
            if p: text.append(p); phrases.append(p.lower()); terms.append(p.lower())
        else:
            text.append(m.group(4)); terms.append(m.group(4).lower())
    if not terms:   # only "-words" were typed: treat it as an ordinary search rather than an empty one
        return parse(re.sub(r'(?<!\S)-', "", str(q))) if exclude else Query("", [], [], [], "")
    t = " ".join(text)
    return Query(t, terms, phrases, exclude, t.upper() if _CVE.fullmatch(t.strip()) else "")


_RX = {}
def word_rx(term):
    """The whole word or phrase, allowing ordinary endings (exploit -> exploits, exploited; ransom -> ransomware; log4j -> log4j2)."""
    r = _RX.get(term)
    if r is None:
        if len(_RX) > 600: _RX.clear()
        parts = term.split()
        body = r"[\s\-_/.]+".join(re.escape(w) for w in parts)
        last = parts[-1]
        end = r"(?:s|es|ed|ing|'s|ware|ation|ations)?" if len(last) > 3 else ""
        if len(last) > 3 and last[-1].isalpha(): end += r"\d{0,2}"
        r = _RX[term] = re.compile(r"(?<![a-z0-9])" + body + end + r"(?![a-z0-9])")
    return r


def _spots(term, text):
    out = [m.start() for m in word_rx(term).finditer(text)]
    for a in ALIASES.get(term, ()):
        out += [m.start() for m in word_rx(a).finditer(text)]
    return sorted(out)[:50]


def has(term, text):
    return bool(_spots(term, text.lower()))


def _close(spots):
    """Is there one place where every word appears within NEAR characters?"""
    marks = sorted((p, i) for i, s in enumerate(spots) for p in s)
    last = {}
    for p, i in marks:
        last[i] = p
        if len(last) == len(spots) and p - min(last.values()) <= NEAR:
            return True
    return False


def level(query, title, body="", cves=()):
    """(level, why). 0 means: it contains something the person asked to leave out."""
    t, b = str(title).lower(), str(body).lower()
    whole = t + " \n " + b
    if any(word_rx(x).search(whole) for x in query.exclude):
        return 0, "has a word you left out"
    if query.cve:
        if query.cve.lower() in t or (query.cve in cves and len(cves) <= 3):
            return 3, "names this CVE"
        return (2, "names this CVE among others") if query.cve.lower() in b or query.cve in cves else (1, "does not name this CVE")
    if not query.terms:
        return 2, ""
    for p in query.phrases:
        if not word_rx(p).search(whole):
            return 1, f'the exact phrase "{p}" is not there'
    in_title = [_spots(x, t) for x in query.terms]
    if all(in_title):
        if len(query.terms) == 1 or _close(in_title):
            return 3, "in the headline"
        return 2, "all words in the headline, apart from each other"
    everywhere = [_spots(x, whole) for x in query.terms]
    if all(everywhere):
        if len(query.terms) == 1:
            return 2, "in the summary"
        return (2, "words close together in the text") if _close(everywhere) else (1, "the words are scattered through the text")
    if not any(everywhere):
        return 1, "the headline and summary do not mention it"
    return 1, "only some of the words are there"


def apply(query, items, security_rx=None):
    """Level every result of a search and drop the ones with an excluded word. `security_rx` marks what counts as a security headline:
    a web headline without any of it (a share price, a sponsorship) is loose even when it names the thing."""
    wants_security = bool(security_rx) and bool(security_rx.search(query.text))
    out = []
    for it in items:
        sec, m = it.get("sec"), it.get("m") or {}
        if sec in ("ransom", "ioc"):   # already matched exactly by their own source
            lv, why = (0, "") if any(word_rx(x).search((it.get("title", "") + " " + it.get("desc", "")).lower()) for x in query.exclude) else (3, "")
        else:
            extra = " ".join([it.get("desc", ""), " ".join(it.get("cves") or []), it.get("src", "") if sec != "news" else "",
                              " ".join(it.get("techs") or []), str(m.get("module", "")), " ".join(str(x) for x in (m.get("topics") or []))])
            lv, why = level(query, it.get("title", ""), extra, it.get("cves") or [])
            if lv > 1 and sec == "news" and m.get("via") == "Google News" and security_rx and not wants_security and not query.cve \
               and not security_rx.search(it.get("title", "")) and not it.get("cves"):
                lv, why = 1, "no security words in the headline"
        if lv:
            out.append(dict(it, m=dict(m, rel=lv, relwhy=why)))
    return out
