"""Pull indicators out of a published report, or out of text you paste. Plain rules: no AI, no network, nothing guessed.

Researchers write network indicators "defanged" (evil[.]com, hxxp://...) so nobody clicks them. That habit is the best sign there is that an address
is an indicator and not just a link to a reference, so it is what decides whether a row starts ticked:
  defanged   written defanged in the source.
  listed     not defanged, but alone in a table cell or list item (an indicator table).
  mentioned  in a sentence. Never ticked for an address, domain or URL: read it first. A file hash is ticked.
A row the source calls legitimate, genuine or benign (or a victim) is never ticked. Private addresses, public resolvers, sinkholes, top websites and
empty-file hashes are left out (benign.py) and listed with the reason.
What it cannot do: read PDFs, pictures of tables, or pages that build their text with JavaScript. Paste the table instead."""
import re
from html.parser import HTMLParser
from urllib.parse import urlsplit

import benign as B
import enrich as EN
from intel import defang

MAX_TEXT, MAX_ROWS, MAX_CVES = 3_000_000, 600, 100
CVE_RE = re.compile(r"(?<![A-Za-z0-9])CVE-\d{4}-\d{4,7}(?!\d)", re.I)

_SKIP = {"script", "style", "nav", "header", "footer", "aside", "noscript", "svg", "template", "iframe", "button", "select"}
_BLOCK = {"p", "div", "section", "article", "main", "br", "hr", "ul", "ol", "blockquote", "table", "thead", "tbody", "dl", "dt", "dd", "figure", "figcaption"}
_HEAD = {"h1", "h2", "h3", "h4", "h5", "h6", "caption"}
_SEP = "\x00"   # a line break inside one table cell


class _Reader(HTMLParser):
    """HTML -> units of (text, the line or table row it belongs to, kind, heading above it)."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.units, self.buf, self.row, self.cell, self.skip = [], [], None, False, []
        self.section, self.title, self.in_title, self.heading, self.kind, self.pre = "", "", False, False, "text", 0

    def _text(self):
        t = "".join(self.buf); self.buf = []
        return t

    def flush(self):
        if self.row is not None:   # inside a table: a block tag only breaks the line within the cell
            if self.cell: self.buf.append(_SEP)
            else: self.buf = []
            return
        t = " ".join(self._text().split())
        if not t: return
        if self.heading: self.section = t[:120]
        self.units.append((t, t, self.kind, self.section))

    def end_row(self):
        if self.row is None: return
        self.end_cell()
        line = " | ".join(" ".join(c.replace(_SEP, " ").split()) for c in self.row)
        for c in self.row:
            for part in c.split(_SEP):
                part = " ".join(part.split())
                if part: self.units.append((part, line, "cell", self.section))
        self.row = None

    def end_cell(self):
        if self.cell:
            self.row.append(self._text()); self.cell = False

    def handle_starttag(self, tag, attrs):
        if tag in _SKIP: self.skip.append(tag); return
        if self.skip: return
        if tag == "title": self.in_title = True
        elif tag == "tr": self.end_row(); self.flush(); self.row = []
        elif tag in ("td", "th"):
            if self.row is None: self.flush(); self.row = []
            self.end_cell(); self.buf = []; self.cell = True
        elif tag == "li": self.flush(); self.kind = "li"
        elif tag == "pre": self.flush(); self.pre += 1; self.kind = "pre"
        elif tag in _HEAD: self.flush(); self.heading = True
        elif tag in _BLOCK: self.flush()

    def handle_endtag(self, tag):
        if tag in _SKIP:
            if tag in self.skip:   # close up to the matching tag, so one unclosed element inside cannot swallow the page
                while self.skip and self.skip.pop() != tag: pass
            return
        if self.skip: return
        if tag == "title": self.in_title = False
        elif tag == "tr": self.end_row()
        elif tag in ("td", "th"): self.end_cell()
        elif tag == "table": self.end_row(); self.flush()
        elif tag == "li": self.flush(); self.kind = "text"
        elif tag == "pre": self.flush(); self.pre = max(0, self.pre - 1); self.kind = "text"
        elif tag in _HEAD: self.flush(); self.heading = False
        elif tag in _BLOCK: self.flush()

    def handle_data(self, data):
        if self.skip: return
        if self.in_title: self.title += data; return
        if self.pre and self.row is None:
            for n, line in enumerate(data.split("\n")):
                if n: self.flush()
                self.buf.append(line)
            return
        if self.row is not None and not self.cell: return
        self.buf.append(data.replace("\n", _SEP if self.pre else " "))


def _units_from_text(text):
    out, section = [], ""
    for line in str(text).splitlines():
        line = " ".join(line.split())
        if not line: continue
        if len(line) <= 70 and (line.endswith(":") or line.startswith("#")): section = line.strip("#: ")
        out.append((line, line, "line", section))
    return out


# ───────────── tokens ─────────────
_SPACED = re.compile(r"(?<=[A-Za-z0-9])[ \t]*(\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))[ \t]*(?=[A-Za-z0-9])", re.I)
_DEFANGED = re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\[:\]|\[://\]|\[@\]|\[/\]|\[//\]|h(?:xx|XX)ps?(?=:|\[)|^fxp(?=:|\[)", re.I)
_LABEL = re.compile(r"^(?:md5|sha-?1|sha-?256|hash|ip|ipv4|c2|c&c|domain|url)\s*[:=]", re.I)
_EDGE = ".,:;!?*\"'“”‘’()[]{}<>…"


def _refang(tok):
    t = re.sub(r"(?i)\[dot\]|\(dot\)|\[\.\]|\(\.\)|\{\.\}", ".", tok)
    t = t.replace("[://]", "://").replace("[:]", ":").replace("[@]", "@").replace("[//]", "//").replace("[/]", "/")
    t = re.sub(r"(?i)^hxxp", "http", t)
    return re.sub(r"(?i)^fxp:", "ftp:", t)


def _tokens(text):
    """(written, value, was it written defanged) for every word-like piece."""
    for raw in re.split(r"[\s\"'`<>,;|]+", _SPACED.sub(r"\1", text)):
        raw = _LABEL.sub("", raw)
        if len(raw) < 4: continue
        fanged = bool(_DEFANGED.search(raw))
        v = _LABEL.sub("", _refang(raw).strip(_EDGE))
        if 4 <= len(v) <= 2000: yield raw, v, fanged


# names that look like domains but are files. The second set are real country / generic endings too, so they count only when written defanged.
_FILE_EXT = set("exe dll sys bat cmd ps1 psm1 vbs js jse hta lnk config conf ini log txt aspx ashx asmx asp php jsp jspx cshtml dat bin rar 7z doc docx docm xls xlsx xlsm ppt pdf png jpg jpeg gif "
                "svg css html htm json xml yml yaml tmp msi iso img jar class war cs cpp java db sqlite pem key crt csv elf apk scr wsf".split())
_MAYBE_EXT = {"zip", "sh", "py", "so", "md", "rs", "pl"}


def _host_of(url):
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _domain(d, fanged):
    d = d.lower().rstrip(".")
    if not EN.DOMAIN_RE.match(d): return False
    end = d.rsplit(".", 1)[-1]
    return not (end in EN.INTERNAL_TLDS or end in _FILE_EXT or (end in _MAYBE_EXT and not fanged))


def _ip(v):
    m = re.fullmatch(r"((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?", v)
    if not m or any(int(o) > 255 for o in m.group(1).split(".")): return ""
    if m.group(2) and not 0 < int(m.group(2)) <= 65535: return ""
    return "ip:port" if m.group(2) else "ip"


def _kind(v, fanged):
    """-> (type, value) or None. Nothing is added to a value that was not written."""
    if re.match(r"(?i)^(https?|ftp)://", v):
        h = _host_of(v)
        return ("url", v) if h and "." in h else None
    t = _ip(v)
    if t: return t, v
    if re.fullmatch(r"[A-Fa-f0-9]{32}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{64}", v):
        if v.isdigit() or len(set(v.lower())) < 5: return None
        return {32: "md5", 40: "sha1", 64: "sha256"}[len(v)], v.lower()
    if "@" in v: return None
    if "/" in v:   # evil[.]com/payload.bin: an address without http://, trusted only when written defanged
        h = v.split("/", 1)[0]
        return ("url", v) if fanged and (_domain(h.split(":")[0], True) or _ip(h)) else None
    if _domain(v, fanged): return "domain", v.lower().rstrip(".")
    return None


_LEGIT_ROW = re.compile(r"\b(legitimate|genuine|benign|not malicious|non[- ]malicious|clean file|white[- ]?list(?:ed)?|allow[- ]?list(?:ed)?|do not block|victim)\b", re.I)
_LEGIT_HEAD = re.compile(r"\b(legitimate|benign|genuine|not malicious|clean files?|victims?)\b", re.I)
_REFS = re.compile(r"\b(references?|further reading|resources|related (?:posts|articles|reading)|read more)\b", re.I)
_VERSIONISH = r"(?i)\b(?:version|ver\.|build|assembly|release)\s*[:=]?\s*v?"


def _snippet(line, written):
    i = line.find(written)
    if i < 0: i = 0
    a = max(0, i - 70)
    s = line[a:a + 180]
    return ("…" if a else "") + s + ("…" if a + 180 < len(line) else "")


def _rows(units, ref, src, pasted):
    own = _host_of(ref)
    own = own[4:] if own.startswith("www.") else own
    found, cves, left = {}, {}, {}
    for text, line, kind, section in units:
        for c in CVE_RE.findall(line if kind == "cell" else text):
            e = cves.setdefault(c.upper(), {"id": c.upper(), "n": 0, "ev": _snippet(line, c)})
            e["n"] += 1
        alone = len(text.split()) <= 3 and kind in ("cell", "li", "pre", "line")
        for written, v, fanged in _tokens(text):
            k = _kind(v, fanged)
            if not k: continue
            t, v = k
            if not fanged:
                if t in ("ip", "ip:port") and (v.split(":")[0].endswith(".0.0") or re.search(_VERSIONISH + re.escape(v), line)): continue
                if t in ("url", "domain"):
                    if _REFS.search(section): continue
                    h = _host_of(v) if t == "url" else v
                    if own and (h == own or h == "www." + own or h.endswith("." + own) or own.endswith("." + h)): continue
                    if not pasted and not (alone and kind == "cell"): continue   # in a report, a plain link or name is almost always a reference
            how = "defanged" if fanged else ("listed" if alone else "mentioned")
            why, hide = B.check(v, t)
            if hide:
                left.setdefault((t, v.lower()), {"v": defang(v, t), "t": t, "why": why}); continue
            flag = "strong" if (_LEGIT_HEAD.search(section) or (kind in ("cell", "line") and _LEGIT_ROW.search(line))) else ("weak" if _LEGIT_ROW.search(line) else "")
            row = found.get((t, v.lower()))
            if row is None:
                if len(found) >= MAX_ROWS: continue
                row = found[(t, v.lower())] = {"v": v, "d": defang(v, t), "t": t, "how": how, "flags": set(), "clean": 0, "line": _snippet(line, written), "note": why}
            elif ("defanged", "listed", "mentioned").index(how) < ("defanged", "listed", "mentioned").index(row["how"]):
                row["how"], row["line"] = how, _snippet(line, written)
            if flag:
                row["flags"].add(flag)
                if flag == "strong": row["line"] = _snippet(line, written)
            else:
                row["clean"] += 1
    rows = []
    for r in found.values():
        t, how = r["t"], r["how"]
        legit = "strong" in r["flags"] or ("weak" in r["flags"] and not r["clean"])
        if t in ("md5", "sha1", "sha256"): sel = True
        elif pasted: sel = how != "mentioned" or t in ("ip", "ip:port")
        elif t in ("ip", "ip:port"): sel = how != "mentioned"
        else: sel = how == "defanged"
        note = "the source calls this legitimate, or names it as a victim: not ticked" if legit else r["note"]
        if not legit and not sel: note = note or "not written as an indicator: read the line before using it"
        rows.append({"v": r["v"], "d": r["d"], "t": t, "how": how, "sel": sel and not legit, "note": note, "ev": f"{how}: “{r['line']}”",
                     "src": src, "ref": ref, "fam": "", "c": None, "first": 0, "last": 0, "tags": []})
    order = {"sha256": 0, "sha1": 1, "md5": 2, "ip": 3, "ip:port": 3, "domain": 4, "url": 5}
    rows.sort(key=lambda r: (not r["sel"], order.get(r["t"], 9)))
    return rows, sorted(cves.values(), key=lambda c: -c["n"])[:MAX_CVES], list(left.values())[:100]


def from_html(html, url=""):
    html = str(html)[:MAX_TEXT]
    p = _Reader()
    try:
        p.feed(html); p.close()
    except Exception:   # a broken page: keep what was read before it broke
        pass
    p.end_row(); p.flush()
    rows, cves, left = _rows(p.units, url, _host_of(url) or "report", False)
    note = ""
    if sum(len(u[0]) for u in p.units) < 600:
        note = "This page has almost no readable text: it may build itself with JavaScript. Open it, copy the indicator table and paste it instead."
    elif not rows and not cves:
        note = "No indicators or CVE ids were found in the text of this page. If it has them in a picture or a PDF, this cannot read them."
    return {"title": " ".join(p.title.split())[:200], "url": url, "rows": rows, "cves": cves, "left_out": left, "note": note}


def from_text(text, url="", src="pasted text"):
    text = str(text)[:MAX_TEXT]
    rows, cves, left = _rows(_units_from_text(text), url, src, True)
    return {"title": src, "url": url, "rows": rows, "cves": cves, "left_out": left, "note": "" if rows or cves else "No indicators or CVE ids were found in that text."}


def merge(docs):
    """Several reports into one table. The same indicator is listed once and says how many sources have it."""
    rows, cves, left = {}, {}, {}
    for d in docs:
        for r in d["rows"]:
            k = (r["t"], r["v"].lower())
            o = rows.get(k)
            if o is None:
                rows[k] = dict(r, sources=[r["src"]]); continue
            if r["src"] not in o["sources"]: o["sources"].append(r["src"])
            if "legitimate" in r["note"]: o.update(sel=False, note=r["note"], ev=r["ev"])
            elif "legitimate" not in o["note"] and r["sel"] and not o["sel"]: o.update(sel=True, note=r["note"], ev=r["ev"], how=r["how"], ref=r["ref"])
        for c in d["cves"]:
            o = cves.setdefault(c["id"], dict(c, n=0, sources=[]))
            o["n"] += c["n"]
            if d["title"] not in o["sources"]: o["sources"].append(d["title"])
        for x in d["left_out"]:
            left.setdefault((x["t"], x["v"]), x)
    return {"rows": list(rows.values())[:MAX_ROWS], "cves": sorted(cves.values(), key=lambda c: (-len(c["sources"]), -c["n"]))[:MAX_CVES], "left_out": list(left.values())[:100]}
