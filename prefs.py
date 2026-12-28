"""Your choices about the news: which feeds are on, edited or added, muted words, hidden stories.

Kept in the state file next to the triage notes, so everyone who uses this dashboard (phone, laptop, colleagues) sees the same list. Everything that
comes from a browser is validated here, because the state file is also read back at start-up: a bad value is dropped, never trusted.

Nothing in this module touches the network except check_host(), which only resolves a name (to refuse private / internal addresses)."""
import ipaddress, re, socket, threading, time
from urllib.parse import urlsplit

TAGS = ("in", "fin", "gen")        # India publisher / finance feed / general-news feed (see config.py FEEDS)
W_MIN, W_MAX = -8, 8               # per-feed weight: points added to (or taken off) the Priority score of its stories
LIMIT = {"custom": 80, "kw": 100, "hide": 2000, "edit": 300, "off": 400}
HIDE_KEEP_DAYS = 60                # a hidden story is forgotten after this long (the story itself is long gone from the feeds by then)
ID_RE = re.compile(r"[0-9a-f]{14}")


class PrefError(ValueError):
    """Raised with a message that is safe and useful to show to the person."""


_CTRL = re.compile(r"[\x00-\x1f\x7f<>]")
def _txt(v, n):
    return _CTRL.sub("", " ".join(str(v if v is not None else "").split()))[:n].strip()


def _ip_ok(ip):
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global


def _literal(host):
    """The IP address a host name spells out (203.0.113.7, [::1]), or None when it is a name that needs a lookup."""
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def check_host(host):
    """Refuse a host that is, or resolves to, a private, loopback, link-local or otherwise non-public address (the server would be fetching it for you)."""
    ip = _literal(host)
    if ip is not None:
        if not _ip_ok(ip):
            _refuse()
        return
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise PrefError(f"Cannot find a server called “{host[:60]}”. Check the spelling, or try again when the network is up.") from None
    for info in infos:
        ip = _literal(info[4][0].split("%")[0])
        if ip is None or not _ip_ok(ip):
            _refuse()


def _refuse():
    raise PrefError("That address points to a private or internal network, which the server will not fetch for you "
                    "(set SECDASH_FEEDS_ALLOW_PRIVATE=1 on the server if you really need it).")


def check_url(url, allow_private=False, resolve=True):
    """A feed address must be http(s), have no user name / password, and (unless allowed) point at the public internet. Returns the cleaned address.
    resolve=False skips the name lookup (used when importing a list); the address is checked again, with a lookup, every time it is fetched."""
    u = str(url or "").strip()
    if not u or len(u) > 500 or re.search(r"[\x00-\x20\x7f<>\"']", u):
        raise PrefError("That address is not valid. It should look like https://example.com/feed.xml")
    p = urlsplit(u)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise PrefError("The address must start with http:// or https://")
    if p.username or p.password:
        raise PrefError("Addresses that contain a user name or password are not allowed.")
    try:
        p.port
    except ValueError:
        raise PrefError("The port number in that address is not valid.") from None
    if not allow_private:
        ip = _literal(p.hostname)
        if ip is not None:
            if not _ip_ok(ip):
                _refuse()
        elif resolve:
            check_host(p.hostname)   # odd spellings such as 127.1 or 0x7f.1 are caught here, by the lookup
    return u


def _tags(v):
    if not isinstance(v, (list, tuple)):
        raise PrefError("Tags must be a list.")
    out = []
    for t in v:
        if t not in TAGS:
            raise PrefError("Unknown tag.")
        if t not in out:
            out.append(t)
    return out


def _weight(v):
    if isinstance(v, bool) or not isinstance(v, int) or not W_MIN <= v <= W_MAX:
        raise PrefError(f"The weight must be a whole number from {W_MIN} to {W_MAX}.")
    return v


def _empty():
    return {"off": [], "custom": [], "edit": {}, "kw": [], "hide": {}}


class Prefs:
    """builtin = {feed name: {"url": default address, "tags": default tags}} for the feeds that ship in config.py."""
    def __init__(self, data=None, builtin=None, others=(), allow_private=False):
        self.lock = threading.RLock()
        self.builtin = dict(builtin or {})
        self.others = list(others)                     # news collectors that are not RSS feeds (Hacker News): can be switched off, not edited
        self.allow_private = allow_private
        self._rx = None                                # compiled muted-words pattern, rebuilt on change
        self.d = self._load(data)

    # ── loading: the state file may be hand-edited or damaged, so every field is checked ──
    def _load(self, data):
        d, raw = _empty(), data if isinstance(data, dict) else {}
        known = {n.lower() for n in self.builtin} | {o.lower() for o in self.others}
        for c in (raw.get("custom") or [])[:LIMIT["custom"]]:
            try:
                name = _txt(c.get("name"), 60)
                if not name or name.lower() in known or any(x["name"].lower() == name.lower() for x in d["custom"]):
                    continue
                d["custom"].append({"name": name, "url": check_url(c.get("url"), self.allow_private, False), "tags": _tags(c.get("tags") or []), "w": _weight(c.get("w", 0))})
            except (PrefError, AttributeError, TypeError):
                continue
        names = {n for n in self.builtin} | set(self.others) | {c["name"] for c in d["custom"]}
        d["off"] = sorted({n for n in (raw.get("off") or []) if isinstance(n, str) and n in names})[:LIMIT["off"]]
        for n, e in list((raw.get("edit") or {}).items())[:LIMIT["edit"]]:
            if n not in self.builtin or not isinstance(e, dict):
                continue
            ed = {}
            try:
                if e.get("url"): ed["url"] = check_url(e["url"], self.allow_private, False)
                if "tags" in e: ed["tags"] = _tags(e["tags"])
                if e.get("w"): ed["w"] = _weight(e["w"])
            except PrefError:
                continue
            if ed: d["edit"][n] = ed
        kws = []
        for k in (raw.get("kw") or [])[:LIMIT["kw"]]:
            k = _txt(k, 40).lower()
            if len(k) >= 2 and k not in kws: kws.append(k)
        d["kw"] = kws
        now = time.time()
        hide = raw.get("hide") if isinstance(raw.get("hide"), dict) else {}
        for i, t in hide.items():
            if isinstance(i, str) and ID_RE.fullmatch(i) and isinstance(t, (int, float)) and now - t < HIDE_KEEP_DAYS * 86400:
                d["hide"][i] = int(t)
        return d

    def replace(self, data):
        """Adopt the settings another copy of Secdash saved (validated like a state file: a bad value is dropped)."""
        with self.lock:
            self.d = self._load(data)
            self._rx = None

    def to_json(self):
        with self.lock:
            return {"off": list(self.d["off"]), "custom": [dict(c, tags=list(c["tags"])) for c in self.d["custom"]],
                    "edit": {n: dict(e, **({"tags": list(e["tags"])} if "tags" in e else {})) for n, e in self.d["edit"].items()},
                    "kw": list(self.d["kw"]), "hide": dict(self.d["hide"])}

    snapshot = to_json

    # ── readers (used on every refresh; cheap) ──
    def off_set(self):
        with self.lock: return set(self.d["off"])
    def is_off(self, name):
        with self.lock: return name in self.d["off"]
    def weight(self, name):
        with self.lock:
            e = self.d["edit"].get(name)
            if e: return e.get("w", 0)
            for c in self.d["custom"]:
                if c["name"] == name: return c["w"]
            return 0
    def is_hidden(self, i):
        with self.lock: return bool(i) and i in self.d["hide"]
    def kw_regex(self):
        with self.lock:
            if self._rx is None and self.d["kw"]:
                self._rx = re.compile(r"(?<![\w-])(?:" + "|".join(re.escape(k) for k in sorted(self.d["kw"], key=len, reverse=True)) + r")(?![\w-])", re.I)
            return self._rx if self.d["kw"] else None
    def hidden_count(self):
        with self.lock: return len(self.d["hide"])

    # ── changes (each raises PrefError with a message for the person) ──
    def _known(self, name):
        return name in self.builtin or name in self.others or any(c["name"] == name for c in self.d["custom"])

    def _taken(self, name, ignore=None):
        n = name.lower()
        return any(x.lower() == n and x != ignore for x in list(self.builtin) + self.others + [c["name"] for c in self.d["custom"]])

    def set_on(self, name, on):
        with self.lock:
            name = _txt(name, 60)
            if not self._known(name): raise PrefError("Unknown feed.")
            off = set(self.d["off"])
            (off.discard if on else off.add)(name)
            self.d["off"] = sorted(off)[:LIMIT["off"]]

    def add(self, name, url, tags=(), w=0, resolve=True):
        name = _txt(name, 60)
        if not name: raise PrefError("Give the feed a name.")
        url, tags, w = check_url(url, self.allow_private, resolve), _tags(tags), _weight(w)   # may look the name up: never while holding the lock
        with self.lock:
            if self._taken(name): raise PrefError(f"There is already a feed called “{name}”.")
            if len(self.d["custom"]) >= LIMIT["custom"]: raise PrefError(f"At most {LIMIT['custom']} feeds can be added.")
            if any(c["url"] == url for c in self.d["custom"]) or any(b["url"] == url for b in self.builtin.values()):
                raise PrefError("That feed is already in the list.")
            self.d["custom"].append({"name": name, "url": url, "tags": tags, "w": w})

    def edit(self, name, url=None, tags=None, w=None, newname=None):
        name = _txt(name, 60)
        url = check_url(url, self.allow_private) if url is not None else None   # may look the name up: never while holding the lock
        tags = _tags(tags) if tags is not None else None
        w = _weight(w) if w is not None else None
        with self.lock:
            if name in self.builtin:
                if newname and _txt(newname, 60) != name: raise PrefError("The built-in feeds keep their names (add your own feed to use a different one).")
                e, dflt = dict(self.d["edit"].get(name, {})), self.builtin[name]
                if url is not None:
                    if url == dflt["url"]: e.pop("url", None)
                    else: e["url"] = url
                if tags is not None:
                    if sorted(tags) == sorted(dflt["tags"]): e.pop("tags", None)
                    else: e["tags"] = tags
                if w is not None:
                    if w: e["w"] = w
                    else: e.pop("w", None)
                if e: self.d["edit"][name] = e
                else: self.d["edit"].pop(name, None)
                return
            for c in self.d["custom"]:
                if c["name"] != name: continue
                nn = _txt(newname, 60) if newname is not None else name
                if not nn: raise PrefError("The name cannot be empty.")
                if nn != name and self._taken(nn, ignore=name): raise PrefError(f"There is already a feed called “{nn}”.")
                if url is not None: c["url"] = url
                if tags is not None: c["tags"] = tags
                if w is not None: c["w"] = w
                if nn != name:
                    c["name"] = nn
                    self.d["off"] = sorted({nn if x == name else x for x in self.d["off"]})
                return
            raise PrefError("Only the built-in feeds and the ones you added can be edited.")

    def delete(self, name):
        with self.lock:
            name = _txt(name, 60)
            if name in self.builtin or name in self.others: raise PrefError("Built-in feeds cannot be deleted: switch them off instead (you can switch them back on any time).")
            n0 = len(self.d["custom"])
            self.d["custom"] = [c for c in self.d["custom"] if c["name"] != name]
            if len(self.d["custom"]) == n0: raise PrefError("Unknown feed.")
            self.d["off"] = [x for x in self.d["off"] if x != name]

    def reset(self, name):
        with self.lock:
            name = _txt(name, 60)
            if name not in self.builtin: raise PrefError("Only built-in feeds have a default to go back to.")
            self.d["edit"].pop(name, None)

    def import_feeds(self, feeds):
        """feeds = [{"name", "url"}] from an OPML file. Returns (added, [(name, reason)]). No network access here: addresses are checked again when they are fetched."""
        added, skipped = 0, []
        for f in feeds[:LIMIT["custom"]]:
            if not isinstance(f, dict): continue
            name = _txt(f.get("name"), 60) or "Imported feed"
            try:
                n, base = name, name
                for k in range(2, 30):
                    if not self._taken(n): break
                    n = f"{base} ({k})"
                self.add(n, f.get("url"), [], 0, resolve=False)
                added += 1
            except PrefError as e:
                skipped.append((name, str(e)))
        return added, skipped

    def kw_add(self, kw):
        with self.lock:
            k = _txt(kw, 40).lower()
            if len(k) < 2: raise PrefError("A muted word needs at least 2 characters.")
            if k in self.d["kw"]: return
            if len(self.d["kw"]) >= LIMIT["kw"]: raise PrefError(f"At most {LIMIT['kw']} muted words.")
            self.d["kw"].append(k); self._rx = None

    def kw_remove(self, kw):
        with self.lock:
            k = _txt(kw, 40).lower()
            self.d["kw"] = [x for x in self.d["kw"] if x != k]; self._rx = None

    def hide(self, ids):
        with self.lock:
            now = int(time.time())
            for i in ids:
                if isinstance(i, str) and ID_RE.fullmatch(i): self.d["hide"][i] = now
            if len(self.d["hide"]) > LIMIT["hide"]:   # forget the oldest
                for i, _ in sorted(self.d["hide"].items(), key=lambda x: x[1])[:len(self.d["hide"]) - LIMIT["hide"]]:
                    del self.d["hide"][i]

    def unhide(self, ids):
        with self.lock:
            for i in ids: self.d["hide"].pop(i, None)

    def unhide_all(self):
        with self.lock: self.d["hide"].clear()
