"""Ransomware claims from several public trackers, kept in one local archive.

Why an archive: a tracker's "recent" list has a fixed size (ransomware.live's returns about 100), so anything older scrolls away. Every claim SecDash has seen is stored
here, merged across trackers, and the dashboard reads from the store.

Only metadata is kept: who was named, by which group, when, country, sector, the victim's own website and a short description. Leak-site links, screenshots and stolen
data are never stored or fetched: the trackers visit the leak sites, SecDash never does.

Adding a tracker: turn its records into claim dicts (keys in FIELDS, plus name, grp, ts and source) and call Archive.add(). See CONTRIBUTING.md."""
import json, re, sqlite3, threading, time

ONION = re.compile(r"(?:https?://)?\S*\.onion\S*", re.I)
FIELDS = ("country", "sector", "site", "vdesc", "press", "plink", "info")
WINDOW = 90 * 86400   # the same victim named by the same group within this time is one claim
_SUFFIX = re.compile(r"\b(inc|incorporated|llc|llp|ltd|limited|gmbh|corp|corporation|company|plc|sarl|srl|spa|bv|ag|pvt|private|pty)\b")
_TLD = re.compile(r"\.(com|net|org|io|co|in|de|fr|it|es|uk|au|br|ca|us|jp|nl|ch)(\.[a-z]{2})?$")


def name_key(s):
    """'Acme Inc.', 'www.acme.com' and 'ACME' are the same victim."""
    raw = str(s or "").strip().lower()
    n = re.sub(r"^(https?://)?(www\.)?", "", raw).rstrip("/")
    n = _SUFFIX.sub(" ", _TLD.sub("", n))
    return re.sub(r"[\W_]+", "", n) or raw


def group_key(s):
    return re.sub(r"[\W_]+", "", str(s or "").lower())


def no_onion(s):
    return ONION.sub("[link removed]", str(s or ""))


class Archive:
    def __init__(self, path, keep_days=730):
        self.lock, self.keep, self.memory = threading.Lock(), keep_days, False
        self.rev, self._cache = 0, (-1, [])
        try:
            self.db = self._open(path)
        except (sqlite3.Error, OSError):   # read-only or damaged: carry on in memory, and say so
            self.db, self.memory = self._open(":memory:"), True

    def _open(self, path):
        db = sqlite3.connect(path, check_same_thread=False, timeout=15)
        db.execute("CREATE TABLE IF NOT EXISTS claims(id INTEGER PRIMARY KEY, vkey TEXT NOT NULL, gkey TEXT NOT NULL, skey TEXT NOT NULL, ts INTEGER NOT NULL, data TEXT NOT NULL)")
        db.execute("CREATE INDEX IF NOT EXISTS claims_key ON claims(vkey, gkey)")
        db.execute("CREATE INDEX IF NOT EXISTS claims_ts ON claims(ts)")
        db.commit()
        return db

    def add(self, claims):
        """Merge claims into the store. Returns how many were not known before."""
        new, oldest = 0, int(time.time()) - self.keep * 86400
        with self.lock, self.db:
            for c in claims:
                name, when = str(c.get("name") or "").strip(), int(c.get("ts") or 0)
                if not name or name == "?" or when < oldest:
                    continue
                vk, gk, src = name_key(name), group_key(c.get("grp")), str(c.get("source") or "?")
                sk = name_key(c.get("site")) if c.get("site") else ""   # one tracker may name the company, another its domain
                keys = (vk, sk or vk)
                row = self.db.execute("SELECT id, ts, data, skey FROM claims WHERE gkey=? AND (vkey IN (?,?) OR (skey!='' AND skey IN (?,?))) AND ts BETWEEN ? AND ? ORDER BY ts LIMIT 1",
                                      (gk, *keys, *keys, when - WINDOW, when + WINDOW)).fetchone()
                if row is None:
                    d = {"name": name, "grp": c.get("grp") or "?", "ts": when, "sources": [src], **{k: c.get(k) or "" for k in FIELDS}}
                    self.db.execute("INSERT INTO claims(vkey, gkey, skey, ts, data) VALUES(?,?,?,?,?)", (vk, gk, sk, when, json.dumps(d)))
                    new += 1; self.rev += 1
                    continue
                d = json.loads(row[2]); before = dict(d, sources=list(d["sources"]))
                for k in FIELDS:
                    if not d.get(k) and c.get(k):
                        d[k] = c[k]
                if src not in d["sources"]:
                    d["sources"].append(src)
                d["ts"] = min(row[1], when)   # first time anybody saw it
                if d != before:
                    self.db.execute("UPDATE claims SET ts=?, skey=?, data=? WHERE id=?", (d["ts"], row[3] or sk, json.dumps(d), row[0]))
                    self.rev += 1
        return new

    def recent(self, days, limit):
        with self.lock:
            rows = self.db.execute("SELECT data FROM claims WHERE ts>=? ORDER BY ts DESC, id DESC LIMIT ?", (int(time.time()) - days * 86400, limit)).fetchall()
        return [json.loads(r[0]) for r in rows]

    def everything(self):
        """Every kept claim, newest first. Re-read only after a change."""
        with self.lock:
            if self._cache[0] != self.rev:
                self._cache = (self.rev, [json.loads(r[0]) for r in self.db.execute("SELECT data FROM claims ORDER BY ts DESC").fetchall()])
            return self._cache[1]

    def search(self, wanted, limit=100):
        """Newest claims for which wanted(name, website) is true, over everything kept."""
        out = []
        for d in self.everything():
            if wanted(d["name"], d.get("site", "")):
                out.append(d)
                if len(out) >= limit:
                    break
        return out

    def count(self):
        with self.lock:
            return self.db.execute("SELECT COUNT(*) FROM claims").fetchone()[0]

    def prune(self):
        with self.lock, self.db:
            self.rev += self.db.execute("DELETE FROM claims WHERE ts<?", (int(time.time()) - self.keep * 86400,)).rowcount
