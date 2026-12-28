#!/usr/bin/env python3
"""Secdash malicious-package database (standard library only).

What it does
  * Downloads every malicious-package advisory (OSV ids that start with "MAL-", the OpenSSF malicious-packages data) for the chosen
    ecosystems (default PyPI + npm) from OSV's public bulk export, plus Aikido's public malware lists, into ONE SQLite file.
  * Keeps it fresh: after the first full build only the advisories that changed are fetched.
  * Answers "is this package malicious?" locally, in microseconds, with no per-package API calls.
  * Can export the database (SQLite, gzip-compressed) or a CSV, and has a tiny command line for looking packages up offline:
        python pkgdb.py info  secdash-pkgdb.sqlite.gz
        python pkgdb.py check secdash-pkgdb.sqlite.gz npm:evil-pkg@1.0.0 requirements.txt package-lock.json
Memory: the full build streams the export to disk and reads one advisory at a time; the zip's file list (about 0.3 KB per file in the export) is the only
large thing held in RAM.
"""
import csv, gzip, io, json, os, re, shutil, sqlite3, sys, tempfile, threading, time, zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS mal(eco TEXT NOT NULL, name TEXT NOT NULL, vid TEXT NOT NULL, vers TEXT NOT NULL, summary TEXT, pub INTEGER, mod INTEGER,
                               PRIMARY KEY(eco, name, vid)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS aik(eco TEXT NOT NULL, name TEXT NOT NULL, ver TEXT NOT NULL, reason TEXT, PRIMARY KEY(eco, name, ver)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
CREATE INDEX IF NOT EXISTS mal_pub ON mal(pub);
"""
DB_VERSION = 1


def norm(eco, name):
    """Package names compared the way the registry does: PyPI ignores case and treats - _ . as one character."""
    name = str(name).strip()
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "PyPI" else name


def parse_ts(s):
    s = str(s or "").strip()
    if not s:
        return 0
    try:
        return int(_iso(s))
    except Exception:
        return 0


def _iso(s):
    d = datetime.fromisoformat(re.sub(r"\.\d+", "", s).replace("Z", "+00:00"))
    return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()


def _tf(s):
    try:
        return _iso(str(s).strip())
    except Exception:
        return 0.0


def affected_versions(a):
    """'*' = every version, a JSON list = exactly these versions, '~' = a version range this tool does not evaluate (treated as 'some versions')."""
    all_v, rng = False, False
    for r in a.get("ranges") or []:
        ev = r.get("events") or []
        intro = [str(e.get("introduced")) for e in ev if "introduced" in e]
        stops = [e for e in ev if "fixed" in e or "last_affected" in e or "limit" in e]
        if intro and not stops and "0" in intro:
            all_v = True
        else:
            rng = True
    vs = sorted({str(v) for v in a.get("versions") or [] if v})
    if all_v:
        return "*"
    if vs:
        return json.dumps(vs[:5000], separators=(",", ":"))
    return "~" if rng else "*"


def osv_rows(doc, ecos):
    """(eco, name, vid, vers, summary, published, modified) for one OSV document; nothing unless it is a live MAL- advisory for a wanted ecosystem."""
    vid = str(doc.get("id") or "")
    if not vid.startswith("MAL-") or doc.get("withdrawn"):
        return []
    summary = " ".join(str(doc.get("summary") or doc.get("details") or "").split())[:200]
    pub, mod = parse_ts(doc.get("published")), parse_ts(doc.get("modified"))
    merged = {}
    for a in doc.get("affected") or []:
        p = a.get("package") or {}
        eco, name = p.get("ecosystem"), p.get("name")
        if not eco or not name or eco not in ecos:
            continue
        k, v = (eco, norm(eco, name)), affected_versions(a)
        o = merged.get(k)
        if o is None or o == v:
            merged[k] = v
        elif "*" in (o, v):
            merged[k] = "*"
        elif "~" in (o, v):
            merged[k] = "~"
        else:
            merged[k] = json.dumps(sorted(set(json.loads(o)) | set(json.loads(v)))[:5000], separators=(",", ":"))
    return [(e, n, vid, v, summary, pub, mod) for (e, n), v in merged.items()]


def verdict(rows, ver):
    """Findings for one package from its database rows. rows = {'mal': [...], 'aik': {version: reason}}.
    Each finding: (src, id, level, text) with level 'malware' (this exact version) or 'medium' (the name is listed, other versions)."""
    out = []
    for r in rows.get("mal", []):
        vers = r["vers"]
        if vers == "*":
            out.append(("Local DB", r["id"], "malware", "Every version of this package is listed as malicious. " + r["summary"]))
        elif vers == "~":
            out.append(("Local DB", r["id"], "medium", "Some versions of this package (a version range) are listed as malicious" + ("" if ver else "; your version is unknown") + ". " + r["summary"]))
        else:
            lst = json.loads(vers)
            if ver and ver in lst:
                out.append(("Local DB", r["id"], "malware", "This exact version is listed as malicious. " + r["summary"]))
            else:
                out.append(("Local DB", r["id"], "medium", f"{len(lst)} other version(s) of this package are listed as malicious" + ("" if ver else " (your version is unknown)") + ". " + r["summary"]))
    aik = rows.get("aik") or {}
    if aik:
        reason = aik.get(ver or "")
        if reason:
            out.append(("Aikido", reason, "malware" if reason == "MALWARE" else "medium", f"This exact version is on Aikido's malware list ({reason.lower()})"))
        else:
            out.append(("Aikido", "OTHER-VERSIONS", "medium", f"{len(aik)} other version(s) of this package are on Aikido's malware list" + ("" if ver else " (your version is unknown)")))
    return out


class PkDb:
    def __init__(self, path, cfg, session, aikido_iter=None, log=print):
        self.path, self.cfg, self.s, self.aik, self.log = path, cfg, session, aikido_iter, log
        self.ecos = list(cfg.get("ecosystems") or ["PyPI", "npm"])
        self.base = str(cfg.get("osv_base") or "https://storage.googleapis.com/osv-vulnerabilities").rstrip("/")
        self.paused = lambda: False   # replaced by the application while the site is shut down
        self.run_lock, self.snap_lock, self.wake, self.stop_ev = threading.Lock(), threading.Lock(), threading.Event(), threading.Event()
        self.st = {"state": "idle", "stage": "", "done": 0, "total": 0, "error": "", "started": 0, "finished": 0, "sources": {}, "bad": 0}
        self._ready, self._stats, self._warned = False, {}, False
        self._load_meta()

    # ── reading ──────────────────────────────────────────────────────────
    def _ro(self):
        return sqlite3.connect(f"file:{self.path}?mode=ro", uri=True, timeout=10)

    def _meta(self, con=None):
        c = con or self._ro()
        try:
            return dict(c.execute("SELECT k, v FROM meta").fetchall())
        finally:
            if con is None:
                c.close()

    def _load_meta(self):
        self._ready, self._stats = False, {}
        if not os.path.isfile(self.path):
            return
        try:
            m = self._meta()
            self._ready = bool(m.get("last_full")) and int(m.get("db_version", 0)) == DB_VERSION
            self._stats = json.loads(m.get("stats") or "{}")
        except Exception:
            self._ready = False

    def ready(self):
        return self._ready

    def lookup_many(self, pairs):
        """pairs = [(eco, name)] -> {(eco, name_normalised): {'mal': [...], 'aik': {version: reason}}} for the ones that are listed."""
        out = {}
        if not self._ready:
            return out
        try:
            con = self._ro()
            try:
                for eco, name in dict.fromkeys(pairs):
                    n = norm(eco, name)
                    mal = [{"id": v, "vers": vs, "summary": sm or "", "pub": p or 0} for v, vs, sm, p in
                           con.execute("SELECT vid, vers, summary, pub FROM mal WHERE eco=? AND name=?", (eco, n))]
                    aik = dict(con.execute("SELECT ver, reason FROM aik WHERE eco=? AND name=?", (eco, n)).fetchall())
                    if mal or aik:
                        out[(eco, n)] = {"mal": mal, "aik": aik}
            finally:
                con.close()
        except sqlite3.DatabaseError as e:   # damaged file: rebuild it
            self._bad_file(e)
        return out

    def _bad_file(self, e):
        if not self._warned:
            self._warned = True
            self.log(f"  ! package database unreadable ({type(e).__name__}: {e}); it will be rebuilt")
        self._ready = False
        self.wake.set()

    def recent(self, n=30, eco=None):
        if not self._ready:
            return []
        try:
            con = self._ro()
            try:
                q, a = "SELECT eco, name, vid, vers, summary, pub FROM mal" + (" WHERE eco=?" if eco else "") + " ORDER BY pub DESC, vid DESC LIMIT ?", ((eco,) if eco else ()) + (max(1, min(int(n), 200)),)
                return [{"eco": e, "name": nm, "id": v, "versions": "all" if vs == "*" else "range" if vs == "~" else len(json.loads(vs)), "summary": sm or "", "pub": p or 0} for e, nm, v, vs, sm, p in con.execute(q, a)]
            finally:
                con.close()
        except sqlite3.DatabaseError as e:
            self._bad_file(e)
            return []

    def search(self, text, eco=None, n=50):
        """Substring search on package names (local DB only)."""
        t = re.sub(r"[%_\\]", lambda m: "\\" + m.group(0), str(text).strip().lower())
        if not self._ready or len(t) < 2:
            return []
        try:
            con = self._ro()
            try:
                like, out = f"%{t}%", []
                for e, nm, v, vs, sm, p in con.execute("SELECT eco, name, vid, vers, summary, pub FROM mal WHERE name LIKE ? ESCAPE '\\'" + (" AND eco=?" if eco else "") + " ORDER BY pub DESC LIMIT ?",
                                                      (like, *((eco,) if eco else ()), n)):
                    out.append({"eco": e, "name": nm, "src": "OSV", "id": v, "versions": "all" if vs == "*" else "range" if vs == "~" else len(json.loads(vs)), "summary": sm or "", "pub": p or 0})
                if len(out) < n:
                    for e, nm, cnt in con.execute("SELECT eco, name, COUNT(*) FROM aik WHERE name LIKE ? ESCAPE '\\'" + (" AND eco=?" if eco else "") + " GROUP BY eco, name LIMIT ?", (like, *((eco,) if eco else ()), n - len(out))):
                        out.append({"eco": e, "name": nm, "src": "Aikido", "id": "", "versions": cnt, "summary": "", "pub": 0})
                return out
            finally:
                con.close()
        except sqlite3.DatabaseError as e:
            self._bad_file(e)
            return []

    def status(self):
        m = {}
        if self._ready:
            try:
                m = self._meta()
            except Exception:
                m = {}
        snap = self.path + ".gz"
        size = os.path.getsize(self.path) if os.path.isfile(self.path) else 0
        interval = float(self.cfg.get("check_hours", 6)) * 3600
        last = int(m.get("last_check") or 0)
        return {"enabled": True, "ready": self._ready, "state": self.st["state"], "stage": self.st["stage"], "done": self.st["done"], "total": self.st["total"],
                "error": self.st["error"], "bad": self.st["bad"], "stats": self._stats, "size": size, "ecos": self.ecos,
                "last_full": int(m.get("last_full") or 0), "last_check": last, "next_check": last + int(interval) if last else 0,
                "sources": self.st["sources"], "snapshot": {"size": os.path.getsize(snap) if os.path.isfile(snap) else 0, "ts": int(os.path.getmtime(snap)) if os.path.isfile(snap) else 0}}

    # ── exporting ────────────────────────────────────────────────────────
    def csv_rows(self):
        """Generator of CSV text chunks: ecosystem, package, versions, source, id, summary, published (UTC)."""
        def fmt(row):
            b = io.StringIO()
            csv.writer(b).writerow([("'" + c) if isinstance(c, str) and c[:1] in "=+-@\t\r" else c for c in row])   # spreadsheet-formula safe
            return b.getvalue()
        yield fmt(["ecosystem", "package", "versions", "source", "id", "summary", "published_utc"])
        if not self._ready:
            return
        con = self._ro()
        try:
            cur = con.execute("SELECT eco, name, vers, vid, summary, pub FROM mal ORDER BY eco, name")
            while True:
                rows = cur.fetchmany(2000)
                if not rows:
                    break
                yield "".join(fmt([e, n, "all" if v == "*" else "range" if v == "~" else " ".join(json.loads(v)), "OSV/OpenSSF", vid, sm or "",
                                   datetime.fromtimestamp(p, timezone.utc).strftime("%Y-%m-%d") if p else ""]) for e, n, v, vid, sm, p in rows)
            cur = con.execute("SELECT eco, name, ver, reason FROM aik ORDER BY eco, name, ver")
            while True:
                rows = cur.fetchmany(2000)
                if not rows:
                    break
                yield "".join(fmt([e, n, v, "Aikido", r or "", "", ""]) for e, n, v, r in rows)
        finally:
            con.close()

    def snapshot_path(self, make=True):
        """Path of a gzip-compressed copy of the database (built in the background after each change; built now if there is none yet)."""
        snap = self.path + ".gz"
        if (not os.path.isfile(snap)) and make and self._ready:
            self._make_snapshot(only_if_missing=True)
        return snap if os.path.isfile(snap) else ""

    def _make_snapshot(self, only_if_missing=False):
        snap, tmp = self.path + ".gz", self.path + ".snap"
        with self.snap_lock:   # one builder at a time (the background one after a sync, or a download that finds none)
            if only_if_missing and os.path.isfile(snap):
                return
            self._build_snapshot(snap, tmp)

    def _build_snapshot(self, snap, tmp):
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
            con = self._ro()
            try:
                con.execute("VACUUM INTO ?", (tmp,))
            finally:
                con.close()
            with open(tmp, "rb") as f, gzip.open(snap + ".tmp", "wb", compresslevel=6) as g:
                shutil.copyfileobj(f, g, 1 << 20)
            os.replace(snap + ".tmp", snap)
        except Exception as e:
            self.log(f"  ! could not build the downloadable snapshot: {type(e).__name__}: {e}")
        finally:
            for p in (tmp, snap + ".tmp"):
                try:
                    os.remove(p)
                except OSError:
                    pass

    # ── syncing ──────────────────────────────────────────────────────────
    def start(self, first_delay=20):
        threading.Thread(target=self._loop, args=(first_delay,), daemon=True, name="pkgdb").start()

    def kick(self):
        self.wake.set()

    def _loop(self, first_delay):
        self.stop_ev.wait(first_delay)
        while not self.stop_ev.is_set():
            m = {}
            if self._ready:
                try:
                    m = self._meta()
                except Exception:
                    m = {}
            if self.paused():   # the dashboard was shut down: wait quietly
                self.stop_ev.wait(3)
                continue
            due = float(self.cfg.get("check_hours", 6)) * 3600 - (time.time() - int(m.get("last_check") or 0))
            if not self._ready or due <= 0 or self.wake.is_set():
                self.wake.clear()
                self.sync()
                m = {}
                due = float(self.cfg.get("check_hours", 6)) * 3600
                if self.st["error"] and not self._ready:
                    due = 600   # nothing to fall back on yet: try again soon
                elif self.st["error"]:
                    due = min(due, 1800)
            self.wake.wait(max(30, min(due, 3600)))

    def sync(self, force_full=False):
        """One sync pass: full rebuild when there is no database yet (or it is old / too far behind), otherwise only the changes."""
        if not self.run_lock.acquire(blocking=False):
            return False
        t0 = time.time()
        self.st.update(state="running", stage="Starting", done=0, total=0, error="", started=t0, bad=0)
        try:
            full_age = (time.time() - int(self._meta().get("last_full") or 0)) if self._ready else 1e12
            if force_full or not self._ready or full_age > float(self.cfg.get("full_days", 7)) * 86400:
                self._full()
            else:
                try:
                    self._incremental()
                except _TooBig:
                    self._full()
            self.st.update(state="idle", stage="", error="" if not self.st["error"] else self.st["error"])
        except Exception as e:
            self.st.update(state="error", stage="", error=f"{type(e).__name__}: {str(e)[:200]}")
            self.log(f"  [FAIL] Package database: {self.st['error']}")
        finally:
            self.st["finished"] = time.time()
            if self.st["state"] == "running":
                self.st["state"] = "idle"
            self.run_lock.release()
        return True

    def _get(self, url, stream=True, timeout=(15, 90)):
        r = self.s.get(url, stream=stream, timeout=timeout)
        r.raise_for_status()
        return r

    def _breathe(self, t0):
        """Sleep as long as the last batch took: the dashboard stays responsive on a small host (and the sync takes about twice as long)."""
        duty = float(self.cfg.get("duty", 0.5))
        if duty < 1:
            time.sleep(min(2.0, max(0.0, (time.perf_counter() - t0) * (1 - duty) / max(duty, 0.05))))

    def _download(self, url, dest, label):
        cap = int(self.cfg.get("max_download_mb", 700)) * 1_000_000
        r = self._get(url)
        try:
            try:
                if int(r.headers.get("Content-Length") or 0) > cap:
                    raise RuntimeError(f"{label}: the file is larger than the {cap // 1_000_000} MB limit (config.py PKGDB max_download_mb)")
            except ValueError:
                pass
            n = 0
            with open(dest, "wb") as f:
                for chunk in r.iter_content(1 << 20):
                    n += len(chunk)
                    if n > cap:
                        raise RuntimeError(f"{label}: more than {cap // 1_000_000} MB downloaded; stopped (config.py PKGDB max_download_mb)")
                    f.write(chunk)
                    self.st.update(stage=f"Downloading {label}", done=n, total=int(r.headers.get("Content-Length") or 0))
            return n
        finally:
            r.close()

    def _cursor(self, eco):
        """Newest 'modified' time in the ecosystem's change list: the point incremental syncs continue from."""
        r = self._get(f"{self.base}/{eco}/modified_id.csv")
        try:
            for raw in r.iter_lines():
                line = raw.decode("utf-8", "ignore").strip()
                if line:
                    return line.split(",", 1)[0]
        finally:
            r.close()
        return ""

    def _load_zip(self, eco, zpath, con):
        n = bad = 0
        with zipfile.ZipFile(zpath) as z:
            infos = z.infolist()
            if len(infos) > int(self.cfg.get("max_entries", 600_000)):
                raise RuntimeError(f"{eco}: the export has {len(infos)} files, more than the {self.cfg.get('max_entries', 600_000)} limit (config.py PKGDB max_entries)")
            mal = [i for i in infos if i.filename.rsplit("/", 1)[-1].startswith("MAL-") and i.filename.endswith(".json") and i.file_size <= 3_000_000]
            del infos
            total, batch, t0 = len(mal), [], time.perf_counter()
            self.st.update(stage=f"Reading {eco} advisories", done=0, total=total)
            for k, info in enumerate(mal, 1):
                try:
                    batch += osv_rows(json.loads(z.read(info)), self.ecos)
                except Exception:
                    bad += 1
                if len(batch) >= 500 or k == total:
                    con.executemany("INSERT OR REPLACE INTO mal VALUES(?,?,?,?,?,?,?)", batch)
                    n += len(batch)
                    batch = []
                    self.st.update(done=k)
                    self._breathe(t0)
                    t0 = time.perf_counter()
        self.st["bad"] += bad
        return n

    def _load_aikido(self, con, full):
        """Replace the Aikido rows with a fresh download. Any failure leaves the old rows (the transaction is rolled back)."""
        if not (self.cfg.get("aikido", True) and self.aik):
            return 0
        self.st.update(stage="Aikido malware lists", done=0, total=0)
        limit, n, per, batch, t0 = int(self.cfg.get("aikido_max", 1_000_000)), 0, {}, [], time.perf_counter()
        con.execute("SAVEPOINT aik")
        try:
            con.execute("DELETE FROM aik")
            for eco, name, ver, reason in self.aik():
                n += 1
                if n > limit:
                    raise RuntimeError(f"the Aikido lists have more than {limit} entries (config.py PKGDB aikido_max)")
                batch.append((eco, name, ver, reason))
                per[eco] = per.get(eco, 0) + 1
                if len(batch) >= 2000:
                    con.executemany("INSERT OR REPLACE INTO aik VALUES(?,?,?,?)", batch)
                    batch = []
                    self.st.update(done=n)
                    self._breathe(t0)
                    t0 = time.perf_counter()
            if batch:
                con.executemany("INSERT OR REPLACE INTO aik VALUES(?,?,?,?)", batch)
            con.execute("RELEASE aik")
            self.st["sources"]["Aikido"] = {"ok": 1, "msg": f"{n} entries"}
            return n
        except Exception as e:
            con.execute("ROLLBACK TO aik")
            con.execute("RELEASE aik")
            self.st["sources"]["Aikido"] = {"ok": 0, "msg": f"{type(e).__name__}: {str(e)[:120]}"}
            return -1

    def _stats_now(self, con):
        s = {}
        for eco, n, p in con.execute("SELECT eco, COUNT(DISTINCT name), COUNT(*) FROM mal GROUP BY eco"):
            s.setdefault(eco, {})["osv_packages"], s[eco]["osv_advisories"] = n, p
        for eco, n, p in con.execute("SELECT eco, COUNT(DISTINCT name), COUNT(*) FROM aik GROUP BY eco"):
            s.setdefault(eco, {})["aikido_packages"], s[eco]["aikido_entries"] = n, p
        for eco, n in con.execute("SELECT eco, COUNT(*) FROM (SELECT eco, name FROM mal UNION SELECT eco, name FROM aik) GROUP BY eco"):
            s.setdefault(eco, {})["packages"] = n
        return s

    def _full(self):
        d = os.path.dirname(os.path.abspath(self.path)) or "."
        os.makedirs(d, exist_ok=True)
        new = self.path + ".new"
        for p in (new, new + "-journal", new + "-wal", new + "-shm"):
            try:
                os.remove(p)
            except OSError:
                pass
        had_old = self._ready
        tmpd = tempfile.mkdtemp(prefix="pkgdb-", dir=d)
        con = sqlite3.connect(new, timeout=30)
        failed, total_rows = {}, 0
        try:
            con.execute("PRAGMA journal_mode=MEMORY")   # not OFF: the Aikido step relies on ROLLBACK TO if its download fails half-way
            con.execute("PRAGMA synchronous=OFF")
            con.executescript(SCHEMA)
            cursors = {}
            for eco in self.ecos:
                try:
                    try:
                        cursors[eco] = self._cursor(eco)
                    except Exception:
                        cursors[eco] = ""
                    zp = os.path.join(tmpd, eco.replace("/", "_") + ".zip")
                    self._download(f"{self.base}/{eco}/all.zip", zp, f"{eco} export")
                    rows = self._load_zip(eco, zp, con)
                    os.remove(zp)
                    con.commit()
                    total_rows += rows
                    self.st["sources"][f"OSV {eco}"] = {"ok": 1, "msg": f"{rows} advisories"}
                except Exception as e:
                    failed[eco] = f"{type(e).__name__}: {str(e)[:140]}"
                    self.st["sources"][f"OSV {eco}"] = {"ok": 0, "msg": failed[eco]}
            if failed and (had_old or len(failed) == len(self.ecos)):
                raise RuntimeError("; ".join(f"{k}: {v}" for k, v in failed.items()) + (" (the previous database was kept)" if had_old else ""))
            self._load_aikido(con, True)
            now = int(time.time())
            for eco, c in cursors.items():
                con.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", ("cursor:" + eco, c or datetime.fromtimestamp(now - 3600, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")))
            stats = self._stats_now(con)
            for k, v in (("last_full", now), ("last_check", now), ("db_version", DB_VERSION), ("stats", json.dumps(stats)), ("ecos", ",".join(self.ecos))):
                con.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (k, str(v)))
            con.commit()
            con.execute("PRAGMA journal_mode=WAL")
            con.close()
            self._swap(new)
            self._load_meta()
            if failed:
                self.st["error"] = "Some ecosystems failed: " + "; ".join(f"{k}: {v}" for k, v in failed.items())
            self.log(f"  [ok  ] Package database: built, {sum(v.get('packages', 0) for v in stats.values())} malicious packages")
            threading.Thread(target=self._make_snapshot, daemon=True).start()
        finally:
            try:
                con.close()
            except Exception:
                pass
            shutil.rmtree(tmpd, ignore_errors=True)
            for p in (new, new + "-journal", new + "-wal", new + "-shm"):
                try:
                    os.remove(p)
                except OSError:
                    pass

    def _swap(self, new):
        for p in (self.path + "-wal", self.path + "-shm", self.path + "-journal"):
            try:
                os.remove(p)
            except OSError:
                pass
        for i in range(8):   # Windows refuses to replace a file that a reader still has open: wait for it
            try:
                os.replace(new, self.path)
                return
            except PermissionError:
                time.sleep(1 + i)
        os.replace(new, self.path)

    def _incremental(self):
        con = sqlite3.connect(self.path, timeout=30)
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=NORMAL")
            m, changed, newest = self._meta(con), 0, {}
            want = {}
            limit = int(self.cfg.get("incremental_max", 1500))
            for eco in self.ecos:
                cur = m.get("cursor:" + eco, "")
                if not cur:
                    raise _TooBig()
                self.st.update(stage=f"Checking {eco} for new advisories")
                r = self._get(f"{self.base}/{eco}/modified_id.csv")
                try:
                    for k, raw in enumerate(r.iter_lines()):
                        line = raw.decode("utf-8", "ignore").strip()
                        if not line:
                            continue
                        t, _, path = line.partition(",")
                        if k == 0:
                            newest[eco] = t
                        if _tf(t) <= _tf(cur):
                            break
                        vid = path.rsplit("/", 1)[-1]
                        if vid.startswith("MAL-"):
                            want.setdefault(eco, []).append(vid)
                            if sum(len(v) for v in want.values()) > limit:
                                raise _TooBig()
                        if k > 400_000:
                            raise _TooBig()
                finally:
                    r.close()
            todo = [(eco, vid) for eco, ids in want.items() for vid in dict.fromkeys(ids)]
            self.st.update(stage="Fetching changed advisories", done=0, total=len(todo))
            def one(a):
                eco, vid = a
                try:
                    return eco, vid, json.loads(self._get(f"{self.base}/{eco}/{vid}.json", stream=False).content)
                except Exception as e:
                    return eco, vid, e
            with ThreadPoolExecutor(6) as ex:
                for k, (eco, vid, doc) in enumerate(ex.map(one, todo), 1):
                    if isinstance(doc, Exception):
                        if getattr(getattr(doc, "response", None), "status_code", 0) == 404:
                            con.execute("DELETE FROM mal WHERE eco=? AND vid=?", (eco, vid)); changed += 1   # removed upstream
                        else:
                            self.st["bad"] += 1
                            newest.pop(eco, None)   # do not move the cursor past something we failed to fetch: it is retried next time
                        continue
                    con.execute("DELETE FROM mal WHERE eco=? AND vid=?", (eco, vid))
                    rows = osv_rows(doc, self.ecos)
                    con.executemany("INSERT OR REPLACE INTO mal VALUES(?,?,?,?,?,?,?)", rows)
                    changed += 1
                    self.st.update(done=k)
            now = int(time.time())
            for eco, t in newest.items():
                if t:
                    con.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", ("cursor:" + eco, t))
            aik_age = now - int(m.get("last_aikido") or 0)
            if self.cfg.get("aikido", True) and self.aik and aik_age > 20 * 3600:
                n = self._load_aikido(con, False)
                if n >= 0:
                    con.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", ("last_aikido", str(now))); changed += 1
            for k, v in (("last_check", now),):
                con.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (k, str(v)))
            if changed:
                stats = self._stats_now(con)
                con.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", ("stats", json.dumps(stats)))
                self._stats = stats
            con.commit()
            self.st["sources"]["OSV (changes)"] = {"ok": 1, "msg": f"{changed} changed"}
            if changed:
                threading.Thread(target=self._make_snapshot, daemon=True).start()
            self.log(f"  [ok  ] Package database: {changed} change(s)")
        finally:
            con.close()


class _TooBig(Exception):
    """Too far behind (or no cursor): a full rebuild is cheaper than fetching the changes one by one."""


# ── command line: look packages up in a downloaded copy ─────────────────────────────────────
def _open_any(path):
    if path.endswith(".gz"):
        tmp = tempfile.NamedTemporaryFile(suffix=".sqlite", delete=False)
        with gzip.open(path, "rb") as g:
            shutil.copyfileobj(g, tmp, 1 << 20)
        tmp.close()
        return tmp.name, True
    return path, False


def _specs(args):
    """(eco, name, version) from 'npm:name@1.0', 'pypi:name==1.0' or from files (run.py's parser when this folder has it, otherwise a small one)."""
    out = []
    for a in args:
        if os.path.isfile(a):
            text = open(a, encoding="utf-8", errors="replace").read()
            try:
                sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
                import run
                pk, _ = run.pk_parse([{"name": os.path.basename(a), "text": text}], "npm")
                out += [(p["eco"], p["name"], p["ver"]) for p in pk]
                continue
            except Exception:
                pass
            b = os.path.basename(a).lower()
            if b.endswith(".json"):
                d = json.loads(text)
                for name, spec in {**(d.get("dependencies") or {}), **(d.get("devDependencies") or {})}.items():
                    out.append(("npm", name, re.sub(r"^[\^~=v]+", "", str(spec))))
                for k, v in (d.get("packages") or {}).items():
                    if "node_modules/" in k and v.get("version"):
                        out.append(("npm", k.rsplit("node_modules/", 1)[-1], v["version"]))
            else:
                for line in text.splitlines():
                    m = re.match(r"^\s*([A-Za-z0-9._-]+)\s*==\s*([\w.+!-]+)", line)
                    if m:
                        out.append(("PyPI", m.group(1), m.group(2)))
        else:
            m = re.match(r"^(npm|pypi)\s*:\s*(.+?)\s*(?:@|==)\s*([\w.+!-]+)$", a, re.I)
            if m:
                out.append(("npm" if m.group(1).lower() == "npm" else "PyPI", m.group(2), m.group(3)))
            else:
                print(f"  ? cannot read '{a}' (use npm:name@1.0.0, pypi:name==1.0.0 or a file)")
    return out


def cli(argv):
    if len(argv) < 2 or argv[0] not in ("info", "check"):
        print(__doc__)
        return 2
    path, tmp = _open_any(argv[1])
    try:
        db = PkDb(path, {}, None, log=lambda *_: None)
        if not db.ready():
            print("  This file is not a Secdash package database (or it is empty).")
            return 2
        s = db.status()
        if argv[0] == "info":
            for eco, v in sorted(s["stats"].items()):
                print(f"  {eco:<8} {v.get('packages', 0):>8} malicious packages  (OSV/OpenSSF {v.get('osv_packages', 0)}, Aikido {v.get('aikido_packages', 0)})")
            print(f"  built {datetime.fromtimestamp(s['last_full'], timezone.utc):%Y-%m-%d %H:%M} UTC, last change check {datetime.fromtimestamp(s['last_check'], timezone.utc):%Y-%m-%d %H:%M} UTC")
            return 0
        specs = _specs(argv[2:])
        hits = db.lookup_many([(e, n) for e, n, _ in specs])
        bad = 0
        for e, n, v in specs:
            rows = hits.get((e, norm(e, n)))
            f = verdict(rows, v) if rows else []
            top = "MALWARE" if any(x[2] == "malware" for x in f) else "listed (other versions)" if f else "not listed"
            bad += top == "MALWARE"
            print(f"  {top:<24} {e}:{n}@{v or '?'}")
            for src, i, lvl, txt in f[:3]:
                print(f"      {src} {i}: {txt[:140]}")
        print(f"\n  {len(specs)} package(s) checked locally, {bad} malicious. (Listing means 'known malicious', not 'safe if absent': also run a vulnerability check.)")
        return 1 if bad else 0
    finally:
        if tmp:
            os.remove(path)


if __name__ == "__main__":
    sys.exit(cli(sys.argv[1:]))
