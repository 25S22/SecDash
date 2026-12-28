"""An optional durable copy of Secdash's shared settings, kept OUTSIDE the server.

Why: a free Render instance has no disk and is stopped after 15 minutes without a visit, so everything saved only on its disk (your feed choices, muted words, hidden
stories, triage notes, Gemini's headline verdicts) is gone at the next start. With this, the settings are also written to a small private store you own, read back at
start-up, and read again every minute, so two copies of Secdash that use the same store (for example the hosted one and the one on your laptop) keep the same feed settings.

Two stores are supported (set SECDASH_REMOTE_KIND, SECDASH_REMOTE_URL and SECDASH_REMOTE_TOKEN):
  upstash   a free Redis database from upstash.com.  URL = its REST URL (https://xxxx.upstash.io), token = its REST token.
  gist      a SECRET GitHub gist.                     URL = the gist id (or its address),          token = a GitHub token that has only the "gist" permission.
Only the settings and the dashboard's own notes are stored: no API key, no access code, no Recorded Future data. The token is sent only to that store and never printed or logged.
"""
import base64, gzip, json, re

MAX_CHARS = 900_000   # both services refuse larger requests (Upstash: 1 MB)


class RemoteError(Exception):
    """A message that is safe to show: it never contains the token."""


def pack(obj):
    return base64.b64encode(gzip.compress(json.dumps(obj, separators=(",", ":")).encode("utf-8"), 6)).decode("ascii")


def unpack(text):
    """-> the object, or None for an empty / damaged value (a damaged copy is ignored, never trusted)."""
    if not text:
        return None
    try:
        return json.loads(gzip.decompress(base64.b64decode(text.encode("ascii"), validate=True)).decode("utf-8"))
    except Exception:
        return None


class Remote:
    def __init__(self, session, kind, url, token, prefix="secdash"):
        self.s, self.kind, self.token, self.prefix = session, (kind or "").strip().lower(), (token or "").strip(), prefix
        self.url = (url or "").strip()
        if self.kind == "gist":
            m = re.search(r"\b([0-9a-f]{20,40})\b", self.url)
            self.gist = m.group(1) if m else ""
        else:
            self.gist = ""
            if self.kind == "upstash" and not self.url.lower().startswith("https://"):
                self.url = ""
            self.url = self.url.rstrip("/")

    def ok(self):
        return bool(self.token) and ((self.kind == "upstash" and self.url) or (self.kind == "gist" and self.gist))

    def describe(self):
        return {"upstash": "Upstash Redis", "gist": "a secret GitHub gist"}.get(self.kind, "an unknown store")

    def _clean(self, e):
        return str(e).replace(self.token, "***")[:160]

    def _req(self, method, url, **kw):
        try:
            r = self.s.request(method, url, timeout=(5, 15), allow_redirects=False, **kw)
        except Exception as e:
            raise RemoteError(f"{type(e).__name__}: {self._clean(e)}")
        if r.status_code in (301, 302, 303, 307, 308):
            raise RemoteError("the store address redirected somewhere else (check the URL)")
        if r.status_code in (401, 403):
            raise RemoteError(f"HTTP {r.status_code}: the store refused the token (check SECDASH_REMOTE_TOKEN and its permissions)")
        if r.status_code == 404:
            raise RemoteError("HTTP 404: not found (check SECDASH_REMOTE_URL)")
        if r.status_code >= 400:
            raise RemoteError(f"HTTP {r.status_code}: {self._clean(getattr(r, 'text', '')[:120])}")
        return r

    # ── the two stores ──
    def get(self, name):
        """-> the stored text, or None when nothing is stored there yet."""
        if self.kind == "upstash":
            r = self._req("POST", self.url, headers={"Authorization": "Bearer " + self.token}, json=["GET", f"{self.prefix}:{name}"])
            try:
                d = r.json()
            except ValueError:
                raise RemoteError("the store did not answer in JSON (check the URL)")
            if isinstance(d, dict) and d.get("error"):
                raise RemoteError("store error: " + self._clean(d["error"]))
            v = d.get("result") if isinstance(d, dict) else None
            return v if isinstance(v, str) else None
        r = self._req("GET", f"https://api.github.com/gists/{self.gist}", headers={"Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json"})
        try:
            f = (r.json().get("files") or {}).get(f"{self.prefix}-{name}.txt")
        except ValueError:
            raise RemoteError("GitHub did not answer in JSON")
        if not isinstance(f, dict):
            return None
        if f.get("truncated") and str(f.get("raw_url", "")).startswith("https://gist.githubusercontent.com/"):
            return self._req("GET", f["raw_url"], headers={"Authorization": "Bearer " + self.token}).text
        return f.get("content") if isinstance(f.get("content"), str) else None

    def put(self, name, text):
        if len(text) > MAX_CHARS:
            raise RemoteError("too large to store")
        if self.kind == "upstash":
            r = self._req("POST", self.url, headers={"Authorization": "Bearer " + self.token}, json=["SET", f"{self.prefix}:{name}", text])
            try:
                d = r.json()
            except ValueError:
                raise RemoteError("the store did not answer in JSON (check the URL)")
            if isinstance(d, dict) and d.get("error"):
                raise RemoteError("store error: " + self._clean(d["error"]))
            return
        self._req("PATCH", f"https://api.github.com/gists/{self.gist}", headers={"Authorization": "Bearer " + self.token, "Accept": "application/vnd.github+json"},
                  json={"files": {f"{self.prefix}-{name}.txt": {"content": text}}})


def from_config(cfg, session):
    """-> a Remote, or None when nothing (or something unusable) is configured."""
    cfg = cfg if isinstance(cfg, dict) else {}
    if not cfg.get("kind"):
        return None
    r = Remote(session, cfg.get("kind"), cfg.get("url"), cfg.get("token"), cfg.get("prefix") or "secdash")
    return r if r.ok() else None
