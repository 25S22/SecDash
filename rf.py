"""Recorded Future for Secdash: your alerts, the documents behind them, and enrichment of indicators.

  * Auth: the API token goes in the X-RFToken header (Connect API). The token is never logged, never put in an error message and never sent anywhere else.
  * Enrichment: GET {base}/v2/{ip|domain|hash|url|vulnerability}/{id}?fields=...   (risk score, the rules that fired, first/last seen, location)
  * Alerts:     GET {base}/alert/v3   (the older /v2/alert/search is deprecated; it is tried only if v3 says 404)
  * Everything RF returns stays in this process and in the browser of the person using the dashboard. Nothing in this file is reachable from the Gemini code.

The HTTP call itself is injected (`get`), so run.py's session (proxy, corporate CA, key-safe redirects) is used and the tests need no network.
`get(url, headers=None, params=None, timeout=25)` returns the response body as bytes and raises an exception that has a `.status` attribute for HTTP errors.

NOT TESTED AGAINST THE LIVE SERVICE (no key, no internet in the build environment): the field names below follow RF's published API reference and public integrations, and every
field is read leniently (a missing or renamed field leaves that part empty instead of raising). If something looks empty on your account, send me the raw JSON of one alert.
"""
import json, re, threading, time
from datetime import datetime, timezone
from urllib.parse import quote, urlparse

import enrich as EN

CATS = {"ip": "ip", "domain": "domain", "hash": "hash", "url": "url", "cve": "vulnerability"}
# Asked in this order; a 400 (a field this account or entity type does not know) moves to the next, shorter list. Field names: Recorded Future "Enrichment: Field Attributes".
ENRICH_FIELDS = {"ip": ("entity,risk,timestamps,intelCard,location,aiInsights", "entity,risk,timestamps,intelCard,location", "entity,risk,timestamps,intelCard", "risk"),
                 "domain": ("entity,risk,timestamps,intelCard,aiInsights", "entity,risk,timestamps,intelCard", "risk"), "hash": ("entity,risk,timestamps,intelCard,aiInsights", "entity,risk,timestamps,intelCard", "risk"),
                 "url": ("entity,risk,timestamps,intelCard,aiInsights", "entity,risk,timestamps,intelCard", "risk"), "cve": ("entity,risk,timestamps,intelCard,aiInsights", "entity,risk,timestamps,intelCard", "risk")}
ALERT_FIELDS = "id,title,type,url,rule,review,log,enriched_entities,ai_insights,hits"   # names from RF's Alerts OpenAPI definition (api.recordedfuture.com/alert/openapi)
LEVEL = {1: "low", 2: "medium", 3: "high", 4: "critical"}


class RFError(Exception):
    """A problem worth showing the person, in plain words. Never contains the token."""


def _status(e):
    s = getattr(e, "status", None)
    return s if isinstance(s, int) else None


def _ts(v):
    """RF timestamps are ISO-8601 strings; accept epoch seconds / milliseconds too. Returns epoch seconds or 0."""
    if v in (None, ""):
        return 0
    if isinstance(v, (int, float)):
        return int(v / 1000) if v > 1e11 else int(v)
    s = str(v).strip()
    if s.isdigit():
        return _ts(int(s))
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return int((d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp())
    except ValueError:
        return 0


def _https(u):
    u = str(u or "").strip()
    return u if re.match(r"^https://[^\s]+$", u) and len(u) < 600 else ""


def _ent(e):
    """A name out of an entity that may be a string or an object ({'name'}, {'entity': {'name'}}, {'email'})."""
    if isinstance(e, dict):
        e = e.get("name") or e.get("entity") or e.get("email") or e.get("id")
        if isinstance(e, dict): e = e.get("name") or e.get("id")
    return _text(e, 80) if e else ""


def _text(v, n=300):
    return EN.clean(v, n)


def risk_band(score):
    """RF's own bands: 90+ Very Malicious, 65-89 Malicious, 25-64 Suspicious, 5-24 Unusual, below that no malicious content."""
    s = EN._num(score, -1)
    return ("malicious" if s >= 65 else "suspicious" if s >= 25 else "low" if s >= 5 else "clean" if s >= 0 else "unknown"), (
        "Very Malicious" if s >= 90 else "Malicious" if s >= 65 else "Suspicious" if s >= 25 else "Unusual" if s >= 5 else "No malicious content" if s >= 0 else "")


class RF:
    def __init__(self, key, get, cfg=None, now=time.time):
        self._key, self.get, self.cfg, self.now = (key or "").strip(), get, cfg or {}, now
        self.base = str(self.cfg.get("base") or "https://api.recordedfuture.com").rstrip("/")
        if not self.base.lower().startswith("https://"): self.base = ""   # the token is only ever sent over HTTPS
        self.calls, self.lock = [], threading.Lock()

    def enabled(self):
        return bool(self._key)

    # ── plumbing ─────────────────────────────────────────────────────────
    def _call(self, url, params=None, timeout=25):
        """GET and parse JSON. Turns every failure into an RFError with a message the person can act on."""
        if not self.base or not url.lower().startswith("https://"): raise RFError("Recorded Future address must start with https:// (RF base in config.py or RF_API_BASE). The token is never sent over plain HTTP.")
        try:
            raw = self.get(url, {"X-RFToken": self._key, "Accept": "application/json"}, params=params, timeout=timeout)
            return json.loads(raw)
        except RFError:
            raise
        except Exception as e:
            st = _status(e)
            if st == 401:
                raise RFError("Recorded Future rejected the API token (401). Check RF_API_KEY.") from None
            if st == 403:
                raise RFError("This token is not allowed to use that part of the Recorded Future API (403). Ask your account manager to enable it.") from None
            if st == 429:
                raise RFError("Recorded Future is rate-limiting this token (429). Try again in a minute.") from None
            if st == 404:
                raise LookupError("not found") from None
            if st is not None:
                raise RFError(f"Recorded Future answered HTTP {st}.") from None
            if isinstance(e, ValueError):
                raise RFError("Recorded Future sent an answer this dashboard could not read.") from None
            raise RFError("Could not reach Recorded Future: " + re.sub(re.escape(self._key), "***", str(e))[:120]) from None

    def allow_lookup(self):
        """A guard on the enrichment quota: at most cfg['lookups_per_hour'] calls to RF in any hour."""
        lim, t = int(self.cfg.get("lookups_per_hour", 60)), self.now()
        with self.lock:
            self.calls = [c for c in self.calls if t - c < 3600]
            if lim and len(self.calls) >= lim:
                return False
            self.calls.append(t)
            return True

    # ── enrichment ───────────────────────────────────────────────────────
    def enrich(self, kind, value):
        """Look an indicator up. Returns the common shape from enrich.py (never raises: failures become an 'error' record)."""
        if kind not in CATS:
            return EN.failed("rf", "Recorded Future", "not applicable")
        if not self.allow_lookup():
            return EN.rec("rf", "Recorded Future", "error", f"Skipped: {self.cfg.get('lookups_per_hour', 60)} lookups an hour is the limit set in config.py (RF['lookups_per_hour'])", ok=False)
        url = f"{self.base}/v2/{CATS[kind]}/{quote(value, safe='')}"
        try:
            j = None
            for i, fields in enumerate(ENRICH_FIELDS[kind]):
                try:
                    j = self._call(url, {"fields": fields}); break
                except RFError as e:
                    if "HTTP 400" not in str(e) or i == len(ENRICH_FIELDS[kind]) - 1:
                        raise
        except LookupError:
            return EN.rec("rf", "Recorded Future", "unknown", "Recorded Future has no record of this", link="")
        except RFError as e:
            return EN.failed("rf", "Recorded Future", str(e))
        return self.norm_enrich(kind, value, j)

    def norm_enrich(self, kind, value, j):
        d = (j or {}).get("data") or {}
        risk = d.get("risk") or {}
        if not isinstance(risk, dict) or risk.get("score") is None:
            return EN.rec("rf", "Recorded Future", "unknown", "Recorded Future has no risk score for this", link=_https(d.get("intelCard")))
        score = EN._num(risk.get("score"))
        verdict, band = risk_band(score)
        label = _text(risk.get("criticalityLabel")) or band
        rules = risk.get("riskString") or (f"{risk.get('rules')} rules" if risk.get("rules") is not None else "")
        ev = []
        for e in sorted([x for x in (risk.get("evidenceDetails") or []) if isinstance(x, dict)], key=lambda x: -EN._num(x.get("criticality")))[:6]:
            lv = LEVEL.get(EN._num(e.get("criticality")), "")
            when = EN._day(_ts(e.get("timestamp")))
            ev.append(" · ".join(x for x in (lv.upper() if lv else "", _text(e.get("rule") or e.get("evidenceString"), 120), when) if x) + (": " + _text(e.get("evidenceString"), 200) if e.get("rule") and e.get("evidenceString") else ""))
        ts = d.get("timestamps") or {}
        ent = d.get("entity") or {}
        loc = d.get("location") or {}
        lo = loc.get("location") if isinstance(loc.get("location"), dict) else {}
        f = EN.facts(("Risk score", f"{score} / 99"), ("Risk level", label), ("Rules triggered", rules), ("First seen", EN._day(_ts(ts.get("firstSeen")))), ("Last seen", EN._day(_ts(ts.get("lastSeen")))),
                     ("Description", ent.get("description") if kind == "cve" else None), ("Country", lo.get("country")), ("City", lo.get("city")), ("ASN", loc.get("asn")), ("Organisation", loc.get("organization")))
        ai = d.get("aiInsights")
        ai = (ai.get("text") or ai.get("comment") or ai.get("summary")) if isinstance(ai, dict) else ai
        note = _text(ai, 200) if ai else _text(risk.get("riskSummary"), 200)
        return EN.rec("rf", "Recorded Future", verdict, f"{label} · risk score {score}/99" + (f" · {rules}" if rules else ""), f, ev, _https(d.get("intelCard")), note=note)

    # ── alerts and the news behind them ──────────────────────────────────
    def fetch_alerts(self, hours=168, maximum=100):
        """Your triggered alerts, newest first, plus the documents ('hits') that caused them. Returns {"alerts": [...], "news": [...], "total": n}.
        Raises RFError for a problem the person should see."""
        got, total, page, offset = [], 0, max(1, min(int(maximum), 1000)), 0   # the API allows up to 1000 per request: one call, no offsets to get wrong
        since = f"[-{max(1, int(hours))}h,]"
        legacy = False
        while len(got) < maximum and offset <= 0:
            if legacy:   # the deprecated v2 search: no 'fields' parameter, camel-case 'orderBy'
                url, params = f"{self.base}/v2/alert/search", {"triggered": since, "limit": page, "orderBy": "triggered", "direction": "desc"}
            else:
                url, params = f"{self.base}/alert/v3", {"triggered": since, "limit": page, "orderby": "triggered", "direction": "desc", "fields": ALERT_FIELDS}
            if offset: params["from"] = offset
            try:
                j = self._call(url, params, timeout=45)
            except LookupError:
                if legacy: raise RFError("Recorded Future has no alert endpoint at that address. Check RF['base'] in config.py.") from None
                legacy = True; continue
            data = j.get("data")
            rows = data.get("results") if isinstance(data, dict) else data
            rows = [r for r in (rows or []) if isinstance(r, dict)]
            c = j.get("counts") or {}
            total = EN._num(c.get("total"), total) or total
            got += rows
            break
        alerts = [self.norm_alert(r) for r in got[:maximum]]
        alerts = [a for a in alerts if a["id"]]
        news, seen = [], set()
        for a in alerts:
            for h in a.pop("hit_docs"):
                k = h["url"] or h["title"]
                if k and k not in seen:
                    seen.add(k); news.append({**h, "alert_id": a["id"], "alert": a["title"], "rule": a["rule"], "ts": h["ts"] or a["ts"]})
        news.sort(key=lambda n: -n["ts"])
        return {"alerts": alerts, "news": news[:300], "total": total or len(alerts)}

    def norm_alert(self, r):
        rule = r.get("rule") if isinstance(r.get("rule"), dict) else {}
        review = r.get("review") if isinstance(r.get("review"), dict) else {}
        log = r.get("log") if isinstance(r.get("log"), dict) else {}
        ai = r.get("ai_insights")
        if isinstance(ai, dict):
            ai = ai.get("text") or ai.get("comment") or ai.get("summary") or ai.get("insights")
        ents = []
        for e in (r.get("enriched_entities") or []):
            n = _ent(e)
            if n and n not in ents: ents.append(n)
        docs = []
        for h in (r.get("hits") or []):
            if not isinstance(h, dict): continue
            doc = h.get("document") if isinstance(h.get("document"), dict) else {}
            src = doc.get("source")
            src = src if isinstance(src, dict) else {"name": src} if src else {}
            title = _text(doc.get("title") or h.get("title"), 220)
            url = _https(doc.get("url") or h.get("url"))
            if not (title or url): continue
            docs.append({"title": title or url, "url": url, "src": _text(src.get("name") or doc.get("sourceName") or urlparse(url).hostname or "", 60), "ts": _ts(doc.get("published") or doc.get("downloaded")),
                         "frag": _text(h.get("fragment"), 300), "ents": [x for x in (_ent(e) for e in (h.get("entities") or [])[:4]) if x]})
        return {"id": _text(r.get("id"), 60), "title": _text(r.get("title") or rule.get("name") or "Alert", 220), "rule": _text(rule.get("name"), 120), "rule_id": _text(rule.get("id"), 60),
                "type": _text(r.get("type"), 40), "url": _https(r.get("url").get("portal") or r.get("url").get("api") if isinstance(r.get("url"), dict) else r.get("url")), "ts": _ts(log.get("triggered") or r.get("triggered")),
                "status": _text(review.get("status_in_portal") or review.get("status") or "New", 30), "assignee": _text(_ent(review.get("assignee")), 80), "ai": _text(ai, 500) if ai else "", "ents": ents[:8], "hits": len(docs), "hit_docs": docs[:8]}
