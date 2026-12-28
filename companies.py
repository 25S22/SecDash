"""The companies you watch: the stored list, how an item is matched to a company, and the public pages the research view links to.
No network code here; run.py does the fetching."""
import json, os, re, threading, time
from urllib.parse import quote

MAX = 50
DOMAIN = re.compile(r"^(?=.{4,100}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$")


class WatchError(ValueError):
    pass


def clean_name(s):
    return " ".join(re.sub(r'[\x00-\x1f\x7f"\\<>]', " ", str(s or "")).split())[:80]


def clean_domain(s):
    d = re.sub(r"^https?://", "", str(s or "").strip().lower()).split("/")[0].split("?")[0]
    d = d[4:] if d.startswith("www.") else d
    return d if DOMAIN.match(d) and not d.endswith(".onion") else ""


def matcher(name, domain=""):
    """Returns (in_text, is_victim). Whole words only, so watching 'Arc' does not match 'search'."""
    words = re.compile(r"(?<!\w)" + re.escape(name) + r"(?!\w)", re.I) if name else None
    dom = re.compile(r"(?<![\w-])" + re.escape(domain) + r"(?![\w-])", re.I) if domain else None

    def in_text(text):
        t = str(text or "")
        return bool((words and words.search(t)) or (dom and dom.search(t)))

    def is_victim(title, site=""):
        host = clean_domain(site)
        return bool(domain and host and (host == domain or host.endswith("." + domain))) or in_text(title)

    return in_text, is_victim


class Watch:
    def __init__(self, path, seed=""):
        self.path, self.lock, self.items = path, threading.Lock(), []
        try:
            with open(path, encoding="utf-8") as f:
                for e in json.load(f)[:MAX]:
                    n = clean_name(e.get("name"))
                    if len(n) >= 3:
                        self.items.append({"name": n, "domain": clean_domain(e.get("domain")), "added": int(e.get("added") or 0)})
        except FileNotFoundError:   # first start: take the list from config.py / WATCH_COMPANIES ("Acme:acme.com; Initech")
            for part in str(seed or "").split(";"):
                n, _, d = part.partition(":")
                try:
                    if n.strip():
                        self.add(n, d, save=False)
                except WatchError:
                    pass
        except (OSError, ValueError, AttributeError, TypeError):
            pass

    def all(self):
        with self.lock:
            return [dict(e) for e in self.items]

    def add(self, name, domain="", save=True):
        n, d = clean_name(name), clean_domain(domain)
        if len(n) < 3:
            raise WatchError("Type at least 3 characters of the company name.")
        if str(domain or "").strip() and not d:
            raise WatchError("That does not look like a domain. Example: example.com")
        with self.lock:
            if any(e["name"].lower() == n.lower() for e in self.items):
                raise WatchError(f"{n} is already on the list.")
            if len(self.items) >= MAX:
                raise WatchError(f"The list is full ({MAX}). Remove one first.")
            e = {"name": n, "domain": d, "added": int(time.time())}
            self.items.append(e)
        if save:
            self.save()
        return dict(e)

    def remove(self, name):
        with self.lock:
            self.items = [e for e in self.items if e["name"].lower() != clean_name(name).lower()]
        self.save()

    def save(self):
        tmp = self.path + ".tmp"
        try:
            with self.lock, open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.items, f)
            os.replace(tmp, self.path)
        except OSError as e:
            print(f"  ! cannot save {self.path}: {e}. The watchlist will be lost on restart.", flush=True)


def pivots(name, domain=""):
    """Public pages to continue the research by hand. They open in your browser; SecDash does not fetch them."""
    q = quote(name, safe="")
    out = [("Google News", f"https://news.google.com/search?q={q}"),
           ("SEC filings (US listed)", f"https://www.sec.gov/edgar/search/#/q=%2522{q}%2522")]
    if domain:
        d = quote(domain, safe="")
        out += [("Infostealer exposure (Hudson Rock)", f"https://www.hudsonrock.com/search?domain={d}"),
                ("Certificates and subdomains (crt.sh)", f"https://crt.sh/?q={d}"),
                ("Recent page scans (urlscan)", f"https://urlscan.io/search/#domain%3A{d}"),
                ("Exposed hosts (Shodan)", f"https://www.shodan.io/search?query=hostname%3A{d}"),
                ("Domain reputation (VirusTotal)", f"https://www.virustotal.com/gui/domain/{d}")]
    return [{"label": a, "url": b} for a, b in out]
