"""Is an indicator already known to be harmless or neutralised? (MISP warninglists snapshot, plus the address space that can never be an attacker's server.)

check(value, type) -> (reason, hide)
  hide=True   the indicator is not attacker infrastructure: a private or reserved address, a well-known public resolver, a research sinkhole, a top-10,000 website as a bare domain, an empty or well-known harmless file.
  hide=False  worth a note but still shown, e.g. a payload URL on a popular site (criminals do use them: hunt the full address, never the site).
A hit is never proof of anything beyond that, so only exact matches are used: 'evil.github.io' is not hidden because 'github.io' is popular."""
import ipaddress, json, os, re

_HERE = os.path.dirname(os.path.abspath(__file__))
D = {"popular": frozenset(), "sinkholes": (), "hashes": frozenset(), "meta": {}}
RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220", "94.140.14.14", "94.140.15.15",
             "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001"}


def load(path=None):
    global D
    try:
        with open(path or os.path.join(_HERE, "static", "vendor", "benign", "benign.json"), encoding="utf-8") as f:
            j = json.load(f)
        nets = []
        for s in j.get("sinkholes", []):
            try:
                nets.append(ipaddress.ip_network(s, strict=False))
            except ValueError:
                pass
        D = {"popular": frozenset(j.get("popular", [])), "sinkholes": tuple(nets), "hashes": frozenset(j.get("hashes", [])), "meta": j.get("meta", {})}
    except (OSError, ValueError):
        pass   # without the snapshot only the address-space rules apply
    return D


def _ip(v):
    v = str(v).strip()
    m = re.match(r"^\[?([0-9a-fA-F:.]+?)\]?(?::\d{1,5})?$", v) if v.count(":") <= 1 or v.startswith("[") else None
    try:
        return ipaddress.ip_address(m.group(1) if m else v)
    except ValueError:
        return None


def _host(v):
    m = re.match(r"(?i)^[a-z][a-z0-9+.-]*://([^/:?#@]+@)?\[?([^/:?#\]]+)", str(v))
    return (m.group(2) if m else str(v)).lower().rstrip(".")


def check(v, t=""):
    v = str(v).strip()
    if t in ("md5", "sha1", "sha256", "hash") or re.fullmatch(r"[0-9a-fA-F]{32,128}", v):
        return ("an empty or well-known harmless file", True) if v.lower() in D["hashes"] else ("", False)
    if t in ("ip", "ip:port") or (not t and _ip(v)):
        ip = _ip(v)
        if ip is None:
            return "", False
        if not ip.is_global:
            return "a private or reserved address: it cannot be an attacker's server", True
        if str(ip) in RESOLVERS:
            return "a well-known public DNS resolver", True
        if any(ip in n for n in D["sinkholes"] if n.version == ip.version):
            return "a research sinkhole: the criminals' server was taken over", True
        return "", False
    if t == "domain":
        return ("one of the 10,000 most-used websites: not a malicious domain", True) if _host(v) in D["popular"] else ("", False)
    if t == "url":
        h = _host(v)
        ip = _ip(h)
        if ip is not None:
            return check(str(ip), "ip")
        return ("on a popular site: hunt the full address, never the site", False) if h in D["popular"] else ("", False)
    return "", False


load()
