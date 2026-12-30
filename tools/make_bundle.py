#!/usr/bin/env python3
"""Build the few-files version of Secdash: secdash.py + secdash_web.txt + secdash_data.txt (+ README.md, .gitignore).

    python tools/make_bundle.py [output-folder]        default: dist/

The bundle is PLAIN TEXT, not compressed or encoded, so it can be read, diffed and reviewed. Each line of an embedded file is stored as a
line starting with "#|" (a very long line continues on "#+" lines). Every file carries its SHA-256, so a damaged copy-and-paste is
reported by name instead of being run.
"""
import hashlib, os, re, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHUNK = 3000
PY = ["run.py", "ai.py", "config.py", "enrich.py", "rf.py", "geo.py", "pkgdb.py", "prefs.py", "remote.py", "actors.py", "attack.py", "benign.py", "intel.py", "relevance.py", "extract.py", "correlate.py", "victims.py", "companies.py", "config_local.example.py"]
WEB = ["static/index.html", "static/app.css", "static/app.js", "static/globe.js", "static/intel.js", "static/campaign.js", "static/theme.js", "static/vendor/topojson-client.min.js", "static/vendor/geo/countries.json", "static/vendor/geo/actors.json", "static/vendor/benign/benign.json"]
DATA = ["static/vendor/d3.min.js", "static/vendor/attack/attack.json"]
MAPS = ["static/vendor/geo/world-110m.json"]   # rides with the program files: it only balances the three files at about the same size
BAD = re.compile("[\r\x0b\x0c\x85\u2028\u2029\x00]")


def read(rel):
    with open(os.path.join(ROOT, *rel.split("/")), encoding="utf-8", newline="") as fh: return fh.read()


def check_coverage():
    """Nothing the program needs may be left out of the bundle."""
    top = {f for f in os.listdir(ROOT) if f.endswith(".py") and f != "config_local.py"}
    assert top == set(PY), f"root .py files and the bundle list differ: {sorted(top ^ set(PY))}"
    found = set()
    for d, _, fs in os.walk(os.path.join(ROOT, "static")):
        for f in fs: found.add(os.path.relpath(os.path.join(d, f), ROOT).replace(os.sep, "/"))
    assert found == set(WEB + DATA + MAPS), f"static files and the bundle list differ: {sorted(found ^ set(WEB + DATA + MAPS))}"


def section(label, names):
    out = [f"#@ PART {label} {len(names)}"]
    for rel in names:
        text = read(rel)
        assert not BAD.search(text), f"{rel}: contains a character that editors treat as a line break or a NUL"
        nl = text.endswith("\n")
        lines = text.split("\n")[:-1] if nl else text.split("\n")
        out.append(f"#@ FILE {rel} {hashlib.sha256(text.encode('utf-8')).hexdigest()} {1 if nl else 0} {len(lines)}")
        for ln in lines:
            first, pos = True, 0
            while first or pos < len(ln):
                end = min(len(ln), pos + CHUNK)
                while end < len(ln) and end > pos + 1 and ln[end - 1] in " \t": end -= 1   # a chunk never ends in a space: editors that trim trailing spaces would change the file
                out.append(("#|" if first else "#+") + ln[pos:end]); first, pos = False, end
        out.append("#@ ENDFILE")
    out.append(f"#@ ENDPART {label}")
    return "\n".join(out) + "\n"


README = """# Secdash {v}: the few-files version

Runs on **one computer only** (127.0.0.1:8590, no password). Three files hold the whole program as plain text:

| file | what it holds | size |
|---|---|---|
| `secdash.py` | the launcher and all the Python | {s1} KB |
| `secdash_web.txt` | the web page (HTML, CSS, JavaScript) | {s2} KB |
| `secdash_data.txt` | the charting library and the MITRE ATT&CK data | {s3} KB |

Nothing is compressed or encoded: every line of the real files is stored as a line starting with `#|`, so you can read it.
Each embedded file carries a SHA-256; a damaged or incomplete copy is named and refused, not run.

## Set it up (Windows, Python 3.9+ from python.org)
1. Make a folder, e.g. `C:\\secdash`. Put the three files in it, with exactly these names.
   To copy one from GitLab: open the file, press **Copy file contents** (or open **Raw**, `Ctrl+A`, `Ctrl+C`), paste into Notepad, **Save as** the same name, *Save as type: All files*, *Encoding: UTF-8*.
2. Check the copy:  `py secdash.py --verify`  (it says which file is damaged, if any).
3. Start:  `py secdash.py`. The first run writes `config_local.py` next to it (your keys) and, if the libraries are missing, makes a private environment in `.secdash\\venv` (needs PyPI; behind a proxy set `HTTPS_PROXY` first, or use your company mirror).
4. Open http://127.0.0.1:8590 (it opens by itself). To add keys: edit `config_local.py`, close the window, run again. Without keys it still works; Recorded Future stays invisible until `RF_API_KEY` is set.

Options: `--verify`, `--doctor`, `--check-ai` (shows Google's exact reply when Gemini fails), `--version`. Port: `set SECDASH_PORT=8600`. Shared computer (RDP): `set SECDASH_LOCAL_LOCK=1`.

Everything it writes is inside the folder: `.secdash\\app` (the unpacked program), `.secdash\\data` (your notes and the package database), `config_local.py`. Delete the folder to remove it.

The header's **Quit** button ends the program. To keep several copies' feed settings in step, see `SECDASH_REMOTE_*` in `config_local.py`.

## Keep keys out of GitLab
`config_local.py` is in `.gitignore`. Never paste a real key into `secdash.py` or push `config_local.py`.

## Is this allowed on your computer?
It is a program that makes outbound requests and holds API keys. Check your company's policy before running it on a work laptop.
"""
GITIGNORE = "config_local.py\n.secdash/\n.venv/\n__pycache__/\n*.pyc\n*.log\n"


def build(out):
    check_coverage()
    ver = re.search(r'VERSION = "([^"]+)"', read("run.py")).group(1)
    parts = {"secdash.py": PY + MAPS, "secdash_web.txt": WEB, "secdash_data.txt": DATA}
    launcher = open(os.path.join(ROOT, "tools", "bundle_launcher.py"), encoding="utf-8", newline="").read()
    launcher = launcher.replace("@VERSION@", ver).replace("@PARTS@", repr({k: len(v) for k, v in parts.items()}))
    for ln in launcher.split("\n"): assert not ln.startswith(("#|", "#+", "#@")), "the launcher must not contain bundle-looking lines: " + ln[:40]
    os.makedirs(out, exist_ok=True)
    texts = {"secdash.py": launcher + section("secdash.py", PY + MAPS)}
    for label, hint in (("secdash_web.txt", "the web page and its map lists"), ("secdash_data.txt", "the charting library and the MITRE ATT&CK data")):
        texts[label] = (f"Secdash {ver}: {hint}. Plain text. Keep this file, unchanged, in the same folder as secdash.py.\n"
                        "Every line starting with #| is one line of a real file; the program checks each file's SHA-256 before using it.\n\n" + section(label, parts[label]))
    sizes = {k: round(len(v.encode("utf-8")) / 1024) for k, v in texts.items()}
    texts["README.md"] = README.format(v=ver, s1=sizes["secdash.py"], s2=sizes["secdash_web.txt"], s3=sizes["secdash_data.txt"])
    texts[".gitignore"] = GITIGNORE
    for name, t in texts.items():
        with open(os.path.join(out, name), "w", encoding="utf-8", newline="\n") as fh: fh.write(t)
    return ver, sizes


if __name__ == "__main__":
    ver, sizes = build(sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "dist"))
    print(f"Secdash {ver} bundle written:", ", ".join(f"{k} {v} KB" for k, v in sizes.items()))
