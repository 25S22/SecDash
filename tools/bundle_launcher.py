#!/usr/bin/env python3
# Secdash @VERSION@: run the dashboard on THIS computer only.        python secdash.py
#
# What this file is: a launcher plus, further down, the whole program as PLAIN TEXT (no compression, no encoding): every
# line that starts with "#|" is one line of one of Secdash's own files. The two files next to it (secdash_web.txt and
# secdash_data.txt) hold the web page and the map data in the same format. On start this script
#   1. checks every file against its SHA-256 (so a damaged copy-and-paste is named, not run),
#   2. writes them into the hidden folder  .secdash/app  next to this script (nothing is written anywhere else),
#   3. on first run creates config_local.py (your keys; empty = those features stay off) and, only if the standard
#      libraries requests / feedparser / cachetools are missing, a private virtual environment in .secdash/venv,
#   4. starts the dashboard on http://127.0.0.1:8590 (this computer only, no password).
# Extra options:  --verify (check the three files and stop)   --doctor   --check-ai   --version   (all other options go to Secdash)
import hashlib, os, re, shutil, signal, subprocess, sys

VERSION = "@VERSION@"
PARTS = @PARTS@
HERE = os.path.dirname(os.path.abspath(__file__))
STORE = os.path.join(HERE, ".secdash")
APP, VENV, DATA = os.path.join(STORE, "app"), os.path.join(STORE, "venv"), os.path.join(STORE, "data")
NAME_OK = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*$")
EXT_OK = (".py", ".js", ".css", ".html", ".json")
LIBS = ["requests>=2.31,<3", "feedparser>=6.0,<7", "cachetools>=5.3,<8"]


def read_part(label):
    """The files held in one of the three bundle files -> ({name: text}, [problems in plain words])."""
    path, files, problems = os.path.join(HERE, label), {}, []
    try:
        with open(path, encoding="utf-8-sig", newline=None) as fh:   # tolerates a BOM and Windows line endings
            lines = fh.read().split("\n")
    except OSError:
        return files, [f"{label} is missing: it must be in the same folder as secdash.py"]
    except UnicodeDecodeError:
        return files, [f"{label} is not valid UTF-8 text: save it as UTF-8 (Notepad: Save as > Encoding: UTF-8)"]
    cur, buf, started, ended, n_files = None, [], False, False, 0
    for ln in lines:
        if ln.startswith("#|"):
            if cur is not None: buf.append(ln[2:])
        elif ln.startswith("#+"):
            if cur is not None and buf: buf[-1] += ln[2:]
        elif ln.startswith("#@ PART "):
            started = True
        elif ln.startswith("#@ ENDPART"):
            ended = True
        elif ln.startswith("#@ FILE "):
            bits = ln.split()
            cur, buf = (bits[2], bits[3], bits[4] == "1", int(bits[5])) if len(bits) == 6 and bits[5].isdigit() else None, []
        elif ln.startswith("#@ ENDFILE") and cur:
            name, want, nl, nlines = cur
            text = "\n".join(buf) + ("\n" if nl else "")
            if not NAME_OK.match(name) or ".." in name.split("/") or not name.endswith(EXT_OK):
                problems.append(f"{label}: refusing a file with an unsafe name ({name[:60]!r})")
            elif hashlib.sha256(text.encode("utf-8")).hexdigest() != want:
                problems.append(f"{label}: {name} is damaged (it has {len(buf)} of {nlines} lines). It was probably copied incompletely or changed by the editor: copy the WHOLE file again and save it as UTF-8")
            else:
                files[name] = text
            cur, buf, n_files = None, [], n_files + 1
    if not started: problems.append(f"{label} does not look like a Secdash file (no '#@ PART' line): copy the whole file")
    elif not ended or cur is not None: problems.append(f"{label} is cut off before its end: copy the WHOLE file")
    elif n_files != PARTS[label]: problems.append(f"{label} holds {n_files} files, expected {PARTS[label]}")
    return files, problems


def load():
    files, problems = {}, []
    for label in PARTS:
        f, p = read_part(label)
        files.update(f); problems += p
    return files, problems


def extract(files):
    stamp = hashlib.sha256("".join(f"{k}:{hashlib.sha256(v.encode('utf-8')).hexdigest()}\n" for k, v in sorted(files.items())).encode()).hexdigest()
    mark = os.path.join(APP, ".stamp")
    try:
        if open(mark).read() == stamp and all(os.path.isfile(os.path.join(APP, *n.split("/"))) for n in files): return
    except OSError:
        pass
    print(f"Secdash {VERSION}: writing {len(files)} files to {APP} ...")
    new = APP + ".new"
    shutil.rmtree(new, ignore_errors=True)
    for name, text in files.items():
        dst = os.path.join(new, *name.split("/"))
        if os.path.commonpath([os.path.abspath(dst), os.path.abspath(new)]) != os.path.abspath(new): raise SystemExit("unsafe file name: " + name)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "w", encoding="utf-8", newline="\n") as fh: fh.write(text)
    with open(os.path.join(new, ".stamp"), "w") as fh: fh.write(stamp)
    shutil.rmtree(APP, ignore_errors=True)
    os.replace(new, APP)


def has_libs(py):
    return subprocess.run([py, "-c", "import requests, feedparser, cachetools"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def python_with_libs():
    vpy = os.path.join(VENV, "Scripts" if os.name == "nt" else "bin", "python.exe" if os.name == "nt" else "python")
    if os.path.isfile(vpy) and has_libs(vpy): return vpy
    if not os.environ.get("SECDASH_FORCE_VENV") and has_libs(sys.executable): return sys.executable   # SECDASH_FORCE_VENV=1: always use the private environment
    print("First run: setting up a private Python environment (one time, needs the internet or your company's PyPI mirror) ...")
    try:
        subprocess.check_call([sys.executable, "-m", "venv", VENV])
        subprocess.check_call([vpy, "-m", "pip", "install", "--quiet", "--disable-pip-version-check"] + LIBS)
    except (subprocess.CalledProcessError, OSError):
        raise SystemExit("\nCould not install requests, feedparser and cachetools.\n"
                         "  - Behind a company proxy? Set it first, then run again:   set HTTPS_PROXY=http://proxy-host:port\n"
                         "  - Or ask IT for the internal PyPI mirror address and set it:   set PIP_INDEX_URL=https://mirror.example/simple\n"
                         "  - Python 3.9 or newer is required (python.org).")
    return vpy


def main():
    args = sys.argv[1:]
    if "--version" in args: return print(f"secdash {VERSION} (single-file launcher)")
    files, problems = load()
    if "--verify" in args:
        print("\n".join(problems) if problems else f"All {len(files)} files are complete and unchanged.")
        sys.exit(2 if problems else 0)
    if problems:
        print("Secdash cannot start yet:\n  - " + "\n  - ".join(problems) + "\n\nCheck them with:  python secdash.py --verify")
        sys.exit(2)
    extract(files)
    cfg = os.path.join(HERE, "config_local.py")
    if not os.path.exists(cfg):
        with open(cfg, "w", encoding="utf-8", newline="\n") as fh: fh.write(files["config_local.example.py"])
        try: os.chmod(cfg, 0o600)
        except OSError: pass
        print(f"Created {cfg}: it is where your keys go (Recorded Future, VirusTotal, Gemini ...). Leave them empty to start without them; edit the file and restart to add them.")
    py = python_with_libs()
    os.makedirs(DATA, exist_ok=True)
    env = dict(os.environ, SECDASH_LOCAL="1", SECDASH_PUBLIC="0", SECDASH_CODE="", SECDASH_CONFIG_DIR=HERE, PYTHONIOENCODING="utf-8",
               PYTHONPYCACHEPREFIX=os.path.join(STORE, "pycache"))   # compiled copies of config_local.py (it holds your keys) stay inside .secdash, which is git-ignored
    env.setdefault("SECDASH_PORT", "8590")
    env.setdefault("SECDASH_DATA_DIR", DATA)
    proc = subprocess.Popen([py, os.path.join(APP, "run.py")] + args, cwd=APP, env=env)
    def stop(*_):   # closing this window / a "terminate" must stop the dashboard too, not leave it running in the background
        if proc.poll() is None: proc.terminate()
    for name in ("SIGTERM", "SIGBREAK", "SIGHUP"):
        if hasattr(signal, name): signal.signal(getattr(signal, name), stop)
    try:
        sys.exit(proc.wait())
    except KeyboardInterrupt:
        stop()
        try: proc.wait(10)
        except subprocess.TimeoutExpired: proc.kill()
        sys.exit(0)


if __name__ == "__main__":
    main()
# ---- the program's own files follow, as plain text: every line below that starts with "#|" is one line of a file ----
