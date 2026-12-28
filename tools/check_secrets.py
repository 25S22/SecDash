"""Stops a commit that would publish a key.  Install once, inside your git repository:

    Linux/macOS:  cp tools/pre-commit .git/hooks/pre-commit && chmod +x .git/hooks/pre-commit
    Windows:      copy tools\\pre-commit .git\\hooks\\pre-commit

It refuses the commit when (1) config.py has a key typed into it, or (2) a file that holds secrets (config_local.py, secrets.bat, secrets.env, .env) is staged.
Run it by hand any time:  python tools/check_secrets.py"""
import os, re, subprocess, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAT = re.compile(r'K\(\s*"([A-Z0-9_]*_(?:KEY|TOKEN|SECRET|CODE|PASS|PASSWORD))"\s*,\s*"[^"]+"\s*\)')
bad = []
try:
    for ln in open(os.path.join(ROOT, "config.py"), encoding="utf-8"):
        m = PAT.search(ln.split("#", 1)[0])
        if m: bad.append(f"config.py has a value typed into {m.group(1)}")
except OSError: pass
try:
    staged = subprocess.run(["git", "diff", "--cached", "--name-only"], capture_output=True, text=True, cwd=ROOT).stdout.split()
except OSError: staged = []
for f in staged:
    if os.path.basename(f) in ("config_local.py", "secrets.bat", "secrets.env", ".env"): bad.append(f"{f} is staged (it holds secrets)")
if bad:
    print("\n  COMMIT STOPPED: this would publish a secret.\n   - " + "\n   - ".join(bad) + "\n  Move the key into config_local.py (git ignores it) and blank it in config.py, then commit again.\n")
    sys.exit(1)
print("check_secrets: no keys in config.py and no secret files staged.")
