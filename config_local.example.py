# ──────────────────────────────────────────────────────────────────────────────────────────────
#  YOUR KEYS, ON YOUR COMPUTER.   Copy this file to  config_local.py  (same folder) and fill in what you have.
#  config_local.py is in .gitignore: it is never committed, pushed or put in the zip.  Leave a value "" to leave that feature off.
#  Save, then start Secdash again (run_local.bat, or  python secdash.py).  Every name below is also an environment variable name on Render.
# ──────────────────────────────────────────────────────────────────────────────────────────────

# Recorded Future: with a key the Recorded Future tab (alerts + news) appears and IP/domain/hash/URL/CVE searches ask Recorded Future. No key = no trace of it in the page.
RF_API_KEY = ""

# VirusTotal (free key: 4 lookups/min, 500/day): adds VirusTotal to IP / domain / hash / URL searches
VT_API_KEY = ""

# Gemini (aistudio.google.com): AI ranking of headlines, AI summary/Brief/Expert buttons. Never receives Recorded Future data. Without it the built-in rules rank the stories.
GEMINI_API_KEY = ""
# Optional, only when your Google AI Studio rate-limit page shows other numbers than the built-in table (free tier, Nov 2026). Key = model family name:
# GEMINI_LIMITS = {"gemini-3.6-flash": {"rpm": 5, "tpm": 250000, "rpd": 20}, "gemma-4-31b": {"rpm": 30, "tpm": 16000, "rpd": 14400}}
# Optional: which models each pool uses, best first (pools: "pro" = deep requests / daily brief, "flash" = everyday summaries, "lite" = headline checks and the safety net).
# GEMINI_POOLS = {"flash": ["gemini-3-flash", "gemini-2.5-flash"]}

# Keep the shared settings (feed choices, muted words, hidden stories, notes) outside the server, so a restarted or sleeping hosted copy still has them, and several copies stay in step.
# Only needed on the hosted copy (a free Render instance has no disk). kind = "upstash" (free Redis at upstash.com: URL = its REST URL, token = its REST token) or "gist" (a SECRET GitHub gist: URL = the gist id, token = a token with only the gist permission).
# SECDASH_REMOTE_KIND = "upstash"
# SECDASH_REMOTE_URL = "https://xxxx.upstash.io"
# SECDASH_REMOTE_TOKEN = ""

# GitHub: fine-grained token, public repositories only, no permissions. Recommended: triples the GitHub limits
GITHUB_TOKEN = ""

# abuse.ch (auth.abuse.ch, free): ThreatFox + URLhaus indicator feeds
ABUSECH_AUTH_KEY = ""

# GreyNoise (viz.greynoise.io): higher limits for IP searches (the free community lookup works without it)
GREYNOISE_API_KEY = ""

# NVD (nvd.nist.gov/developers/request-an-api-key, free): faster CVE search
NVD_API_KEY = ""

# ransomware.live PRO key (my.ransomware.live, free): optional, their free API is used without it
RANSOMWARE_LIVE_API_KEY = ""

# Packages tab: Socket.dev (token + organisation name) and OpenSourceMalware
SOCKET_API_TOKEN = ""
SOCKET_ORG = ""
OSM_API_TOKEN = ""

# Not keys, but worth setting:
# The products YOUR organisation runs, comma separated: stories that mention them rank higher
SECDASH_KEYWORDS = ""            # e.g. "fortinet,palo alto,citrix,vmware,exchange,okta,sap,oracle,microsoft"
# Your own dependencies to check against the vulnerability database, e.g. "PyPI:django@4.2.1,npm:express@4.17.1"
SECDASH_PACKAGES = ""
