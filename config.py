"""Secdash settings. Edit freely. Secrets can also come from environment variables so they never hit disk."""
import json, os, sys

E = os.environ.get

# Where keys come from, strongest first:  config_local.py  >  environment variable  >  the default written below.
# config_local.py is optional, is listed in .gitignore, and is the safest place for real keys: write the variable name as a plain assignment, e.g.   RF_API_KEY = "abc..."
# Typing a key straight into this file also works, but then NEVER commit/push this file (Render and GitHub would publish it).
try:
    _cd = os.environ.get("SECDASH_CONFIG_DIR")   # set by the single-file launcher (secdash.py): the folder that holds config_local.py. Appended LAST so a stray file there can never shadow a standard-library module
    if _cd and os.path.isdir(_cd) and _cd not in sys.path: sys.path.append(_cd)
    import config_local as _L
except ImportError:
    _L = None
def K(name, default=""):
    v = getattr(_L, name, None) if _L else None
    return str(v if v not in (None, "") else E(name, default) or "").strip()

def _obj(name):
    """A dict setting: a Python dict in config_local.py (GEMINI_LIMITS = {...}), or JSON in the environment. Anything else = not set."""
    v = getattr(_L, name, None) if _L else None
    if not isinstance(v, dict):
        try: v = json.loads(E(name, "") or "null")
        except ValueError: v = None
    return v if isinstance(v, dict) else None

# ── server ────────────────────────────────────────────────────────────────
ADVERTISE = E("SECDASH_ADVERTISE", "")        # DNS name or IP printed in the share link, e.g. "secdash.corp.example" (use this when the detected LAN address is wrong)
LOCAL_LOCK = E("SECDASH_LOCAL_LOCK", "0") == "1"   # local mode on a SHARED computer (RDP / terminal server / other people logged in): the page then needs a random one-time link that only the browser this program opens knows
LOCAL = E("SECDASH_LOCAL", "0") == "1"       # LOCAL MODE (run_local.bat): reachable from THIS computer only, no access code. Forces HOST to 127.0.0.1 and refuses requests whose Host header is not localhost.
HOST = E("SECDASH_HOST", "0.0.0.0")          # "127.0.0.1" = this machine only; "0.0.0.0" = reachable on your WiFi (access code required)
PORT = int(E("SECDASH_PORT", "0"))           # 0 = random free port from PORT_RANGE
PORT_RANGE = (20000, 60000)
OPEN_BROWSER = E("SECDASH_OPEN_BROWSER", "1") == "1"
ACCESS_CODE = K("SECDASH_CODE")          # empty = random 6-character code printed at start-up
PUBLIC = E("SECDASH_PUBLIC", "0") == "1"      # set on an internet-facing host: refuses to start without your own access code of 12+ characters
HTTPS = E("SECDASH_HTTPS", "0") == "1"        # set when a host or tunnel in front serves the site over HTTPS (Render, Cloudflare...): cookie gets Secure, HSTS is sent
TRUST_PROXY = int(E("SECDASH_TRUST_PROXY", "0") or 0)   # number of reverse proxies in front of Secdash that YOU control (IIS/ARR, nginx, Render...). 0 = none.
                                              # Needed behind a proxy so each person gets their own rate limit / login lockout. Too high a number lets clients spoof their address.
MAX_LOGIN_FAILS, LOCKOUT_MINUTES = 5, 10

# HTTPS for the dashboard itself, e.g. {"cert": "cert.pem", "key": "key.pem", "password": "", "hostname": "box.local"}
TLS = {}
# Outgoing requests (feeds, GitHub, APIs)
VERIFY_SSL = E("SECDASH_VERIFY_SSL", "1") == "1"
CA_BUNDLE = E("SECDASH_CA_BUNDLE", "")       # extra root CA (.pem), e.g. a corporate proxy that re-signs HTTPS; added to certifi's roots

# ── API keys (all optional) ───────────────────────────────────────────────
GITHUB_TOKEN = K("GITHUB_TOKEN")         # no scopes needed; raises the search limit from 10/min to 30/min
NVD_KEY = K("NVD_API_KEY")               # free at nvd.nist.gov/developers; speeds up NVD search
ABUSECH_KEY = K("ABUSECH_AUTH_KEY")      # free at abuse.ch: enables ThreatFox + URLhaus
RANSOMWARE_KEY = K("RANSOMWARE_LIVE_API_KEY")

# ransomware claims are merged from several trackers into a local archive (.secdash_victims.sqlite)
RANSOM_DAYS = 30        # how far back the Threats page lists claims (the archive itself keeps two years)
RANSOM_SHOW = 2000      # most claims sent to the browser at once
RANSOMLOOK_URL = K("RANSOMLOOK_URL", "https://www.ransomlook.io")   # or your own RansomLook instance

# companies to watch, used the first time only (afterwards edit them on the Companies page). "Name:domain; Name"
WATCH_COMPANIES = K("SECDASH_WATCH", "")
GREYNOISE_KEY = K("GREYNOISE_API_KEY", "")       # optional: the free community lookup works without it; a key raises the daily limit
VT_KEY = K("VT_API_KEY", "")                     # VirusTotal (free key: 4 lookups/min, 500/day). When set, IPs, domains, file hashes and URLs are also checked there
GEMINI_KEY = K("GEMINI_API_KEY", "")
# Durable copy of the shared settings (feed choices, muted words, hidden stories, notes) outside the server: see remote.py and the README ("Keep the settings"). Empty = off.
REMOTE = {"kind": K("SECDASH_REMOTE_KIND").lower(), "url": K("SECDASH_REMOTE_URL"), "token": K("SECDASH_REMOTE_TOKEN")}   # kind: upstash | gist
SHUTDOWN = E("SECDASH_SHUTDOWN", "1") == "1"   # the header's Shut down button (anybody signed in can press it); 0 removes it

# Recorded Future (optional). With NO key the Recorded Future tab and every RF lookup are simply absent, exactly as on Render.
# With a key: your alerts and the documents behind them are pulled into the Recorded Future tab, and IPs, domains, hashes, URLs and CVEs you search are enriched there too.
# RF data stays on this machine: it is never sent to Gemini or any other service.
RF_KEY = K("RF_API_KEY", "")   # Recorded Future API token. Put it in config_local.py (RF_API_KEY = "...") so it is never committed; no key = no Recorded Future tab
RF = {
    "base": E("RF_API_BASE", "https://api.recordedfuture.com"),
    "alert_hours": int(E("RF_ALERT_HOURS", "168")),         # how far back to pull alerts (168 = 7 days)
    "alert_max": int(E("RF_ALERT_MAX", "100")),             # newest alerts kept (the API allows 1000)
    "refresh_minutes": int(E("RF_REFRESH_MINUTES", "10")),  # how often the alert list is refreshed
    "lookups_per_hour": int(E("RF_LOOKUPS_PER_HOUR", "60")),  # a guard on your enrichment quota; searches beyond it skip RF and say so
    "cache_minutes": int(E("RF_CACHE_MINUTES", "60")),      # a repeated lookup within this time is free
}

# Collectors to switch off by name (see the status line at the bottom of the dashboard for the names).
# Metasploit and Nuclei are downloaded from raw.githubusercontent.com, which many corporate networks block.
SOURCES_OFF = [x.strip() for x in E("SECDASH_SOURCES_OFF", "Metasploit,Nuclei templates").split(",") if x.strip()]   # env: comma-separated names; "" = everything on

# ── what to collect ───────────────────────────────────────────────────────
REFRESH_MINUTES = {"news": 15, "exploits": 30, "github": 45, "threats": 30, "intel": 120}
NEWS_DAYS = 7
SEARCH_NEWS_DAYS = 30   # search never fetches NEWS older than this (Google News, Hacker News, live feeds). Older questions go to Gemini, which answers from its own knowledge. Records (CVE, KEV, advisories, exploits) are looked up whatever their age
FEEDS_OFF = [x.strip() for x in E("SECDASH_FEEDS_OFF", "").split(",") if x.strip()]   # feed names to skip, comma-separated, e.g. "Mint Money,Moneycontrol Business"
KEV_COUNT = 40
HN_QUERIES = ["vulnerability", "exploit", "ransomware", "zero-day", "malware", "CVE"]

# FEEDS entries are (name, url) or (name, url, tags). Tags, space-separated:
#   in   = India-focused publisher (everything it publishes is tagged India)      fin = finance / banking / regulator
#   gen  = general news feed (tech/business): headlines only count as security news if they mention a security topic
#   opt  = best-effort: the address was not confirmed by me, so a failure is NOT reported as an error (see the Status button for each feed's health)
# Stories from ANY feed that mention India, banks/NBFCs/fintech etc. are also tagged automatically (see INDIA_TERMS / FINANCE_TERMS / NBFC_TERMS below).
FEEDS = [  # A feed that is unreachable is reported in the Status panel and skipped.
    ("BleepingComputer", "https://www.bleepingcomputer.com/feed/"),
    ("The Hacker News", "https://feeds.feedburner.com/TheHackersNews"),
    ("Krebs on Security", "https://krebsonsecurity.com/feed/"),
    ("SecurityWeek", "https://feeds.feedburner.com/securityweek"),
    ("Dark Reading", "https://www.darkreading.com/rss.xml"),
    ("Schneier", "https://www.schneier.com/feed/atom/"),
    ("Project Zero", "https://googleprojectzero.blogspot.com/feeds/posts/default"),
    ("Talos", "https://blog.talosintelligence.com/rss/"),
    ("Unit 42", "https://feeds.feedburner.com/Unit42"),
    ("SANS ISC", "https://isc.sans.edu/rssfeed.xml"),
    ("PortSwigger Research", "https://portswigger.net/research/rss"),
    ("Zero Day Initiative", "https://www.zerodayinitiative.com/rss/published/"),
    # Removed on 5 Nov 2026: "CISA Alerts" (CISA stopped publishing its alerts as RSS in May 2025; the old address answers 403 "access denied", there is no replacement feed;
    # the CISA KEV catalogue is still read from its JSON file) and "MSRC" (msrc.microsoft.com/blog/feed now redirects to a web page, there is no feed to parse;
    # Patch Tuesday is covered by BleepingComputer, Krebs, ZDI and SANS, and "Microsoft Security" below is the vendor blog).
    # more global security (these five were fetched and returned items on 2 Nov 2026)
    ("The Record", "https://therecord.media/feed"),
    ("CERT-EU", "https://cert.europa.eu/publications/security-advisories-rss"),
    ("WeLiveSecurity", "https://www.welivesecurity.com/en/feed/"),
    ("Securelist", "https://securelist.com/feed/"),
    ("Malwarebytes Labs", "https://www.malwarebytes.com/blog/feed/index.xml"),
    ("The Cyber Express", "https://thecyberexpress.com/feed/"),
    # Removed on 12 Nov 2026 at your request: Ars Technica Security, Sophos News, The420.in, RBI Notifications, RBI Speeches, Financial Express Banking.
    # global, addresses from memory (not confirmed): silent if they do not answer
    ("Microsoft Security", "https://www.microsoft.com/en-us/security/blog/feed/", "opt"),
    ("Rapid7", "https://blog.rapid7.com/rss/", "opt"),
    ("NCSC UK", "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "opt"),
    ("Check Point Research", "https://research.checkpoint.com/feed/", "opt"),
    ("Qualys", "https://blog.qualys.com/feed", "opt"),
    ("Palo Alto PSIRT", "https://security.paloaltonetworks.com/rss.xml", "opt"),
    # India: cyber and cyber-crime (The420.in was removed on 12 Nov 2026)
    ("MediaNama", "https://www.medianama.com/feed/", "in gen opt"),
    ("ET CISO", "https://ciso.economictimes.indiatimes.com/rss/topstories", "in opt"),
    # India: regulators, banking, NBFC and finance (RBI and SEBI were fetched and returned items on 2 Nov 2026)
    ("RBI Press Releases", "https://www.rbi.org.in/pressreleases_rss.xml", "in fin"),
    ("SEBI", "https://www.sebi.gov.in/sebirss.xml", "in fin"),
    ("Hindu BusinessLine Banking", "https://www.thehindubusinessline.com/money-and-banking/feeder/default.rss", "in fin opt"),
    ("Mint Money", "https://www.livemint.com/rss/money", "in fin opt"),
    ("Moneycontrol Business", "https://www.moneycontrol.com/rss/business.xml", "in fin opt"),
]
# Headlines to drop per feed (regex on the title). RBI publishes daily auction and money-market notices that bury everything else.
FEED_SKIP = {
    "RBI Press Releases": r"money market operations|\bauctions?\b|treasury bills?|\bT-bills?\b|weekly statistical|reserve money|foreign exchange reserves|variable rate (reverse )?repo|sovereign gold bond|ways and means|state development loans?|cut-?off yield",
    "Schneier": r"squid blogging|upcoming speaking engagements",
    "SANS ISC": r"stormcast",
    "Talos": r"threat source newsletter|talos takes",
}
# Quality over quantity: titles that match this are dropped from EVERY news feed (promotions, webinars, podcasts, deals). Edit freely; "" switches it off.
LOW_SIGNAL = r"\bwebinars?\b|\bpodcasts?\b|\bsponsored\b|\bsponsor(?:ed)? content\b|\bwhite ?papers?\b|\be-?books?\b|register (?:now|today|here)|join us (?:for|at|on)|\bgiveaways?\b|\bcoupons?\b|\d+% off\b|black friday|cyber monday|\bbest [\w\s-]{0,40}deals?\b|\bdeals? of the (?:day|week)\b|we(?:'|’)re hiring|\bnewsletter\b|\bsubscribe\b"
FEED_MAX_PER_FEED = 30       # newest items kept per feed
TOP_PER_DAY = int(E("SECDASH_TOP_PER_DAY", "15"))   # the Overview lists this many stories per day, best first (Gemini's score, then the local rules); the rest are under the "Unfiltered" button. 0 = no limit
FINANCE_NEWS_MAX = 150       # regulator headlines (BACKGROUND_FEEDS) that are not about security, kept so they never push security news out
# Finance / general feeds keep a headline only if it has a security angle (cyber words, a CVE, fraud, DPDP ...). The regulators below are the exception:
# their circulars are shown as 'background' when you pick a sector, because they matter to a bank's security team even without a cyber word in the title.
BACKGROUND_FEEDS = ["RBI Press Releases", "SEBI"]
# Priority sort: extra points per source (primary vendor / government sources and the best investigative outlets), and per extra outlet that carries the same story.
SOURCE_WEIGHT = {"Project Zero": 6, "Zero Day Initiative": 5, "Talos": 5, "Unit 42": 5, "Palo Alto PSIRT": 5, "NCSC UK": 5, "CERT-EU": 5,
                 "SANS ISC": 4, "Krebs on Security": 4, "BleepingComputer": 4, "The Record": 4, "SecurityWeek": 3, "The Hacker News": 3, "Dark Reading": 3,
                 "Securelist": 3, "Check Point Research": 3, "PortSwigger Research": 3, "Schneier": 2}
# Source reliability shown next to every story (A primary / authoritative, B established press, C unrated or aggregator, D unreliable). Default: derived from SOURCE_WEIGHT above.
# Override any source here, e.g. SOURCE_GRADES = {"Some Blog": "D", "CERT-EU": "A"}. It says how far to trust ONE report from that source, not whether a story is true.
SOURCE_GRADES = {}
CORROBORATION = 3            # priority points for each additional outlet reporting the same story (capped at 3 extra outlets)

# Act now / Watch / FYI (modelled on the decision outcomes of CISA's SSVC: Act, Attend, Track). A story is
#   ACT NOW  when it names a CVE that CISA added to KEV in the last kev_recent_days (an old KEV CVE in a retrospective is only Watch), or hits your stack with a CVE / ransomware,
#            or is a dependency of yours that is known-exploited, has public exploit code or a high EPSS;
#   WATCH    when it matches your stack, has public exploit code, names an older KEV CVE, is carried by several outlets, has a high EPSS, names ransomware,
#            comes from a trusted source with a CVE, or Gemini rated it important;  everything else is FYI. The default "Focus" view shows Act now + Watch. Edit the numbers freely.
TIERS = {"watch_outlets": 2, "watch_epss": 30, "watch_ai": 70, "trusted_source": 4, "kev_recent_days": 45,
         "low_signal_min": 8, "low_signal_ratio": 0.06}   # the last two: the Feeds manager flags a feed as "low signal" when it has >= 8 stories and under 6% reach Act now / Watch

# Feeds manager (header button "Feeds"): addresses typed there are fetched by THIS server, so private / internal addresses (127.x, 10.x, 192.168.x, 169.254.x ...) are refused,
# including through redirects, unless you set SECDASH_FEEDS_ALLOW_PRIVATE=1 (e.g. for an intranet CERT feed on a network you trust).
FEEDS_ALLOW_PRIVATE = E("SECDASH_FEEDS_ALLOW_PRIVATE", "0") == "1"
# Offered under Feeds > Add. Written from memory and NOT confirmed reachable from here: the dialog tests an address before adding it, so a wrong one is caught.
FEED_SUGGESTIONS = [
    ("Google Online Security Blog", "https://security.googleblog.com/feeds/posts/default", "Google's security engineering posts"),
    ("Troy Hunt", "https://www.troyhunt.com/rss/", "Breaches and Have I Been Pwned"),
    ("Graham Cluley", "https://grahamcluley.com/feed/", "Plain-language security news"),
    ("Help Net Security", "https://www.helpnetsecurity.com/feed/", "News, reports and tools"),
    ("Security Affairs", "https://securityaffairs.com/feed", "Daily news and threat reports"),
    ("SentinelOne Labs", "https://www.sentinelone.com/labs/feed/", "Malware and threat-actor research"),
    ("Elastic Security Labs", "https://www.elastic.co/security-labs/rss/feed.xml", "Detection engineering and malware analysis"),
    ("Huntress", "https://www.huntress.com/blog/rss.xml", "Incident write-ups from managed detection"),
    ("GitHub Security Lab", "https://securitylab.github.com/feed.xml", "Vulnerability research in open-source code"),
    ("Cloudflare Security", "https://blog.cloudflare.com/tag/security/rss/", "Attacks seen on the Cloudflare network"),
]

# Repo categories for the chips on Repos & Exploits (id, label, regex on name + description + topics). A repo can belong to several. Edit freely.
REPO_CATEGORIES = [
    ("exploit", "Exploits & PoC", r"exploit|\bpoc\b|\bcve\b|cve-\d{4}|\brce\b|0-?day|vulnerab|metasploit"),
    ("red", "Red team", r"pentest|red.?team|offensive|\bc2\b|post-?exploit|implant|beacon|evasion|payload|shellcode|privilege.?escalation|active.?directory|kerberos"),
    ("malware", "Malware & DFIR", r"malware|ransomware|reverse.?eng|dfir|forensic|\byara\b|threat.?hunt|sandbox|decompil|stealer|rootkit|ghidra"),
    ("recon", "Recon & OSINT", r"osint|recon|scanner|nuclei|fuzz|burp|bug.?bounty|subdomain|enumerat|nmap|shodan"),
    ("detect", "Detection & blue team", r"\bedr\b|siem|sigma|detection|\bsoc\b|blue.?team|honeypot|\bids\b|incident.?response|log.?analysis|threat.?intel"),
    ("ai", "AI security", r"\bllm\b|prompt.?inject|jailbreak|ai.?(?:security|safety|red)|\bmcp\b|guardrail|agentic|model.?scan|adversarial"),
    ("supply", "Supply chain & secrets", r"supply.?chain|\bsbom\b|dependenc|secrets?.?(?:scan|detect)|gitleaks|trufflehog|malicious.?package|typosquat|\bnpm\b|\bpypi\b"),
]
# Words that tag a story. Used for the India / Finance / NBFC filters on the news list. Edit freely (regular-expression fragments, case-insensitive).
INDIA_TERMS = r"india(?:n)?|cert-in|rbi|sebi|npci|upi|aadhaar|aadhar|irdai|meity|dpdp|uidai|bharat|rupee|sensex|nifty|mumbai|new delhi|bengaluru|bangalore|hyderabad|chennai|pune|kolkata|gurugram|noida"
FINANCE_TERMS = r"banks?|banking|nbfcs?|non-banking|fintech|lenders?|lending|loans?|credit (?:card|bureau|score)|upi|payment (?:gateway|aggregator|bank|app)s?|insurance|mutual funds?|stock exchange|sebi|rbi|npci|kyc|micro-?finance|housing finance|swift|atms?|financial (?:services|institutions?|sector)|bfsi"
NBFC_TERMS = r"nbfcs?|non[- ]?banking (?:financial )?(?:compan(?:y|ies)|institutions?)|housing finance|micro-?finance|gold loans?|loan apps?|digital lending|lending apps?|payment aggregators?|prepaid payment instruments?|account aggregators?"
# Sectors you can pick in the news list (id, label, regex). A story is tagged with every sector whose words it mentions; with a Gemini key the model adds its own judgement.
# 'bfsi' and 'nbfc' use the two finance lists above. Add, remove or reword freely.
SECTORS = [
    ("bfsi", "Banking & finance", FINANCE_TERMS),
    ("nbfc", "NBFC & fintech", NBFC_TERMS),
    ("gov", "Government & defence", r"government|ministry|minister|defen[cs]e|military|army|navy|air force|police|court|election|public sector|nic\.in|nodal agency|mha|cert-in|nciipc|critical information infrastructure|aadhaar|uidai|digilocker|e-?governance"),
    ("health", "Healthcare", r"health(?:care)?|hospitals?|pharma(?:ceutical)?s?|medical|patients?|clinics?|diagnostics?|aiims|ayushman|abdm|medical devices?"),
    ("telecom", "Telecom", r"telecom|telco|5g|jio|airtel|vodafone|bsnl|mobile network|sim[- ]swap|spectrum|dot\b|trai\b|isp\b"),
    ("energy", "Energy & utilities", r"energy|power (?:grid|plant|sector)|electricity|oil|gas|pipeline|utilit(?:y|ies)|nuclear|solar|refiner(?:y|ies)|scada|\bics\b|smart grid|ntpc|ongc"),
    ("it", "IT & software", r"software|saas|cloud|developers?|it services|it sector|tcs|infosys|wipro|hcl|tech mahindra|open[- ]source|supply chain|npm|pypi|github|data cent(?:er|re)s?"),
    ("retail", "Retail & e-commerce", r"retail|e-?commerce|flipkart|amazon|myntra|zomato|swiggy|bigbasket|marketplace|online shopping|consumers?"),
    ("edu", "Education", r"universit(?:y|ies)|schools?|colleges?|students?|education|edtech|iit\b|nta\b|exam"),
    ("mfg", "Manufacturing & transport", r"manufactur(?:ing|ers?)|factory|industrial|automotive|automobile|aviation|airlines?|airports?|railways?|shipping|ports?|logistics|supply chain"),
]

# Gemini (optional): set GEMINI_API_KEY. See the README for what is sent to Google (public headlines, and search/brief text only when YOU press the AI button).
GEMINI = {
    "key": GEMINI_KEY,
    "enabled": E("SECDASH_AI", "1") == "1",
    "base": E("SECDASH_GEMINI_BASE", "https://generativelanguage.googleapis.com/v1beta"),
    "models": {"lite": E("GEMINI_MODEL_LITE", ""), "flash": E("GEMINI_MODEL_FLASH", ""), "pro": E("GEMINI_MODEL_PRO", "")},   # empty = the newest of each tier, found through the API
    "triage": E("SECDASH_AI_TRIAGE", "1") == "1",          # check every new headline: is it security news, about India, which sector
    "gate": E("SECDASH_AI_GATE", "1") == "1",              # THE GATE: a news story appears in the feed only after Gemini has judged it worth reading. Until then it waits (nothing is shown unchecked). Needs a key; with no key the feed is shown unfiltered and says so
    "gate_hours": int(E("SECDASH_AI_GATE_HOURS", "168")),    # Gemini scores stories from the last this-many hours (168 = the whole 7-day window), and the ones that arrive after. An older, never-scored story is not ranked: it is listed under Unfiltered and costs no tokens
    "gate_min_score": int(E("SECDASH_AI_MIN_SCORE", "20")),   # Gemini rates every story 0-100; only the day's best TOP_PER_DAY are listed, the rest sit under "Unfiltered". Below this score a story is also marked "held back" there (never deleted). Was 40 before 3.11: ranking now does the sorting, so this only marks the dross
    "trusted": [s.strip() for s in E("SECDASH_AI_TRUSTED", "The Hacker News,BleepingComputer,Krebs on Security").split(",") if s.strip()],   # TRUSTED OUTLETS: stories from these feeds (names exactly as in FEEDS) skip the gate: shown at once, never held back and never hidden by a low score. Set to "" to put every outlet behind the gate.
    "trusted_score": E("SECDASH_AI_TRUSTED_SCORE", "1") == "1",   # trusted outlets are still SCORED by Gemini so they rank fairly among the day's top stories (a few headlines a day: cheap). Never hides them. "0" = not sent, they rank by the local rules only
    "triage_batch": 30,                                    # headlines per request
    "triage_backlog": 240,                                 # at most this many unchecked headlines per pass (newest first)
    "triage_daily": int(E("SECDASH_AI_TRIAGE_DAILY", "120")),   # headline checks: at most this many requests a day (about 3,600 headlines), on the lite pool only (never the strong / everyday pools that searches use)
    "triage_min_batch": 10,                                # wait until this many new headlines have piled up (or 10 minutes passed): fewer, fuller requests
    "web": E("SECDASH_AI_WEB", "1") == "1",                # the AI summary may search the open web with Google Search (Gemini 'grounding'). Google offers this only on billing-enabled keys: on a free key the first try is refused and it is switched off for 6 hours (no harm, the summary still works from the dashboard's results)
    "web_daily": int(E("SECDASH_AI_WEB_DAILY", "150")),    # at most this many web-searching summaries a day. Your own cap: keep it at or under what AI Studio shows for your key. If Google refuses sooner the app falls back by itself
    "pro_over_tokens": 12000,                             # summaries bigger than this (about 48 KB of text) go to Pro, or when you press "Deeper (Pro)"
    # ── model pools and quotas (3.14) ── Google counts requests per minute (RPM), tokens per minute (TPM) and requests per day (RPD) per PROJECT and per MODEL; the day resets at midnight Pacific time.
    # Secdash keeps its own books per model, skips a model that is used up / rate-limited / refused without sending anything, and believes Google's 429 over its own count. The numbers below are in ai.py
    # (DEFAULT_LIMITS, from AI Studio's rate-limit page, free tier, Nov 2026). Change them when your plan changes: in config_local.py  GEMINI_LIMITS = {"gemini-3.6-flash": {"rpm": 10, "tpm": 1000000, "rpd": 500}}
    # (the key is the model family name; the exact model id is found through the API). Pools, best first, same way:  GEMINI_POOLS = {"flash": ["gemini-3-flash", "gemini-2.5-flash"]}  (any of "pro", "flash", "lite")
    "limits": _obj("GEMINI_LIMITS") or {},
    "pools": _obj("GEMINI_POOLS") or {},
    "default_limit": {"rpm": 5, "tpm": 250000, "rpd": 20},   # for a model you name that is not in the table: the strictest usual free-tier numbers
    "bulk_keep": 0.3,                                      # headline checks never use the last 30% of a model's day: it stays for people's searches that fall back to it
    "max_wait": 8,                                         # seconds a request may wait for a model's per-minute window before the next model is tried instead
    "no_web": ["gemma"],                                   # models that cannot use the Google Search tool (matched by name)
}

GITHUB = {
    "term_groups": [   # each group = one search (max 6 terms, OR-ed). Add your own.
        ["exploit", "poc", "cve", "vulnerability", "rce", "0day"],
        ["pentest", "red-team", "redteam", "offensive-security", "c2", "post-exploitation"],
        ["malware", "ransomware", "malware-analysis", "reverse-engineering", "dfir", "threat-hunting"],
        ["osint", "recon", "nuclei", "fuzzing", "burp", "bug-bounty"],
        ["edr", "siem", "detection-engineering", "sigma", "yara", "ctf"],
        ["llm-security", "prompt-injection", "jailbreak", "ai-security"],
    ],
    "rising_days": 14,
    "active_days": 7,
    "trending_langs": ["python", "go", "rust", "c", "javascript", "shell"],
}

# Package check (Packages tab): upload a package.json / lock file / requirements.txt / list and validate it.
PACKAGE_CHECK = {
    "max_packages": 3000,
    "osv": {"enabled": True},        # free, no key. Includes OpenSSF malicious-package (MAL-) advisories for npm, PyPI, Maven, Go, NuGet, RubyGems, crates.io
    "aikido": {                      # free public malware lists (npm + PyPI) that Aikido publishes for its open-source Safe Chain tool. Check Aikido's terms for commercial use.
        "enabled": True,
        "base": E("SAFE_CHAIN_MALWARE_LIST_BASE_URL", "https://malware-list.aikido.dev"),   # point at an internal mirror if your network blocks it
        "max_entries": 300000,       # memory guard: about 1 KB per entry while the list is loaded. A free 512 MB host copes with this; the scan reports an error above it
    },
    "socket": {                      # Socket free plan = 1 API token, 500 quota units/hour; one batch call (up to 1024 packages) costs 100 units = 5 calls/hour
        "token": K("SOCKET_API_TOKEN"),    # create at socket.dev -> Settings -> API tokens, scope "packages:list"
        "org": K("SOCKET_ORG"),            # your organisation slug (the name in your Socket dashboard URL)
        "calls_per_hour": 4,                   # self-imposed guard, keeps one call of headroom under the free plan's 5
        "min_severity": "high",                # Socket alerts below this only appear in the details and never change a verdict: critical/high, middle or low
    },
    "osm": {                         # OpenSourceMalware: community malware database. Free plan = 60 requests/min and 2000/day, one call per package name.
        "token": K("OSM_API_TOKEN"),       # opensourcemalware.com -> Settings -> API Tokens. Starts with "osm_". Their docs say free data is for non-commercial use: check the Terms for corporate use.
        "max_per_scan": 150,                   # calls per upload (about 3 minutes at 50/min). Answers are cached 24 h, so scanning again continues where it stopped
        "daily_budget": 1800,                  # self-imposed guard under the free plan's 2000 per rolling 24 h
        "per_minute": 50,                      # pacing, under the free plan's 60
    },
}

# Malicious-package database: Secdash downloads every malicious-package advisory for these ecosystems into a SQLite file on the server (pkgdb.py),
# keeps it fresh, lets you download it, and checks uploaded package lists against it first (no per-package API calls).
PKGDB = {
    "enabled": E("SECDASH_PKGDB", "1") == "1",                      # SECDASH_PKGDB=0 switches it off (e.g. on a very small host)
    "ecosystems": [x.strip() for x in E("SECDASH_PKGDB_ECOS", "PyPI,npm").split(",") if x.strip()],   # OSV directory names: npm, PyPI, crates.io, RubyGems, NuGet, Go, Maven
    "osv_base": E("SECDASH_PKGDB_OSV_BASE", "https://storage.googleapis.com/osv-vulnerabilities"),   # OSV's public bulk export; point at a mirror if your network blocks Google Cloud Storage
    "aikido": True,                      # also load Aikido's public malware lists (npm + PyPI) into the same database
    "check_hours": 6,                    # look for new advisories this often (only the changes are downloaded)
    "full_days": 7,                      # rebuild from the full export at least this often
    "max_download_mb": 700,              # refuse a bulk file bigger than this (protects a small host's disk)
    "max_entries": 600_000,              # refuse an export with more files than this (memory guard: the zip's file list is held in RAM)
}

def _packages(spec):   # env SECDASH_PACKAGES="PyPI:django@4.2.1,npm:@scope/pkg@1.0.0,Maven:org.x:y@1.0" -> the list format below
    out = []
    for item in (x.strip() for x in spec.split(",")):
        eco, _, rest = item.partition(":")
        if eco and rest and rest.rfind("@") > 0:
            name, _, ver = rest.rpartition("@")
            out.append({"name": name, "ecosystem": eco, "version": ver})
    return out
PACKAGES = _packages(K("SECDASH_PACKAGES", ""))   # your own dependencies, checked against OSV.  Or write the list here: {"name": "django", "ecosystem": "PyPI", "version": "4.2.1"}

# ── your stack and how things are ranked ──────────────────────────────────
KEYWORDS = [k.strip().lower() for k in K("SECDASH_KEYWORDS", "wordpress,php,exchange,fortinet,citrix,vmware,log4j,openssl,linux kernel").split(",") if k.strip()]   # "My stack" filter; env: comma-separated
STACK_BOOST = 15
# Vendors / products / technologies recognised in titles so related items link up in the graph.
TECH_TERMS = [
    "microsoft", "windows", "exchange server", "microsoft exchange", "sharepoint", "active directory", "microsoft office", "office 365", "outlook", "azure", "entra",
    "linux", "linux kernel", "android", "macos", "chrome", "firefox", "safari", "microsoft edge",
    "fortinet", "fortigate", "fortios", "palo alto", "pan-os", "cisco", "juniper", "sonicwall", "big-ip", "checkpoint",
    "citrix", "netscaler", "vmware", "esxi", "vcenter", "ivanti", "connect secure", "veeam", "solarwinds", "progress software", "moveit",
    "apache", "nginx", "tomcat", "struts", "openssl", "openssh", "log4j", "spring boot", "spring framework", "spring4shell", "php", "wordpress", "drupal", "joomla",
    "jenkins", "gitlab", "github", "atlassian", "confluence", "jira", "docker", "kubernetes", "terraform",
    "oracle", "mysql", "postgresql", "mongodb", "redis", "elasticsearch",
    "aws", "google cloud", "cloudflare", "okta", "npm", "pypi", "chatgpt", "openai", "copilot",
]
# Product names that are also ordinary words or short acronyms: matched only with exactly this capitalisation, so "slack" or "ios" in a sentence is not a product.
TECH_TERMS_EXACT = ["Slack", "Zoom", "SAP", "iOS", "F5"]

TRIAGE_STATUSES = ["New", "Investigating", "Escalated", "Mitigated", "Ignored"]
ALERTS = {"webhook": E("SECDASH_WEBHOOK", ""), "min_priority": 70}   # Slack / Teams / Discord incoming webhook URL
