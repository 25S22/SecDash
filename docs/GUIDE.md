# SecDash guide

## 3.19.0

- Dashboard: news first; the threat pulse block is at the bottom.
- Ransomware: claims from ransomware.live and RansomLook are merged into a local archive (`.secdash_victims.sqlite`), with a monthly backfill. Settings: `RANSOM_DAYS`, `RANSOM_SHOW`, `RANSOMLOOK_URL`.
- Companies (key `9`): a watchlist checked automatically, and one-off research. Seed it with `SECDASH_WATCH="Acme:acme.com; Initech"`.

Self-hosted security dashboard: Python backend, browser UI, no build step. With **no Recorded Future key** there is no Recorded Future tab, option or lookup anywhere (it is added to the page only when a key is configured). Seven tabs (the Globe tab is described under *New in 3.9*, the Graph tab under *New in 3.6*):

1. **Overview**: the news list (one two-line card per story, only what Gemini kept from the last 7 days). **The main list is the global security feeds only** (BleepingComputer, The Hacker News, Krebs, SecurityWeek, Dark Reading, The Record, Talos, Unit 42 and so on). India and finance feeds stay out of it until you choose an **India** toggle or a **sector chip** (banking & finance, NBFC & fintech, government & defence, healthcare, telecom, energy, IT, retail, education, manufacturing & transport; pick one or several); a small note says how many are held back. Quality over quantity: the same story from several outlets is **one row** (the best source leads, the others are listed under it and push it up the Priority sort), promotions, webinars, podcasts and deals are dropped, and finance / general-news feeds keep only headlines with a security angle (regulator circulars from RBI and SEBI are the exception and show as *background* under a sector). Drag a node and its neighbours follow like rubber bands; scroll to zoom, double-click a CVE or technology to search it.
1b. **Globe**: a spinning heat globe; choose countries or regions to read all the security news about them (see *New in 3.9*).
2. **Repos & Exploits**: GitHub trending / rising / active security repos, exploits in the wild (CISA KEV), public exploits (Exploit-DB), fresh PoCs, advisories.
3. **Threats**: IOCs & C2, ransomware victims (with an **India** filter and top-group chips) and breaches, side by side.
4. **Packages**: a **malicious-package database** kept on this server (every OpenSSF/OSV `MAL-` package for npm and PyPI plus Aikido's lists), downloadable as SQLite (.gz) or CSV and usable offline (`python pkgdb.py check ...`); a name lookup; and the package check: upload `package.json`, `package-lock.json`, `requirements.txt`, `Pipfile.lock`, `poetry.lock`, or paste a list. Each package gets one verdict (MALWARE, HIGH, MEDIUM, LOW, UNKNOWN, CLEAN). "My dependencies" appears here when you have any.
5. **Search**: one keyword fans out to the live feeds, **open-web news** (Google News, so a company name finds its breach / fraud stories even when no security feed covered it), **ransomware.live** (victims claimed on leak sites), GitHub, NVD, Exploit-DB, CISA KEV, GitHub Advisories, OSV and Hacker News; results stream in and become a navigable graph. Matching is by whole words, duplicate stories are shown once, and the sources collapse into one line. An IP address gets Shodan InternetDB + GreyNoise.

**Status** (header button): every source, every news feed, the package database and the AI, with a red dot when something is failing. The strip at the bottom of the page appears for a few seconds after loading and after Refresh, then fades.

**Gemini (optional)**: set `GEMINI_API_KEY`. Headline checks run in the background on the fast pool only (hide promotions, add India / sector tags, score): capped at `triage_daily` (default 120) a day, 30% of that pool is kept for searches, and they step aside when a search was turned away. **AI summary** on the Search tab and in the Brief runs only when someone presses the button. The search summary works even when the dashboard found nothing: it uses the dashboard's results if there are any, adds open-web headlines, and, on a billing-enabled key, lets Gemini search the web itself (Google Search grounding). The request goes to the pool that suits it (strong for big inputs, **Deeper** and the brief; everyday for the rest) and walks the models of the pools by the quota they have left (see *Gemini pools* below); Google gives Pro and Search grounding only to billing-enabled keys, so on a free key those are refused once, skipped for six hours and the answer comes from Flash. If the AI is off, out of quota or failing, nothing else changes. See "Gemini" below for what is sent to Google.

## Run it on this computer only (3.12): `run_local.bat`

Double-click **`run_local.bat`** (Linux/macOS: `./run_local.sh`). No password, no access code: the browser opens straight on the dashboard at `http://127.0.0.1:8590`. It listens on this computer only (other machines cannot reach it, and web pages in your browser cannot talk to it from other sites).

**Keys (one place)**: copy `config_local.example.py` to `config_local.py` and fill in what you have: Recorded Future, VirusTotal, Gemini, GitHub, abuse.ch, GreyNoise, NVD, ransomware.live, Socket, OpenSourceMalware, plus `SECDASH_KEYWORDS` (your stack) and `SECDASH_PACKAGES`. The names are the same as the Render environment variables. (Pasting into `config.py` also works, but then the commit guard applies; see below.) `config_local.py` is in `.gitignore`. **Do not commit or push `config.py` after pasting real keys**; use `config_local.py` for that.

- **Getting the local copy from Render**: on the hosted dashboard open **Status** and press **Download secdash.zip** (you must be logged in with the access code). The zip is built from the code that is running there and holds **no keys and no data** (`.env`, `secrets.*`, `config_local.py`, saved state are never included, and a key typed into `config.py` is blanked). Unzip it, copy `config_local.example.py` to `config_local.py`, add your Recorded Future key, run `run_local.bat`. The hosted copy stays password-protected and has no Recorded Future; only your own computer does.
- **No RF key → no Recorded Future anywhere**: no tab, no option, no card, no lookup, no wording in the page. Push that to GitLab or Render and it is exactly the same dashboard as before.
- **RF key set → a Recorded Future tab** (key `8`): your alerts from the last 7 days (New / Pending / Resolved, rule, RF's own AI insight, entities) and, beside them, the documents RF matched (the "news" behind your alerts). Refreshed every 10 minutes.
- **Search any IP, domain, file hash, URL or CVE** → one summary card with a verdict and who flagged it, then a section per platform: Recorded Future (risk score, rules fired, evidence), VirusTotal (if `VT_KEY`), GreyNoise, Shodan InternetDB and the local IOC feeds. A platform that fails or has no key is named, never counted as "clean". Private/internal addresses are never sent out. Answers are cached for an hour so repeat searches cost no quota; `RF["lookups_per_hour"]` guards your RF quota.
- **Gemini never sees any of it.** Alerts, RF documents, RF enrichment and the other platforms' answers are kept in a separate store and are not in the news list that Gemini ranks. The AI summary button refuses IPs, hashes and URLs. (The test suite checks every request sent to Gemini for alert text, evidence and keys.)
- On an internet-facing deployment (`SECDASH_PUBLIC=1`) Recorded Future stays off even if a key is set, so its data is not published; override with `SECDASH_RF_ALLOW_PUBLIC=1` only if you know why.

## 3.18.1

- Fixed: the facts under VirusTotal, GreyNoise and the other platform answers (and the evidence list on a CVE page) appeared in a huge font after 3.18, because a new dashboard class shared their name. The dashboard now uses its own names. The platform answers also line up on one grid: provider, verdict chip and headline in fixed columns, facts indented under the provider name, and a stacked layout on phones.

## New in 3.18: a bolder look, and fewer places to look

- **Four places in the header:** Dashboard, Explore, Globe and Search. **Explore** holds Graph, Exploits & repos, Threats and Packages as sub-views (counts on the tabs). Their addresses (`#graph`, `#intel`, `#threats`, `#packages`) and the number keys 1-7 work as before, so old links still open the right view.
- **Dashboard hero:** the number of stories that need action now, a seven-day chart (act-now part highlighted), and five counters: in the wild, ransomware, indicators, breaches and your stack (click one to open it). Everything is counted from the items already loaded; nothing is estimated. A side rail lists the hot CVEs, the ransomware leaders and the newest exploited vulnerabilities.
- **Colour:** the surfaces are now closer to true black and grey, and the accent is vivid: the active place, the primary button and the key counter are solid colour, with a glow, instead of a faint tint. The six colour schemes were brightened to match, and the light theme follows. Contrast is checked by `tools/build_accents.py`.
- **Phones:** the four places become a bottom tab bar with icons.

## New in 3.17.1: colour schemes and angular light

- **Six colour schemes** in a palette menu next to the sun/moon button: **Violet** (default), **Plum** (deeper purple-black), **Graphite** (grey with a silver-lilac accent), **Ember** (charcoal and copper), **Jade** (charcoal and green) and **Rose** (wine and pink). Each has a dark and a light form, so the sun/moon switch and the scheme are independent. Both choices are remembered on this device.
- **Angular (conic-gradient) light:** a faint fan of light from the top-right corner, hairline panel borders that catch light at two corners and sweep slowly when you hover a panel, the same on the active tab, the primary button and the two header buttons. It stops for visitors who ask for reduced motion.
- The schemes are generated by `tools/build_accents.py`, which also checks contrast (text 7:1, small grey text 4.5:1, button text 4.5:1) and refuses any blue. Run it after changing a colour; it rewrites the marked block in `static/app.css`.

## New in 3.17: a deeper black-and-violet look, and a light theme

- **Dark (default).** Near-black obsidian surfaces with faint borders and dark glass panels. Violet is a quiet accent only: soft ambient light at the edges of the page, the active tab, and the primary button. No neon, no heavy gradients. The login page matches.
- **Light.** A crisp white/off-white theme with dark charcoal text, the same violet family adjusted for light backgrounds, and soft shadows instead of glows.
- **Switch.** The sun/moon button at the right of the header. It is a real button (keyboard and screen-reader friendly, with a label that says what it will do), the colours fade over about half a second (instant if your system asks for reduced motion), and the choice is remembered on this device. The graph and globe recolour with it.
- Layout and content are unchanged. On phones the page tabs move to a bottom bar.
- The older colour themes (Dusk, Ember, Orchid, Jungle, Classic) were removed; anyone who had picked one now starts on Dark.

## New in 3.16: indicators you can hunt with, better filtering, and the Dusk look

**Where to find indicators for a CVE (and why most have none).** No source maps CVEs to indicators, because indicators belong to malware and campaigns. What does hold up: reporters on abuse.ch tag samples and URLs with the CVE id. For a CVE the map now asks **ThreatFox and MalwareBazaar by exact tag** and lists only rows whose own tags contain that id. Every row has a *Why it is listed* line. Most CVEs have no tagged indicators; the panel says so instead of filling the gap with a group's list.

**Less noise (all counted, never silently dropped, one click on *Show hidden*):**
- addresses that can never be an attacker's server (private, reserved), well-known public DNS resolvers, and **research sinkholes**;
- a bare domain that is one of the 10,000 most-used websites, and hashes of empty or well-known harmless files (from the [MISP warninglists](https://github.com/MISP/misp-warninglists), snapshot in `static/vendor/benign/benign.json`, refresh with `python tools/build_benign.py --download`);
- network indicators not seen for 180 days (file hashes never expire), and ThreatFox confidence under 75.

Matching is exact: `evil.github.io` is not hidden because `github.io` is popular, and a payload URL on a popular site is kept with a warning to hunt the full address. Cloud and CDN ranges are deliberately not used, because criminals rent from them.

**Hunt tab.** The indicators on screen, as copy-ready queries for Defender / Sentinel (KQL), Splunk (CIM), Elastic (ECS), a **STIX 2.1** bundle, or plain lists. Values go into a query only if they are strictly a plain address, domain, URL or hash (a quote, pipe or newline would otherwise let an outside value change a query), and the rest are skipped and counted. The tab credits and links the free projects worth adding next: Bert-JanP's [Hunting Queries & Detection Rules](https://github.com/Bert-JanP/Hunting-Queries-Detection-Rules) and [Open Source Threat Intel Feeds](https://github.com/Bert-JanP/Open-Source-Threat-Intel-Feeds) (both BSD-3), SigmaHQ, MISP, CTID and abuse.ch.

**Left out on purpose.** The community C2 feeds from that list (for example C2IntelFeeds) label entries "Possible ... C2" and include legitimate fronting domains, so they are not used. The newer URLhaus bulk API is not used because its request format could not be verified.

**Dusk.** The default look (login page included) is now dusty purple on charcoal. Everyone lands on it once; the swatches in the header still switch to Ember, Orchid, Jungle and Classic, and later choices are kept.

## New in 3.15: the threat map (search a name or a CVE, see techniques and indicators together)

Search a ransomware group, malware family, actor or a CVE and a **Threat map** panel opens above the results. It joins what the dashboard already has to MITRE ATT&CK. It uses no AI, and every link names where it came from.

| you search | the map shows |
|---|---|
| a group, tool or malware name (`lockbit`, `apt41`, `qakbot`, `akira`) | the ATT&CK matrix with its techniques highlighted (its own `●`, and techniques only its tools use `○`), a tactic-ordered flow, the indicators the abuse.ch platforms label with that family, and CVEs that headlines name together with it |
| a CVE | the exploitation → immediate result → what follows chain (the Center for Threat-Informed Defense's CVE mapping), and ThreatFox indicators tagged with exactly that CVE |

**How it keeps junk out (the rules, all tested in `tests/test_intel.py`)**

- **Whole names only.** `nemesis` matches nothing in ATT&CK, so no technique is shown. CosmicDuke (alias *NemesisGemina*) is listed as a look-alike that was *not* used. `lockbit` means the family: every LockBit version, matched as the name plus a number. A fragment (`cobalt`, `bit`) matches nothing.
- **Indicators are the platform's own label.** ThreatFox and MalwareBazaar are asked for the family, and a row is kept only if its label equals the name searched. A fuzzy answer from their side is thrown away. ThreatFox confidence under 75 is counted but hidden until you ask. Nothing is attributed by being close in time or address.
- **A CVE is not attributed to an actor.** A headline naming both is shown as a *lead*, with the headline. The CVE's own techniques sit in a separate layer, off by default, and are never merged into the group's list.
- **The flow is ATT&CK's order of tactics, not a story** (the page says so). Tactics come from the data (v20 has 15, with Stealth and Defense Impairment), none are hard-coded.
- Indicators are shown defanged (`hxxp`, `[.]`) and are never links. Copy defanged, copy raw and CSV are offered. A reporter's reference link is shown only if it is https and not a hidden-service address. ransomware.live is used only as a name record and a link to its public page, never a leak-site address.
- Nothing from the map is sent to Gemini or any other service.

**What you need.** The technique data is bundled (`static/vendor/attack/attack.json`: ATT&CK v20.1 and the CTID KEV mapping of 2025, 419 CVEs). Indicators need your free `ABUSECH_AUTH_KEY`; without it the map still shows techniques, plus the Feodo entries already on the dashboard, and says what is missing. Refresh the snapshot with `python tools/build_attack.py --download` (needs internet).

**Limits, stated plainly.** Only CVEs in the CTID mapping get techniques (the map says so for the rest; nothing is guessed from the description). ATT&CK lists techniques *known to be used*, not everything an actor does. ThreatFox keeps indicators for six months. The live abuse.ch and ransomware.live answers were tested with stand-ins, not the real services.

## New in 3.14.1: Gemini location errors, settings that survive a sleep, a Shut down button

**Gemini "User location is not supported".** Google decides this from the network address the request comes from (the machine running Secdash), not from your key or where you sit. Before, Secdash treated it like a problem of one model and tried all of them on every search. Now the first refusal stops everything for 30 minutes (no request is wasted, no model is blamed), Status shows Google's own words, **Test Gemini now** explains whose decision it is and what helps, and the news gate opens: while Gemini is not answering (a location refusal, or 30 minutes of failures) every headline is shown without AI ratings instead of being held back, and it closes again by itself when Gemini works. Secdash does not and will not route around the restriction. What helps: run the local copy on your own network (Google sees your own address), or create the hosted service in another Render region (Oregon, Ohio, Virginia; a region cannot be changed on an existing service) and see whether Google accepts that address. Not provable from here: I cannot see which of Google's rules your server's address hits.

**Keep the settings.** Feed choices (on, off, edited, added), muted words and hidden stories are saved on the server and shared by everyone who opens it; every connected browser picks a change up within 10 seconds. But a free Render instance has no disk and sleeps after 15 minutes, so they were lost at each sleep. Set three variables (Render: Environment; local: `config_local.py`) and the settings are also copied to a small private store you own, read back at every start, and read again every minute, so several copies of Secdash that use the same store (the hosted one and the one on your laptop) keep the same feed settings (the newest change wins):
- `SECDASH_REMOTE_KIND=upstash`, `SECDASH_REMOTE_URL=https://xxxx.upstash.io`, `SECDASH_REMOTE_TOKEN=...`: a free Redis database at upstash.com (use its REST URL and REST token), or
- `SECDASH_REMOTE_KIND=gist`, `SECDASH_REMOTE_URL=<gist id>`, `SECDASH_REMOTE_TOKEN=...`: a SECRET GitHub gist (create it with any one file) and a token that has only the gist permission.
Settings changes are saved at once; the rest of the state (notes, Gemini's headline verdicts) at most every 5 minutes and when the instance is stopped (SIGTERM). The store holds no API key, no access code and no Recorded Future data, and the token is never shown or logged. **Status → Where your settings are kept** shows whether it works. Not proven against the real services (no internet here): the exact Upstash and GitHub replies; the code follows their documented REST calls and is tested with a stand-in.

**Shut down button** (header, red). After a confirmation it stops the site for everyone: every open browser shows "Secdash was shut down" within 10 seconds and stops asking the server, all background work (feeds, Gemini, packages, Recorded Future) pauses, and every request except `/healthz` gets 503. Opening the address again (after 20 seconds) starts it; on a free Render plan the instance also really sleeps after 15 minutes without a visit and wakes at the next one. The process itself is not ended on the hosted copy, because Render would restart a process that exits straight away instead of waiting for a visit. On the local copy the button is called **Quit** and ends the program. Anyone signed in can press it (3 times an hour at most per address); `SECDASH_SHUTDOWN=0` removes it. Note that the health check (`/healthz`) keeps answering, so an uptime pinger that calls it will keep a free instance awake.

**Model table (Dec 2026)** updated from your list: Gemini 2.5 Flash is not in it any more and was dropped from the everyday pool; Gemini 3.1 Pro, Gemini 4 Neon / Carbon / Argon and the image, audio, live and Genie models are at 0 and are not used; the Decisions API and embeddings are still not used.

**Business Standard** (Finance and Markets) feeds are removed. A saved setting that mentions them is ignored.

## New in 3.14: the few-files version (`tools/make_bundle.py`)

For a computer where you can only copy text out of GitLab, not download. `python tools/make_bundle.py` writes `dist/` with **three files that carry the whole program as plain text** (`secdash.py` ≈370 KB, `secdash_web.txt` ≈270 KB, `secdash_data.txt` ≈510 KB) plus a README and `.gitignore`. Nothing is compressed or encoded: each line of every real file is stored as a line starting with `#|`, so it can be read and diffed. `python secdash.py` checks every embedded file against its SHA-256 (a cut-off or edited copy is named and refused; Windows line endings, a BOM and stripped trailing spaces are tolerated), unpacks them into `.secdash/app`, creates `config_local.py` on first run, makes a private virtual environment only if requests / feedparser / cachetools are missing (`SECDASH_FORCE_VENV=1` forces it), and starts local mode. `--verify` checks the copy and stops. Stopping the launcher stops the dashboard. Tested: byte-for-byte equality with the sources, a real start, the venv path with a real pip install, the pip-failure message, and 13 kinds of damaged or forged copies (`tests/test_bundle.py`). Not tested: Python 3.9 specifically, and Windows (the launcher uses only portable calls, but it was run on Linux).

## New in 3.13: Gemini diagnostics, ransomware case files, RF checked against its published API

**If Gemini calls fail in Search (while news still gets rated).** The news rating uses the cheapest model; Search and the Brief use Flash/Pro and, for the web part, Google Search grounding, which Google can refuse separately (free-tier keys, retired model names, changed request fields). What changed: a 400 is no longer treated as fatal, a rejected thinking/temperature/JSON setting is retried once without it, when the newest model of a tier is refused the previous one is tried, and a refusal of one model is remembered for minutes (a plan-level refusal for longer) instead of switching the whole tier off. To see Google's exact reply: **Status → AI → Test Gemini now**, or `python run.py --check-ai` (`run_local.bat --check-ai`). It lists each model and each task with the result, and the last error is shown on Status. It cannot be proven from here without your key: if it still fails, send the Test Gemini output (it contains no key).

**Ransomware case file.** Open any ransomware claim (Threats, or Globe after choosing a country: **case file** button) to see: the claim, a reminder that it is a claim, victim site, sector, infostealer flag, press and ransomware.live links, and **About the group** from ransomware.live's free API. With `RANSOMWARE_LIVE_API_KEY` (PRO) it adds this victim, group profile, indicators, ransom notes and negotiations. **Summarise with AI** (needs Gemini) writes what happened, the group, likely impact and what to do. Notes:
- Gemini is given only the victim, group, country, sector, ransomware.live's public description and the free public group profile. Never ransom notes, negotiations, indicators, Recorded Future data or anything your team typed.
- Leak-site (.onion) and plain-http addresses are never shown or linked; only https links are kept.
- The PRO endpoints follow ransomware.live's published paths, but their JSON field names are not documented, so the page shows whatever comes back in a generic readable form. A section your plan does not include is shown as a sentence. This is verified with a fake server only, not against the live PRO API.
- Results are cached for 6 hours (the free API allows about 1 request a minute per endpoint).

**Recorded Future** was re-checked against RF's published definitions (alerts `/alert/v3`, enrichment `/v2/{type}/{id}`, `X-RFToken`): up to 1000 alerts per request, portal link and review status, RF's own AI insight and risk summary, and a step-by-step narrowing of the field list if RF answers 400. Still not run against the live service from here.

## Is it safe to run on my computer? (3.12.2)

`python tests/test_local_security.py` starts the real program and attacks it; it runs with the other suites. What it checks, in plain words:

- **Reachable from this computer only.** Local mode forces the listener onto 127.0.0.1 even if `SECDASH_HOST=0.0.0.0` is set (the test connects to the machine's own network address and is refused). On Windows the port is taken exclusively, so no other program can share it.
- **A web page in your browser cannot use it.** Requests whose `Host` is not localhost (DNS rebinding), that come from another website or another local port (`Origin`, `Sec-Fetch-Site`), or that lack the dashboard's own header on a POST are refused; there are no CORS headers. The page's policy allows no inline script, loads and contacts nothing from other sites, and cannot be framed.
- **No password, so on a shared computer use the lock.** Another program or another user logged in to the same computer *could* open `http://127.0.0.1:8590` in the default mode. On a shared machine (RDP server, terminal server, a PC others log in to) enable the lock: in `run_local.bat` remove `rem ` before `set SECDASH_LOCAL_LOCK=1`. The program then prints a random one-time link and opens it in your browser; nobody else gets in, and you still type nothing.
- **Keys.** Never printed, never saved to disk, never in any page or API answer, never in the zip, and never forwarded if a platform redirects to another host. The Recorded Future token is sent only over HTTPS and only to the address in `RF["base"]`. A key typed into `config.py` is reported at start-up *by name*. To make sure you can never publish one by accident: `cp tools/pre-commit .git/hooks/pre-commit` (Windows: copy it to `.git\hooks\pre-commit`). The commit is then refused if `config.py` holds a key or `config_local.py` / `secrets.*` / `.env` is staged. Safest of all: keep keys in `config_local.py` only.
- **Hostile data.** Alert titles, forum snippets, platform answers and links come from attackers. Markup is removed on the server, only `https` links are kept, and the page escapes everything again (tested by forcing raw `<script>`/`<img onerror>` into every field: nothing ran).
- **Nothing hidden in the program.** The tests fail if the code gains `eval`/`exec`/`pickle`/`subprocess`/`os.system`/registry/mail/FTP/raw sockets, if TLS checking can be switched off other than by your own setting, or if it can contact any address that is not on the reviewed list below. The page itself loads no script, font, image or tracker from any site.

**What leaves your computer** (nothing else; there is no telemetry, update check or analytics):
- News and exploit feeds, GitHub, NVD, CISA, OSV, abuse.ch, ransomware.live, HIBP, Google News and the other sources listed in Status: they receive an ordinary request from your IP address.
- **Searching an IP, domain, file hash, URL or CVE** sends that indicator, and only that, to the platforms you have set up: Recorded Future (key), VirusTotal (key), GreyNoise, Shodan InternetDB. Private/internal addresses are never sent. Searching is a lookup only: nothing is uploaded or submitted for scanning. If an indicator is itself confidential, do not search it: the platforms log what they are asked.
- **Gemini (only if you set a key)**: public news headlines; search / brief / expert text only when you press the AI button. Never Recorded Future alerts, RF documents, any platform's answer, or an IP, hash or URL.

**Installing**: the first run downloads three libraries (`requests`, `feedparser`, `cachetools`) from PyPI into a private `.venv` inside this folder. Use a network you trust, and pin versions if your policy requires it.

**What no tool can promise**: if malware already runs as you on this computer it can read anything you can, including `config_local.py`. Keep the folder in your own user profile, not in a shared or synced folder (OneDrive/Dropbox/GitLab working copy), and use a key with only the access you need. Rotate any key that was ever typed into a file you pushed.

## Run it

**Windows**: install Python 3.9+ from python.org, then double-click `run.bat`. (First start creates `.venv` and installs the libraries.)
**Linux / macOS**: `./run.sh`
**Any OS**: `pip install -r requirements.txt && python run.py`

The terminal prints a link and an access code. Keys are optional: Windows `copy secrets.example.bat secrets.bat` and edit; Linux/macOS put `export NAME=value` lines in `secrets.env`; or edit `config.py`.
Check what your network allows: `python run.py --doctor`

## Use it from your phone or another network, from your own machine

Running it on your own computer keeps every key on that computer: the keys sit in environment variables, the browser never receives them, and all calls to GitHub, Socket and so on are made by your machine. Whoever opens the page can use the dashboard (and spend your API quotas), so the access code is the lock. Use a long one.

| Where the phone is | How |
|---|---|
| Same home WiFi | Open the "Share this" address from the start-up banner. Corporate and guest WiFi often block device-to-device traffic ("client isolation"); the other options below work anyway |
| Anywhere (recommended): **Tailscale** | Free personal plan. Install Tailscale on the computer and on the phone, sign in to the same account, set `SECDASH_PORT=8443` so the address is stable, and open `http://<computer-name>:8443/` on the phone. Nothing is published to the internet; traffic is WireGuard-encrypted between your own devices. Works over mobile data |
| Anywhere, shareable link: **Cloudflare quick tunnel** | `cloudflared tunnel --url http://localhost:8443` prints a temporary `https://….trycloudflare.com` address. Anyone who has the address sees the login page, so run with `SECDASH_HOST=127.0.0.1 SECDASH_PUBLIC=1 SECDASH_TRUST_PROXY=1` and a code of 12+ characters. Cloudflare documents it as a testing tool: no uptime guarantee, the address changes on every start, 200 simultaneous requests, no server-sent events. Untested here: live search and package-scan progress stream over HTTP, so check they update through it |

If the phone cannot connect, the usual cause is the computer's firewall: allow Python (or the port) for incoming connections when Windows or macOS asks. The computer must be on, awake and online. If it is a work laptop, check that your IT policy allows VPN or tunnel software.

## 3.11.1

**Expert mode now searches the live web.** Until now a question on the Search page ("how does kerberoasting work?", "what should a bank do after a vendor ransomware attack?") was answered from Gemini's own knowledge only. Now, when your key allows it, Gemini also uses Google Search to check the latest (advisories, campaigns, new rules) before it answers. The card gains a **Latest from the web** section, the **web sources** it used (links) and Google's search suggestions, and says "searched the live web". Today's date is sent with the question. The same applies to **Ask as expert** and to the Globe's "Expert brief".

- It needs a billing-enabled Gemini key (a Google rule for Search grounding). If Google refuses, the web is switched off for an hour and the question is answered at once from Gemini's own knowledge, and the card says why ("Google refused it for this key"). The same happens when `SECDASH_AI_WEB=0` or the daily web allowance (`web_daily`, shared with the keyword-search summaries) is used up.
- It only claims a web search when Google reports one. Nothing else changes: IPs are never sent, only your question goes to Google, and the answer is cached like before (a repeated question costs nothing).
- Not tested against Google itself (this build environment has no internet): the request and the answer handling are tested with a fake Gemini, including grounding, refusal, no-metadata and allowance-exhausted cases.

## 3.11.0

**Fewer but better: the day's top 15, and an Unfiltered button.** The 3.7 gate was too fine-tuned (about 5-10 stories a day). What was wrong, and what changed:

- **The Gemini prompt** said "be strict: quality over quantity" and kept a story only if it was needed *this week*. It now asks Gemini to **rank** (use the whole 0-100 range) and to reject only clear non-news (marketing, newsletters, deals, entertainment). Stories the old prompt rejected are sent again once with the new one (the verdicts carry a rubric version, `pv`).
- **The score cut-off** was 40 and hid everything under it. It is now 20 (`SECDASH_AI_MIN_SCORE`), so only the dross is marked "held back"; the score does the sorting.
- **The 48-hour window**: an older story Gemini had not scored was dropped altogether. Gemini now scores the whole 7 days (`SECDASH_AI_GATE_HOURS=168`), and an older never-scored story is listed under Unfiltered, not dropped.
- **Trusted outlets** (The Hacker News, BleepingComputer, Krebs) are still never held back or hidden, but are now sent to Gemini to be **scored**, so they rank fairly instead of sitting at the bottom. `SECDASH_AI_TRUSTED_SCORE=0` brings back the old "never sent" behaviour.
- **The Overview** lists each day's best `SECDASH_TOP_PER_DAY` stories (default 15, `0` = no limit), ranked by Gemini's score plus small local nudges (known exploited, your stack, several outlets). Everything else, including what Gemini held back (with its reason), is under the **Unfiltered** button. A search, a pinned story or one you are investigating is never cut. Without a Gemini key the same cap applies, ranked by the built-in priority.
- The tier filter starts at **All** (it started at Focus, which hid FYI on top of the gate). Focus / Act now / Watch / FYI still work and apply to the top list.
- The top bar stays on one line on laptop widths.

Unchanged: every feed and its settings, `FEED_MAX_PER_FEED` (30), the 7-day window, the India and sector filters, the Globe, search, packages, the Gemini daily caps and everything else.

## 3.10.1

**Trusted outlets skip the Gemini gate.** Stories from The Hacker News, BleepingComputer and Krebs on Security are shown at once, are never held back or hidden by a low score, are shown for the whole 7 days (not only the last 48 h), and are never sent to Gemini, so they cost no tokens. The Gemini strip counts them apart ("+ 21 from 3 trusted outlets, shown unchecked"). Change the list in `config.py` (`GEMINI["trusted"]`, names exactly as in FEEDS) or with `SECDASH_AI_TRUSTED="Name one,Name two"`; an empty value puts every outlet behind the gate again. With no Gemini key there is no gate, so nothing changes. Junk filtering and promo filtering still apply to them.

## 3.10.0

The Globe now has **layers**, so it is no longer mostly ransomware.live. Each layer is a different question and is counted apart; only the layers switched on make the heat. See *New in 3.10* below.

## New in 3.10: Globe layers (and why only these sources)

The row of **Layers** buttons above the globe switches what the heat counts (the choice is kept on this device). Every layer takes its country from the source's own data (a country field, a country domain, a researcher's attribution) or from names in the text. None guesses a country from an address.

| Layer | Source | Country comes from | On by default |
|---|---|---|---|
| News | your feeds, Gemini-checked | names in the story (`geo.py`) | yes |
| Ransomware | ransomware.live recent victims | the victim's country field | yes |
| Reported attacks | ransomware.live incident list (curated, with a press link) | its country field, else names in the text | yes |
| Breaches | Have I Been Pwned | the breached site's country domain (.in, .br, .co.uk). `.com`, `.io`, `.ai`, `.tv` etc. say nothing, so those are not placed | yes |
| Actor origin | stories that name a threat actor, matched with `actors.py` | where researchers attribute the actor (MISP galaxy, with the Council on Foreign Relations cyber operations tracker) | no |
| C2 hosting | abuse.ch Feodo Tracker (already collected) | the hosting country the tracker gives | no |

The last two are off by default because they answer a different question (where attackers are said to come from, and where their servers sit), not where victims are.

* **Selecting a country** now also lists, in their own sections, its reported attacks, ransomware claims, breaches, stories that name an actor attributed to it, and C2 servers hosted there. A **Threat actors** block lists the actors researchers attribute to it and those the CFR tracker says target it (names that appear in this week's stories are highlighted). It is reference material: it is never counted as heat, and attributions are claims by researchers, not proof.
* **Actor names are matched strictly** (`actors.py`): only names with a number (APT28, UNC2452, TA505, Storm-0558), the vendor families (…Panda, …Bear, …Kitten, …Typhoon, …Blizzard, …Sandstorm, …Sleet, …Chollima, …Spider) and a short list of famous plain names (Lazarus, Turla, Sandworm...). Real actor names that are also ordinary words (Cobalt, Mercury, Lead, Gallium, Mask, Reaper) are left out on purpose.
* **Data file:** `static/vendor/geo/actors.json` is built by `python tools/build_actors.py` from the MISP galaxy `threat-actor` cluster (CC0, public domain; https://github.com/MISP/misp-galaxy). Re-run it to refresh the names.
* **New collector "Reported attacks"** (ransomware.live `/v2/recentcyberattacks`, no key). The format of that list is not documented in detail and I could not reach it from where this was built, so its fields are read leniently; if it cannot be read the source shows "skipped" with the reason in Status instead of an error. It never appears in Overview.

**Looked at and not added, on purpose**
* **National CERT advisory feeds** (CERT-FR, CERT-Bund, JPCERT, CCCS, HKCERT...): trustworthy, but they carry no structured country, publish dozens of per-CVE bulletins a day (the opposite of "no noise"), and their feed addresses cannot be confirmed from here. CERT-EU and NCSC UK are already in the news feeds.
* **Internet-outage data** (IODA, Cloudflare Radar): good country-level data, but most outages are power cuts and weather, not security, and the two APIs could not be checked from here (Radar also needs a token).
* **GDELT**, **honeypot or "attack map" feeds** (SANS ISC, GreyNoise, AbuseIPDB, Shadowserver): too noisy or need keys; source-IP maps say where traffic came from, not where the news is.
* **ThreatFox and URLhaus** carry no country, so they stay on the Threats tab only.

## 3.9.0

New in 3.9: **a Globe tab** and **colour themes**. Read the section below; the short version is: a spinning heat globe of where security news is happening, click a country or a region to read everything about it, and four colour themes (no blue) chosen with the swatches in the header.

## New in 3.9: the Globe, and a livelier look

**Globe tab** (key `2`). A spinning globe coloured by how many stories and ransomware claims from the last 7 days name each country (the brighter, the more). Pulsing dots mark places with something in the last 24 hours.
* Drag to turn it, scroll or pinch to zoom, arrow keys and `+`/`-` when it has focus. It spins by itself until you hover, drag or choose a place (**Pause spin** turns that off; it is off by default for people who ask their system for reduced motion).
* Click a country to choose it, click it again to clear. **Add several** (or Shift-click) adds to your choice. The **region** buttons (Africa, Asia, Europe, Middle East, North America, South America, Oceania) choose every country in a region. A search box finds any country, including the very small ones that are dots on the globe. The ranked list beside it does the same for keyboard and screen-reader users.
* The panel on the right shows, for your choice: the news from **your feeds** (the same cards as Overview, already checked by Gemini when it is on), **ransomware claims** and breaches that name it, and two buttons. **Web, last 30 days** asks Google News for headlines about up to four of the chosen countries (the 30-day rule applies here too; results are kept 30 minutes; a Google outage is shown as "skipped", never as an error). **Expert brief** opens Search with a ready question that Gemini answers as a security expert.
* A link such as `#globe/IN,US` opens the page with those countries chosen.
* How a story gets its countries: `geo.py` is a small offline gazetteer. It matches country names, demonyms ("Russian"), capitals and a few agency names ("CERT-In") as whole words, case-sensitive, and leaves out words that are usually something else (Georgia, Jordan, Chad, Niger, Guinea, "New Mexico", "Latin America"). A missed tag is better than a wrong one, so some stories name no country and are not on the globe; Overview still has them. Ransomware claims use the country the leak-site feed gives. A story from an India feed that names no country counts for India. Nothing is sent anywhere to do this.
* The heat is counted in the browser from what the dashboard already holds, so it changes as feeds refresh and when you hide a story.

**Colour themes.** The round swatches in the header switch between **Ember** (the new default: warm orange to pink with a glow), **Orchid**, **Jungle** and **Classic** (the previous look). The choice is kept on this device. The globe's heat scale follows the theme. No theme uses blue.

**Open-source pieces reused** (all copied into `static/vendor/`, so the page makes no calls to other sites to draw the globe):
* [D3](https://d3js.org/) (ISC): the orthographic projection and hit-testing (`d3-geo`), already used for the Graph.
* [topojson-client](https://github.com/topojson/topojson-client) (ISC) and [world-atlas](https://github.com/topojson/world-atlas) (ISC; the borders are [Natural Earth](https://www.naturalearthdata.com/), public domain): the 110 m world map.
* [MISP galaxy](https://github.com/MISP/misp-galaxy) threat-actor cluster (CC0): actor names, attributed origins and the CFR-sourced target countries (`static/vendor/geo/actors.json`).
* [mledoze/countries](https://github.com/mledoze/countries) (Open Database License, ODbL): names, alternative spellings, demonyms, capitals, regions and the ISO codes that tie the map to the names (`static/vendor/geo/countries.json` is a trimmed copy; Kosovo was added by hand). If you redistribute the data file, keep this credit.
I looked for an open-source "live threat map" to borrow from; the one I found published nothing reusable (no code or data format to build on), so the globe, the tagging and the panel are written for this dashboard.

**Not tested live:** this was built and tested with no internet. The map, the heat, the selection and the panel are tested in a real browser with demo data, and the Google News lookup is tested against sample RSS, but it has not been run against Google itself. If Google changes its RSS or blocks the server's address, the button says "skipped" and the rest of the page is unaffected.

## 3.8.1

Daily caps raised: web-searching summaries 25 → **150** (`web_daily`, `SECDASH_AI_WEB_DAILY`) and the Pro tier 30 → **150** (`daily` in `config.py`). These are your own ceilings; keep them at or under what AI Studio shows for your key. If Google refuses sooner (for example Pro or Search on a key without access), the app falls back to Flash by itself.

## New in 3.8: search that asks Gemini instead of digging up old news

- **Questions go to Gemini as a security expert, who also searches the live web (3.11.1).** Type a question or a wide topic ("how does kerberoasting work?", "what should a bank do after a vendor ransomware attack?", "explain zero trust") and the Search page does not fan out to the feeds: it shows an **Expert answer** card straight away (key points, what to do, common mistakes, terms worth looking up, follow-up questions you can click). A name or an id (`fortinet`, `CVE-2024-3400`, `lockbit`, an IP address) is still searched in every source. For a keyword you can press **Ask as expert** to skip the feeds. Questions can be up to 300 characters (names and ids stay at 80). Answers come from Gemini's own knowledge, say so, and are saved so asking again costs nothing. With no Gemini key a question is searched as before.
- **Never news older than a month, not even in search** (`SEARCH_NEWS_DAYS = 30` in `config.py`). Google News, Hacker News (asked only for the last 30 days) and the live feeds are all cut at 30 days, and Gemini's own web search is told the same. When nothing from the last month turns up for a topic, the AI button answers from Gemini's own knowledge and says so, instead of summarising nothing. Records (CVEs, CISA KEV, advisories, exploits) are still looked up whatever their age, because they are lookups, not news.
- **Gemini's web search no longer switches itself off for the wrong reasons.** Before, any 4xx answer from Google in web mode (a malformed request, an unknown model) turned web search off for six hours and the search page then claimed it was "not available on this key". Now only an error that is really about the search tool does that, it is tried again after one hour, and the message says the actual reason (switched off, Google's refusal text, or "today's allowance (default 150) is used up", `web_daily` in `config.py`).

## New in 3.7: quality over quantity

- **The Gemini gate.** With `GEMINI_API_KEY` set, a news story does not appear until Gemini has judged it: *is this worth a security team's time this week?* It answers keep / reject and a 0-100 score; a story is shown only if it is kept **and** scores at least `gate_min_score` (default 40; 60 is notable, 80+ is act on it). Rejected stories are not deleted: **Review N held back** in the strip above the list shows them with Gemini's reason and score. Stories not yet judged wait (the strip says how many); nothing is ever shown unchecked. Known-exploited (KEV) stories and ones that match your own stack are judged first and are the only ones that can override a "no" (a CVE number alone no longer does). With no key the gate is off and the strip says the feed is unchecked. If Gemini is down or the daily allowance is used up, new stories keep waiting and the strip shows the error; stories already judged stay.
  Tune it in `config.py` `GEMINI`: `gate`, `gate_min_score` (`SECDASH_AI_MIN_SCORE`); `SECDASH_AI_GATE=0` switches the gate off. Headline checks now default to 60 requests a day (about 1,800 headlines, Flash-Lite only).
- **Gemini only cleans the last 48 hours and what arrives after** (`gate_hours`, `SECDASH_AI_GATE_HOURS`), so tokens are never spent on old news. A story older than that which Gemini has not judged is not shown (it is neither "waiting" nor "held back"); one it already kept stays until the 7-day limit. So the feed is always: the last 7 days of what Gemini kept.
- **The last 7 days only** (`NEWS_DAYS`): older stories are not in the feed. Hacker News follows the same rule. Anything older is for the **Search** tab. Searches are on demand and are never gated.
- **Removed feeds:** Ars Technica Security, Sophos News, The420.in, RBI Notifications, RBI Speeches, Financial Express Banking (RBI Press Releases and SEBI stay as the regulator background).
- **Overview news list redesigned.** Every story is a two-line card: the headline (up to two lines), then source, age, region / sector, "+N outlets" and the one reason it matters (or Gemini's note). Up to three badges at the right (Act now, My stack, New); scores, flags and EPSS are in the details. The three filter rows became two (tiers; region and sector with a **Source** menu instead of a row of chips), view options are quieter, day headings carry counts, and on a phone the sticky header no longer takes a third of the screen.

## New in 3.6: a real Graph tab, a page for every CVE, evidence you can weigh

Ideas borrowed (as ideas, no code) from OpenCTI's investigation graph and entity pages, from OpenEASD's per-finding evidence, and from Miniflux-style keyboard triage.

**3.6.1: noise and logic fixes.** An audit of the ranking found four misfires, now fixed and covered by tests.
- A retrospective that merely mentions an old KEV CVE (for example a Log4Shell anniversary piece) was *Act now*. KEV now counts as Act now only when CISA listed the CVE recently; older ones are Watch, with "listed N months ago" in the reason. An undated KEV hit is treated as fresh.
- Every vulnerable dependency was *Act now*. Now only known-exploited, public-exploit or high-EPSS ones are; the rest are Watch.
- Ordinary words were read as products ("the edge of the network", "Office of the…", "progress", "spring"). Product names now need their full form (Microsoft Office, Microsoft Edge, Spring Boot), and short names that are also words (Slack, Zoom, SAP, iOS, F5) match only with that exact capitalisation (`TECH_TERMS_EXACT` in `config.py`).
- Technologies named by a large share of the stories (windows, linux…) tied the whole Landscape graph together and topped the Rising chips. They are now left out of both, and the graph says which were left out.
- Marking a feed "Less important" demoted its stories, which then made the feed look LOW SIGNAL, inviting you to switch it off. The feed stats now use the tier before your own weight.

**Graph tab** (key `2`). The graph moved out of the Overview, which is now just the briefing and the list.
- **Landscape**: everything recent, grouped by kind. Filter by *Focus / Act now / Everything* and by window (24 h, 7 d, 30 d, All). Nodes that are Act now get a coral ring, Watch an amber ring. Type in the box to highlight matches and their neighbours while the rest fades.
- **Investigate** (OpenCTI-style): start from one CVE, product or story, either by typing it and pressing Enter, with **Investigate** in the Landscape inspector, or with a link such as `#graph/cve:CVE-2026-1111`. **Double-click a node to expand** its links. A **numbered badge** shows how many links are not on screen yet. Selecting a node names its relationships on the lines ("exploited in the wild", "has public exploit", "PoC for", "mentions", "affects your dependency"). **← Back** undoes the last 10 steps; Remove and Clear are there too.
- The inspector shows a timeline of everything linked to the node, with source grade and evidence label.
- **Export** the picture as PNG or SVG, or the selected CVE / product (or all Act now + Watch stories) as a **STIX 2.1 bundle**.

**Entity pages.** Every CVE or product chip (and the HOT CVE bar) opens its own page: confirmed-exploited yes/no, exploit code, how many outlets, best source and its grade, who reported it first, a 14-day mentions chart, related CVEs and products, a small relationship map, reference links (NVD, CVE.org, CISA KEV, EPSS, Exploit-DB, GitHub advisories), exploits, your dependencies, repos and a coverage timeline. **Copy summary** puts a short plain-text summary on the clipboard. Links are case-insensitive (`#entity/CVE-2026-1111`).

**Source grade and evidence.** Each story shows how well it is supported (*Confirmed exploited* = CISA KEV, *Exploit code public*, *Corroborated* = two or more outlets, *Primary source*, *Single source*) and a source reliability grade A to D. Grades come from `SOURCE_WEIGHT` by default (primary databases and top vendor / government feeds A, established press B, the rest C); override them in `config.py` with `SOURCE_GRADES`. The grade rates the source, not the story.

**STIX 2.1 export**: `/api/export?fmt=stix[&q=CVE-or-product][&dl=1]`. One Vulnerability per CVE and one Report pointing at them, with every source story as an external reference. Ids are derived from the CVE, so importing twice updates instead of duplicating. Verified to parse with the reference `stix2` library.

**Keyboard** (press `?`): `j` `k` move, `o` / Enter open, `x` hide, `r` read / unread, `p` pin, `e` open the entity page, `1`–`6` switch tabs.

Not included: multi-select in the graph, push alerts (they need an always-on host), and a live OpenCTI connection. The STIX file imports into OpenCTI and MISP by hand.

## New in 3.5: less noise, your own feed list

**Act now / Watch / FYI.** Every news item, exploit and dependency hit gets a tier, with the reasons shown ("Exploited in the wild (CISA KEV)", "Reported by 3 outlets"…), in the spirit of CISA's SSVC decision tiers. *Act now* = a CVE CISA added to KEV in the last 45 days (`kev_recent_days`), hits your stack with a CVE or ransomware, or is a dependency of yours that is known-exploited, has public exploit code or a high EPSS. *Watch* = an older KEV CVE (the reason says how long ago it was listed), a public exploit, EPSS of 30% or more, your stack, two or more outlets, a trusted source with a CVE, or rated important by the AI. Everything else is *FYI*. The Overview opens on **Focus** (Act now + Watch); a line says how many headlines it holds back and **Show all** is one click. Searching, pinned stories and stories marked Investigating / Escalated always show. Thresholds are in `config.py` (`TIERS`).

*(Removed in 3.7.2: the **Needs attention** panel and the Rising chips are no longer on the Overview. Act now / Watch still show as the filter chips and as the tier on each story; the "new since you were last here" count moved to the news header.)* **Needs attention** strip at the top of the Overview: the top few Act now / Watch stories with their reasons, how many are new since you were last here, and **Rising** CVE / technology chips (covered by several outlets in the last 36 hours; click one to filter).

**Not relevant? Edit or remove, never lose.** Hover a headline and press **✕** (or open it): *Hide this story*, *mute a word* (suggestions come from the headline), or *Edit feed*. Every hide shows an **Undo**. Muted words match whole words in the title only; stories that are known-exploited or hit your stack are never muted, and a search still finds everything. Hidden stories and muted words are listed (and restorable) in the **Feeds** dialog. **Unread only**, **Mark all read** and **Compact** help with volume; read marks are kept per device (browser storage), everything else is saved on the server and shared by every device.

**Feeds** (header button): switch any feed on or off, **edit** a built-in feed's address, topics and weight (and reset it), **add** your own feed (with a **Test** button), **remove** feeds you added, **import / export OPML**, and pick from suggestions. A weight of *Less important* stops a feed from raising a story's priority and demotes its Watch stories to FYI; *Top source* does the opposite. Each feed shows how many of its stories were Act now / Watch, and is flagged **LOW SIGNAL** or **MOSTLY REPEATS** when it mostly adds noise, so you can switch feeds off on evidence. Built-in feeds cannot be deleted, only switched off. Choices are saved in `.secdash_state.json` (mode 0600). The suggested feeds in `config.py` (`FEED_SUGGESTIONS`) were not checked when they were written: "Try it" tests each one for you.

**Repos.** Category chips (Exploits & PoC, Red team, Malware, Recon, Detection, AI security, Supply chain; edit `REPO_CATEGORIES`), a **NEW REPO · Nd** pill for repos under 30 days old, **HYPE?** for very young repos with a lot of stars, and a "Before you use it" box with links to the OpenSSF Scorecard viewer, the security tab and the issues.

**Security notes.** A feed address you type is fetched by the server, so it is checked: only public http(s) addresses, no credentials in the URL, private / loopback / link-local / cloud-metadata ranges refused, every redirect re-checked, and the name looked up again at fetch time. Set `SECDASH_FEEDS_ALLOW_PRIVATE=1` only if you really want intranet feeds. Known limit: a hostile DNS server could still answer differently between the check and the fetch (DNS rebinding); the dashboard does not pin the resolved address. Feed edits need the login and the `X-Requested-With` header, and are rate-limited. The CSV export has `tier` and `why` columns and the brief has an *Act now* section.

## Package database

On first start (after about 20 seconds) the server downloads OSV's public export for npm and PyPI (the OpenSSF malicious-packages `MAL-` entries), adds Aikido's malware lists, and builds one SQLite file. After that it asks OSV for changes every 6 hours and does a full rebuild weekly. Package checks look in this file first (no per-package calls). The Packages tab shows counts, last sync, **Download SQLite (.gz)**, **CSV**, **Sync now** and a name lookup.

* Offline use: `python pkgdb.py check secdash-pkgdb-YYYYMMDD.sqlite.gz npm:lodash@4.17.20 requirements.txt package-lock.json` (exit code 1 if anything is malicious) and `python pkgdb.py info <file>`. Only Python is needed.
* "Not in the database" means "not listed as malicious", not "safe".
* The file lives in `SECDASH_DATA_DIR`. **On a host with no persistent disk (Render's free plan) it is rebuilt after every restart or wake-up**; the build is throttled (about half the CPU) so the site stays responsive, and until it finishes package checks use the live OSV / Aikido lookups.
* Not verified against the live OSV bucket in the environment this was built in: run `python run.py --doctor` on your host, which probes it.

## Gemini

Only public text is sent to Google: headlines and feed summaries (background checks), and the search words plus the top results' public text, or the brief's public items, when someone presses an AI button. A search also sends its words to Google News (the **Web news** source) and, when web search is on, to Google Search through Gemini; switch the first off with `SECDASH_SOURCES_OFF=Web news` and the second with `SECDASH_AI_WEB=0`. ransomware.live receives the search words too (`Ransomware.live` in `SOURCES_OFF` turns it off). Never package lists, triage notes or owner names, IP addresses, or your keys. Feed text is untrusted, so the model's answers are validated: it can only hide a headline (never one that names a CVE, is on the known-exploited list or matches your stack), add tags, and write a summary whose `[n]` references are checked against the real results.
**Deeper (Pro) and web search need a billing-enabled key.** Google lists Pro models and Grounding with Google Search as not available on the free tier (on paid keys the first 5,000 Search queries a month are free for Gemini 3 models, then $14 per 1,000; `web_daily` in `config.py`, default 25 a day, is your own cap). When Google refuses either one Secdash remembers it for six hours instead of asking again, answers with the next model or without web search, and says so under the answer and in Status. Google's terms for Search grounding ask apps to show its search suggestions: the answer lists the search queries as links, but not Google's own suggestion widget, so review the terms before relying on this beyond your own team.
Quota: limits are per project and per model (Google AI Studio shows them); if other tools use the same project, Secdash's count is behind Google's, and it believes Google's 429. Check Google's current terms on how free-tier prompts are used before sending anything you consider sensitive. Model names and request fields were written from Google's documentation and could not be tried against the live API here: `python run.py --check-ai` lists what your key can use and what Google answers.

### Gemini pools (3.14): every model's own allowance is used, nothing is wasted on a model that cannot answer

Google counts requests **per model**, so ten models are ten separate allowances. Secdash keeps a book for each (requests a minute, tokens a minute, requests a day, reset at **midnight Pacific time**, the way Google counts it) and puts the models in three ordered pools. The numbers are the free-tier table from AI Studio (Nov 2026); change them with `GEMINI_LIMITS` in `config_local.py` when your plan changes.

| pool | models, best first | used for |
|---|---|---|
| strong | gemini-3.8-flash, gemini-3.6-flash (5/min, 20/day each) | big inputs, **Deeper**, the daily brief |
| everyday | gemini-3-flash, gemini-4-hydrogen, gemini-2.5-flash (5/min, 20/day each) | search, expert and case-file summaries |
| fast | gemini-3.5-flash-lite, gemini-3.1-flash-lite (15/min, 500/day), gemini-2.5-flash-lite (10/min, 20/day), gemma-4-31b, gemma-4-26b (30/min, 14,400/day, 16K tokens/min) | headline checks, and the last resort for everything |

How a request is routed: the pool that suits it goes first, then the others, and the fast pool (ending in the two Gemma models) is always last, so the site keeps answering when the Flash allowances are gone. A model that is used up for the day, over its minute, refused for this key, rate-limited or failing is **skipped without sending a request** (a request that waits at most 8 s for a minute to free up is allowed; otherwise it moves on). Failsafes: Google's own 429 is believed over our count (a day limit means "out until midnight Pacific", a minute limit pauses for Google's retry delay); three failures in a row rest a model for a minute; models the key is not offered are skipped and listed on Status; if none of a pool's models exists for the key the newest model of that kind is used; Gemma gets no web search, no JSON mode if it refuses it, and the instructions in front of the input if it refuses a system prompt; an input too big for Gemma's token allowance is not sent to it; the day's counts are saved in `.secdash_ai_ledger.json` so a restart does not forget them. Headline checks cost the fast pool only and leave 30% of it for searches. **Status → AI** shows every model: used of its day, state, minutes until the reset. `python run.py --check-ai` prints the same and asks Google one small question (`--all`: one per model, one request of each model's day).

Not used on purpose: the Decisions API (a separate API with no published response format) and embedding models (not needed yet). Tested with stand-ins only (no internet here): the routing, the books, the Pacific day, the 429 handling. Not proven against the live API: the exact model ids your key sees (the family names are matched to them at start-up), and whether other tools share your project's quota.

## Package check: sources and limits

| Source | Needs | What it adds | Free-plan limits (handled for you) |
|---|---|---|---|
| Local database | nothing (built by the server, see above) | OpenSSF/OSV malicious npm + PyPI packages and Aikido's lists, instantly | none: it is a file on the server |
| OSV | nothing | known vulnerabilities + OpenSSF malicious-package (`MAL-`) advisories, fixed versions, CVSS | none published |
| Aikido malware lists | nothing | npm + PyPI malware (exact version match) | public files, cached 1 h. Check Aikido's terms for commercial use |
| Socket.dev | `SOCKET_API_TOKEN` + `SOCKET_ORG` | supply-chain alerts (malware, install scripts, network access...) | 500 quota units/h; one batch call (up to 1024 packages) costs 100 units. Secdash allows 4 calls/hour and caches answers 12 h |
| OpenSourceMalware | `OSM_API_TOKEN` | community malware reports (npm, PyPI, Maven, NuGet) | 60 requests/min and 2000/day. Secdash paces at 50/min, stops at 1800 per 24 h, does one call per package name, caches 24 h; a big list simply continues on the next scan. Their free data is for non-commercial use: read their terms |

"CLEAN" means none of the configured sources knows anything bad about that exact version. It is not proof of safety. A package with no version is UNKNOWN. A range such as `^4.17.20` is checked at its lowest allowed version and marked RANGE: use a lock file for exact answers.

## Settings (environment variables, or `config.py`)

| Variable | Meaning |
|---|---|
| `SECDASH_HOST` / `SECDASH_PORT` | `127.0.0.1` = this machine only; `0.0.0.0` = reachable by others (default). Port 0 = random |
| `SECDASH_CODE` | access code (empty = random 6 characters). 16+ characters when others can reach it |
| `SECDASH_ADVERTISE` | DNS name printed in the share link |
| `SECDASH_PUBLIC=1` | internet-facing: refuses to start without your own code of 12+ characters |
| `SECDASH_FEEDS_ALLOW_PRIVATE=1` | let the Feeds dialog accept feeds on private / intranet addresses (off by default: the server fetches what you type) |
| `SECDASH_HTTPS=1` | a host or tunnel in front serves the site over HTTPS: session cookie gets `Secure`, HSTS is sent |
| `SECDASH_SOURCES_OFF` | comma-separated collector names to switch off (default `Metasploit,Nuclei templates`); useful on small hosts |
| `SECDASH_TRUST_PROXY=n` | number of reverse proxies / tunnels in front that you control (see below) |
| `SECDASH_DATA_DIR` | where triage notes are saved (default: next to `run.py`) |
| `HTTPS_PROXY`, `SECDASH_CA_BUNDLE` | corporate proxy; extra root certificate if it re-signs HTTPS |
| `GITHUB_TOKEN`, `ABUSECH_AUTH_KEY`, `RANSOMWARE_LIVE_API_KEY`, `NVD_API_KEY`, `GREYNOISE_API_KEY`, `SOCKET_API_TOKEN` + `SOCKET_ORG`, `OSM_API_TOKEN`, `SECDASH_WEBHOOK` | optional keys; what each one switches on is in `DEPLOY-RENDER.md` section 4 |
| `SECDASH_KEYWORDS`, `SECDASH_PACKAGES` | "My stack" keywords and "My dependencies" watch list without editing `config.py` |
| `GEMINI_API_KEY` | turns the AI features on (see "Gemini" below) |
| `SECDASH_AI=0`, `SECDASH_AI_TRIAGE=0`, `SECDASH_AI_TRIAGE_DAILY=60` | AI off entirely / only the background headline checks off / their daily request cap |
| `SECDASH_AI_GATE=0`, `SECDASH_AI_MIN_SCORE=20` | stop holding stories until Gemini has judged them / the score under which a story is marked "held back" |
| `SECDASH_TOP_PER_DAY=15`, `SECDASH_AI_GATE_HOURS=168`, `SECDASH_AI_TRUSTED_SCORE=1` | stories listed per day before "Unfiltered" (0 = all) / how far back Gemini scores (hours) / let Gemini score the trusted outlets |
| `SECDASH_AI_WEB=0`, `SECDASH_AI_WEB_DAILY=150` | summaries never search the web through Gemini / most web-searching summaries a day |
| `GEMINI_MODEL_LITE`, `GEMINI_MODEL_FLASH`, `GEMINI_MODEL_PRO` | pin a model name. Empty = the newest of each tier that your key can use (asked from the API at start-up) |
| `SECDASH_PKGDB=0`, `SECDASH_PKGDB_ECOS=PyPI,npm` | package database off / ecosystems to keep (`npm`, `PyPI`; others work if OSV publishes malicious-package entries for them) |
| `SECDASH_FEEDS_OFF` | news feed names to skip, comma-separated, e.g. `Mint Money,Moneycontrol Business` |

GitHub raw downloads (Metasploit, Nuclei templates) are off by default (`SOURCES_OFF` in `config.py`). Exploit-DB is fetched from gitlab.com; switch it off the same way if that is blocked.

## Hosting it permanently

- **Own machine + Tailscale** (above): free, keys never leave your machine, private. Stops when the machine sleeps.
- **Render, step by step: `DEPLOY-RENDER.md`.** A Docker host runs this exact code unchanged (`Dockerfile`, `render.yaml` included). Render's free web service (512 MB, 0.1 CPU) sleeps after about 15 minutes without traffic (first visit takes about a minute, you log in again), has no persistent disk, and gets 750 free instance hours a month. A small paid VPS has no sleeping; put Tailscale on it to keep it private.
- **Vercel** is not a drop-in: it is built for short-lived functions (Hobby: 300 s maximum, 4.5 MB request and response bodies), while Secdash is one long-running process with background collectors, in-memory logins and streamed responses. Vercel's Docker support is in beta and scales to zero after 5 minutes idle.

On a public host: set `SECDASH_PUBLIC=1` and a long `SECDASH_CODE`; add the Socket / OSM keys only if you accept that anyone with the code can spend their quotas; uploaded package lists and IOCs pass through that host.
Behind a load balancer or tunnel all visitors share the proxy's address, so one person's wrong guesses lock everyone out. After logging in open `/api/whoami`: if `counted_as` equals `connection_from` or looks like the host's own address, set `SECDASH_TRUST_PROXY` to 1, restart, and check again (use 2 if there are two proxies, such as a CDN plus a load balancer). Never set it higher than the real number: clients could then forge their address.

### Internal Windows Server

1. Copy this folder to the server, install Python 3.9+, `copy secrets.example.bat secrets.bat`, set `SECDASH_CODE` (12+ characters), `SECDASH_PORT`, `SECDASH_ADVERTISE`, and `HTTPS_PROXY` / `SECDASH_CA_BUNDLE` if the server reaches the internet through a proxy.
2. Run `python run.py --doctor` on the server. Anything marked FAIL needs a proxy setting or a firewall/allow-list request.
3. Elevated PowerShell: `.\deploy\windows\install-service.ps1 -Port 8443`. This adds an inbound firewall rule (domain network only), a start-at-boot task that restarts on failure, and locks `secrets.bat` down. Prefer a dedicated low-privilege account: `-RunAs CORP\svc-secdash -Password ...`.
4. Ask IT for an internal DNS record and for the port to be open from the staff WiFi/VLAN. Colleagues then open the name. Nothing needs to scan, ARP or ping the network.
5. Encrypt it: the access code travels in clear text over plain HTTP. Put a certificate from your internal CA in `TLS = {"cert": ..., "key": ...}` in `config.py`, or publish it through IIS with the Application Request Routing module (TLS plus Windows authentication in front, Secdash bound to `127.0.0.1`, `SECDASH_TRUST_PROXY=1`).

### Linux / systemd
`deploy/linux/secdash.service` (comments inside). Keys go in `/etc/secdash.env` (chmod 600).

## Tests

    python tests/test_ai.py         # Gemini layer against a fake endpoint: routing, budgets, validation
    python tests/test_pkgdb.py      # package database against a simulated OSV export
    python tests/test_features.py   # India / sector tagging, AI guard-rails, quieter search, AI + package-database endpoints
    python tests/test_packages.py   # parsers, scoring, quota guards (mocked networks)
    python tests/test_server.py     # login, lockout, proxy handling, path safety, health check
    python tests/test_misc.py       # key handling across redirects, fallbacks
    python tests/test_graph.py      # source grades, evidence labels, STIX export (validated with stix2 if installed)
    python tests/test_expert.py     # 30-day search limit and expert answers (fake Gemini)
    python tests/test_gate.py       # Gemini gate, 7-day window, removed feeds (fake Gemini)
    python tests/test_geo.py        # country tagging, map data, /api/geo/news (no internet)
    python tests/test_ui_assets.py  # front-end ids and styles line up
    python tests/test_rf.py         # Recorded Future, VirusTotal/GreyNoise/Shodan summary, local mode (fake platforms)
    python tests/test_local_security.py  # starts the real program in local mode and attacks it
    python tests/test_bundle.py     # the few-files version: fidelity, a real start, damaged and forged copies
    python tests/test_intel.py      # the threat map: whole-name matching, exact family labels, evidence tiers, no key leaks
    python tests/test_persist.py    # durable settings (fake store), the Shut down button, the Gemini gate
    python tests/test_ransom.py     # ransomware case file: digest, endpoints, what Gemini is (not) given
    python tests/test_prefs.py      # feed manager, address checks, tiers, hide / mute, OPML, endpoints

No internet is needed for any of them.

## Libraries

requests (HTTP + retries), feedparser (RSS/Atom), cachetools (TTL caches), d3 v7.9 (graph and globe; vendored in `static/vendor/`, no CDN: keep that file), topojson-client (globe), world-atlas and mledoze/countries data (globe; `static/vendor/geo/`, see *New in 3.9* for licences).
