# Deploy Secdash on Render (free)

**What the free instance is:** 512 MB RAM and 0.1 CPU. It sleeps after 15 minutes without a visit (the next visit takes about a minute to wake it), has no persistent disk (triage notes, pins, "new" markers, the AI's headline verdicts and the malicious-package database reset every time it sleeps or redeploys; the database is rebuilt in the background, a few minutes after each wake-up), and gets 750 instance hours a month. Render says free instances are not meant for production. The site is on the public internet and the access code is its only lock.

## How long it takes (my estimates; I have not run a real Render deploy)
| Step | Time |
|---|---|
| Accounts: Render (you have one), GitLab, Git installed ([git-scm.com](https://git-scm.com), Windows), two-factor on Render | 10-15 min the first time |
| Create the private project and push the folder (section 1) | 5 min |
| Blueprint: connect, name, enter `SECDASH_CODE`, Deploy (section 2) | 3-5 min of clicking |
| First build and start (Render builds the Docker image) | about 3-6 min of waiting |
| First data load on the 0.1 CPU instance (section 3) | 1-3 min after it goes live |
| Add the optional keys, Save, wait for the redeploy (section 4) | 5-10 min |
| Check `/api/whoami` and set `SECDASH_TRUST_PROXY` (section 5), redeploy | 5-10 min |
| **Total, first time** | **about 40-60 min, of which roughly 15 min is just waiting** |

Later: a code change is `git push` and a 2-5 minute rebuild (section 6). After 15 idle minutes the site sleeps and the next visit takes about a minute.

## 0. Do you need GitHub?
Render deploys from a Git host or from a Docker image. It has no "upload a zip" option. Pick one:

| Way | What you need | Notes |
|---|---|---|
| **GitLab** (recommended if not GitHub) | free gitlab.com account, a private project | Same steps as below. In Render: Account Settings → Account Security → Git Deployment Credentials → Add credential → GitLab. You must be Maintainer or Owner of the project (you are, on your own) |
| Bitbucket | free account, private repository | Same, connect Bitbucket instead |
| Docker image | Docker Desktop on your computer + a Docker Hub account | See "Image route" at the end. Updates need a manual redeploy. Render's page does not say whether free instances can run prebuilt images: try it, and if Render asks for payment use GitLab |

**Your keys never go into Git or an image.** Only the code does (`.gitignore` excludes `secrets.bat`, `secrets.env`, `.env`). Keys are typed into Render's Environment page. The code contains no secrets, so even a public repository would expose nothing, but keep it private anyway.

## 1. Put the code in a private repository (GitLab shown; GitHub is identical)
1. gitlab.com → **New project** → **Create blank project** → name `secdash` → Visibility **Private** → untick "Initialize with a README" → Create.
2. In a terminal opened **inside the unzipped `secdash` folder** (the one that contains `Dockerfile`):

       git init -b main
       git add .
       git commit -m "Secdash"
       git remote add origin https://gitlab.com/<your-user>/secdash.git
       git push -u origin main

3. On the project page check that `Dockerfile` and `render.yaml` sit at the top level, not inside another folder.

## 2. Create the service from the Blueprint
1. dashboard.render.com → log in (no card is needed for a free web service). Connect your Git host first if you have not (see the table above).
2. **New +** → **Blueprint** → **Connect** next to the `secdash` repository.
3. Name: `secdash`. Branch: `main`. Blueprint path: leave as `render.yaml`.
4. Render asks for **SECDASH_CODE**. Enter a long passphrase (16+ characters; four random words and a number is good). It is not case-sensitive. This is the only lock on the site.
5. **Deploy Blueprint.** The first build takes several minutes (Logs tab). When the log says `Public mode: listening on port 10000` it is live.

No Blueprint? **New +** → **Web Service** → pick the repo → Language **Docker** → Region **Singapore** → Instance type **Free** → Environment variables `SECDASH_PUBLIC=1`, `SECDASH_HTTPS=1`, `SECDASH_CODE=...` → under Advanced set **Health Check Path** `/healthz` → Create.

## 3. Open it
The address is at the top of the service page: `https://secdash-xxxx.onrender.com`. Enter the code. Data appears over the first minute or two (0.1 CPU is slow).

## 4. Keys and settings (Environment tab → Add Environment Variable → Save; Render redeploys)
| Variable | Switches on | Without it |
|---|---|---|
| `GITHUB_TOKEN` (no scopes) | full GitHub trending / rising / search / PoCs / advisories / Sigma | works, but GitHub allows only 10 searches a minute and 60 other calls an hour per address, and a shared host address may already be used up. **Set this one.** |
| `ABUSECH_AUTH_KEY` (free, auth.abuse.ch) | ThreatFox and URLhaus IOC feeds | those two are skipped; the footer says so. Feodo C2 needs no key |
| `RANSOMWARE_LIVE_API_KEY` (free PRO key, my.ransomware.live) | ransomware.live PRO API | **works without it** through their free API (personal use, 1 request a minute per endpoint) |
| `NVD_API_KEY` (free) | faster NVD search | works, slower |
| `GREYNOISE_API_KEY` | higher GreyNoise limits for IP searches | the community endpoint is used |
| `SOCKET_API_TOKEN` + `SOCKET_ORG` | Socket in the Packages tab | skipped |
| `OSM_API_TOKEN` | OpenSourceMalware in the Packages tab | skipped |
| `GEMINI_API_KEY` (Google AI Studio) | AI headline checks (background, cheapest model, 40 requests a day at most), **AI summary** on the Search tab and in the Brief (only when someone presses the button) | the AI is simply not there: nothing else changes. Limits are per project and per model; see AI Studio and set `daily` in `config.py` a little under them |
| `SECDASH_AI_TRIAGE=0` | keep AI summaries but turn the background headline checks off | checks on |
| `SECDASH_PKGDB=0` | do not build the malicious-package database (use this if the free instance struggles: the build downloads OSV's export and is throttled to about half the CPU) | database built after start-up, rebuilt after every sleep |
| `SECDASH_FEEDS_OFF` | news feed names to skip, e.g. `Mint Money,Moneycontrol Business` | all feeds |
| `SECDASH_KEYWORDS` | "My stack" filter, e.g. `wordpress,fortinet,citrix` | built-in list |
| `SECDASH_PACKAGES` | "My dependencies" watch list, e.g. `PyPI:django@4.2.1,npm:lodash@4.17.20` | empty |
| `SECDASH_WEBHOOK` | Slack / Teams / Discord alerts for high-priority items | off |
| `SECDASH_SOURCES_OFF` | turn collectors off by name, comma-separated (default `Metasploit,Nuclei templates`: both download very large files from GitHub and can exhaust 512 MB) | |

Anyone who knows the access code can use the dashboard and spend those keys' quotas, but cannot read the keys.

## 5. Fix the shared lockout (do this once)
Behind Render's load balancer the app sees every visitor as the same address, so five wrong guesses from anyone lock out everyone for 10 minutes. To tell people apart:
1. Logged in, open `https://<your-service>.onrender.com/api/whoami`. Look at `x_forwarded_for`.
2. On Render (checked on a real deployment) `x_forwarded_for` holds three addresses: yours, then a Cloudflare address (`172.64.0.0`-`172.71.255.255`), then Render's internal `10.x.x.x` address. Set `SECDASH_TRUST_PROXY` to `3`. If you see a different number of addresses, set it to that number, with yours first. The app takes the n-th address from the right.
3. Reload `/api/whoami` from your phone on mobile data and from a laptop: `counted_as` must be each device's own public address. If it shows an address that is not yours, change the number. Never use a number higher than the real count: visitors could then fake their address.

## 6. Updating the website and stopping it
**Update (about 5 minutes):**
1. Unzip the new version **on top of your local repo folder** (the one that contains the hidden `.git` folder), choosing "replace". Do not delete the folder first: that would remove `.git`. Your keys are not in the files (they are in Render's Environment page), so nothing is lost.
2. In that folder:
   ```
   git add -A
   git commit -m "Secdash 3.4.0"
   git push
   ```
   (`git status` first shows what changed. If a push is refused because the remote has newer commits, run `git pull --rebase` and push again.)
3. Render rebuilds by itself after the push (service → **Events** shows "Deploy started" and then "Live"; 2-5 minutes on the free plan). If auto-deploy is off: **Manual Deploy → Deploy latest commit**.
4. New settings go in service → **Environment** (for 3.4.0: nothing is required; optionally `GEMINI_API_KEY`, and `SECDASH_AI_WEB=0` if you never want summaries to use Google Search). Saving restarts the service.
5. Check: open `/healthz` (answers `{"ok":true}`), log in, press **Status**. Everything that works shows a green dot; the package database says "building" for the first few minutes after every start.

Rollback: Render → **Events** → pick the previous deploy → **Rollback**, or `git revert` and push.
Image route: build and push a new tag, then Manual Deploy → "Deploy latest reference".
Every update restarts the instance, so triage notes, pins and the AI's headline verdicts reset (free plan: no disk), **unless you set up the settings store** (below).
To stop it for everyone connected: the red **Shut down** button in the dashboard header. The site goes quiet, every open browser says so, and the next visit to the address (after 20 seconds) starts it again; Render also lets the free instance really sleep after 15 minutes. To stop it for good: service → Settings → **Suspend** (or delete).

### Keep your feed settings across sleeps and restarts (optional, free)
1. Create a free Redis database at upstash.com (any region), open its **REST API** section and copy the **UPSTASH_REDIS_REST_URL** and **UPSTASH_REDIS_REST_TOKEN**.
2. Render → secdash → Environment: add `SECDASH_REMOTE_KIND` = `upstash`, `SECDASH_REMOTE_URL` = the REST URL, `SECDASH_REMOTE_TOKEN` = the REST token. Save (it redeploys).
3. Open **Status → Where your settings are kept**: it should say "copied to Upstash Redis". Change a feed, wait a minute, press Manual Deploy: the change is still there.
Use the same three values in `config_local.py` on your laptop to keep both copies' feed settings in step (the newest change wins). A secret GitHub gist works too (`SECDASH_REMOTE_KIND=gist`, URL = the gist id, token = a GitHub token with only the gist permission). The store holds no API key and no access code.

## Is it safe to keep keys there?
- **Where they live:** only in Render's Environment settings. Not in the repository, the image, the browser or the logs. The app prints no key, and the public-mode start-up output does not even print the access code.
- **How the app uses them:** every key is sent only as a request header to its own service (GitHub, abuse.ch, ransomware.live PRO, NVD, GreyNoise, Socket, OpenSourceMalware), never in a web address. If a service redirects to another site, the key headers are dropped (tested).
- **What can still go wrong:** someone getting into your Render account (turn on two-factor authentication), someone guessing the access code (they could spend your quotas, not read the keys), or Render itself being breached.
- **Keep the blast radius small:** use personal free-tier keys you can revoke. GitHub token with no scopes. Socket token with only `packages:list`. Do not put a work or paid key here.

## If something goes wrong
- **"No open ports detected"**: the start command must use `$PORT`; the included `Dockerfile` does. Check that the repository root is the folder with the `Dockerfile`.
- **Out-of-memory restarts**: add `SECDASH_SOURCES_OFF` = `Metasploit,Nuclei templates,Exploit-DB,Sigma rules`. On a test machine, with the full Exploit-DB list and 150,000 Aikido entries loaded, the app used about 210 MB; it has not been run on Render itself.
- **Everyone locked out**: wait 10 minutes, then do step 5.
- **Very slow first page after sleeping**: expected on the free plan.
- **Keep it awake**: pinging `/healthz` every 10 minutes keeps it up around the clock. A 31-day month is 744 hours against 750 free, so this only works for a single free service, and if the hours run out all your free services are suspended until the next month. Check Render's terms first. Notes and pins still reset when it restarts.

## Privacy
Uploaded package lists and IOC searches are processed on Render's servers. Do not upload anything your employer treats as confidential.

## Image route (no Git host)
Needs Docker Desktop. Build for Render's processor type, push, then point Render at the image:

    docker build --platform linux/amd64 -t <dockerhub-user>/secdash:3.4.0 .
    docker login
    docker push <dockerhub-user>/secdash:3.4.0

In Render: **New +** → **Web Service** → **Existing Image** → `docker.io/<dockerhub-user>/secdash:3.4.0`. For a private image add a registry credential (Docker Hub username + an access token with read access). Choose Region **Singapore** and Instance type **Free**, set the environment variables `SECDASH_PUBLIC=1`, `SECDASH_HTTPS=1` and `SECDASH_CODE=...` (plus any from step 4), and under Advanced set Health Check Path `/healthz`. A new image tag does not redeploy by itself: use Manual Deploy → "Deploy latest reference". This route is untested here (no Docker in this environment).


## Getting the same dashboard onto your own computer (3.12)

On the deployed site open **Status** and press **Download secdash.zip**. Keep the access code and **do not add `RF_API_KEY` to Render**: Recorded Future is meant to run only on your own computer (it stays off on a public deployment even if a key is set). On your computer: unzip, copy `config_local.example.py` to `config_local.py`, put your Recorded Future key (and VirusTotal key) in it, double-click `run_local.bat`. No password is asked there.
