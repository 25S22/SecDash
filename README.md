<div align="center">

# ◢ SecDash

**Open threat intelligence you can run on your own laptop.**

News, exploited vulnerabilities, ransomware claims, breaches and indicators in one place. No accounts, no database server, no telemetry.

![python](https://img.shields.io/badge/python-3.9%2B-7c4df0)
![license](https://img.shields.io/badge/license-MIT-7c4df0)
![PRs welcome](https://img.shields.io/badge/PRs-welcome-7c4df0)

![SecDash dashboard (demo data)](docs/dashboard.png)

</div>

## Run it in two minutes

**Windows:** install [Python 3.9+](https://www.python.org/downloads/), download this repository, double-click `run_local.bat`.

**Linux / macOS:**
```bash
git clone https://github.com/25s22/SecDash.git && cd SecDash
bash run_local.sh
```

**Docker:**
```bash
docker build -t secdash .
docker run -p 127.0.0.1:8080:8080 -v secdash-data:/data -e SECDASH_CODE="pick-a-long-passphrase" secdash
```

No API key is needed to start. Keys add more (see `config_local.example.py`).

## What you get

| | |
|---|---|
| **News first** | Security feeds, de-duplicated and ranked, filtered by sector, region or your own stack |
| **Company watch** | Add the companies you care about; new ransomware claims, breaches and headlines are collected for you |
| **Ransomware tracker** | Claims merged from two trackers into a local archive that keeps growing |
| **Exploits** | CISA KEV, Exploit-DB, Metasploit, Nuclei, Sigma, GitHub PoCs, EPSS |
| **Indicators** | Feodo, ThreatFox, URLhaus, plus IP / domain / hash / CVE lookup |
| **Threat map** | ATT&CK techniques and indicators for a name or a CVE, with STIX export |
| **Package check** | Upload a lock file and find known-malicious or vulnerable packages |
| **Globe** | Security news by country |
| **Campaign trace** | A campaign name or CVE -> linked CVEs, the reports about them, and one tickable table of indicators |
| **Hunt queries** | CrowdStrike (CQL), Defender / Sentinel (KQL), Splunk, Elastic, STIX 2.1 and block lists |


## Screenshots

### Company watch

![Company watch (demo data)](docs/companies.png)

## Where the data comes from

SecDash collects from public sources and links back to them. Each has its own terms; check them before commercial use.

| Source | Used for | Terms |
|---|---|---|
| [ransomware.live](https://www.ransomware.live) | claims, groups | free API is rate limited and intended for personal use |
| [RansomLook](https://www.ransomlook.io) | claims | data CC BY 4.0 |
| [Have I Been Pwned](https://haveibeenpwned.com) | public breach list | see site |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | exploited CVEs | public |
| [ENISA EUVD](https://euvd.enisa.europa.eu) | exploited and critical CVEs | see site |
| [abuse.ch](https://abuse.ch) | indicators | see site |
| [MITRE ATT&CK](https://attack.mitre.org) | techniques | see [NOTICE](NOTICE.md) |
| Publisher RSS feeds, Google News | headlines and links | publishers' terms |

## Safety and privacy

- SecDash **never visits leak sites** and never stores stolen data, screenshots or `.onion` links. It reads what public trackers publish.
- A leak-site claim is a criminal's claim, **not proof** that a company was breached.
- No telemetry. A test fails if the code gains an address that has not been reviewed.
- Names you watch or research are sent to the search sources listed above.
- "Get indicators" opens only the article addresses you tick or type (https, public internet, web pages). It never opens an indicator.
- Keep it on your own computer or network. If you expose it, set a long `SECDASH_CODE` and use HTTPS. See [SECURITY.md](SECURITY.md).

## Roadmap

- [ ] One-file source plugins with a template
- [ ] Push to MISP and OpenCTI
- [ ] Watch by domain, brand and product, with per-company alerts
- [ ] Weekly PDF / Markdown digest
- [ ] Published container image

## Contribute

Adding a source, a feed or a fix is a good first pull request. Start with [CONTRIBUTING.md](CONTRIBUTING.md). Full settings and history are in the [guide](docs/GUIDE.md).

## License

[MIT](LICENSE). Bundled data keeps its own licenses, listed in [NOTICE.md](NOTICE.md).
