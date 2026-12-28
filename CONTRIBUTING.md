# Contributing to SecDash

Thank you for helping keep threat intelligence open.

## Start

```bash
git clone https://github.com/<you>/SecDash.git && cd SecDash
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python run.py
for t in tests/test_*.py; do python "$t" || break; done     # no internet or keys needed
```

## Good first contributions

- A news feed: one line in `FEEDS` in `config.py`
- A ransomware tracker (below)
- A country or sector keyword that is being missed
- Documentation and screenshots

## Adding a data source

1. In `run.py`, write a function that returns `(items, "status message")`. Build items with `mk(...)`; use `jget` or `fetch`, never your own HTTP client. Raise `Skip("why")` when it is not configured.
2. Add it to `SOURCES`.
3. For a ransomware tracker, turn the records into items and pass them to `archive_add(...)`; merging is automatic (see `ransomlook()`).
4. Add the host name to `HOSTS_OK` in `tests/test_local_security.py`.
5. Add a test with a faked response, as in `tests/test_watch.py`.
6. New top-level `.py` files also go in the list in `tools/make_bundle.py`.

A source must be public or used within its terms, and publish **metadata only**. We do not accept code that crawls leak sites, downloads leaked data or evades a site's access controls.

## Pull requests

Keep them small, explain what and why, and run the tests. Never commit `config_local.py`, `.env` or keys (`python tools/check_secrets.py` helps).
