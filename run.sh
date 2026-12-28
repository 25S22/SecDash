#!/bin/sh
# Secdash launcher for Linux / macOS. Keys: put `export NAME=value` lines in secrets.env next to this file.
cd "$(dirname "$0")" || exit 1
[ -f secrets.env ] && . ./secrets.env
[ -x .venv/bin/python ] || { python3 -m venv .venv && .venv/bin/pip install --quiet -r requirements.txt; } || exit 1
exec .venv/bin/python run.py "$@"
