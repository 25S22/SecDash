#!/bin/sh
# Secdash on THIS computer only (no password, localhost only). Keys go in config.py or config_local.py.
cd "$(dirname "$0")" || exit 1
export SECDASH_LOCAL=1 SECDASH_PUBLIC=0 SECDASH_CODE=
export SECDASH_PORT="${SECDASH_PORT:-8590}"
[ -x .venv/bin/python ] || { python3 -m venv .venv && .venv/bin/pip install --quiet -r requirements.txt; } || exit 1
exec .venv/bin/python run.py "$@"
