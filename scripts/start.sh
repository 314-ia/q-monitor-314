#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
exec .venv/bin/python manage.py run --mode "${1:-demo}" --port "${QMONITOR_PORT:-55554}"
