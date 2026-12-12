#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
export QMONITOR_MODE=research
exec .venv/bin/python -m qmonitor.daily_monitor tick --allow-network
