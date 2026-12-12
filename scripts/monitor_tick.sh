#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
# Offline queue only. Lock prevents overlapping scheduled invocations.
mkdir -p "${QMONITOR_INSTANCE:-instance}"
exec flock -n "${QMONITOR_INSTANCE:-instance}/monitor-tick.lock" .venv/bin/python -m qmonitor.monitor tick --limit 20 --snapshot
