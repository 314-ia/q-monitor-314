#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
[[ $# -ge 2 && -n "$1" ]] || { echo 'Uso: sector_global.sh SECTOR {prepare|review|run|status|diagnostics|recovery-review|recover|recover-diagnostic} [directorio de revisión]' >&2; exit 2; }
# The common wrapper validates the sector against the single Python allowlist.
export QMONITOR_CAMPAIGN_SECTOR="$1"
shift
exec bash "$ROOT/scripts/fintech_global.sh" "$@"
