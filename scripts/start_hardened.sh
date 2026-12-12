#!/usr/bin/env bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
ROOT="$PWD"
MODE="${1:?public, research o demo}"
[[ -x .venv/bin/gunicorn ]] || { echo 'Gunicorn no instalado; consultar docs/PRODUCTION_HARDENING.md' >&2; exit 1; }
unset QMONITOR_PUBLIC_FILE GUNICORN_CMD_ARGS
export QMONITOR_MODE="$MODE" QMONITOR_ENABLE_AI=0
case "$MODE" in
 public) export QMONITOR_PORT=55554 QMONITOR_INSTANCE="${QMONITOR_PUBLIC_STAGE:?Seleccionar copia pública validada}" ;;
 research) export QMONITOR_PORT=55555 QMONITOR_INSTANCE="$ROOT/instance" ;;
 demo) export QMONITOR_PORT=55556 QMONITOR_INSTANCE="$ROOT/.runtime-demo" ;;
 *) exit 2 ;;
esac
exec .venv/bin/gunicorn --no-control-socket --config config/gunicorn_local.py --bind "127.0.0.1:$QMONITOR_PORT" --workers 1 --threads 2 --timeout 60 --graceful-timeout 30 --limit-request-line 4096 --limit-request-fields 50 --limit-request-field_size 8190 --error-logfile - 'qmonitor.hardened_wsgi:create()'
