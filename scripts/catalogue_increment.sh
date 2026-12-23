#!/usr/bin/env bash
# Walks the sector campaigns of one catalogue edition, in the reviewed rollout order, through the
# wrapper: prepare, review and run for each sector that has something in scope. A sector enabled in the
# engine that has no institutions in the catalogue yet is left out: the engine has no scope for it.
# With the operator's standing authorization (python -m qmonitor.campaign_authorization grant|show|revoke) nothing
# is asked and no terminal is needed: every sector is registered as automatic, under that authorization, and
# measured. Without it, or with QMONITOR_MANUAL=1, the operator types the review declarations once, at the start;
# the wrapper shows them in every sector and asks, at this terminal, to confirm the scope review, the frequency
# review and the start of the campaign. An empty first answer there asks every field in every sector.
# Sectors already measured under this label are not asked again, so the command can be relaunched.
# Usage: bash scripts/catalogue_increment.sh [label]      (label defaults to today's UTC date)
# Optional reviewed renewal: QMONITOR_RENEWAL_AFTER_DAYS=N (7-30) also includes sites whose last session is that old.
# Spread renewal: QMONITOR_RENEWAL_PLAN=DIR (written by catalog-growth/renewal.py plan --out DIR) renews, in each sector,
# only the sites that plan chose for tonight: the others wait as exclusions of this scope. With a plan the two variables
# above are set here per sector, a sector the plan does not name renews nothing, and a scope that brings more renewals
# than the plan is not reviewed or run.
set -uo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PY="$ROOT/.venv/bin/python"
export QMONITOR_INSTANCE="$ROOT/instance"
AUTO=''
if [[ -z "${QMONITOR_MANUAL:-}" && -e "$ROOT/instance/campaign-authorization.json" ]]; then
  if "$PY" -m qmonitor.campaign_authorization show > /dev/null; then AUTO=1; else echo 'Autorización permanente ilegible: se piden las declaraciones en la terminal.' >&2; fi
fi
[[ -n "$AUTO" || -t 0 ]] || { echo 'Requiere una terminal interactiva: las revisiones las declara quien opera el motor.' >&2; exit 1; }
LABEL="${1:-$(date -u +%Y%m%d)}"
PLAN="${QMONITOR_RENEWAL_PLAN:-}"
[[ "$LABEL" =~ ^[A-Za-z0-9_-]{1,40}$ ]] || { echo 'Etiqueta inválida.' >&2; exit 2; }
SECTORS="$("$PY" -c 'from qmonitor import campaign; from qmonitor.native_campaign import GLOBAL_SECTORS; have={r["sector"] for r in campaign.catalogue(open("examples/institutions.csv","rb").read())["enabled"]}; print(" ".join(s for s in GLOBAL_SECTORS if s in have))')" || exit 1
[[ -n "$SECTORS" ]] || { echo 'El catálogo no tiene instituciones en ningún sector habilitado.' >&2; exit 1; }
# Rotation (2026-12-23): QMONITOR_SECTOR_ORDER_FILE names a file with the sectors an earlier run left unmeasured. They go
# first, so a fixed order cannot starve the last sectors when a night ends at its hour limit. At the end the file is
# rewritten: sectors that never started first, then any sector stopped half-way at the hard end.
ORDER_FILE="${QMONITOR_SECTOR_ORDER_FILE:-}"
if [[ -n "$ORDER_FILE" && -s "$ORDER_FILE" ]]; then
  FIRST=''; for S in $(head -1 "$ORDER_FILE"); do [[ " $SECTORS " == *" $S "* && " $FIRST " != *" $S "* ]] && FIRST="$FIRST $S"; done
  REST=''; for S in $SECTORS; do [[ " $FIRST " == *" $S "* ]] || REST="$REST $S"; done
  SECTORS="$(echo $FIRST $REST)"
  echo "Orden de esta corrida (primero lo que quedó pendiente): $SECTORS"
fi

# A sector is measured when a campaign under the policy reviewed for this label finished its whole scope.
measured() {
  local work="$ROOT/instance/${1,,}-global/review-$LABEL"
  [[ -e "$work/native-policy.json" ]] && "$PY" -c 'import json,sys,pathlib; h=json.load(open(sys.argv[1]))["policy_sha256"]; runs=[json.loads(p.read_text()) for p in pathlib.Path(sys.argv[2]).glob("*/summary.json")]; sys.exit(0 if any(r.get("native_policy_sha256")==h and r.get("state")=="REVIEWED_FIRST_PASS_COMPLETE" for r in runs) else 1)' "$work/native-policy.json" "$ROOT/instance/${1,,}-global/runs" 2>/dev/null
}
LEFT=0; for SECTOR in $SECTORS; do measured "$SECTOR" || LEFT=$((LEFT+1)); done
if (( LEFT == 0 )); then echo "Los sectores ya están medidos bajo la etiqueta $LABEL. Nada por hacer."; exit 0; fi

# Declarations for the whole edition. The engine accepts up to 1000 characters without control characters
# and requires the frequency review to differ from the scope review in reference and in conclusions.
unset QMONITOR_DECLARED_REVIEWER QMONITOR_DECLARED_SCOPE_REFERENCE QMONITOR_DECLARED_SCOPE_BASIS QMONITOR_DECLARED_FREQUENCY_REFERENCE QMONITOR_DECLARED_FREQUENCY_BASIS
valid() { [[ -n "${1//[[:space:]]/}" && ${#1} -le $2 && "$1" != *[[:cntrl:]]* ]]; }
UNIFIED=''; REVIEWER=''
if [[ -n "$AUTO" ]]; then
  "$PY" -c 'import json,sys; d=json.load(sys.stdin); print("Autorización permanente %s del %s (%s): cada sector se registra como automático y se mide sin preguntas." % (d["reference"], d["authorized_at"][:10], d["authorized_by"]))' < <("$PY" -m qmonitor.campaign_authorization show)
else
  echo 'Declaraciones de revisión de esta edición: se escriben una sola vez. En cada sector el motor las muestra'
  echo 'junto al alcance y pide confirmar con SI. (Enter sin texto: preguntar todos los campos en cada sector.)'
  read -r -p 'Responsable de la revisión efectiva: ' REVIEWER || exit 1
fi
if [[ -n "${REVIEWER//[[:space:]]/}" ]]; then
  read -r -p 'Referencia real de la revisión de esta edición (cada sector la registra con -SECTOR-ALCANCE y -SECTOR-FRECUENCIA): ' REF || exit 1
  read -r -p 'Conclusiones reales de la revisión del alcance y condiciones de acceso: ' SBASIS || exit 1
  read -r -p 'Conclusiones reales de la revisión de frecuencia y condiciones aplicables (distintas de las anteriores): ' FBASIS || exit 1
  { valid "$REVIEWER" 1000 && valid "$REF" 960 && valid "$SBASIS" 1000 && valid "$FBASIS" 1000; } || { echo 'Declaración vacía, demasiado larga o con caracteres de control. No se inició nada.' >&2; exit 2; }
  [[ "${SBASIS//[[:space:]]/}" != "${FBASIS//[[:space:]]/}" ]] || { echo 'El motor exige conclusiones de frecuencia distintas de las del alcance. No se inició nada.' >&2; exit 2; }
  UNIFIED=1
fi

# A run that makes no progress for STALL minutes (no new batch and no new run summary) is stopped: Python first writes
# where it was (faulthandler, on SIGABRT) into the log, then the run ends with code 124. A run that fails without a
# pause marker is tried once more, from a fresh scope of what is still unmeasured: a passing crash or hang (seen twice on
# 2026-12-14, in BANKING) then costs minutes instead of the night. A pause (STOP marker) is never retried here.
STALL="${QMONITOR_STALL_MIN:-20}"
export PYTHONFAULTHANDLER=1
progress() {   # newest mtime among the engine's batches and this sector's run summaries
  local newest=0 f m
  for f in "$ROOT"/instance/public-tls-pilot/batches/* "$ROOT"/instance/${1,,}-global/runs/*/summary.json; do
    [[ -e "$f" ]] || continue; m=$(stat -c %Y "$f"); (( m > newest )) && newest=$m
  done
  echo "$newest"
}
run_watched() {   # run_watched SECTOR WORK → the run's exit code, 124 if stopped for making no progress, 125 at QMONITOR_HARD_END
  local start pid py last
  start=$(date +%s)
  bash scripts/sector_global.sh "$1" run "$2" & pid=$!
  while kill -0 "$pid" 2>/dev/null; do
    sleep 30
    # Hard end of the night (QMONITOR_HARD_END, seconds since the epoch; 2026-12-20): the running sector is stopped the
    # same way as a stalled one. What it recorded stays; the rest of the sector waits for the next night.
    if [[ "${QMONITOR_HARD_END:-}" =~ ^[0-9]+$ ]] && (( $(date +%s) >= QMONITOR_HARD_END )); then
      echo "Fin del horario de medición: se detiene la corrida de $1; lo que falta queda para la noche siguiente."
      py=$(pgrep -P "$pid" -f 'qmonitor\.fintech_global run' | head -1)
      if [[ -n "$py" ]]; then kill -ABRT "$py"; sleep 10; kill -KILL "$py" 2>/dev/null; else kill -TERM "$pid" 2>/dev/null; fi
      wait "$pid" 2>/dev/null
      return 125
    fi
    last=$(progress "$1"); (( last > start )) || last=$start
    if (( $(date +%s) - last > STALL * 60 )); then
      echo "Sin avance en $STALL minutos: se registra dónde quedó el motor y se detiene la corrida."
      py=$(pgrep -P "$pid" -f 'qmonitor\.fintech_global run' | head -1)
      if [[ -n "$py" ]]; then kill -ABRT "$py"; sleep 10; kill -KILL "$py" 2>/dev/null; fi
      wait "$pid" 2>/dev/null
      return 124
    fi
  done
  wait "$pid"
}
paused() { compgen -G "$ROOT/instance/public-tls-pilot/STOP" > /dev/null || compgen -G "$ROOT/instance/*-global/STOP" > /dev/null; }

# QMONITOR_HARD_END (same unit) stops a sector still running at that time, which then counts as left for the next night.
# Optional hour limit (QMONITOR_DEADLINE, seconds since the epoch; set by catalog-growth/cycle.sh since 2026-12-18 so the
# night ends by 08:00): past it no new sector starts. A sector already running finishes; the rest wait for the next night
# with nothing reserved, and the run ends with code 4 instead of 0.
DONE=(); SKIPPED=(); FAILED=(); LATE=(); CUT=()
for SECTOR in $SECTORS; do
  echo; echo "=== $SECTOR ==="
  if measured "$SECTOR"; then echo "Ya medido bajo esta etiqueta: no se vuelve a preguntar."; DONE+=("$SECTOR"); continue; fi
  if [[ "${QMONITOR_DEADLINE:-}" =~ ^[0-9]+$ ]] && (( $(date +%s) >= QMONITOR_DEADLINE )); then
    echo "Fuera de horario: $SECTOR queda para la noche siguiente."; LATE+=("$SECTOR"); continue
  fi
  for TRY in 1 2; do
    WORK="$ROOT/instance/${SECTOR,,}-global/review-$LABEL"; [[ $TRY == 1 ]] || WORK="$WORK-reintento"
    OUTCOME=''
    if [[ ! -e "$WORK/scope.json" ]]; then
      if [[ -n "$PLAN" ]]; then
        unset QMONITOR_RENEWAL_AFTER_DAYS QMONITOR_SCOPE_EXCLUSIONS_FILE
        DAYS=''; HOLD=''
        IFS=$'\t' read -r DAYS HOLD < <("$PY" -B "$ROOT/catalog-growth/renewal.py" sector "$PLAN" "$SECTOR") || true
        if [[ "$DAYS" =~ ^[0-9]{1,2}$ && -f "$HOLD" ]]; then export QMONITOR_RENEWAL_AFTER_DAYS="$DAYS" QMONITOR_SCOPE_EXCLUSIONS_FILE="$HOLD"; fi
      fi
      bash scripts/sector_global.sh "$SECTOR" prepare "$WORK" || { FAILED+=("$SECTOR: prepare"); break; }
    fi
    if [[ -n "$PLAN" ]]; then
      "$PY" -B "$ROOT/catalog-growth/renewal.py" check "$PLAN" "$SECTOR" "$WORK/scope-result.json" || { FAILED+=("$SECTOR: el alcance trae renovaciones fuera del plan de esta noche; no se registró ni se midió"); break; }
    fi
    ITEMS="$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["items"])' "$WORK/scope-result.json")" || { FAILED+=("$SECTOR: alcance ilegible"); break; }
    if [[ "$ITEMS" == 0 ]]; then
      if [[ $TRY == 1 ]]; then echo "Nada por medir en $SECTOR."; SKIPPED+=("$SECTOR"); else echo "El reintento no encontró nada por medir: $SECTOR quedó completo."; DONE+=("$SECTOR"); fi
      break
    fi
    echo "Alcance de $SECTOR: $ITEMS sitios. Archivo para revisar: $WORK/scope.json"
    "$PY" -c 'import json,sys; s=json.load(open(sys.argv[1])); r=s.get("renewals",{}); [print("  %-8s %-44s %s%s" % (i["country"], i["hostname"], ",".join(i["institution_ids"]), "   (renovación; última sesión %s)" % r[i["hostname"]][:10] if i["hostname"] in r else "")) for i in s["items"]]' "$WORK/scope.json"
    if [[ -n "$UNIFIED" ]]; then
      export QMONITOR_DECLARED_REVIEWER="$REVIEWER" QMONITOR_DECLARED_SCOPE_BASIS="$SBASIS" QMONITOR_DECLARED_FREQUENCY_BASIS="$FBASIS"
      export QMONITOR_DECLARED_SCOPE_REFERENCE="$REF-$SECTOR-ALCANCE" QMONITOR_DECLARED_FREQUENCY_REFERENCE="$REF-$SECTOR-FRECUENCIA"
    fi
    bash scripts/sector_global.sh "$SECTOR" review "$WORK" || { FAILED+=("$SECTOR: review"); break; }
    run_watched "$SECTOR" "$WORK"; RC=$?
    if [[ $RC == 0 ]]; then DONE+=("$SECTOR"); break; fi
    if [[ $RC == 125 ]]; then LATE+=("$SECTOR"); CUT+=("$SECTOR"); break; fi
    if [[ $TRY == 1 ]] && ! paused; then
      echo "La corrida de $SECTOR terminó con código $RC sin marca de pausa: se reintenta una vez con lo que quedó sin medir."
      echo "Reintento de $SECTOR tras código $RC."   # línea que lee el ciclo para su resumen
      continue
    fi
    FAILED+=("$SECTOR: run terminó con código $RC (ver el estado impreso arriba)"); break
  done
done
echo; echo "Completos: ${DONE[*]:-ninguno}"; echo "Sin nada por medir: ${SKIPPED[*]:-ninguno}"
if [[ -n "$ORDER_FILE" ]]; then
  NEXT=''; for S in $SECTORS; do [[ " ${DONE[*]} ${SKIPPED[*]} ${CUT[*]} " == *" $S "* ]] || NEXT="$NEXT $S"; done
  NEXT="$(echo $NEXT ${CUT[*]})"
  echo "$NEXT" > "$ORDER_FILE.tmp" && mv "$ORDER_FILE.tmp" "$ORDER_FILE"
  [[ -z "$NEXT" ]] || echo "Primero en la corrida siguiente: $NEXT"
fi
if (( ${#FAILED[@]} )); then printf 'Para revisar: %s\n' "${FAILED[@]}"; exit 2; fi
if (( ${#LATE[@]} )); then echo "Para la noche siguiente (hora límite): ${LATE[*]}"; exit 4; fi
