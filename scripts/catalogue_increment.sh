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

DONE=(); SKIPPED=(); FAILED=()
for SECTOR in $SECTORS; do
  WORK="$ROOT/instance/${SECTOR,,}-global/review-$LABEL"
  echo; echo "=== $SECTOR ==="
  if measured "$SECTOR"; then echo "Ya medido bajo esta etiqueta: no se vuelve a preguntar."; DONE+=("$SECTOR"); continue; fi
  if [[ ! -e "$WORK/scope.json" ]]; then
    if [[ -n "$PLAN" ]]; then
      unset QMONITOR_RENEWAL_AFTER_DAYS QMONITOR_SCOPE_EXCLUSIONS_FILE
      DAYS=''; HOLD=''
      IFS=$'\t' read -r DAYS HOLD < <("$PY" -B "$ROOT/catalog-growth/renewal.py" sector "$PLAN" "$SECTOR") || true
      if [[ "$DAYS" =~ ^[0-9]{1,2}$ && -f "$HOLD" ]]; then export QMONITOR_RENEWAL_AFTER_DAYS="$DAYS" QMONITOR_SCOPE_EXCLUSIONS_FILE="$HOLD"; fi
    fi
    bash scripts/sector_global.sh "$SECTOR" prepare "$WORK" || { FAILED+=("$SECTOR: prepare"); continue; }
  fi
  if [[ -n "$PLAN" ]]; then
    "$PY" -B "$ROOT/catalog-growth/renewal.py" check "$PLAN" "$SECTOR" "$WORK/scope-result.json" || { FAILED+=("$SECTOR: el alcance trae renovaciones fuera del plan de esta noche; no se registró ni se midió"); continue; }
  fi
  ITEMS="$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["items"])' "$WORK/scope-result.json")" || { FAILED+=("$SECTOR: alcance ilegible"); continue; }
  if [[ "$ITEMS" == 0 ]]; then echo "Nada por medir en $SECTOR."; SKIPPED+=("$SECTOR"); continue; fi
  echo "Alcance de $SECTOR: $ITEMS sitios. Archivo para revisar: $WORK/scope.json"
  "$PY" -c 'import json,sys; s=json.load(open(sys.argv[1])); r=s.get("renewals",{}); [print("  %-8s %-44s %s%s" % (i["country"], i["hostname"], ",".join(i["institution_ids"]), "   (renovación; última sesión %s)" % r[i["hostname"]][:10] if i["hostname"] in r else "")) for i in s["items"]]' "$WORK/scope.json"
  if [[ -n "$UNIFIED" ]]; then
    export QMONITOR_DECLARED_REVIEWER="$REVIEWER" QMONITOR_DECLARED_SCOPE_BASIS="$SBASIS" QMONITOR_DECLARED_FREQUENCY_BASIS="$FBASIS"
    export QMONITOR_DECLARED_SCOPE_REFERENCE="$REF-$SECTOR-ALCANCE" QMONITOR_DECLARED_FREQUENCY_REFERENCE="$REF-$SECTOR-FRECUENCIA"
  fi
  bash scripts/sector_global.sh "$SECTOR" review "$WORK" || { FAILED+=("$SECTOR: review"); continue; }
  bash scripts/sector_global.sh "$SECTOR" run "$WORK"; RC=$?
  if [[ $RC == 0 ]]; then DONE+=("$SECTOR"); else FAILED+=("$SECTOR: run terminó con código $RC (ver el estado impreso arriba)"); fi
done
echo; echo "Completos: ${DONE[*]:-ninguno}"; echo "Sin nada por medir: ${SKIPPED[*]:-ninguno}"
if (( ${#FAILED[@]} )); then printf 'Para revisar: %s\n' "${FAILED[@]}"; exit 2; fi
