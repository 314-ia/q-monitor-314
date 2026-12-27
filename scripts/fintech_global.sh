#!/usr/bin/env bash
# Local campaign wrapper; does not access the network except through the reviewed existing engine.
set -euo pipefail
umask 077
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
[[ "$(cat VERSION)" == '0.9.21' ]] || { echo 'Se requiere Q-MONITOR-314 v0.9.21.' >&2; exit 1; }
[[ "${QMONITOR_MODE:-research}" == research ]] || { echo 'Solo modo research.' >&2; exit 1; }
PY="$ROOT/.venv/bin/python"
SECTOR="${QMONITOR_CAMPAIGN_SECTOR:-FINTECH}"
"$PY" -c 'from qmonitor.native_campaign import GLOBAL_SECTORS; import sys; sys.exit(0 if sys.argv[1] in GLOBAL_SECTORS else 1)' "$SECTOR" || { echo 'Sector no habilitado.' >&2; exit 1; }
if [[ "$SECTOR" == FINTECH ]]; then DEFAULT_WORK="$HOME/QMONITOR_FINTECH_GLOBAL_0913"; else DEFAULT_WORK="$ROOT/instance/${SECTOR,,}-global/review"; fi
WORK="${2:-$DEFAULT_WORK}"
# Avoid using an unrelated instance or a symbolic-link directory for review records.
if [[ -n "${QMONITOR_INSTANCE:-}" && "$(realpath "$QMONITOR_INSTANCE")" != "$(realpath "$ROOT/instance")" ]]; then
    echo 'Instancia distinta de la prevista; operación rechazada.' >&2; exit 1
fi
export QMONITOR_MODE=research QMONITOR_INSTANCE="$ROOT/instance"
json_field() { "$PY" -c 'import json,sys,re; v=json.load(open(sys.argv[1]))[sys.argv[2]]; assert isinstance(v,str) and re.fullmatch(r"[a-f0-9]{64}",v); print(v)' "$1" "$2"; }
check_work() { "$PY" -c 'from qmonitor.attestation import private_dir,private_read,parse,sha,canonical; from pathlib import Path; import sys; w=private_dir(sys.argv[1],False); scope=parse(private_read(w/"scope.json",2000000)); result=parse(private_read(w/"scope-result.json",2000000)); assert scope["sector"]==sys.argv[2] and sha(canonical(scope))==result["scope_sha256"]; p=w/"native-policy.json"; assert not p.exists() or parse(private_read(p,2000000))["scope_sha256"]==result["scope_sha256"]' "$WORK" "$SECTOR"; }
log_path() {
    local group="$1" action="$2" dir
    dir="$("$PY" -c 'from pathlib import Path; from qmonitor.attestation import private_dir; import sys; root=private_dir(Path(sys.argv[1])/"logs"); print(private_dir(root/sys.argv[2]))' "$ROOT" "$group")" || return 1
    printf '%s/%s-%s-%s.log\n' "$dir" "$action" "$(date -u +%Y%m%dT%H%M%S%N)" "$$"
}
# Optional: review declarations typed once by the operator for a whole catalogue edition (scripts/catalogue_increment.sh).
# They are shown here and every review is still confirmed at this terminal; without them each field is asked.
declared() {
    local value="${!2:-}"
    if [[ -n "$value" ]]; then printf '%s%s\n' "$3" "$value"; printf -v "$1" '%s' "$value"; else read -r -p "$3" "$1"; fi
}
# Standing authorization of the operator (python -m qmonitor.campaign_authorization): while it exists, review and run
# register and start a sector without questions, and the policies written that way say so. QMONITOR_MANUAL=1 asks
# everything as before. A recovery after a STOP marker is never automatic.
AUTO=''
standing() {
    [[ -z "${QMONITOR_MANUAL:-}" && -e "$ROOT/instance/campaign-authorization.json" ]] || return 0
    if "$PY" -m qmonitor.campaign_authorization show > /dev/null; then AUTO=1; else echo 'Autorización permanente ilegible: se pide la revisión en la terminal.' >&2; fi
}
confirm() {
    if [[ -n "$AUTO" ]]; then printf '%sSI (autorización permanente)\n' "$1"; YES=SI; else read -r -p "$1" YES; fi
}
case "${1:-}" in
  prepare)
    # Use a different work directory argument if generating a fresh scope after expiration or changes.
    if [[ "$SECTOR" != FINTECH ]]; then
      "$PY" -c 'from pathlib import Path; from qmonitor.attestation import private_dir; import sys; private_dir(Path(sys.argv[1]).parent)' "$WORK"
    fi
    EXCLUSIONS=()
    if [[ -n "${QMONITOR_SCOPE_EXCLUSIONS_FILE:-}" ]]; then
      [[ -f "$QMONITOR_SCOPE_EXCLUSIONS_FILE" ]] || { echo 'Archivo de exclusiones ausente.' >&2; exit 2; }
      while IFS= read -r host || [[ -n "$host" ]]; do
        [[ -z "$host" ]] || EXCLUSIONS+=(--exclude "$host")
      done < "$QMONITOR_SCOPE_EXCLUSIONS_FILE"
    fi
    # Optional reviewed renewal: also include sites whose last session is at least N days old (7-30).
    RENEWAL=()
    if [[ -n "${QMONITOR_RENEWAL_AFTER_DAYS:-}" ]]; then
      [[ "$QMONITOR_RENEWAL_AFTER_DAYS" =~ ^[0-9]{1,2}$ ]] || { echo 'QMONITOR_RENEWAL_AFTER_DAYS: número de días (7 a 30).' >&2; exit 2; }
      RENEWAL=(--renewal-after-days "$QMONITOR_RENEWAL_AFTER_DAYS")
    fi
    mkdir -m 700 -- "$WORK"
    "$PY" -m qmonitor.native_campaign scope --sector "$SECTOR" --global-first-pass "${EXCLUSIONS[@]}" "${RENEWAL[@]}" --out "$WORK/scope.json" | tee "$WORK/scope-result.json"
    echo "Alcance local para revisión: $WORK/scope.json"
    echo 'No se activó una política ni se hicieron conexiones.'
    ;;
  review)
    check_work
    standing
    if [[ -n "$AUTO" ]]; then
      mapfile -t AUTH < <("$PY" -m qmonitor.campaign_authorization declarations --sector "$SECTOR" --scope "$WORK/scope.json")
      [[ ${#AUTH[@]} == 5 ]] || { echo 'La autorización permanente no cubre este alcance. Para revisarlo a mano: QMONITOR_MANUAL=1.' >&2; exit 2; }
      export QMONITOR_DECLARED_REVIEWER="${AUTH[0]}" QMONITOR_DECLARED_SCOPE_REFERENCE="${AUTH[1]}" QMONITOR_DECLARED_SCOPE_BASIS="${AUTH[2]}" QMONITOR_DECLARED_FREQUENCY_REFERENCE="${AUTH[3]}" QMONITOR_DECLARED_FREQUENCY_BASIS="${AUTH[4]}"
    else
      [[ -t 0 ]] || { echo 'La revisión inicial requiere terminal interactiva.' >&2; exit 1; }
    fi
    SCOPE_HASH="$(json_field "$WORK/scope-result.json" scope_sha256)"
    echo "Revisar el alcance completo (incluye todas las asociaciones de MULTI): $WORK/scope.json"
    if [[ ! -e "$WORK/native-policy.json" ]]; then
      declared REVIEWER QMONITOR_DECLARED_REVIEWER 'Responsable de la revisión efectiva: '
      declared SREF QMONITOR_DECLARED_SCOPE_REFERENCE 'Referencia real de revisión del alcance: '
      declared SBASIS QMONITOR_DECLARED_SCOPE_BASIS 'Conclusiones reales de la revisión del alcance y condiciones de acceso: '
      confirm '¿Revisó el alcance completo y todas las asociaciones multinacionales? [SI/no]: '
      [[ "$YES" == SI ]] || { echo 'No se registró la revisión.'; exit 2; }
      "$PY" -m qmonitor.native_campaign policy-register --sector "$SECTOR" --scope "$WORK/scope.json" --expect-scope-sha256 "$SCOPE_HASH" --reviewer "$REVIEWER" --reference "$SREF" --basis "$SBASIS" --confirm-reviewed-scope --confirm-reviewed-multinational > "$WORK/native-policy.tmp"
      mv -- "$WORK/native-policy.tmp" "$WORK/native-policy.json"
      cat "$WORK/native-policy.json"
    fi
    NH="$(json_field "$WORK/native-policy.json" policy_sha256)"
    if [[ -e "$WORK/frequency-policy.json" ]]; then echo 'Ya hay una política de frecuencia registrada; no se reemplazará.'; exit 0; fi
    if [[ ! -e "$WORK/frequency-proposal.json" ]]; then
      CAP="$("$PY" -c 'from qmonitor import campaign as c, attestation as a, sustainable_policy as s; print(s.global_catalogue_ceiling(c.catalogue(a.read_limited("examples/institutions.csv",c.MAX_CSV)),__import__("sys").argv[1]))' "$SECTOR")"
      RULE=(--rule-v6)
      "$PY" -m qmonitor.sustainable_policy proposal --native-policy "$NH" --daily-cap "$CAP" "${RULE[@]}" --out "$WORK/frequency-proposal.json" > "$WORK/frequency-proposal-result.tmp"
      mv -- "$WORK/frequency-proposal-result.tmp" "$WORK/frequency-proposal-result.json"
    fi
    PH="$(json_field "$WORK/frequency-proposal-result.json" proposal_sha256)"
    cat "$WORK/frequency-proposal-result.json"
    echo 'La propuesta especifica el cupo compartido revisable en 24h, una sola sesión simultánea, lotes de hasta 5, sin reintentos. Todas las reservas de las campañas previas cuentan. Revisar también la regla diagnóstica indicada y el control sobre i-314.com en lotes enteramente indeterminados.'
    declared REVIEWER QMONITOR_DECLARED_REVIEWER 'Responsable de revisión específica de frecuencia: '
    declared FREF QMONITOR_DECLARED_FREQUENCY_REFERENCE 'Referencia real de revisión de frecuencia (distinta del alcance): '
    declared FBASIS QMONITOR_DECLARED_FREQUENCY_BASIS 'Conclusiones reales de la revisión de frecuencia y condiciones aplicables: '
    confirm '¿Revisó específicamente la frecuencia, las exclusiones y los criterios de suspensión? [SI/no]: '
    [[ "$YES" == SI ]] || { echo 'No se activó la política de frecuencia.'; exit 2; }
    "$PY" -m qmonitor.sustainable_policy policy-register --proposal "$WORK/frequency-proposal.json" --expect-proposal-sha256 "$PH" --reviewer "$REVIEWER" --reference "$FREF" --basis "$FBASIS" --confirm-reviewed-frequency > "$WORK/frequency-policy.tmp"
    mv -- "$WORK/frequency-policy.tmp" "$WORK/frequency-policy.json"
    cat "$WORK/frequency-policy.json"
    echo 'Políticas registradas. No se realizó adquisición.'
    ;;
  status|diagnostics|recovery-review|run|recover|recover-diagnostic)
    check_work
    NH="$(json_field "$WORK/native-policy.json" policy_sha256)"
    FPATH="$WORK/frequency-policy.json"
    [[ ! -e "$WORK/recovery-frequency-policy.json" ]] || FPATH="$WORK/recovery-frequency-policy.json"
    FH="$(json_field "$FPATH" frequency_policy_sha256)"
    if [[ "$1" == recover-diagnostic ]]; then
      [[ -t 0 ]] || { echo 'Revisión desde terminal requerida.' >&2; exit 1; }
      REVIEW="$(log_path diagnostics recovery-review)"
      "$PY" -m qmonitor.fintech_global recovery-review --native-policy "$NH" --frequency-policy "$FH" | tee "$REVIEW"
      STOP_HASH="$(json_field "$REVIEW" stop_marker_sha256)"
      HOST="$("$PY" -c 'import json,sys; d=json.load(open(sys.argv[1]))["verified_stop_trigger"]; assert d["failure_diagnostic"]["code"]=="DNS_ADDRESS_NOT_ADMISSIBLE" and d["session_attempts"]==0; print(d["hostname"])' "$REVIEW")"
      echo "Destino no admisible corroborado: $HOST. No se consultará nuevamente ni se modificará la validación DNS."
      read -r -p '¿Autoriza una sesión de control sobre su propio dominio i-314.com? [SI/no]: ' YES
      [[ "$YES" == SI ]] || exit 2
      CONTROL="$(log_path diagnostics control)"
      "$PY" -m qmonitor.fintech_global control --native-policy "$NH" --frequency-policy "$FH" --out "$CONTROL"
      echo "Control privado: $CONTROL"
      read -r -p 'Responsable de revisión efectiva: ' REVIEWER
      read -r -p 'Referencia de revisión diagnóstica: ' REF
      read -r -p 'Hallazgos reales sobre DNS local, restricciones y exclusiones: ' BASIS
      read -r -p "¿Revisó el incidente y autoriza excluir $HOST sin reintentos, manteniendo las restricciones y la política vigente? [SI/no]: " YES
      [[ "$YES" == SI ]] || exit 2
      LOG="$(log_path diagnostics diagnostic-recovery)"
      RESULT="$(log_path diagnostics diagnostic-recovery-result)"
      "$PY" -m qmonitor.fintech_global recover-diagnostic --native-policy "$NH" --frequency-policy "$FH" --control "$CONTROL" --expect-stop-sha256 "$STOP_HASH" --exclude-host "$HOST" --reviewer "$REVIEWER" --reference "$REF" --basis "$BASIS" --confirm-recovery --out "$RESULT" 2>&1 | tee "$LOG"
      echo 'Recuperación registrada; política, cupo y umbrales sin cambios. No se inició la campaña.'
    elif [[ "$1" == recover ]]; then
      [[ -t 0 ]] || { echo 'Revisión inicial desde terminal requerida.' >&2; exit 1; }
      REVIEW="$(log_path diagnostics recovery-review)"
      "$PY" -m qmonitor.fintech_global recovery-review --native-policy "$NH" --frequency-policy "$FH" | tee "$REVIEW"
      STOP_HASH="$(json_field "$REVIEW" stop_marker_sha256)"
      read -r -p '¿Autoriza una sesión de control sobre su propio dominio i-314.com? [SI/no]: ' YES
      [[ "$YES" == SI ]] || exit 2
      CONTROL="$(log_path diagnostics control)"
      "$PY" -m qmonitor.fintech_global control --native-policy "$NH" --frequency-policy "$FH" --out "$CONTROL"
      echo "Control privado: $CONTROL"
      echo 'El control propio no identifica retroactivamente los fallos de terceros. No reintentar los fallos históricos.'
      echo 'Regla V6: los diagnósticos individuales reconocidos, incluida una dirección DNS no admitida (nunca se la contacta), se registran como no analizados, sin reintentos. Un lote enteramente indeterminado o con una dirección no admitida exige un control exitoso sobre i-314.com; nunca se reconsulta al destino fallido. Restricciones explícitas, diagnósticos no reconocidos y anomalías graves mantienen prioridad. El control propio no demuestra permiso de acceso en terceros.'
      read -r -p 'Responsable de revisión efectiva: ' REVIEWER
      read -r -p 'Referencia de revisión de recuperación y cambio de criterio: ' REF
      read -r -p 'Hallazgos reales, condiciones de acceso y exclusiones aplicadas a los pendientes: ' BASIS
      read -r -p '¿Revisó las causas conocidas, las restricciones y las exclusiones; aprueba el nuevo criterio sin reintentos? [SI/no]: ' YES
      [[ "$YES" == SI ]] || exit 2
      LOG="$(log_path diagnostics recovery)"
      RESULT="$(log_path diagnostics recovery-result)"
      "$PY" -m qmonitor.fintech_global recover --rule-v6 --native-policy "$NH" --frequency-policy "$FH" --control "$CONTROL" --expect-stop-sha256 "$STOP_HASH" --reviewer "$REVIEWER" --reference "$REF" --basis "$BASIS" --confirm-recovery --out "$RESULT" 2>&1 | tee "$LOG"
      TMP="$(mktemp "$WORK/.recovery-frequency-policy.XXXXXXXX")"
      cp -- "$RESULT" "$TMP"
      mv -- "$TMP" "$WORK/recovery-frequency-policy.json"
      echo 'Recuperación local registrada. Ejecutar run solo si la revisión sigue siendo aplicable.'
    elif [[ "$1" != run ]]; then
      GROUP=diagnostics
      [[ "$1" != status ]] || GROUP=validation
      LOG="$(log_path "$GROUP" "$1")"
      "$PY" -m qmonitor.fintech_global "$1" --native-policy "$NH" --frequency-policy "$FH" 2>&1 | tee "$LOG"
      echo "Log local: $LOG"
    else
      STATUS="$(log_path validation pre-run)"
      "$PY" -m qmonitor.fintech_global status --native-policy "$NH" --frequency-policy "$FH" | tee "$STATUS"
      "$PY" -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(2 if d["stopped"] or d["rejected_records_or_batches"] else 0)' "$STATUS" || { echo "Campaña suspendida o historial rechazado; no se inicia." >&2; exit 2; }
      standing
      [[ -n "$AUTO" || -t 0 ]] || { echo 'Confirmación inicial desde terminal requerida.' >&2; exit 1; }
      confirm 'Iniciar campaña completa dentro de las políticas revisadas, sin nuevas confirmaciones por lote [SI/no]: '
      [[ "$YES" == SI ]] || exit 2
      LOG="$(log_path campaigns "${SECTOR,,}-run")"
      "$PY" -m qmonitor.fintech_global run --native-policy "$NH" --frequency-policy "$FH" --confirm-campaign 2>&1 | tee "$LOG"
    fi
    ;;
  *) echo "Uso: $0 {prepare|review|status|diagnostics|recovery-review|recover|recover-diagnostic|run} [directorio de revisión]" >&2; exit 1;;
esac
