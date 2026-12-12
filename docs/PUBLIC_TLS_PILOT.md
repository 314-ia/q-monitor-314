# Q-MONITOR-314 v0.9.6 — Public TLS pilot (SCI-016)

Pilot of ordinary public HTTPS TLS 1.3 handshakes using the local OpenSSL client.
This release is not a legal opinion, an unrestricted acquisition engine, a
vulnerability scanner or a scheduled campaign. The operator must establish
that the general method and the actual endpoint scope are permissible before
running the pilot. No individual authorization is implied by a catalogue entry.
Country is an institutional catalogue label, not proof of hosting jurisdiction.
The plan remains offline and never authorizes network operations by itself.

- No external intelligence platforms or AI; no added dependency.
- One normal TLS 1.3 session on TCP 443, default OpenSSL groups, SNI and trust/name
  verification. No HTTP, credentials, protocol probing, alternate ports,
  redirects, hidden infrastructure discovery, bypass or fallback/retry.
- Maximum five reserved domains across a rolling 24-hour window, sequential,
  3 seconds between domains; each plan expires after 24 hours and is single use.
- Plan tied to exact catalogue bytes. Cross-country shared domains excluded.
  All institutional associations retained; no institutional deployment attribution.
- One leaf DER per hash in a private content-addressed store. Each observation
  is distinct and locally signed ML-DSA-65 with the existing active key. No
  rotation or generation by this module. History verifies signature, current
  local key status, plan/review binding, DER hash and deterministic classification.
- Only normalized handshake summary fields retained; full OpenSSL stdout and
  certificate chain are not stored. Certificate inspection is distinct from
  TLS verification. No peer certificate revocation or independent timestamp.
- DNS/connection/parse failures are indeterminate, not evidence of absence of PQC.
- Pilot results are private, not a population estimate, not integrated into the
  global institutional adoption indicators and not eligible for publication.
- Stop marker: create `instance/public-tls-pilot/STOP` to prevent additional
  sessions; an already-running session may finish. `exclusions.json` in that
  directory may contain a JSON array of excluded exact hostnames (mode 0600).
  Plan exclusions can also be supplied using repeated `--exclude` options.
  Reservations are retained even if an operation is interrupted. Do not remove
  them to retry. History reports reserved slots, valid signed reports and latest
  classified domains separately. Missing/incomplete/corrupt records are not
  positive observations. Scope review record is the operator's statement, not
  a legal certification. No automatic publication or scheduling.

## Use

In research mode, use `python -m qmonitor.public_tls_pilot prepare --country AR
--sector FINTECH --limit 3 --out <new-private-plan.json>` (one line) for offline
selection. Inspect the exact selected hostnames and the scope. If the general
method and selected scope are permissible, `run --plan <file>
--expect-plan-sha256 <hash> --reviewer <name> --review-reference <actual-ref>
--review-basis <actual-reviewed-basis> --confirm-reviewed-method` (one line).
Use `history` to verify and summarize. Existing certificate_acquisition and
native_ledger histories are unchanged. No migrations, no changes to user data.

Optional separately reviewed native campaign frequency policies are documented in SUSTAINABLE_POLICY.md (v0.9.12). No change to the direct pilot CLI default of five.

## v0.9.13
El rótulo de plan MULTI se admite exclusivamente con una política global FINTECH revisada; no representa un país. Se preserva el mismo motor, reserva compartida, perfil TLS y evidencia firmada. Ver `docs/FINTECH_GLOBAL.md`.

## v0.9.13.1
Los registros nuevos de fallo pueden incluir `failure_diagnostic` firmado: etapa, código diagnóstico fijo, código de retorno cuando está disponible e indicios del cliente limitados a una lista cerrada. Nunca se conserva el texto íntegro de OpenSSL, secretos de sesión ni mensajes arbitrarios de excepciones. Los registros históricos siguen siendo compatibles y no se enriquecen por inferencia. El diagnóstico no constituye prueba de bloqueo o de ausencia de PQC.
