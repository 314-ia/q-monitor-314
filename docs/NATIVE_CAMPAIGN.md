# v0.9.11 — Native Cryptographic Acquisition

Private research only. The native pilot is the primary channel; CT remains complementary and should not be run while its response issue is unresolved. This release does not modify the CT code, registered CT policy, original TLS engine, quota, catalogue, or signed evidence. No network calls during installation, status, scope creation or policy registration. No new dependencies.

The new CLI coordinates a reviewed first-pass campaign across all countries in one sector. It exports exact hostnames and institutional associations, omitting earlier attempts, control endpoints, excluded and cross-country shared domains. Review the actual list, method and applicable access conditions before registering; a catalogue is not authorization, country is not hosting jurisdiction, and this review record is not a legal certification. Use repeated `--country` or `--exclude` to narrow the scope before review. A policy cannot expand beyond that reviewed list; it expires after 30 days. A changed catalogue invalidates the policy. No automatic retries of unsuccessful or interrupted reservations. No unattended scheduler. Each `run-next` delegates one batch in one country to the existing signed TLS pilot, with the original global five reservations per rolling 24 hours and original per-batch controls. Do not run parallel manual pilot operations. A full quota returns without network calls. Cross-country associations still require separate review; no claim of complete global coverage.

## Initial offline checks

```
.venv/bin/python -m qmonitor.native_campaign status --sector FINTECH
SCOPE="$HOME/fintech-native-scope-$(date +%Y%m%d_%H%M%S).json"
.venv/bin/python -m qmonitor.native_campaign scope --sector FINTECH --out "$SCOPE"
```

Review the exact JSON scope and conditions. Only after a real review, register using `policy-register --sector FINTECH --scope "$SCOPE" --expect-scope-sha256 <reported hash> --reviewer <actual reviewer> --reference <real documented review> --basis <actual findings> --confirm-reviewed-scope`. The scope expires after 24 hours for registration. Policy hash is stored privately in `instance/native-campaign/policies`. No network operation is authorized by scope generation alone. After registration `run-next --sector FINTECH --policy <policy hash> --limit 5` invokes the original pilot only within the current quota and approved scope. The policy digest is included in each pilot review reference. Check `status` after any acquisition. Stop all new native pilot contacts using the existing `instance/public-tls-pilot/STOP`; the wrapper also checks `instance/native-campaign/STOP` before starting a batch. The existing pilot STOP is checked between sessions; a current session may finish. Revocation marker `instance/native-campaign/revoked/<policy hash>` prevents future wrapper batches, not an already started batch. Do not delete prior reservations. Do not expand frequency without separately reviewing and implementing a justified new policy.

Coverage counts signed observations, not all supported algorithms or institutional deployment. No publication, no origin inference, no population estimate. Future expansion of the acquisition methodology is a separate decision; this release deliberately does not raise the five-domain pilot cap.

Optional separately reviewed frequency policies: see SUSTAINABLE_POLICY.md (v0.9.12). The default and direct pilot quota remain five; revised frequency is explicit and shares the same reservation ledger.

## v0.9.13
Modo global FINTECH: `scope --global-first-pass` incluye asociaciones multinacionales con revisión expresa, sin cambiar el modo anterior. Ver `docs/FINTECH_GLOBAL.md`.
