# v0.9.8 — Sector Certificate Acquisition (Fintech first)

Incremental research-only release. Existing TLS pilot is the acquisition engine; its reviewed-scope execution, ML-DSA signing, DER storage, quota (5 reservations/24h), stop and exclusion rules remain unchanged. The new CLI is an offline coverage ledger and next-batch planner, not an additional network collector. No catalogue overwrite, new provider, AI, scheduler, migration or public dashboard change.

## Operating procedure

From project root, with the existing research instance and virtualenv:

```
.venv/bin/python -m qmonitor.sector_certificates status --sector FINTECH
```

The default CSV is the installed `examples/institutions.csv`, matching the existing pilot. Use `--csv` explicitly for any other actual catalogue, consistently in both commands. `--out` on status optionally saves a private per-domain inventory; choose a new path in a private directory. The CSV must pass the existing importer. Compare SHA-256 against the validated catalogue. Historical records under a different catalogue hash are not counted as current coverage. A classified record is an authenticated local observation of a certificate, not a statement of current certificate validity or institutional PQC deployment.

```
PLAN="$HOME/qmonitor-fintech-$(date +%Y%m%d_%H%M%S).json"
.venv/bin/python -m qmonitor.sector_certificates prepare-next --country AR --sector FINTECH --limit 3 --out "$PLAN"
```

The plan is offline, compatible with the original pilot, and is not authorization. It excludes previous reservations/observations, cross-country shared domains, local control endpoints and policy exclusions. Existing failures/incomplete reservations require review, not automatic retry. Limits may reduce actual batch size; a full quota or STOP blocks planning. Country is a catalogue label, not a determination of applicable law. A rejected history blocks new planning until investigated. No automatic retries, bulk execution, or legal claims. The original pilot enforces all limits again at run time.

After reviewing the exact scope and establishing that the ordinary HTTPS measurement method and actual selected endpoints are permissible, execute the existing `qmonitor.public_tls_pilot run` command with the plan, its SHA-256, and actual operator review fields (see `PUBLIC_TLS_PILOT.md`). Do not substitute fictitious legal references. A scope review is not individual institutional authorization or a legal certification. If no valid review is available, do not execute. The existing pilot saves private DER objects at `instance/public-tls-pilot/objects/<sha256>.der`; `status` reuses verified records without duplicating artifacts. One handshake observes only the negotiated parameters on that session, not all supported algorithms. Certificate and handshake claims are distinct. This release does not change the quota or introduce bulk third-party acquisition. The broader acquisition methodology remains pending review.
