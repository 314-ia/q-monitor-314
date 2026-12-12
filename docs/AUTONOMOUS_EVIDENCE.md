# Q-MONITOR-314 v0.9.9 — Autonomous Evidence / offline intake

Incremental research-only release. No network acquisition or scheduler added. The
original reviewed TLS pilot remains unchanged (5 reservations per rolling 24h).
No modifications to catalogue, signed TLS history, publication, research SQLite,
or previous metrics. No new dependencies or LLM calls.

## First run

```
.venv/bin/python -m qmonitor.autonomous_evidence status --sector FINTECH
.venv/bin/python -m qmonitor.autonomous_evidence queue --sector FINTECH --out "$HOME/fintech-queue-v099.json"
```

Status reconciles verified pilot certificates and separately counts imported
certificate artifacts, their union and missing evidence. Queue is an offline
snapshot; inherited pilot states still apply to TLS only. `needs_certificate_evidence`
is false if either kind is present, not a conclusion about current deployment.
Shared domains can have artifacts associated by SAN; no country-specific or
institutional deployment attribution is made. No automatic publication.

## Local batch intake

Use only certificates obtained from an actual, reviewed source whose access and
reuse conditions permit the intended activity. Register an actual review once
per exact HTTPS origin, sector and catalogue version. The record is a local
operator declaration, not a legal opinion or proof of source authenticity.
Do not copy fixture values into a real review. No source is preapproved.

```
.venv/bin/python -m qmonitor.autonomous_evidence policy-register --sector FINTECH \
  --source-origin "$ACTUAL_HTTPS_ORIGIN" --reviewer "$REVIEWER" \
  --reference "$REAL_REVIEW_REF" --basis "$REAL_REVIEW_BASIS" --confirm-reviewed-source
```

Keep the returned `policy_sha256`. Prepare a private input directory (0700)
containing single leaf PEM/DER files (0600). Prepare a private JSON manifest
(0600) with an array of objects, each containing `hostname`, `file` (simple
basename, .der/.pem/.cer/.crt), `source_ref` (actual HTTPS reference within the
registered origin) and `sha256` (SHA-256 of original bytes). One to 1000 items.
The input can include multiple certificates per hostname for historical analysis;
no private keys, chains or unrelated domains. Manifest entries must be from the
current enabled catalogue and selected sector. Hash each original before import.

```
.venv/bin/python -m qmonitor.autonomous_evidence import-batch --sector FINTECH \
  --policy "$POLICY_SHA256" --manifest "$MANIFEST" --folder "$INPUT_DIR"
```

Re-run the same manifest/policy after an interruption; completed receipts are
verified and skipped. Exit 2 means incomplete batch; exit 1 means operation
rejected. Correct missing input using the original expected hash; a different
artifact requires a different manifest. Successful receipts are atomic; original
bytes and canonical DER are independently content-addressed; PEM/DER versions of
one certificate share the canonical DER object. Failed attempts are recorded in
private error records. No HTTP, DNS, TLS or other external connection is made by
this module. The store is `instance/autonomous-evidence/`, separate from the
pilot. Rejected records are excluded; changes in catalogue hash quarantine old
batches from current coverage without deleting them.

`policy-revoke --policy HASH` disables future intake and excludes batches under
that policy from current offline coverage. A `STOP` file in the private store
blocks import (an in-flight local item may finish). No data is deleted.

## Evidence limitations

Artifact hashes and deterministic replay verify local integrity, not independent
provenance. Imported certificate OIDs and SAN matches do not validate a signature
chain, revocation, CT inclusion, current validity or live TLS use. Offline records
are not signed attestations, are not evidence of negotiated ML-KEM, and do not
feed existing PQAI metrics. Status counts algorithm receipts, not an independent
population of institutions. Policies and receipts are private, hash-addressed
records; privileged local modification is outside the integrity threat model.
The original pilot's exact-plan review, stop marker, quotas and exclusions remain
in effect. Automated retrieval from public sources remains a separate future
stage requiring an actual source and reviewed access/reuse conditions.
