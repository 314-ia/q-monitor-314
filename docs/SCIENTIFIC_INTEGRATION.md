# Scientific Data Integration — v0.8.3

Private, offline inventory. Run from the project root:

```
.venv/bin/python -m qmonitor.scientific_integration status
.venv/bin/python -m qmonitor.scientific_integration status --days 90
```

Research dashboard `/scientific-integration`; public 404, demo 403. The CSV is the reference universe; SQL documentary records must match enabled institutional identity (id, domain, country, sector, region). The existing research database remains the source of documentary review decisions. No database migration or automatic publication.

Native and imported records are verified by their existing ledgers; their latest eligible records in the selected 1–365-day window are summarized separately. Equal-time conflicts are indeterminate; cross-source differences are descriptive, not necessarily simultaneous contradictions. No combined adoption index. Out-of-catalogue pilot remains excluded. Missing observations do not establish absence of PQC. Current local trust is used, not historical trust snapshots.

Documentary rows are checked against the stored row digest, latest review, date, current identity and, for DOC-ID scoped records, the local archived text and literal excerpt. The archive linkage is not a signature or proof that the source was authentic, nor proof of the particular review receipt or current source policy; unlinked approved records are counted separately. Technical legacy SQL records are counted separately, not integrated as native TLS. The existing legacy metrics are unchanged. Documentary rejection uses the existing evidence review workflow; it is reversible by a later approval.

## Individual exclusion of signed TLS evidence

Only after a documented operator decision, using an actual record ID from `native_ledger history` (report_sha256) or `campaign_evidence history` (record_id):

```
.venv/bin/python -m qmonitor.scientific_integration exclude \
    --source imported --id "$RECORD_ID" --reviewer "$REVIEWER" \
    --reason "$REASON" --confirm-exclude
```

Use `--source native` for a native report. Creates a local private non-overwriting marker under `instance/evidence-exclusions`. A marker's presence excludes even if its content is damaged. No undo CLI; keep the original evidence and signature. This is local administrative exclusion, not key revocation, not cryptographically signed and not tamper-proof against a privileged operator. Existing advanced, temporal, dependency, campaign, daily change summaries and new native pilot publication respect it. Existing public releases, legacy SQL metrics and snapshots are not rewritten; explicitly withdraw affected releases via their existing documented commands. Do not exclude valid pilot evidence merely to test; use a disposable test instance. No automatic eligibility for publication is inferred. No network or LLM calls.
