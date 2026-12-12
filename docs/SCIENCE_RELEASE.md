# v0.8.6 — Open Data Completion

Separate signed aggregate release; existing catalogue JSON/CSV and pilot remain unchanged. No network acquisition, no automated publication. Public readers need only the two signed artefacts and the pinned public key ID, not private databases. New endpoints `/api/v1/science.json` and `/api/v1/science.csv`; existing `/api/v1/indicators` adds `scientific_statistics` only if the scientific release verifies and references the exact active catalogue dataset. Legacy top-level PQC percentages remain null (no pooled rates). Missing or invalid releases fail closed (503 on new downloads).

## Workflow (research, local)

```bash
PIN='<active key fingerprint>'
.venv/bin/python -m qmonitor.science_release preview --expect-key-id "$PIN" --days 30 > /tmp/science-preview.json
```

Review **all** cells, coverage, limitations and suppression. The preview is not publication. After explicit approval, reuse its `content.as_of_utc`, `content.window_days` and `preview_sha256`:

```bash
.venv/bin/python -m qmonitor.science_release publish --expect-key-id "$PIN" --days 30 \
 --as-of "$AS_OF" --expect-preview-sha256 "$DIGEST" --reviewer "$REVIEWER" --reason "$REASON" --approve-public
```

Recomputes the exact candidate before signing; refuses changed catalogue, counts or active key. Stop other maintenance processes during editorial review and publication. A zero-coverage release is allowed, explicitly labelled NO_CONCLUSIVE_EVIDENCE, with undefined adoption. Replacing requires `--replace-version` with exact currently active science release ID. Copies of signed versions and approvals are private. No changes to existing catalogue release.

```bash
curl -fsS http://127.0.0.1:55554/api/v1/science.csv -o /tmp/science-release.csv
.venv/bin/python -m qmonitor.science_release verify instance/public/science-release.json --expect-key-id "$PIN" --csv /tmp/science-release.csv
.venv/bin/python -m qmonitor.science_release withdraw --expect-key-id "$PIN" --version "$VERSION_ID" --confirm-withdraw
```

Use the previously configured `QMONITOR_OPEN_DATA_KEY_ID` for PUBLIC. Distribute the trust fingerprint independently. Signature validates content, not truth or trusted time. Withdrawal removes active local release, not cached copies. A later key revocation or evidence exclusion does not automatically withdraw releases; operator must withdraw affected versions. If the catalogue version changes, the API stops serving the old science release automatically.

## Methodology and constraints

Latest eligible signed observation per unique domain per source within window, from advanced_science. Imported operator/owner assertions are not independent native measurements. Documentary claims, provider association, temporal indicators and private reports are not exported by this release. Each exact filter is calculated from its domain set, never summed from overlapping cells. Counts and ratios refer to public endpoint observations, not institutional adoption. Zero conclusive observations: coverage 0%, adoption N/D. Cells with fewer than 10 reference domains or any nonzero conclusive denominator below 5 are suppressed entirely. These thresholds are editorial defaults, not a guarantee against inference or differencing across cells/releases; human disclosure review is mandatory. No population estimates. No public host names, source records, IPs, reviewer identities or transcripts. Current local trust and catalogue at release, no trusted timestamp. Old releases remain historical, not live state.
