# Scientific Reporting Engine — v0.8.5

Private local reports. No new dependencies, network, LLM, auto-approval or publication. The authenticated RESEARCH page `/scientific-reporting` generates a report by CSRF-protected POST. Public has no routes; DEMO is blocked. The saved JSON is content-addressed under `instance/scientific-reports` (private directory, max 200 reports, each up to 8 MB). JSON hash is checked on each export. This is local integrity, not cryptographic authenticity, trusted time, or immutable storage against the administrator.

## CLI (project root)

```bash
umask 077
REPORT_ID=$(.venv/bin/python -m qmonitor.scientific_reporting create --days 30) && 
.venv/bin/python -m qmonitor.scientific_reporting verify "$REPORT_ID"
# Export the same stored JSON to three formats, to a new private directory:
OUT=$(mktemp -d /tmp/qmonitor-report.XXXXXX)
for FMT in json csv html; do
  .venv/bin/python -m qmonitor.scientific_reporting export "$REPORT_ID" --format "$FMT" > "$OUT/report.$FMT" || break
done
sha256sum "$OUT/report.json"
```

The SHA-256 of report.json must match REPORT_ID. Open report.html in the browser and use Ctrl+P / Save as PDF. No PDF library or server-side renderer. HTML and CSV are derived views of the stored JSON. CSV includes descriptive indicators for both sources and global/region/country/sector strata with exact numerators, denominators and empty percent for N/D. Full temporal matrices, provider association statistics and evidence quality appear in JSON; HTML provides summaries, bars and the snapshot count series. Each report includes the catalogue SHA-256, source-summary hashes, local UTC cutoff, software version and methodology schemas. Source-summary hashes are of verified-reader outputs, not a complete replay bundle. Native and imported results are not pooled. Temporal imported owner/operator categories stay separate. Snapshots include only verified local catalogue counts (up to 100), not legacy rates blended into current metrics. The current catalogue and current trust state are used; reads are sequential across stores, not an atomic database snapshot. Run after pausing acquisition and review if a consistent operational cut is required. A report never updates automatically when a record or key is excluded/revoked; review and regenerate before sharing. No report constitutes public approval. Do not copy these reports into the public tree.
