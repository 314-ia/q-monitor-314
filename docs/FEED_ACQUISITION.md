# Q-ENGINE-314 — Controlled third-party acquisition (FEED-1.0)

v0.6.2. No LLM calls. This is a transport and validation layer for **already collected third-party TLS observations**, not a TLS scanner. It does not connect to catalogue domains, probe endpoints, discover hidden hosts, or authorize collection by itself. No live source or license is bundled. The provider must deliver the neutral TLS v1 JSON format (or an independently reviewed normalization from its native dataset). Source statements are not verified handshakes by Q-MONITOR. The existing offline certificate/document collectors remain available.

## 1. Preparation

Import the real CSV in the authenticated RESEARCH environment, review shared domains, and preserve the CSV. PUBLIC is independent and is not updated by acquisition. Verify the legal basis, source terms, data retention, and aggregate publication rights. Review provider identity, actual dataset semantics, provenance, and coverage. A source approval does not establish a legal determination, and approval of one country does not extend to others. Do not reuse test approvals. `instance/sources.json` must explicitly authorize `tls_dataset` for every country of the feed, with exact allowed source hosts and current approval as specified in ACQUISITION.md.

Create `instance/feeds.json` (0600). The shipped `config/feeds.example.json` has an empty mapping. A disabled illustrative entry, not a real provider or approval:

```json
{"schema":1,"feeds":{"pilot":{"enabled":false,"url":"https://feed.example.net/observations.json","countries":["AR"],"network_allowed":false,"approval_ref":""}}}
```

Set the actual provider URL (HTTPS, port 443, fixed file path, no query, no credentials, no redirects). Provide a real documented approval reference and approved country list. Set `enabled` only after review. Set `network_allowed` only if automatic retrieval from that particular provider is approved. The software checks catalogue hostname relationships but cannot establish legal independence or ownership of a provider; that is part of review. Do not configure institutional websites, alias hosts, or target-specific services as feeds. This release does not support API keys, pagination, native provider-specific formats, or search APIs.

## 2. Operator commands

```bash
cd /opt/q-monitor-314
.venv/bin/python -m qmonitor.feed_acquisition status
.venv/bin/python -m qmonitor.feed_acquisition plan pilot
# Use a legitimate locally obtained artifact first:
.venv/bin/python -m qmonitor.feed_acquisition run pilot --file /ruta/privada/observations.json
# Only after explicit approval of the fixed provider URL:
.venv/bin/python -m qmonitor.feed_acquisition run pilot --allow-network
```

`plan` performs no networking. `run --file` performs no networking; the source URL in this case is operator-declared provenance, not independently authenticated. `run --allow-network` requires both configuration opt-in and explicit CLI flag. It contacts only the configured provider URL; DNS must resolve exclusively to public addresses, the selected address is pinned for connection, TLS verifies hostname and certificate, proxies and redirects are not used, only HTTP 200 JSON without compression is accepted. No retries; 10-second socket timeout and 30-second check during body reading (not an absolute wall-clock DNS/HTTP deadline). Use OS egress controls and a dedicated restricted worker before production. No scheduler is enabled in this release.

## 3. Format and interpretation

Use the existing `examples/tls_observations.json` format, with `schema: 1` and `observations` (up to 1000, 4 MB per feed). Each row includes exact hostname, source_ref, observed_on, record_id, TLS1.3 and source-declared fields. A completed handshake must be explicitly true for NEGOTIATED. Supported groups alone do not prove negotiation; TLS suites alone do not prove PQC. A row with a shared domain goes to SHARED_DOMAIN_REVIEW; no automatic propagation to subsidiaries. Duplicate record IDs for the same domain/reference are quarantined within the batch. Unmatched hosts and unapproved jurisdictions do not become negatives. An empty dataset is not evidence of absence. A source's publication rights and original record semantics must be verified separately.

## 4. Private artifacts

Each accepted batch creates `instance/feed_acquisition/<fingerprint>/source.json` and `report.json` (private 0600, directory 0700), with source bytes, policy/catalogue hashes, timestamp, acquisition method, counts and candidate rows. Identical bytes under the same catalogue, feed configuration, policy and ruleset are recognized across runs. If metadata changes a new batch is analyzed. The hash is a local integrity reference, not a digital signature or independently trusted timestamp. No automatic approval or publication. No evidence rows or database changes are performed by this module; use the existing offline queue/collector after review, with a neutral per-institution subset and original provenance retained. The original feed and report remain the reference. A report larger than 4 MB or private store exceeding 256 MB is rejected; split feeds at origin and review retention. The CLI does not output institution-level rows; inspect private report locally. No real evidence is included in the release. Network and IA usage remain zero for the offline path.

## 5. Next integration

Source-specific adapters and licenses, controlled ingestion into the review queue, signed public aggregate results, daily scheduling and provider attribution. The public dashboard will remain N/D until a separate reviewed publication process exists for real cryptographic measurements. This release deliberately does not change the public coverage dataset or publish the private candidate reports.
