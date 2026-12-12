# Q-MONITOR-314 v0.9.10.1 — CT Diagnostic Hotfix

Research-only incremental release. Campaign order: FINTECH, BANKING, HEALTH,
ENERGY, OIL_GAS, TELECOM, GOV. No modifications to previous TLS pilot, signed
history, institutional catalogue, database, metrics or publication. No new dependencies.

## Source review and first run

This version includes an optional adapter for the public certificate index
`https://crt.sh` (not a local CT mirror). No source is preapproved. Its historical
operator statements permit reasonable automated use but do not guarantee current
access, quotas or commercial reuse; review current access/reuse conditions and
record the actual review before enabling network operation. See:
- https://groups.google.com/g/crtsh/c/puZMuqBaWOE (2017)
- https://groups.google.com/g/crtsh/c/NZJntKrBdmg (2020)
- https://groups.google.com/g/certificate-transparency/c/6IJ8eVBr9ro (2017)

No external intelligence platform is required for storage or analysis. This
adapter does depend on an external public index for retrieval; it can be left
disabled and the existing local import route remains usable. The independent
alternative is a local index of official CT logs; not implemented here.

```
.venv/bin/python -m qmonitor.global_certificates status --sector FINTECH
```

Status is offline; the first successful TLS records count toward union coverage.
All 23 countries are included; shared domains are looked up once as DNS identities,
not attributed to any country or institution. Explicit pilot exclusions and
control endpoints are respected. Terminal no-result attempts are not counted as
positive evidence or retried automatically.

Once the source review actually exists:

```
.venv/bin/python -m qmonitor.global_certificates policy-register --sector FINTECH \
  --reviewer "$REVIEWER" --reference "$REAL_REVIEW_REF" --basis "$REAL_REVIEW_BASIS" \
  --confirm-reviewed-source
```

Retain `policy_sha256`. The policy is bound to the catalogue, sector, exact
source and a 30-day expiry. No individual host is contacted. The policy can be
revoked using `qmonitor.autonomous_evidence policy-revoke --policy HASH`.

```
.venv/bin/python -m qmonitor.global_certificates run --sector FINTECH --policy "$POLICY_SHA256" --limit 10
```

Repeat explicitly when appropriate, using the same policy, up to 50 domains per
invocation. Fixed local ceiling: 100 reserved HTTPS requests per rolling 24h
(across sectors), minimum 10 seconds between reservations, sequential, no
redirect/proxy/fallback or automatic HTTP retries. Search uses exact catalogue
DNS name, then filters returned identities for exact matches, selects up to two
candidate IDs and downloads final leaf certificates only. One to three requests
per domain. No subdomain enumeration or probing institutional endpoints. HTTP
errors, throttling, quota exhaustion, malformed responses, and rejected local
history pause execution; do not repeatedly rerun to evade provider limits.
A private STOP file at `instance/global-certificates/STOP` suspends further
requests; the in-flight request can finish. The existing offline STOP and revoked
policy also block acquisition. The separate TLS pilot limit stays unchanged.

Each imported artifact is processed by the existing v0.9.9 intake, including
original bytes, canonical DER, hashes and replayable inspection. Require exact
DNS SAN, no CA, no precert poison, and validity dates covering acquisition time.
Search hash, source URL, selected candidate IDs and attempt status are stored
locally. Since v0.9.10.1, bounded successful search and candidate responses are
retained in private content-addressed objects, including rejected candidates.
HTTP errors retain status, request URL and up to 16 KiB of body, marked if truncated.
All HTTP errors still pause the campaign, including 404; do not assume 404 is
a negative match. The reason for each locally rejected candidate is retained. A missing result is not proof of
absence. After interruption completed imports are skipped; an interrupted or
paused request may be retried only on explicit re-invocation within the quota.
Terminal no-result observations require separate review before a future refresh.

## Scientific limitations

An HTTPS download from the index does not validate independent CT inclusion,
certificate chain/signature, revocation, current live use or institutional
identity. Dates are declared certificate fields, not proof of trust. Imports do
not measure negotiated ML-KEM and do not alter existing TLS PQAI metrics. The
source adapter is tested with mocked HTTP, not a live source campaign. No claim of
coverage increase until actual successful imports are verified on the operator's
system. No automatic publication, scheduling or automatic sector progression.

## Offline diagnostics (v0.9.10.1)

```
.venv/bin/python -m qmonitor.global_certificates diagnostics --sector FINTECH
```

This command performs no external requests. It verifies stored attempt hashes and
reports response integrity, candidate rejection reasons and HTTP status when
recorded. Historical negative attempts are flagged for review, not silently
requeued. For legacy attempts, `NOT_RETAINED` means response bytes were not
preserved in the old release; these cannot be reconstructed from the hash.
Raw response files reside in `instance/global-certificates/responses/` by SHA-256;
keep private and do not execute or render them as HTML. New objects are bounded
by the existing response ceilings (2 MB search / 256 kB certificate / 16 KiB HTTP
error body). Truncated HTTP body hashes cover only retained bytes. This does not
prove source authenticity or CT inclusion. No change to policy identity, quotas,
request intervals, old checkpoints or TLS evidence. Do not re-run a paused
campaign until the source response has been reviewed. No retry mechanism or
alternative source is enabled by this hotfix.

## Validation

28 targeted tests passed locally (global, sector, autonomous), including six
additional tests. Full suite expected: 441 tests, required before installation.
Flask was unavailable in the build environment; full suite not run locally.
All new acquisition tests use simulated HTTP and local certificates. No live
source requests were made during validation. No claim of improved coverage.
