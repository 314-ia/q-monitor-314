# Q-MONITOR-314 v0.9.5.1 — Native Certificate Intelligence

The original scientific model remains unchanged: use public information lawfully obtainable without individual institutional authorization in ordinary operation, our own local Python and standard cryptographic libraries, no external intelligence providers, no external compute, no automatic publication. Only GCP/Cloudflare deployment of the public portal is planned separately. This release adds offline inspection, not a new method for collecting certificates. No network execution is implemented or enabled. The operator must establish lawful provenance and applicable rights before using any external artifact. Public accessibility is not a blanket authorization for collection.

## Usage

`python -m qmonitor.certificate_intelligence status`

For a single certificate already lawfully obtained and saved locally (not a chain, not a private key), run with the existing .venv:

```
python -m qmonitor.certificate_intelligence inspect --file /path/to/certificate.pem --hostname example.com --source-ref https://example.com/public-certificate --out /private/new-report.json
python -m qmonitor.certificate_intelligence verify --file /path/to/certificate.pem --report /private/new-report.json
```

The hostname and URL above are placeholders only; use the actual matching DNS SAN hostname and actual source reference. The URL is metadata, never fetched. The tool does not establish provenance, public status or rights. Preserve original bytes in a private directory. Output must not already exist. File limit 256 kB. No symlink input, exact single PEM or DER, DNS SAN exact match or complete leftmost single-label wildcard (no CN fallback), CA=true rejected. The report stores no other SANs. Distinct source artifact SHA-256 and canonical certificate DER SHA-256. Certificate dates are declared fields, not a trusted measurement timestamp. Replay recomputes all fields and verifies the report matches the artifact; not a signature or trust validation.

## Scientific meaning

- `subject_public_key` is the declared SubjectPublicKeyInfo algorithm OID. ML-KEM here describes a certified KEM public key, not a negotiated TLS group.
- `issuer_signature_algorithm` is the declared certificate signature algorithm OID, not the algorithm of the subject key or TLS CertificateVerify. Parameters are not fully analyzed; unknown OIDs remain unrecognized.
- An RSA issuer can sign a certificate containing an ML-DSA subject key. This is not proof of a post-quantum chain, live deployment or TLS support. No certificate signature, chain, revocation, CT inclusion or source authenticity is verified.
- Reports are private offline artifact inspections; no scientific ledger or metrics updated. The old CT and TLS paths are unchanged. No automatic approval, inference about institutions, or publication.

Standards: RFC 5280; RFC 9881; RFC 9909; RFC 9935; NIST CSOR algorithm registration; RFC 9846 (TLS 1.3). See https://csrc.nist.gov/projects/computer-security-objects-register/algorithm-registration and https://www.rfc-editor.org/rfc/rfc9846.html.

## Acceptance

Eight new tests including an OpenSSL 3.5 generated ML-DSA-65 leaf signed by a classical RSA issuer; tests exercise parsed OID separation, exact SAN, CA rejection, PEM/DER integrity, replay and tamper rejection, strict references, and unknown OIDs. The fixture is local, not institutional evidence. Run all tests before installation. Next step: establish a lawful primary-source acquisition methodology that actually supplies observations of public services; until reviewed, direct measurements of third parties remain disabled. Existing evidence and editable catalogue are preserved.

## 1.1 compatibility and scope

DNS-ID matching follows the single-label wildcard rule of RFC 9525 section 6.3. Exact matches take precedence. Local domain grammar rejects single-label suffixes; no Public Suffix List or independent trust validation is performed. Reports distinguish `dns_san_match` (`EXACT` or `WILDCARD`) and `exact_dns_san`. Original 1.0 reports replay with their original semantics and fields. Matching a DNS name does not establish institutional identity or cryptographic trust.
