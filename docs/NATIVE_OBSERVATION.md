# Native Cryptographic Observation — v0.6.3

Deterministic-first. This release is a local laboratory acceptance milestone, not a field campaign. No Quantum Aether dependency, no LLM, no public targets, no institutional DNS, no bulk scanner. Existing third-party import remains optional and unchanged.

## Run

From the project root, after installing:

```bash
.venv/bin/python -m qmonitor.native_observation status
mkdir -p -m 700 instance/native-lab
.venv/bin/python -m qmonitor.native_observation lab --out "instance/native-lab/run-$(date -u +%Y%m%dT%H%M%S)-$$.json"
```

Requires OpenSSL >=3.5, available in /usr/bin or /bin, with X25519MLKEM768 and ML-DSA-65. Uses temporary self-signed localhost certificates and servers bound only to 127.0.0.1. Each case performs one TLS 1.3 client session with certificate and hostname verification. No external CA or TLS target is used. Temporary keys are removed on normal exit. The fixed offered profile is X25519MLKEM768:X25519. No HTTP application data is requested.

| Case | Expected negotiated group | Expected handshake authentication |
|---|---|---|
| hybrid_rsa | X25519MLKEM768 | RSA-PSS |
| classical_rsa | X25519 | RSA-PSS |
| hybrid_mldsa | X25519MLKEM768 | ML-DSA-65 |

A failed, ambiguous or unrecognized observation cannot become a positive result. The parser is specific to OpenSSL 3.5-style brief output, not a general TLS packet decoder. A classical session does not establish absence of PQC support. An ML-DSA handshake signature is distinct from the certificate chain's signature algorithms.

The report is written exclusively (no overwrite), with mode 0600, includes UTC timestamps, OpenSSL version, offered and observed group, handshake signature scheme, raw summary and SHA-256, and local trust-anchor PEM hash. The report digest hashes the canonical JSON body before adding report_sha256. It is an integrity checksum, not an authenticated signature. The existing ML-DSA evidence engine remains unchanged; lab reports are explicitly ineligible for institutional evidence and publication. No change to scientific database or public catalogue.

The next field milestone requires a separately reviewed exact scope, authorization, policy and measurement methodology. First validate on I-314-controlled public infrastructure; no automatic campaign on the institutional CSV. Keep technical observations distinct from provider attribution and internal/end-to-end adoption.

Reference: https://docs.openssl.org/3.5/man1/openssl-s_client/
