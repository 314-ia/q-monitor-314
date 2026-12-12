# Q-ENGINE-314 — Native Field Measurement Pilot (v0.6.4)

Scope: manual acceptance pilot on the exact I-314 hostnames `i-314.com` and `qlab.i-314.com`, one chosen host per invocation. This is an active TLS observation, not passive collection. Execute only after confirming control/permission for the selected endpoint, including applicable hosting/CDN conditions. The operator's reference identifies a real internal authorization record; it is not evidence of authorization by itself. No arbitrary hostname, CSV campaign, port selection, origin discovery, HTTP request, retry, scheduling, AI or automatic publication is implemented.

## Local baseline verification

```bash
cat VERSION
.venv/bin/python -W always::ResourceWarning -m unittest discover -s tests -v
.venv/bin/python -m qmonitor.field_observation status
umask 077
mkdir -p instance/native-lab instance/native-field
.venv/bin/python -m qmonitor.native_observation lab --out "instance/native-lab/run-$(date -u +%Y%m%dT%H%M%S)-$$.json"
```

The lab must pass before executing the field pilot. Requires OpenSSL >=3.5, Debian system resolver (`/usr/bin/getent`) and CA bundle `/etc/ssl/certs/ca-certificates.crt`. No new Python packages.

## Manual field pilot

After documenting permission, replace `I314-PILOT-001` below with your actual internal authorization identifier. Do not run if the scope has not been reviewed.

```bash
umask 077
mkdir -p instance/native-field
REPORT="instance/native-field/run-$(date -u +%Y%m%dT%H%M%S)-$$.json"
.venv/bin/python -m qmonitor.field_observation observe --host i-314.com --confirm-authorized --authorization-ref I314-PILOT-001 --out "$REPORT"
.venv/bin/python -m qmonitor.field_observation verify-report "$REPORT"
```

A second manual invocation may use `qlab.i-314.com` only if separately authorized. There is no automatic fallback to another address or hostname. The system resolver has an 8-second process timeout; any non-global/reserved/multicast result blocks the session. The client pins one numeric address (IPv4 preferred, then ascending address) but uses the actual hostname for SNI and certificate verification. The session has a 15-second process timeout and uses only TLS 1.3 with the fixed offered group list `X25519MLKEM768:X25519`. OpenSSL `-verify_return_error` is mandatory; the trust bundle is copied privately for the single session and its SHA-256 recorded. No application data is sent, no certificates are downloaded separately. The result reflects only the selected public endpoint, time, trust store and client profile.

`HYBRID_PQC_OBSERVED` means this session negotiated a recognized hybrid group; `ML_DSA_OBSERVED` refers to the TLS handshake signature, not the certificate chain. `CLASSICAL_OBSERVED` does not establish lack of PQC support. Any failure is inconclusive; TLS 1.2-only endpoints are not classified by this pilot. A valid TLS handshake does not establish control of the termination layer or protection of the origin, internal networks or end-to-end path. Attribution is always undetermined. No institutional adoption classification is made.

A report contains timestamps, OpenSSL version, authorization reference, selected endpoint, offered profile, trust bundle hash, parsed results, exact raw brief transcript in base64, readable transcript and SHA-256. It is stored exclusively with mode 0600; use a private directory. A failed TLS session is recorded with an inconclusive classification. A pre-session error or interruption may leave an empty/incomplete reserved file, which is invalid; use a new output filename after diagnosing the cause. `verify-report` verifies checksum and parser consistency only, not authenticity, authorization or third-party veracity. The report is not yet signed ML-DSA-65 or integrated with the scientific ledger. Do not publish it as an institutional result.

The automated tests mock the field network. Local lab tests are real. Field acceptance requires a real verified TLS session on an authorized endpoint, a valid report and independent review; no positive PQC result is required to accept the engine. No changes to the public catalogue, scientific database, existing keys or schedules.

Reference: https://docs.openssl.org/3.5/man1/openssl-s_client/
