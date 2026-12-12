# 0.8.8 — Production Hardening / localhost

This is an opt-in local candidate, not an Internet deployment or an audit approval.
The previous launcher and existing data remain unchanged. Stop all writers and
servers before updating or backing up. No timer or service is enabled by the update.

## Preflight and dependency inventory

```bash
cd /opt/q-monitor-314
.venv/bin/python -m qmonitor.production preflight
```

The permission review checks selected sensitive paths, not the whole filesystem.
Inspect any reported path and the keyring recursively; do not blindly chmod.
Gunicorn is an additional optional runtime dependency, not installed by update.sh.
Obtain a reviewed Gunicorn wheel and its dependency wheels from a trusted source,
verify their independently obtained hashes, and install offline into the existing
venv only after review (or a separate compatible deployment venv):

```bash
.venv/bin/python -m pip install --no-index --find-links /path/to/reviewed/wheels gunicorn
.venv/bin/python -m pip check
.venv/bin/python -m gunicorn --version
```

No tested or pinned Gunicorn version is asserted by this package. Keep the resolved
versions and wheel hashes for the audit. If not installed, the hardened launcher
fails; the original development launcher still works.

## Local research/demo profiles

```bash
bash scripts/start_hardened.sh research   # localhost:55555
# separate terminal, if needed:
bash scripts/start_hardened.sh demo       # localhost:55556
```

Research uses the existing instance; demo uses a new `.runtime-demo` directory,
with a separate session secret, cookie name and database. Never copy private data
into demo. AI disabled in these profiles. Public does not use the private instance.
The login throttle is eight POSTs/minute across the process, and the public throttle
is 120 requests/minute across the process, not per user. This can deny service to
other clients and resets on restart. Single worker, two threads, no proxy trust.
Explicit Host allowlist (localhost and 127.0.0.1 with profile port). HTTP loopback
only; secure cookie over HTTPS would require a separately reviewed TLS deployment.
Health endpoint `/healthz` returns only liveness, not database or signature readiness.
Gunicorn writes errors to stderr/journal; access logging intentionally disabled.
The hardened launcher passes `--no-control-socket` to prevent three local
masters from colliding on the default administrative Unix socket. Gunicorn must
support this option (confirmed on the operator's 27.0.1 installation); otherwise
the hardened startup fails. Systemd is the intended process control interface.
Stop all old masters normally before starting the updated launcher. Do not
remove a shared socket path while any old master is running.

## Local public profile

Set trusted SPKI pins from your independently retained key ID, not downloaded data.
With all publication writers stopped, create a new stage, never reuse an existing one:

```bash
export QMONITOR_OPEN_DATA_KEY_ID='<trusted SPKI hash>'
export QMONITOR_PUBLIC_EVIDENCE_KEY_ID='<trusted SPKI hash>'
mkdir -p -m 700 .runtime-public
export QMONITOR_PUBLIC_STAGE="$PWD/.runtime-public/release-$(date -u +%Y%m%dT%H%M%S)"
.venv/bin/python -m qmonitor.production stage-public "$QMONITOR_PUBLIC_STAGE" \
  --expect-key-id "$QMONITOR_OPEN_DATA_KEY_ID" \
  --expect-evidence-key-id "$QMONITOR_PUBLIC_EVIDENCE_KEY_ID"
bash scripts/start_hardened.sh public
```

The copy only contains `public/catalogue.json`, and if present the validated
`open-data.json`, `native-evidence.json`, `science-release.json`. Signatures and
catalogue compatibility are checked before staging. The legacy catalogue digest
is integrity-only, not authentication. **No automatic refresh or revocation**:
stop the public process and rebuild a new stage after any publication/withdrawal,
key revocation or exclusion that affects published material. Old copies must not
be served. The CLI relies on an operator-controlled filesystem and a quiescent
source; it does not defend against a malicious local writer racing the copy.

Check each running service via `curl -fsS http://127.0.0.1:55554/healthz` (or port
55555/55556). Check actual dashboard and API separately. No proxy, firewall or
external binding is configured.

## Systemd local user service (optional, not installed)

Copy `examples/systemd/qmonitor-local@.service` to `~/.config/systemd/user/` only
if desired. Make `~/.config/qmonitor/{research,demo,public}.env` (0600), with empty
files for research/demo and the three exported values above for public (no `export`,
absolute paths). Run `systemctl --user daemon-reload`, then explicitly
`systemctl --user start qmonitor-local@research.service`. Inspect with
`systemctl --user status qmonitor-local@research.service` and
`journalctl --user -u qmonitor-local@research.service`. Do not enable boot startup
until manual testing. This is same-user process separation, **not an OS security
boundary**. Before exposure, use separate unprivileged service accounts, a public
code/venv deployment outside the private tree, read-only public artifacts, deny
access to research state, keys, backups, catalogue and config at OS level; test
these permissions as the actual service identity. That migration is not applied
by this update. Do not expose the localhost profile through a proxy yet.

## Private backup and restoration rehearsal

Stop all web processes, timers and CLI writers first. Backups include private
state, key material and local configuration; they are plaintext and must never be
uploaded/shared. Use private encrypted storage for production. The CLI creates a
new directory only; no symlinks or hardlinked files allowed. Example:

```bash
umask 077
mkdir -p -m 700 backups
B="$PWD/backups/state-$(date -u +%Y%m%dT%H%M%S)"
.venv/bin/python -m qmonitor.production backup "$B" --confirm-stopped
.venv/bin/python -m qmonitor.production verify-backup "$B"
R=$(mktemp -d "$PWD/backups/restore.XXXXXX")
.venv/bin/python -m qmonitor.production restore-staging "$B" "$R/restored"
```

Use a private encrypted filesystem for real secrets. The restore
only copies to a new directory. Verify SQLite integrity, keys, evidence signatures,
and actual app operation in an isolated copy before any manual live recovery.
The manifest is unsigned SHA-256, not tamper-proof against someone who can modify
both the backup and manifest. This is a stopped-state backup, not an online SQLite
backup or filesystem atomic snapshot. Code is recovered from the separately
verified release ZIP. No deletion or replacement of live data is performed.

## Remaining release gates

Gunicorn and systemd must be tested on Debian; verify distinct OS identities and
read/write permissions, encrypted backups and actual restore, revocation refresh,
trusted TLS proxy, resource limits and load tests, dependency vulnerability review,
and external audit. The local profile does not expand evidence coverage or imply
readiness for production. Key encryption/HSM and independent timestamp remain open.
