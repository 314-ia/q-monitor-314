# Continuous Monitoring Engine v0.8.2

Only local queue processing and private snapshots. No network calls, AI, publication or automatic evidence approval. The existing own-endpoint periodic TLS engine remains independent; no change to its scope or activation.

From the project root with the research database initialized:

```bash
.venv/bin/python -m qmonitor.continuous_monitor status
bash scripts/continuous_tick.sh
.venv/bin/python -m qmonitor.continuous_monitor status
```

The first explicit tick reserves a cycle before work, processes up to 20 jobs via the existing validated offline pipeline, and captures a private snapshot if there is an enabled catalogue. Subsequent cycles are gated by one hour since the last reservation, including failed/interrupted cycles. Clock is local UTC, not independently attested. No catch-up bursts. Existing manual CLI jobs also use the new shared worker lock; legacy `monitor_tick.sh` is still available but does not participate in the hourly quota. Stop legacy offline timers/cron before enabling this timer. Stop all workers before updating.

Recovery: under the shared worker lock, an unfinished cycle and any orphan RUNNING queue entries are marked INTERRUPTED on the next tick, even if the cycle is not yet due. Never requeue automatically. An import may have committed before interruption; inspect the evidence ledger and the original job input before deciding on a new submission. Duplicate input is still rejected by the existing queue deduplication. The count records acknowledged jobs, not proof that an interrupted job had no effects. A FAILED cycle can have partially completed work. Local SQLite records are not signed or immutable. No retention policy added.

Optional hourly timer, run as the research user (not root), on Debian with a user systemd manager. The example uses PrivateNetwork and RestrictAddressFamilies; user-manager support depends on the host. Do not weaken the sandbox silently if activation fails. Inspect the journal. This is not installed by the updater.

```bash
mkdir -p ~/.config/systemd/user
cp examples/systemd/qmonitor-continuous.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user start qmonitor-continuous.service
systemctl --user enable --now qmonitor-continuous.timer
systemctl --user list-timers qmonitor-continuous.timer
journalctl --user -u qmonitor-continuous.service -n 30 --no-pager
```

Disable: `systemctl --user disable --now qmonitor-continuous.timer`; wait for any active service to complete before updates. No lingering enabled by this procedure. A status response does not prove systemd is running. Private route `/continuous-monitor` requires research login; public and demo do not expose it. Native periodic plan counts are informational only; no new network authorization is created.
