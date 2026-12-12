"""Automatic release of a connectivity pause (added on 2026-12-12 at the operator's request).

A campaign pauses itself (STOP marker in instance/<sector>-global/) when the network of the workstation seems to fail:
its own control session to i-314.com failed (PAUSED_LOCAL_HEALTH) or too many sessions in a row ended without a result
(PAUSED_CONSECUTIVE_INDETERMINATE). On a laptop that sleeps, loses Wi-Fi or is closed mid-campaign, that is the usual
cause, and a pause in one industry holds every industry. The reviewed recovery of fintech_global.recover needs a person
at a terminal, a frequency policy still valid and works only within 24 hours.

This release is narrower than that recovery and needs no person:
  * only those two reasons; a diagnostic pause (PAUSED_DIAGNOSTIC_REVIEW), a pause of the pilot itself
    (instance/public-tls-pilot/STOP), an unreadable marker or a rejected history still require review;
  * only while the operator's standing campaign authorization is in force;
  * only after one new control session to the operator's own domain, i-314.com, completed a verified handshake after
    every marker was written; no institution is contacted and no failed site is retried here;
  * the marker is archived byte for byte in <sector>-global/recovery/<id>/ with the audit and the control session.
No policy is registered or changed. The sites the paused campaign did not reach are measured by the next campaign,
inside the 24-hour quota, like any other pending site.

    python -m qmonitor.pause_release status     says what would happen; no network, nothing written
    python -m qmonitor.pause_release release    releases connectivity pauses if the control session succeeds
"""
import argparse
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from . import attestation as a, campaign_authorization as ca, native_campaign as n, public_tls_pilot as pilot

ENGINE = 'qmonitor-pause-release-v1'
REASONS = ('PAUSED_LOCAL_HEALTH', 'PAUSED_CONSECUTIVE_INDETERMINATE')
CONTROL_HOST = 'i-314.com'
LIMIT = 20000


def now():
    return datetime.now(timezone.utc)


def markers(instance):
    """Active pause markers of the global campaigns, read; raises on anything that needs a person."""
    if os.path.lexists(Path(instance) / 'public-tls-pilot' / 'STOP'):
        raise ValueError('El piloto mismo está suspendido: requiere revisión')
    found = []
    for sector in n.GLOBAL_SECTORS:
        marker = n.global_root(instance, sector) / 'STOP'
        if not os.path.lexists(marker): continue
        raw = a.private_read(marker, LIMIT); stop = a.parse(raw)
        if not isinstance(stop, dict) or stop.get('reason') not in REASONS or not isinstance(stop.get('at'), str):
            raise ValueError(f'Pausa de {sector} con motivo {stop.get("reason") if isinstance(stop, dict) else "ilegible"}: requiere revisión')
        found.append({'sector': sector, 'marker': marker, 'raw': raw, 'stop': stop, 'at': pilot.utc(stop['at'])})
    return found


def control_session():
    exe, version = pilot.n.require_openssl()
    raw, body = pilot.capture(CONTROL_HOST, exe, version, pilot.f.CA_BUNDLE.read_bytes())
    ok = raw is not None and body['state'] == 'CLASSIFIED' and body['parameters']['verified_handshake'] is True
    return {'engine': ENGINE, 'control_host': CONTROL_HOST, 'checked_at': now().isoformat(), 'control_ok': ok,
            'state': body['state'], 'parameters': body['parameters'], 'failure_diagnostic': body.get('failure_diagnostic'),
            'session_attempts': body['session_attempts'], 'publication_enabled': False}


def status(instance):
    try:
        found = markers(instance)
    except (ValueError, OSError) as exc:
        return {'state': 'REVIEW_REQUIRED', 'detail': str(exc)}
    if not found: return {'state': 'NO_PAUSE'}
    auth = ca.load(instance)
    return {'state': 'RELEASABLE' if auth else 'NO_STANDING_AUTHORIZATION',
            'paused': [{'sector': m['sector'], 'reason': m['stop']['reason'], 'at': m['stop']['at']} for m in found]}


def release(instance, control=control_session, at=None):
    """Release every connectivity pause after one successful control session. All or nothing."""
    instance = Path(instance)
    with a.locked(instance / 'native-campaign'):
        # Same lock order as the campaign: native then pilot.
        with a.locked(instance / 'public-tls-pilot'):
            found = markers(instance)
            if not found: return {'state': 'NO_PAUSE', 'released': []}
            auth = ca.load(instance)
            if auth is None: raise ValueError('Sin autorización permanente de campañas: la pausa requiere revisión')
            rows, rejected, _ = pilot.verified_history(instance)
            if rejected: raise ValueError('Historial con registros rechazados: la pausa requiere revisión')
            c = control()
            checked = pilot.utc(c['checked_at']); at = at or now()
            if c.get('control_ok') is not True or c.get('control_host') != CONTROL_HOST:
                return {'state': 'CONTROL_FAILED', 'released': [], 'control': c}
            if any(not m['at'] <= checked <= at for m in found) or (at - checked).total_seconds() > 3600:
                raise ValueError('Control propio fuera de término')
            control_raw = a.canonical(c); released = []
            for m in found:
                audit = {'engine': ENGINE, 'kind': 'AUTOMATIC_CONNECTIVITY_RELEASE', 'released_at': at.isoformat(), 'sector': m['sector'],
                         'stop_marker_sha256': a.sha(m['raw']), 'stop_marker': m['stop'], 'control_sha256': a.sha(control_raw),
                         'standing_authorization': {k: auth[k] for k in ('reference', 'authorized_by', 'authorized_at')},
                         'policy_changed': False, 'network_calls': 1, 'retry_enabled': False, 'publication_enabled': False}
                root = m['marker'].parent; dest = a.private_dir(root / 'recovery') / a.sha(a.canonical(audit))
                dest.mkdir(mode=0o700)
                a.write_atomic(dest / 'review.json', a.canonical(audit)); a.write_atomic(dest / 'control.json', control_raw)
                # Preserve the original marker byte for byte; remove the active name only once the audit exists.
                if a.private_read(m['marker'], LIMIT) != m['raw']: raise ValueError('STOP cambiado durante la liberación')
                os.replace(m['marker'], dest / 'STOP')
                released.append({'sector': m['sector'], 'reason': m['stop']['reason'], 'paused_at': m['stop']['at'], 'audit': str(dest)})
            return {'state': 'RELEASED', 'released': released, 'control_checked_at': c['checked_at']}


def main(argv=None):
    p = argparse.ArgumentParser(description='Liberación automática de pausas por conectividad')
    p.add_argument('cmd', choices=('status', 'release'))
    args = p.parse_args(argv)
    instance = Path(os.environ.get('QMONITOR_INSTANCE', 'instance'))
    try:
        result = status(instance) if args.cmd == 'status' else release(instance)
    except (ValueError, OSError) as exc:
        result = {'state': 'REVIEW_REQUIRED', 'detail': str(exc)}
    print(json.dumps(result, ensure_ascii=False, sort_keys=True))
    return 0 if result['state'] in ('NO_PAUSE', 'RELEASED', 'RELEASABLE') else 1


if __name__ == '__main__':
    raise SystemExit(main())
