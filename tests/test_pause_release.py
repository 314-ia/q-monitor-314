"""Automatic release of connectivity pauses: what it releases, what it leaves for a person. No network."""
import os, tempfile, unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from qmonitor import attestation as a, campaign_authorization as ca, native_campaign as n, pause_release as pr, public_tls_pilot as pilot

AT = datetime(2026, 12, 13, 6, 0, tzinfo=timezone.utc)


class PauseReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.instance = Path(tmp.name); os.chmod(self.instance, 0o700)
        ca.grant(self.instance, by='Ana Operadora', reference='I314-AUT-1', instruction='sin preguntas', recorded_by='prueba', at=AT - timedelta(days=2))
        self.calls = 0
        history = patch.object(pilot, 'verified_history', return_value=([], 0, set())); history.start(); self.addCleanup(history.stop)

    def pause(self, sector, reason='PAUSED_LOCAL_HEALTH', at=AT - timedelta(hours=3)):
        root = a.private_dir(n.global_root(self.instance, sector))
        raw = a.canonical({'reason': reason, 'at': at.isoformat(), 'run': 'x'})
        a.write_atomic(root / 'STOP', raw); return root, raw

    def control(self, ok=True, at=AT - timedelta(minutes=1)):
        def session():
            self.calls += 1
            return {'engine': pr.ENGINE, 'control_host': 'i-314.com', 'checked_at': at.isoformat(), 'control_ok': ok,
                    'state': 'CLASSIFIED' if ok else 'TLS_INDETERMINATE', 'parameters': None, 'failure_diagnostic': None, 'session_attempts': 1}
        return session

    def test_no_pause_no_contact(self):
        self.assertEqual(pr.release(self.instance, self.control(), AT)['state'], 'NO_PAUSE'); self.assertEqual(self.calls, 0)
        self.assertEqual(pr.status(self.instance)['state'], 'NO_PAUSE')

    def test_connectivity_pauses_of_every_sector_are_archived_after_one_control_session(self):
        b, braw = self.pause('BANKING'); h, hraw = self.pause('HEALTH', 'PAUSED_CONSECUTIVE_INDETERMINATE')
        self.assertEqual(pr.status(self.instance)['state'], 'RELEASABLE')
        r = pr.release(self.instance, self.control(), AT)
        self.assertEqual(r['state'], 'RELEASED'); self.assertEqual(self.calls, 1)
        self.assertEqual(sorted(x['sector'] for x in r['released']), ['BANKING', 'HEALTH'])
        for root, raw in ((b, braw), (h, hraw)):
            self.assertFalse(os.path.lexists(root / 'STOP'))
            (dest,) = list((root / 'recovery').iterdir())
            self.assertEqual((dest / 'STOP').read_bytes(), raw)
            audit = a.parse((dest / 'review.json').read_bytes())
            self.assertEqual(audit['kind'], 'AUTOMATIC_CONNECTIVITY_RELEASE'); self.assertFalse(audit['policy_changed']); self.assertFalse(audit['retry_enabled'])
            self.assertEqual(audit['stop_marker_sha256'], a.sha(raw)); self.assertEqual(audit['standing_authorization']['reference'], 'I314-AUT-1')
            self.assertEqual(a.sha((dest / 'control.json').read_bytes()), audit['control_sha256'])

    def test_failed_control_leaves_the_pause(self):
        root, raw = self.pause('BANKING')
        self.assertEqual(pr.release(self.instance, self.control(ok=False), AT)['state'], 'CONTROL_FAILED')
        self.assertEqual((root / 'STOP').read_bytes(), raw); self.assertFalse(os.path.lexists(root / 'recovery'))

    def test_a_control_older_than_the_pause_or_too_old_releases_nothing(self):
        root, raw = self.pause('BANKING', at=AT - timedelta(minutes=5))
        with self.assertRaises(ValueError): pr.release(self.instance, self.control(at=AT - timedelta(minutes=10)), AT)
        with self.assertRaises(ValueError): pr.release(self.instance, self.control(at=AT + timedelta(minutes=1)), AT)
        self.assertEqual((root / 'STOP').read_bytes(), raw)

    def test_review_pauses_block_everything_and_contact_nobody(self):
        self.pause('BANKING'); root, raw = self.pause('GOV', 'PAUSED_DIAGNOSTIC_REVIEW')
        with self.assertRaises(ValueError): pr.release(self.instance, self.control(), AT)
        self.assertEqual(self.calls, 0); self.assertTrue(os.path.lexists(n.global_root(self.instance, 'BANKING') / 'STOP'))
        self.assertEqual(pr.status(self.instance)['state'], 'REVIEW_REQUIRED')
        (root / 'STOP').unlink(); a.write_atomic(root / 'STOP', b'not json')
        with self.assertRaises(ValueError): pr.release(self.instance, self.control(), AT)
        (root / 'STOP').unlink(); a.private_dir(self.instance / 'public-tls-pilot'); a.write_atomic(self.instance / 'public-tls-pilot' / 'STOP', b'{}')
        with self.assertRaises(ValueError): pr.release(self.instance, self.control(), AT)
        self.assertEqual(self.calls, 0)

    def test_without_standing_authorization_or_with_a_rejected_history_nothing_is_released(self):
        root, raw = self.pause('BANKING')
        with patch.object(pilot, 'verified_history', return_value=([], 1, set())):
            with self.assertRaises(ValueError): pr.release(self.instance, self.control(), AT)
        ca.revoke(self.instance)
        self.assertEqual(pr.status(self.instance)['state'], 'NO_STANDING_AUTHORIZATION')
        with self.assertRaises(ValueError): pr.release(self.instance, self.control(), AT)
        self.assertEqual(self.calls, 0); self.assertEqual((root / 'STOP').read_bytes(), raw)


if __name__ == '__main__':
    unittest.main()
