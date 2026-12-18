"""Local network guard (added on 2026-12-15): a failure the workstation's own network would also cause is recorded only
after a control session to the operator's own domain succeeds; otherwise nothing is recorded and the batch ends."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import public_tls_pilot as p, attestation as a, native_observation as n
from tests.test_public_tls_pilot import catalog


def failed(host, code='DNS_RESOLUTION_FAILED', stage='DNS', hints=()):
    return None, {'hostname': host, 'port': 443, 'started_at': n.now(), 'finished_at': n.now(), 'client_openssl': 'test', 'client_profile': p.PROFILE,
                  'ca_bundle_sha256': a.sha(b'CA'), 'http_requests': 0, 'llm_calls': 0, 'publication_eligible': False, 'origin_protection': 'UNKNOWN',
                  'attribution': 'UNDETERMINED', 'state': 'DNS_INDETERMINATE' if stage == 'DNS' else 'TLS_INDETERMINATE', 'certificate_sha256': None,
                  'summary': None, 'parameters': None, 'inspection': None, 'failure': 'ValueError', 'selected_address': None if stage == 'DNS' else '93.184.216.34', 'session_attempts': 0 if stage == 'DNS' else 1,
                  'failure_diagnostic': {'schema': 1, 'stage': stage, 'code': code, 'process_returncode': None, 'client_hints': list(hints)}}


class LocalNetworkGuardTest(unittest.TestCase):
    def run_pilot(self, control_ok, code='DNS_RESOLUTION_FAILED', stage='DNS', hints=()):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); a.generate(root / 'attestation'); cat = catalog(); plan = p.prepare(cat, 'AR', 'FINTECH', 2)
            calls = []

            def capture(host, exe, version, ca):
                calls.append(host)
                if host == p.CONTROL_HOST:
                    if control_ok: return b'der', {'state': 'CLASSIFIED', 'parameters': {'verified_handshake': True}}
                    return failed(host)
                return failed(host, code, stage, hints)
            with patch.object(p, 'capture', side_effect=capture), patch.object(p.time, 'sleep'), \
                 patch.object(n, 'require_openssl', return_value=('openssl', 'test')), patch.object(p.f, 'CA_BUNDLE') as bundle:
                bundle.read_bytes.return_value = b'CA'
                res = p.run(root, cat, plan, a.sha(a.canonical(plan)), 'operator', 'ref', 'basis', True)
            files = sorted(x.name for x in (root / 'public-tls-pilot' / 'batches').iterdir() for x in x.iterdir())
            return res, calls, files

    def test_a_failure_is_recorded_when_the_own_network_works(self):
        res, calls, files = self.run_pilot(True)
        self.assertEqual(res['recorded'], res['reserved']); self.assertNotIn('interrupted', res)
        self.assertEqual(calls.count(p.CONTROL_HOST), res['reserved'])     # one control per doubtful failure, never a retry of the site
        sites = [h for h in calls if h != p.CONTROL_HOST]
        self.assertEqual(len(sites), res['reserved']); self.assertEqual(len(set(sites)), len(sites))

    def test_nothing_is_recorded_and_the_batch_ends_when_the_own_network_fails_too(self):
        res, calls, files = self.run_pilot(False)
        self.assertEqual(res['recorded'], 0); self.assertEqual(res['interrupted'], 'LOCAL_NETWORK'); self.assertGreaterEqual(res['reserved'], 1)
        self.assertEqual(calls, [calls[0], p.CONTROL_HOST])
        self.assertNotIn('0.json', files); self.assertIn('reservation.json', files)

    def test_timeouts_and_refused_connections_are_checked_too_but_not_certificate_errors(self):
        self.assertEqual(self.run_pilot(False, 'PROCESS_TIMEOUT', 'TLS_PROCESS')[0]['interrupted'], 'LOCAL_NETWORK')
        self.assertEqual(self.run_pilot(False, 'TLS_PROCESS_FAILED', 'TLS_DECODE', ('CONNECTION_REFUSED',))[0]['interrupted'], 'LOCAL_NETWORK')
        res, calls, files = self.run_pilot(False, 'TLS_PROCESS_FAILED', 'TLS_DECODE', ('CERTIFICATE_EXPIRED',))
        self.assertNotIn('interrupted', res); self.assertNotIn(p.CONTROL_HOST, calls); self.assertEqual(res['recorded'], res['reserved'])


if __name__ == '__main__':
    unittest.main()


class BatchPlanSizeTests(unittest.TestCase):
    # 2026-12-16: a batch plan lists every catalogue domain outside the batch, so it grows with the catalogue; at 7162 rows it
    # passed the old 100 kB read limit and the engine rejected a batch it had just written.
    def test_a_plan_for_a_catalogue_of_100000_domains_can_be_read_back(self):
        from qmonitor import attestation as a, public_tls_pilot as p
        excluded = ['site%06d.example.com' % i for i in range(100000)]
        self.assertGreater(len(a.canonical({'excluded': excluded})), 100000)
        self.assertLess(len(a.canonical({'excluded': excluded})), p.MAX_PLAN)
