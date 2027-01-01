"""0.9.22: one hello that admits TLS 1.2 and 1.3 and lists every ML-KEM group. Loopback servers only, no network.

What must hold:
  * one session and one hello per site, with the two key shares of before;
  * a server that accepts only one ML-KEM group, hybrid or pure, is read as ML-KEM, not as classical or as nothing;
  * a verified session in TLS 1.2 becomes its own terminal observation, which a campaign does not stop for;
  * a TLS 1.2 session whose certificate does not verify stays what it was: a certificate failure;
  * records made with the profile of before verify as before, and cannot carry the new observation.
"""
import contextlib
import socket
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from qmonitor import public_tls_pilot as p, fintech_global as g, attestation as a, native_observation as n
from test_public_tls_pilot import catalog

HOST = 'a.example.com'
TLS12 = (b'CONNECTED(00000003)\n---\nCertificate chain\n 0 s:CN=a.example.com\n---\nServer certificate\nsubject=CN=a.example.com\n---\n'
         b'Peer signature type: rsa_pss_rsae_sha256\nPeer Temp Key: X25519, 253 bits\n---\nSSL handshake has read 1300 bytes\n'
         b'Verification: OK\nVerified peername: a.example.com\n---\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\nProtocol: TLSv1.2\n'
         b'Server public key is 2048 bit\nSSL-Session:\n    Protocol  : TLSv1.2\n    Cipher    : ECDHE-RSA-AES256-GCM-SHA384\n'
         b'    Verify return code: 0 (ok)\n    Extended master secret: yes\n---\n')


def tls12_item(**changes):
    d = {'schema': 1, 'stage': 'TLS_DECODE', 'code': p.TLS12_CODE, 'process_returncode': 0, 'client_hints': []}
    d.update(changes)
    return {'hostname': HOST, 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': d}


def body(profile, diagnostic, **changes):
    now = n.now()
    b = {'hostname': HOST, 'port': 443, 'started_at': now, 'finished_at': now, 'client_openssl': 'test', 'client_profile': profile,
         'ca_bundle_sha256': a.sha(b'CA'), 'http_requests': 0, 'llm_calls': 0, 'publication_eligible': False,
         'origin_protection': 'UNKNOWN', 'attribution': 'UNDETERMINED', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None,
         'summary': None, 'parameters': None, 'inspection': None, 'failure': 'ValueError', 'failure_diagnostic': diagnostic,
         'selected_address': '93.184.216.34', 'session_attempts': 1}
    b.update(changes)
    return b


@contextlib.contextmanager
def server(exe, folder, *flags, name=HOST, keytype='rsa:2048'):
    cert = folder / ('cert-%s.pem' % name); key = folder / ('key-%s.pem' % name)
    r = n.invoke([exe, 'req', '-x509', '-newkey', keytype, '-nodes', '-subj', '/CN=' + name, '-addext', 'subjectAltName=DNS:' + name,
                  '-addext', 'basicConstraints=critical,CA:FALSE', '-days', '1', '-keyout', str(key), '-out', str(cert)])
    assert r.returncode == 0, r.stderr
    with socket.socket() as sock: sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
    srv = subprocess.Popen([exe, 's_server', '-accept', f'127.0.0.1:{port}', '-cert', str(cert), '-key', str(key), *flags],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=n.ENV)
    try:
        n.wait_accept(srv)
        yield cert, port
    finally:
        srv.terminate(); srv.communicate(timeout=5)


def session(exe, cert, port, host=HOST, extra=()):
    """Lab only: loopback cannot be supplied to production command()."""
    args = p.command(exe, host, '93.184.216.34', cert); args[args.index('-connect') + 1] = f'127.0.0.1:{port}'
    return n.invoke(args + list(extra), timeout=10)


class HelloTest(unittest.TestCase):
    def test_one_hello_admits_both_versions_and_names_every_ml_kem_group(self):
        args = p.command('openssl', HOST, '93.184.216.34', Path('/ca.pem'))
        self.assertNotIn('-tls1_3', args)
        self.assertEqual(args[args.index('-min_protocol') + 1], 'TLSv1.2'); self.assertEqual(args[args.index('-max_protocol') + 1], 'TLSv1.3')
        groups = args[args.index('-groups') + 1]; names = [x.lstrip('*') for tuple_ in groups.split('/') for x in tuple_.split(':')]
        self.assertEqual(set(names) & n.ML_KEM_GROUPS, n.ML_KEM_GROUPS)
        self.assertEqual(names[:6], ['X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'MLKEM768', 'MLKEM1024', 'MLKEM512'])
        self.assertEqual([x for tuple_ in groups.split('/') for x in tuple_.split(':') if x.startswith('*')], ['*X25519MLKEM768', '*X25519'])
        for kept in ('-verify_return_error', '-no-CApath', '-no-CAstore', '-no_ticket', '-no_ign_eof', '-showcerts'): self.assertIn(kept, args)

    def test_the_two_profiles_have_different_names_and_both_are_known(self):
        self.assertEqual(p.LEGACY_PROFILE, 'OPENSSL_DEFAULT_GROUPS_TLS13_ONLY_NO_HTTP')
        self.assertNotEqual(p.PROFILE, p.LEGACY_PROFILE); self.assertEqual(p.PROFILES, (p.LEGACY_PROFILE, p.PROFILE))

    def test_a_real_hello_is_sent_once_with_two_key_shares(self):
        exe, _ = n.require_openssl()
        with tempfile.TemporaryDirectory() as d, server(exe, Path(d), '-groups', 'SecP384r1MLKEM1024') as (cert, port):
            r = session(exe, cert, port, extra=('-msg',))
        out = r.stdout.decode('utf-8', 'replace')
        # A server that wants a group without key share asks for it again inside the same handshake: same connection.
        self.assertEqual(out.count('CONNECTED('), 1); self.assertEqual(out.count('ClientHello'), 2)
        self.assertLess(int(out.split('Handshake [length ')[1].split(']')[0], 16), 1600)


class ClassifierTest(unittest.TestCase):
    def summary(self, group):
        return ('CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nSignature type: rsa_pss_rsae_sha256\n'
                'Verification: OK\nVerified peername: a.example.com\nNegotiated TLS1.3 group: %s\n' % group).encode()

    def test_pure_ml_kem_is_ml_kem(self):
        for group in ('MLKEM512', 'MLKEM768', 'MLKEM1024', 'X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024'):
            out = n.parse_summary(self.summary(group), 0, HOST)
            self.assertEqual((out['verified_handshake'], out['group'], out['key_exchange']), (True, group, 'HYBRID_PQC_OBSERVED'))

    def test_the_rest_is_read_as_before(self):
        self.assertEqual(n.parse_summary(self.summary('X25519'), 0, HOST)['key_exchange'], 'CLASSICAL_OBSERVED')
        for group in ('ffdhe2048', 'X25519Kyber768Draft00', 'MLKEM2048', 'mlkem768'):
            out = n.parse_summary(self.summary(group), 0, HOST); self.assertEqual((out['verified_handshake'], out['key_exchange']), (True, 'INDETERMINATE'))
        self.assertFalse(n.parse_summary(self.summary('MLKEM768'), 0, 'b.example.com')['verified_handshake'])
        self.assertFalse(n.parse_summary(self.summary('MLKEM768').replace(b'TLSv1.3', b'TLSv1.2'), 0, HOST)['verified_handshake'])

    def test_names_that_match(self):
        self.assertTrue(n.peer_matches('a.example.com', 'A.example.com')); self.assertTrue(n.peer_matches('*.example.com', 'a.example.com'))
        for peer in (None, '', 'b.example.com', '*.example.com.ar', '*.*.example.com', '*.com'):
            self.assertFalse(n.peer_matches(peer, 'a.example.com'), peer)


class DecodeTls12Test(unittest.TestCase):
    def reason(self, raw, rc=0, host=HOST):
        with self.assertRaises(ValueError) as caught: p.decode_session(raw, rc, host)
        return str(caught.exception)

    def test_a_verified_tls12_session_is_its_own_observation(self):
        self.assertEqual(self.reason(TLS12), 'TLS 1.2 negociado')
        self.assertEqual(p.FAILURE_CODES['TLS 1.2 negociado'], p.TLS12_CODE)
        for line in (b'New, TLSv1.0, Cipher is AES256-SHA', b'New, SSLv3, Cipher is AES256-SHA', b'New, TLSv1/SSLv3, Cipher is AES256-SHA256'):
            self.assertEqual(self.reason(TLS12.replace(b'New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384', line)), 'TLS 1.2 negociado')
        wildcard = TLS12.replace(b'Verified peername: a.example.com', b'Verified peername: *.example.com')
        self.assertEqual(self.reason(wildcard), 'TLS 1.2 negociado')

    def test_without_ephemeral_key_it_is_the_same_observation(self):
        raw = TLS12.replace(b'Peer signature type: rsa_pss_rsae_sha256\nPeer Temp Key: X25519, 253 bits\n', b'')
        self.assertEqual(self.reason(raw), 'TLS 1.2 negociado')

    def test_anything_less_than_verified_is_not(self):
        self.assertEqual(self.reason(TLS12, rc=1), 'TLS no verificado')
        self.assertEqual(self.reason(TLS12, host='b.example.com'), 'Identidad TLS ambigua o ausente')
        self.assertEqual(self.reason(TLS12.replace(b'Verification: OK\n', b'Verification error: self-signed certificate\n')), 'Verificación TLS no concluyente')
        self.assertEqual(self.reason(TLS12.replace(b'    Verify return code: 0 (ok)\n', b'')), 'Verificación TLS no concluyente')
        self.assertEqual(self.reason(TLS12.replace(b'Verify return code: 0 (ok)', b'Verify return code: 18 (self-signed certificate)')), 'Verificación TLS no concluyente')
        self.assertEqual(self.reason(TLS12 + b'    Verify return code: 0 (ok)\n'), 'Verificación TLS no concluyente')
        self.assertEqual(self.reason(TLS12.replace(b'Verified peername: a.example.com\n', b'')), 'Identidad TLS ambigua o ausente')
        self.assertEqual(self.reason(TLS12 + b'Verified peername: a.example.com\n'), 'Identidad TLS ambigua o ausente')
        self.assertEqual(self.reason(TLS12.replace(b'New, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384', b'New, (NONE), Cipher is (NONE)')), 'Cifrado TLS ambiguo o ausente')
        self.assertEqual(self.reason(TLS12.replace(b'New, TLSv1.2,', b'New, TLSv1.3,')), 'Cifrado TLS ambiguo o ausente')
        self.assertEqual(self.reason(TLS12 + b'Protocol: TLSv1.2\n'), 'Protocolo TLS ambiguo o ausente')
        self.assertEqual(self.reason(TLS12 + b'Protocol: TLSv1.3\n'), 'Protocolo TLS ambiguo o ausente')
        self.assertEqual(self.reason(TLS12 + b'Negotiated TLS1.3 group: X25519MLKEM768\n'), 'Grupo TLS ambiguo o ausente')
        for version in (b'TLSv1.1', b'TLSv1', b'SSLv3', b'TLSv1.4'):
            self.assertEqual(self.reason(TLS12.replace(b'\nProtocol: TLSv1.2\n', b'\nProtocol: ' + version + b'\n')), 'Protocolo TLS ambiguo o ausente')

    def test_the_diagnostic_of_the_observation_has_one_shape(self):
        result = subprocess.CompletedProcess([], 0, TLS12, b'depth=0 CN=a.example.com\nverify return:1\nconnection reset by peer\n')
        d = p.failure_diagnostic(ValueError('TLS 1.2 negociado'), 'TLS_DECODE', result)
        self.assertEqual(d, {'schema': 1, 'stage': 'TLS_DECODE', 'code': 'TLS12_NEGOTIATED', 'process_returncode': 0, 'client_hints': []})
        # Hints of every other diagnostic are kept as before.
        other = p.failure_diagnostic(ValueError('TLS no verificado'), 'TLS_DECODE', subprocess.CompletedProcess([], 1, b'', b'tlsv1 alert protocol version'))
        self.assertEqual(other['client_hints'], ['ALERT_PROTOCOL_VERSION'])


class LoopbackTest(unittest.TestCase):
    """The real client of the profile against loopback servers: what the lab of the scanner article asks of a scanner."""

    def capture(self, cert, port, host=HOST):
        exe, version = n.require_openssl()
        def loopback(exe, host, address, ca):
            args = production(exe, host, address, ca); args[args.index('-connect') + 1] = f'127.0.0.1:{port}'; return args
        production = p.command
        with patch.object(p, 'resolve', return_value='93.184.216.34'), patch.object(p, 'command', side_effect=loopback) as called:
            raw, b = p.capture(host, exe, version, cert.read_bytes())
        self.assertEqual(called.call_count, 1); self.assertEqual(b['session_attempts'], 1); self.assertEqual(b['client_profile'], p.PROFILE)
        return raw, b

    def test_servers_that_accept_a_single_ml_kem_group(self):
        exe, _ = n.require_openssl()
        with tempfile.TemporaryDirectory() as d:
            for group in ('X25519MLKEM768', 'SecP256r1MLKEM768', 'SecP384r1MLKEM1024', 'MLKEM768', 'MLKEM1024', 'MLKEM512'):
                with self.subTest(group=group), server(exe, Path(d), '-groups', group) as (cert, port):
                    raw, b = self.capture(cert, port)
                    self.assertEqual(b['state'], 'CLASSIFIED'); self.assertIsNotNone(raw)
                    self.assertEqual((b['parameters']['group'], b['parameters']['key_exchange'], b['parameters']['protocol']), (group, 'HYBRID_PQC_OBSERVED', 'TLSv1.3'))

    def test_servers_with_a_classical_group_beside_ml_kem_and_classical_only(self):
        exe, _ = n.require_openssl()
        expected = {'SecP384r1MLKEM1024:secp384r1': ('SecP384r1MLKEM1024', 'HYBRID_PQC_OBSERVED'), 'MLKEM1024/X25519': ('MLKEM1024', 'HYBRID_PQC_OBSERVED'),
                    'X25519': ('X25519', 'CLASSICAL_OBSERVED'), 'secp384r1': ('secp384r1', 'CLASSICAL_OBSERVED'),
                    # The limit of two key shares, stated in the methodology: a server that holds pure ML-KEM and X25519 at
                    # the same level takes the share it was sent, so with this hello (and with a browser's) it is classical.
                    'MLKEM1024:X25519': ('X25519', 'CLASSICAL_OBSERVED')}
        with tempfile.TemporaryDirectory() as d:
            for groups, (group, exchange) in expected.items():
                # -serverpref: the server's own order decides, as in the strict configurations of that lab.
                with self.subTest(groups=groups), server(exe, Path(d), '-groups', groups, '-serverpref') as (cert, port):
                    raw, b = self.capture(cert, port)
                    self.assertEqual(b['state'], 'CLASSIFIED'); self.assertEqual((b['parameters']['group'], b['parameters']['key_exchange']), (group, exchange))

    def test_a_server_without_tls13_is_observed_as_tls12(self):
        exe, _ = n.require_openssl()
        with tempfile.TemporaryDirectory() as d:
            for flags in (('-tls1_2',), ('-tls1_2', '-cipher', 'AES256-SHA256'), ('-no_tls1_3',)):
                with self.subTest(flags=flags), server(exe, Path(d), *flags) as (cert, port):
                    raw, b = self.capture(cert, port)
                    self.assertIsNone(raw); self.assertEqual(b['state'], 'TLS_INDETERMINATE')
                    self.assertEqual(b['failure_diagnostic'], {'schema': 1, 'stage': 'TLS_DECODE', 'code': 'TLS12_NEGOTIATED', 'process_returncode': 0, 'client_hints': []})
                    self.assertTrue(all(b[k] is None for k in ('certificate_sha256', 'summary', 'parameters', 'inspection')))
                    self.assertEqual(g.endpoint_disposition(b), 'VERIFIED_TLS12')

    def test_tls12_with_a_certificate_that_does_not_verify_stays_a_certificate_failure(self):
        exe, _ = n.require_openssl()
        with tempfile.TemporaryDirectory() as d, server(exe, Path(d), '-tls1_2') as (cert, port):
            raw, b = self.capture(cert, port, host='wrong.example.com')
        self.assertEqual(b['state'], 'TLS_INDETERMINATE'); self.assertEqual(b['failure_diagnostic']['code'], 'TLS_PROCESS_FAILED')
        self.assertIn('HOSTNAME_MISMATCH', b['failure_diagnostic']['client_hints']); self.assertNotEqual(b['failure_diagnostic']['process_returncode'], 0)

    def test_nobody_answers_the_groups_offered(self):
        exe, _ = n.require_openssl()
        with tempfile.TemporaryDirectory() as d, server(exe, Path(d), '-groups', 'brainpoolP256r1tls13') as (cert, port):
            raw, b = self.capture(cert, port)
        self.assertEqual(b['state'], 'TLS_INDETERMINATE'); self.assertEqual(b['failure_diagnostic']['code'], 'TLS_PROCESS_FAILED')
        self.assertEqual(b['failure_diagnostic']['client_hints'], ['ALERT_HANDSHAKE_FAILURE'])


class CampaignRuleTest(unittest.TestCase):
    def test_the_observation_never_stops_a_campaign(self):
        self.assertEqual(g.endpoint_disposition(tls12_item()), 'VERIFIED_TLS12')
        for rule in (g.RULE_V5, g.RULE_V6):
            e = g.independent_batch_evaluation([tls12_item(), tls12_item()], rule)
            self.assertIsNone(e['decision']); self.assertEqual(e['categories'], {'VERIFIED_TLS12': 2})
            self.assertFalse(e['own_health_control_required'])   # a verified session says the workstation reaches the network

    def test_any_other_shape_of_it_still_asks_for_review(self):
        for changes in ({'process_returncode': 1}, {'client_hints': ['CONNECTION_RESET']}, {'stage': 'TLS_PROCESS'}, {'process_returncode': None}):
            self.assertEqual(g.endpoint_disposition(tls12_item(**changes)), 'STOP', changes)
        item = tls12_item(); item['state'] = 'DNS_INDETERMINATE'; self.assertEqual(g.endpoint_disposition(item), 'STOP')

    def test_rules_of_before_count_it_as_unknown(self):
        self.assertEqual(g.failure_disposition(tls12_item()), 'UNKNOWN'); self.assertEqual(g.failure_disposition(tls12_item(), True), 'UNKNOWN')

    def test_a_batch_without_it_is_evaluated_as_before(self):
        from test_independent_endpoints_v0917 import OBSERVED
        e = g.independent_batch_evaluation(OBSERVED, g.RULE_V5)
        self.assertNotIn('VERIFIED_TLS12', e['categories']); self.assertIsNone(e['decision']); self.assertTrue(e['own_health_control_required'])


class SignedRecordTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root = Path(self.tmp.name)
        a.generate(self.root / 'attestation'); self.cat = catalog()
        self.plan = p.prepare(self.cat, 'AR', 'FINTECH', 1); self.digest = a.sha(a.canonical(self.plan))

    def record(self, made):
        with patch.object(p, 'capture', side_effect=lambda host, exe, version, ca: (None, made(host))):
            return p.run(self.root, self.cat, self.plan, self.digest, 'operator', 'ref', 'basis', True)

    def test_the_observation_is_recorded_signed_and_verified(self):
        diagnostic = tls12_item()['failure_diagnostic']
        res = self.record(lambda host: body(p.PROFILE, diagnostic, hostname=host)); self.assertEqual(res['recorded'], 1)
        rows, rejected, _ = p.verified_history(self.root)
        self.assertEqual(rejected, 0); self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]['state'], rows[0]['client_profile'], rows[0]['failure_diagnostic']['code']), ('TLS_INDETERMINATE', p.PROFILE, 'TLS12_NEGOTIATED'))

    def test_a_record_of_the_profile_of_before_still_verifies(self):
        legacy = {'schema': 1, 'stage': 'TLS_DECODE', 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'client_hints': ['ALERT_HANDSHAKE_FAILURE']}
        self.record(lambda host: body(p.LEGACY_PROFILE, legacy, hostname=host))
        rows, rejected, _ = p.verified_history(self.root)
        self.assertEqual(rejected, 0); self.assertEqual(rows[0]['client_profile'], p.LEGACY_PROFILE)

    def verify(self, made):
        """verify_record on one signed body, outside a campaign."""
        store = self.root / 'attestation'; kid, private, public = p.active_key(self.root)
        review = {'reviewed_at': n.now()}; b = dict(made, engine=p.ENGINE, scope=p.SCOPE, plan_sha256=a.sha(a.canonical(self.plan)),
                                                    review_sha256=a.sha(a.canonical(review)), key_id=kid, hostname=self.plan['items'][0]['hostname'])
        b['started_at'] = b['finished_at'] = n.now()
        return p.verify_record(self.root, p.seal(b, kid, private, public), self.plan, review, self.root / 'objects')

    def test_what_a_record_may_not_say(self):
        good = tls12_item()['failure_diagnostic']
        self.assertEqual(self.verify(body(p.PROFILE, good))['failure_diagnostic']['code'], 'TLS12_NEGOTIATED')
        bad = [body(p.LEGACY_PROFILE, good),                                       # the profile of before never offered TLS 1.2
               body(p.PROFILE, dict(good, process_returncode=1)), body(p.PROFILE, dict(good, client_hints=['CONNECTION_RESET'])),
               body(p.PROFILE, dict(good, stage='TLS_PROCESS')),
               body(p.PROFILE, dict(good, stage='DNS'), state='DNS_INDETERMINATE', session_attempts=0, selected_address=None),
               body('OPENSSL_SOMETHING_ELSE', dict(good, code='TLS_PROCESS_FAILED', process_returncode=1))]
        for b in bad:
            with self.assertRaises(ValueError, msg=b): self.verify(b)


if __name__ == '__main__':
    unittest.main()
