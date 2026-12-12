"""A domain whose name does not resolve: the single session goes to www.<domain> (added on 2026-12-12)."""
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import public_tls_pilot as p, attestation as a, native_observation as n
from tests.test_public_tls_pilot import catalog


def dns(table):
    def resolve(host):
        value = table[host]
        if isinstance(value, Exception): raise value
        return value
    return resolve


class WwwFallbackTest(unittest.TestCase):
    def capture(self, table, host='a.example.com', rc=1):
        with patch.object(p, 'resolve', side_effect=dns(table)) as resolve, \
             patch.object(n, 'invoke', return_value=subprocess.CompletedProcess([], rc, b'garbage', b'')) as call:
            raw, body = p.capture(host, 'openssl', 'test', b'CA')
        return body, resolve, call

    def test_a_domain_that_does_not_resolve_is_contacted_once_under_www(self):
        for message in p.WWW_WHEN:
            body, resolve, call = self.capture({'a.example.com': ValueError(message), 'www.a.example.com': '93.184.216.34'})
            self.assertEqual([c.args[0] for c in resolve.call_args_list], ['a.example.com', 'www.a.example.com'])
            self.assertEqual(call.call_count, 1)
            args = call.call_args.args[0]
            self.assertEqual(args[args.index('-servername') + 1], 'www.a.example.com')
            self.assertEqual(args[args.index('-verify_hostname') + 1], 'www.a.example.com')
            self.assertEqual(body['hostname'], 'a.example.com'); self.assertEqual(body['served_hostname'], 'www.a.example.com')
            self.assertEqual(body['session_attempts'], 1); self.assertEqual(body['selected_address'], '93.184.216.34')

    def test_a_domain_that_resolves_has_no_served_name(self):
        body, resolve, call = self.capture({'a.example.com': '93.184.216.34'})
        self.assertNotIn('served_hostname', body); self.assertEqual(resolve.call_count, 1)

    def test_no_www_for_a_refused_address_or_a_www_name(self):
        refused = ValueError('El resolver devolvió una dirección no admitida para este piloto.')
        body, resolve, call = self.capture({'a.example.com': refused, 'www.a.example.com': '93.184.216.34'})
        self.assertEqual(resolve.call_count, 1); self.assertEqual(call.call_count, 0); self.assertNotIn('served_hostname', body)
        self.assertEqual(body['failure_diagnostic']['code'], 'DNS_ADDRESS_NOT_ADMISSIBLE')
        body, resolve, call = self.capture({'www.a.example.com': ValueError('Resolución fallida')}, host='www.a.example.com')
        self.assertEqual(resolve.call_count, 1); self.assertNotIn('served_hostname', body)
        self.assertIsNone(p.www_name('www.a.example.com')); self.assertIsNone(p.www_name('a' * 60 + '.' + 'b' * 60 + '.' + 'c' * 60 + '.' + 'd' * 63 + '.com'))

    def test_when_www_does_not_resolve_either_the_record_says_so_and_no_session_is_opened(self):
        body, resolve, call = self.capture({'a.example.com': ValueError('Resolución fallida'), 'www.a.example.com': ValueError('Resolución fallida')})
        self.assertEqual(call.call_count, 0); self.assertEqual(body['state'], 'DNS_INDETERMINATE'); self.assertEqual(body['session_attempts'], 0)
        self.assertEqual(body['served_hostname'], 'www.a.example.com'); self.assertIsNone(body['selected_address'])

    def test_signed_history_accepts_www_and_rejects_any_other_served_name(self):
        exe, version = n.require_openssl()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); cert = root / 'cert.pem'; key = root / 'key.pem'
            r = n.invoke([exe, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=www.a.example.com', '-addext', 'subjectAltName=DNS:www.a.example.com,DNS:other.a.example.com',
                          '-addext', 'basicConstraints=critical,CA:FALSE', '-days', '1', '-keyout', str(key), '-out', str(cert)])
            self.assertEqual(r.returncode, 0)
            with socket.socket() as sock: sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
            srv = subprocess.Popen([exe, 's_server', '-accept', f'127.0.0.1:{port}', '-cert', str(cert), '-key', str(key)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=n.ENV)
            sessions = {}
            try:
                n.wait_accept(srv)
                for served in ('www.a.example.com', 'other.a.example.com'):
                    # Lab only: loopback cannot be supplied to production command().
                    args = p.command(exe, served, '93.184.216.34', cert); args[args.index('-connect') + 1] = f'127.0.0.1:{port}'
                    r = n.invoke(args, timeout=10); sessions[served] = (r.stdout, r.returncode)
            finally:
                srv.terminate(); srv.communicate(timeout=5)
            cat = catalog()

            def record(host, served, claimed):
                der, summary, params, insp = p.decode_session(*sessions[served], served)
                body = {'hostname': host, 'port': 443, 'started_at': n.now(), 'client_openssl': version, 'client_profile': p.PROFILE, 'ca_bundle_sha256': a.sha(b'CA'),
                        'http_requests': 0, 'llm_calls': 0, 'publication_eligible': False, 'origin_protection': 'UNKNOWN', 'attribution': 'UNDETERMINED',
                        'state': 'CLASSIFIED', 'certificate_sha256': a.sha(der), 'summary': summary, 'parameters': params, 'inspection': insp, 'failure': None,
                        'finished_at': n.now(), 'selected_address': '93.184.216.34', 'session_attempts': 1}
                if claimed is not None: body['served_hostname'] = claimed
                return der, body

            # A record is checked when it is written: a served name other than www.<domain>, or a certificate for
            # www without the served name, is refused before it enters the history.
            for i, (served, claimed, valid) in enumerate( (('www.a.example.com', 'www.a.example.com', True), ('other.a.example.com', 'other.a.example.com', False), ('www.a.example.com', None, False))):
                # Each case in an instance of its own, so the 24-hour cooldown of one does not hide the next.
                case = root / f'case{i}'; case.mkdir(mode=0o700); a.generate(case / 'attestation')
                plan = p.prepare(cat, 'AR', 'FINTECH', 1); digest = a.sha(a.canonical(plan))
                with patch.object(p, 'capture', side_effect=lambda h, e, v, c, s=served, cl=claimed: record(h, s, cl)):
                    if valid: self.assertEqual(p.run(case, cat, plan, digest, 'operator', 'ref', 'basis', True)['recorded'], 1)
                    else:
                        with self.assertRaises(ValueError): p.run(case, cat, plan, digest, 'operator', 'ref', 'basis', True)
                with patch.object(n, 'invoke', side_effect=AssertionError('network')):
                    h = p.history(case)
                self.assertEqual((h['valid_signed_records'], h['rejected_records_or_batches']), (int(valid), 0), (served, claimed))

if __name__ == '__main__':
    unittest.main()
