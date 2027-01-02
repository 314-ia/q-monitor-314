"""0.9.23: a domain whose own address never opens port 443 is looked for under www. Loopback servers only, no network.

What must hold:
  * the client goes to www.<domain> only when the TCP connection to the domain never opened (refused, or no answer
    in the time limit), and only when www leads to another public address: the same address is never tried twice;
  * a connection that opened is a session, whatever came next (mute server, reset, alert, certificate): no www;
  * there is still one session and one hello, and the record says what came first (domain_attempt);
  * when www does not exist, is not admissible or has the same address, the record is exactly the one of before;
  * the marks the rule reads are the ones the installed OpenSSL really writes;
  * a signed record may carry domain_attempt only in its one exact shape.
"""
import contextlib
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import public_tls_pilot as p, attestation as a, native_observation as n
from test_public_tls_pilot import catalog

HOST, WWW = 'a.example.com', 'www.a.example.com'
HERE, THERE = '93.184.216.34', '93.184.216.50'
REFUSED = (b'error:8000006F:system library:BIO_connect:Connection refused:../crypto/bio/bio_sock2.c:183:calling connect()\n'
           b'error:10000067:BIO routines:BIO_connect:connect error:../crypto/bio/bio_sock2.c:185:\nconnect:errno=111\n')
TLS12 = (b'CONNECTED(00000003)\n---\nCertificate chain\n 0 s:CN=www.a.example.com\n---\nServer certificate\nsubject=CN=www.a.example.com\n---\n'
         b'Peer signature type: rsa_pss_rsae_sha256\nPeer Temp Key: X25519, 253 bits\n---\nSSL handshake has read 1300 bytes\n'
         b'Verification: OK\nVerified peername: www.a.example.com\n---\nNew, TLSv1.2, Cipher is ECDHE-RSA-AES256-GCM-SHA384\nProtocol: TLSv1.2\n'
         b'Server public key is 2048 bit\nSSL-Session:\n    Protocol  : TLSv1.2\n    Cipher    : ECDHE-RSA-AES256-GCM-SHA384\n'
         b'    Verify return code: 0 (ok)\n    Extended master secret: yes\n---\n')


def ended(rc=1, out=b'', err=b''):
    return subprocess.CompletedProcess([], rc, out, err)


def stopped(out=None, err=None):
    return subprocess.TimeoutExpired(['openssl'], 15, output=out, stderr=err)


def dns(table):
    def resolve(host):
        value = table[host]
        if isinstance(value, BaseException): raise value
        return value
    return resolve


def capture(table, sessions, host=HOST):
    """One capture with a scripted resolver and scripted openssl processes (a value is returned, an exception raised)."""
    with patch.object(p, 'resolve', side_effect=dns(table)) as resolve, patch.object(n, 'invoke', side_effect=list(sessions)) as call:
        raw, body = p.capture(host, 'openssl', 'test', b'CA')
    names = [c.args[0][c.args[0].index('-servername') + 1] for c in call.call_args_list]
    return body, [c.args[0] for c in resolve.call_args_list], names


BOTH = {HOST: HERE, WWW: THERE}


class RuleTest(unittest.TestCase):
    def test_a_refused_port_sends_the_one_session_to_www(self):
        body, looked, names = capture(BOTH, [ended(err=REFUSED), ended(err=b'Connecting to 93.184.216.50\n', out=b'garbage')])
        self.assertEqual(looked, [HOST, WWW]); self.assertEqual(names, [HOST, WWW])
        self.assertEqual((body['hostname'], body['served_hostname'], body['selected_address'], body['session_attempts']), (HOST, WWW, THERE, 1))
        self.assertEqual(body['domain_attempt'], {'address': HERE, 'result': 'REFUSED'})

    def test_a_port_that_never_answers_sends_the_one_session_to_www(self):
        for silent in (stopped(), stopped(out=b'', err=b'')):
            body, looked, names = capture(BOTH, [silent, ended(rc=0, out=TLS12, err=b'Connecting to 93.184.216.50\n')])
            self.assertEqual(names, [HOST, WWW]); self.assertEqual(body['domain_attempt'], {'address': HERE, 'result': 'NO_ANSWER'})
            # What www answered is what the record says: here a verified TLS 1.2 session, read against the www name.
            self.assertEqual((body['state'], body['failure_diagnostic']['code'], body['served_hostname']), ('TLS_INDETERMINATE', p.TLS12_CODE, WWW))

    def test_the_second_session_is_verified_for_the_www_name(self):
        with patch.object(p, 'resolve', side_effect=dns(BOTH)), patch.object(n, 'invoke', side_effect=[stopped(), ended()]) as call:
            p.capture(HOST, 'openssl', 'test', b'CA')
        first, second = (c.args[0] for c in call.call_args_list)
        self.assertEqual((first[first.index('-connect') + 1], first[first.index('-verify_hostname') + 1]), (HERE + ':443', HOST))
        self.assertEqual((second[second.index('-connect') + 1], second[second.index('-verify_hostname') + 1], second[second.index('-servername') + 1]), (THERE + ':443', WWW, WWW))
        self.assertEqual(first[first.index('-groups') + 1], second[second.index('-groups') + 1])

    def test_a_connection_that_opened_is_the_session_whatever_came_next(self):
        opened = b'Connecting to 93.184.216.34\n'
        cases = [(stopped(err=opened), 'PROCESS_TIMEOUT', []),                                       # server mute after the hello
                 (stopped(out=b'CONNECTED(00000003)\n'), 'PROCESS_TIMEOUT', []),
                 (ended(err=opened + b'error:0A000410:SSL routines::ssl/tls alert handshake failure\n', out=b'CONNECTED(00000003)\n'), 'TLS_PROCESS_FAILED', ['ALERT_HANDSHAKE_FAILURE']),
                 (ended(err=opened + b'write:errno=104 connection reset by peer\n'), 'TLS_PROCESS_FAILED', ['CONNECTION_RESET']),
                 (ended(err=opened + b'verify error:num=10:certificate has expired\n'), 'TLS_PROCESS_FAILED', ['CERTIFICATE_EXPIRED']),
                 # Words are not enough: a process that connected is never read as refused.
                 (ended(err=opened + b'connection refused\n'), 'TLS_PROCESS_FAILED', ['CONNECTION_REFUSED']),
                 (ended(err=b'error: network is unreachable\n'), 'TLS_PROCESS_FAILED', ['NETWORK_UNREACHABLE']),
                 (ended(rc=0, out=b'', err=b'connection refused'), 'TLS_OUTPUT_EMPTY', ['CONNECTION_REFUSED'])]
        for session, code, hints in cases:
            body, looked, names = capture(BOTH, [session])
            self.assertEqual((looked, names), ([HOST], [HOST]), session)
            self.assertNotIn('served_hostname', body); self.assertNotIn('domain_attempt', body)
            self.assertEqual((body['failure_diagnostic']['code'], body['failure_diagnostic']['client_hints'], body['selected_address']), (code, hints, HERE))

    def test_without_another_address_under_www_the_record_is_the_one_of_before(self):
        before = {}
        for label, session in (('refused', lambda: ended(err=REFUSED)), ('silent', stopped)):
            with patch.object(p, 'www_elsewhere', side_effect=AssertionError('0.9.22 did not look')), patch.object(p, 'never_opened', return_value=None):
                before[label] = capture({HOST: HERE}, [session()])[0]
        tables = [{HOST: HERE, WWW: HERE},                                                           # same address: never tried twice
                  {HOST: HERE, WWW: ValueError('Resolución fallida')}, {HOST: HERE, WWW: ValueError('Sin direcciones públicas')},
                  {HOST: HERE, WWW: ValueError('El resolver devolvió una dirección no admitida para este piloto.')},
                  {HOST: HERE, WWW: subprocess.TimeoutExpired(['getent'], 8)}, {HOST: HERE, WWW: OSError('getent')}]
        for table in tables:
            for label, session in (('refused', lambda: ended(err=REFUSED)), ('silent', stopped)):
                body, looked, names = capture(table, [session()])
                self.assertEqual((looked, names), ([HOST, WWW], [HOST]), table)
                clock = ('started_at', 'finished_at')
                self.assertEqual({k: v for k, v in body.items() if k not in clock}, {k: v for k, v in before[label].items() if k not in clock}, table)
        self.assertEqual(before['silent']['failure_diagnostic'], {'schema': 1, 'stage': 'TLS_PROCESS', 'code': 'PROCESS_TIMEOUT', 'process_returncode': None, 'client_hints': []})
        self.assertEqual(before['refused']['failure_diagnostic'], {'schema': 1, 'stage': 'TLS_DECODE', 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'client_hints': ['CONNECTION_REFUSED']})

    def test_never_from_a_www_name_and_never_twice(self):
        body, looked, names = capture({WWW: HERE}, [stopped()], host=WWW)
        self.assertEqual((looked, names), ([WWW], [WWW])); self.assertNotIn('domain_attempt', body)
        # A domain that does not resolve is already served under www: if www is silent too, that is the record.
        body, looked, names = capture({HOST: ValueError('Resolución fallida'), WWW: THERE}, [stopped()])
        self.assertEqual((looked, names), ([HOST, WWW], [WWW])); self.assertNotIn('domain_attempt', body)
        self.assertEqual((body['served_hostname'], body['failure_diagnostic']['code'], body['session_attempts']), (WWW, 'PROCESS_TIMEOUT', 1))

    def test_when_www_is_silent_too_the_record_says_both(self):
        for second, code, stage in ((stopped(), 'PROCESS_TIMEOUT', 'TLS_PROCESS'), (ended(err=REFUSED), 'TLS_PROCESS_FAILED', 'TLS_DECODE')):
            body, looked, names = capture(BOTH, [stopped(), second])
            self.assertEqual(names, [HOST, WWW]); self.assertEqual(body['domain_attempt'], {'address': HERE, 'result': 'NO_ANSWER'})
            self.assertEqual((body['state'], body['served_hostname'], body['selected_address'], body['session_attempts']), ('TLS_INDETERMINATE', WWW, THERE, 1))
            self.assertEqual((body['failure_diagnostic']['code'], body['failure_diagnostic']['stage']), (code, stage))
            self.assertTrue(p.network_doubt(body))                                                   # the local network is still checked

    def test_labels(self):
        self.assertEqual(p.DOMAIN_RESULTS, ('REFUSED', 'NO_ANSWER'))
        self.assertEqual(p.never_opened(ended(err=REFUSED)), 'REFUSED'); self.assertEqual(p.never_opened(stopped()), 'NO_ANSWER')
        self.assertIsNone(p.never_opened(ended(rc=0, err=REFUSED))); self.assertIsNone(p.never_opened(ended(err=b'')))
        self.assertIsNone(p.never_opened(stopped(err=b'Connecting to 2001:db8::1\n')))
        self.assertIsNone(p.www_elsewhere(WWW, HERE))
        self.assertEqual(p.PROFILES, (p.LEGACY_PROFILE, p.PROFILE))                                  # the hello did not change: no new profile


@contextlib.contextmanager
def listener(backlog=5):
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0)); s.listen(backlog)
        yield s, s.getsockname()[1]


class RealClientTest(unittest.TestCase):
    """The marks the rule reads, against the installed OpenSSL. Loopback cannot be supplied to production command()."""
    @classmethod
    def setUpClass(cls):
        cls.exe, _ = n.require_openssl()

    def client(self, port, timeout=3):
        args = p.command(self.exe, HOST, HERE, p.f.CA_BUNDLE); args[args.index('-connect') + 1] = f'127.0.0.1:{port}'
        try: return n.invoke(args, timeout=timeout)
        except subprocess.TimeoutExpired as exc: return exc

    def test_a_closed_port_is_read_as_refused(self):
        with socket.socket() as s: s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]
        r = self.client(port)
        self.assertIsInstance(r, subprocess.CompletedProcess); self.assertEqual(p.never_opened(r), 'REFUSED')
        self.assertEqual(p.failure_diagnostic(ValueError('TLS no verificado'), 'TLS_DECODE', r)['client_hints'], ['CONNECTION_REFUSED'])

    def test_a_port_that_drops_the_connection_request_is_read_as_no_answer(self):
        # A listener whose queue is full leaves further connection requests unanswered, like a filtered port.
        with listener(backlog=0) as (s, port):
            waiting = []
            for _ in range(4):
                c = socket.socket(); c.setblocking(False); waiting.append(c)
                with contextlib.suppress(BlockingIOError): c.connect(('127.0.0.1', port))
            time.sleep(0.3)
            try: r = self.client(port)
            finally:
                for c in waiting: c.close()
        if not isinstance(r, subprocess.TimeoutExpired): self.skipTest('this kernel answers a full queue')
        self.assertEqual(p.never_opened(r), 'NO_ANSWER')

    def test_a_server_that_opens_and_stays_mute_is_a_session(self):
        with listener() as (s, port):
            held = []
            def mute():
                with contextlib.suppress(OSError): c, _ = s.accept(); held.append(c); c.recv(65536)
            threading.Thread(target=mute, daemon=True).start()
            try: r = self.client(port)
            finally:
                for c in held: c.close()
        self.assertIsInstance(r, subprocess.TimeoutExpired)
        # If a later OpenSSL stops writing this line, a mute server would be read as a closed port: fail here first.
        self.assertIn(b'Connecting to ', r.stderr or b''); self.assertIsNone(p.never_opened(r))

    def test_a_server_that_opens_and_hangs_up_is_a_session(self):
        with listener() as (s, port):
            def hang_up():
                with contextlib.suppress(OSError): c, _ = s.accept(); c.close()
            threading.Thread(target=hang_up, daemon=True).start()
            r = self.client(port)
        self.assertIsInstance(r, subprocess.CompletedProcess); self.assertNotEqual(r.returncode, 0)
        self.assertIn(b'CONNECTED(', r.stdout); self.assertIsNone(p.never_opened(r))

    def test_the_whole_path_with_real_processes(self):
        """Domain: a closed port. www: a real TLS server. One hello is sent, to www, and the session is read for www."""
        with tempfile.TemporaryDirectory() as d:
            cert = Path(d) / 'cert.pem'; key = Path(d) / 'key.pem'
            r = n.invoke([self.exe, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=' + WWW, '-addext', 'subjectAltName=DNS:' + WWW,
                          '-addext', 'basicConstraints=critical,CA:FALSE', '-days', '1', '-keyout', str(key), '-out', str(cert)])
            self.assertEqual(r.returncode, 0)
            with socket.socket() as sock: sock.bind(('127.0.0.1', 0)); closed = sock.getsockname()[1]
            with socket.socket() as sock: sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
            srv = subprocess.Popen([self.exe, 's_server', '-accept', f'127.0.0.1:{port}', '-cert', str(cert), '-key', str(key)],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=n.ENV)
            real = p.command; ports = {HERE: closed, THERE: port}; sent = []

            def lab(exe, host, address, ca):
                args = real(exe, host, address, ca); args[args.index('-connect') + 1] = f'127.0.0.1:{ports[address]}'; sent.append(host)
                return args
            try:
                n.wait_accept(srv)
                with patch.object(p, 'resolve', side_effect=dns(BOTH)), patch.object(p, 'command', side_effect=lab):
                    raw, body = p.capture(HOST, self.exe, 'test', cert.read_bytes())
            finally:
                srv.terminate(); srv.communicate(timeout=5)
        self.assertEqual(sent, [HOST, WWW])                                                          # nothing listens on the first port
        self.assertEqual((body['state'], body['hostname'], body['served_hostname'], body['session_attempts']), ('CLASSIFIED', HOST, WWW, 1))
        self.assertEqual(body['domain_attempt'], {'address': HERE, 'result': 'REFUSED'}); self.assertEqual(body['selected_address'], THERE)
        self.assertEqual((body['parameters']['protocol'], body['parameters']['group'], body['inspection']['hostname']), ('TLSv1.3', 'X25519MLKEM768', WWW))
        self.assertIsNotNone(raw)


def body(profile=None, **changes):
    now = n.now()
    b = {'hostname': HOST, 'port': 443, 'started_at': now, 'finished_at': now, 'client_openssl': 'test', 'client_profile': profile or p.PROFILE,
         'ca_bundle_sha256': a.sha(b'CA'), 'http_requests': 0, 'llm_calls': 0, 'publication_eligible': False,
         'origin_protection': 'UNKNOWN', 'attribution': 'UNDETERMINED', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None,
         'summary': None, 'parameters': None, 'inspection': None, 'failure': 'TimeoutExpired',
         'failure_diagnostic': {'schema': 1, 'stage': 'TLS_PROCESS', 'code': 'PROCESS_TIMEOUT', 'process_returncode': None, 'client_hints': []},
         'selected_address': THERE, 'session_attempts': 1, 'domain_attempt': {'address': HERE, 'result': 'NO_ANSWER'}}
    b.update(changes)
    return b


class SignedRecordTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root = Path(self.tmp.name)
        a.generate(self.root / 'attestation'); self.cat = catalog()
        self.plan = p.prepare(self.cat, 'AR', 'FINTECH', 1); self.digest = a.sha(a.canonical(self.plan))
        self.host = self.plan['items'][0]['hostname']; self.www = 'www.' + self.host

    def verify(self, made):
        kid, private, public = p.active_key(self.root)
        review = {'reviewed_at': n.now()}; b = dict(made, engine=p.ENGINE, scope=p.SCOPE, plan_sha256=a.sha(a.canonical(self.plan)),
                                                    review_sha256=a.sha(a.canonical(review)), key_id=kid, hostname=self.host)
        b['started_at'] = b['finished_at'] = n.now()
        return p.verify_record(self.root, p.seal(b, kid, private, public), self.plan, review, self.root / 'objects')

    def test_the_record_is_written_signed_and_read_back(self):
        # www answered with a verified TLS 1.2 session: a result about the site, so the local network is not in doubt.
        tls12 = {'schema': 1, 'stage': 'TLS_DECODE', 'code': p.TLS12_CODE, 'process_returncode': 0, 'client_hints': []}
        made = lambda host, exe, version, ca: (None, body(hostname=host, served_hostname='www.' + host, failure='ValueError', failure_diagnostic=tls12))
        with patch.object(p, 'capture', side_effect=made):
            res = p.run(self.root, self.cat, self.plan, self.digest, 'operator', 'ref', 'basis', True)
        self.assertEqual(res['recorded'], 1)
        rows, rejected, _ = p.verified_history(self.root)
        self.assertEqual(rejected, 0); self.assertEqual(rows[0]['domain_attempt'], {'address': HERE, 'result': 'NO_ANSWER'})
        self.assertEqual((rows[0]['hostname'], rows[0]['served_hostname']), (self.host, self.www))

    def test_what_a_record_may_not_say(self):
        good = body(served_hostname=self.www)
        self.assertEqual(self.verify(good)['domain_attempt']['result'], 'NO_ANSWER')
        self.assertEqual(self.verify(dict(good, domain_attempt={'address': HERE, 'result': 'REFUSED'}))['domain_attempt']['result'], 'REFUSED')
        no_www = {k: v for k, v in good.items() if k != 'served_hostname'}
        bad = [no_www,                                                                               # only with the session under www
               dict(good, client_profile=p.LEGACY_PROFILE),                                          # the engine of before never did this
               dict(good, domain_attempt={'address': HERE, 'result': 'TIMEOUT'}), dict(good, domain_attempt={'address': HERE, 'result': None}),
               dict(good, domain_attempt={'address': THERE, 'result': 'NO_ANSWER'}),                 # the same address twice
               dict(good, domain_attempt={'address': '10.0.0.1', 'result': 'NO_ANSWER'}), dict(good, domain_attempt={'address': '127.0.0.1', 'result': 'REFUSED'}),
               dict(good, domain_attempt={'address': '093.184.216.34', 'result': 'NO_ANSWER'}), dict(good, domain_attempt={'address': 'a.example.com', 'result': 'NO_ANSWER'}),
               dict(good, domain_attempt={'address': None, 'result': 'NO_ANSWER'}),
               dict(good, domain_attempt={'address': HERE, 'result': 'NO_ANSWER', 'note': 'x'}), dict(good, domain_attempt={'address': HERE}),
               dict(good, domain_attempt='NO_ANSWER'), dict(good, domain_attempt=None),
               # No session, no earlier attempt: a name that does not resolve is the rule of 2026-12-12, not this one.
               dict(good, state='DNS_INDETERMINATE', session_attempts=0, selected_address=None,
                    failure_diagnostic={'schema': 1, 'stage': 'DNS', 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'client_hints': []})]
        for b in bad:
            with self.assertRaises(ValueError, msg=b): self.verify(b)

    def test_records_of_before_verify_as_before(self):
        plain = {k: v for k, v in body().items() if k != 'domain_attempt'}
        self.assertNotIn('domain_attempt', self.verify(dict(plain, selected_address=HERE)))
        self.assertEqual(self.verify(dict(plain, served_hostname=self.www))['served_hostname'], self.www)
        self.assertNotIn('domain_attempt', self.verify(dict(plain, client_profile=p.LEGACY_PROFILE)))


if __name__ == '__main__':
    unittest.main()
