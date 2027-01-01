#!/usr/bin/env python3
"""Tests of the self-check: python3 -B -m unittest -q test_check.py   (from this folder; no network beyond 127.0.0.1)

The parts that talk to other machines are tested against servers started here: a DNS server written for the test,
and `openssl s_server` where the installed OpenSSL knows the ML-KEM groups (skipped where it does not). The page's own
reading of a pasted certificate is run with node and compared with check.py's; a headless browser pastes one into the
page while a server started here notes every request it receives."""
import concurrent.futures, contextlib, http.client, http.server, io, json, os, pathlib, random, re, shutil, socket, struct, subprocess, sys, tempfile, threading, time, unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import check, service

KEY = '0123456789abcdef0123456789abcdef'
OPENSSL = shutil.which('openssl')
NODE = shutil.which('node')
BROWSER = shutil.which('chromium') or shutil.which('chromium-browser') or shutil.which('google-chrome')
PAGE = HERE / 'page'
JS = (PAGE / 'app.js').read_text()
PURE = JS[JS.index('// >>> certificate'):JS.index('// <<< certificate')]      # the part of the page that reads a pasted certificate
SUMS = JS[JS.index('// >>> margin'):JS.index('// <<< margin')]                # the arithmetic of the margin calculator


def free_port():
    with socket.socket() as s: s.bind(('127.0.0.1', 0)); return s.getsockname()[1]


def name_bytes(name): return b''.join(bytes([len(l)]) + l.encode() for l in name.split('.')) + b'\0'


def dns_reply(query, answers, truncated=False, code=0):
    """A DNS answer to `query`: answers are (type number, record data), owned by the name that was asked."""
    i = 12
    while query[i]: i += 1 + query[i]
    body = b''.join(b'\xc0\x0c' + struct.pack('!HHIH', kind, 1, 60, len(data)) + data for kind, data in answers)
    return query[:2] + struct.pack('!HHHHH', 0x8400 | (0x0200 if truncated else 0) | code, 1, len(answers), 0, 0) + query[12:i + 5] + body


class Names(unittest.TestCase):
    def test_host_names_are_normalized_and_everything_else_is_refused(self):
        self.assertEqual(check.hostname(' WWW.Example.ORG. '), 'www.example.org')
        self.assertEqual(check.hostname('xn--mnchen-3ya.de'), 'xn--mnchen-3ya.de')
        for bad in ('', 'localhost', '1.2.3.4', '[::1]', 'a b.com', 'exa_mple.com', 'https://example.org', 'example.org/path', 'example.org:443', '-a.com', 'a-.com',
                    'example.123', 'a..com', 'münchen.de', 'a' * 64 + '.com', '.'.join(['a' * 60] * 5), None, 7, ['example.org']):
            with self.assertRaises(check.Refused, msg=repr(bad)) as e: check.hostname(bad)
            self.assertEqual(e.exception.code, 'invalid_domain')

    def test_the_record_depends_on_host_and_key_and_does_not_show_the_key(self):
        name, value = check.record('www.example.org', KEY)
        self.assertEqual(name, '_qmonitor-check.www.example.org')
        # Pinned: records that people have already published must keep working. sha256('qmonitor-check:v1:<host>:<key>'), 40 hex digits.
        self.assertEqual(value, 'qmonitor-check=134a4b68e6275026c856a15efaf04e0e567f2ae3'); self.assertNotIn(KEY, value)
        self.assertEqual(check.record('www.example.org', KEY), (name, value))
        self.assertNotEqual(check.record('example.org', KEY)[1], value); self.assertNotEqual(check.record('www.example.org', 'f' * 32)[1], value)
        for bad in ('', 'F' * 32, 'g' * 32, 'f' * 31, 'f' * 33, None, 5):
            with self.assertRaises(check.Refused) as e: check.record('www.example.org', bad)
            self.assertEqual(e.exception.code, 'invalid_key')

    def test_only_public_addresses_are_admissible(self):
        for a in ('1.1.1.1', '93.184.215.14', '2606:4700:4700::1111'): self.assertTrue(check.admissible(a), a)
        for a in ('127.0.0.1', '10.0.0.8', '192.168.0.1', '172.16.3.4', '169.254.169.254', '100.64.0.1', '0.0.0.0', '224.0.0.1', '::1', '::', 'fe80::1', 'fc00::1',
                  '::ffff:10.0.0.1', '::ffff:1.1.1.1', '2002:0a00:0001::1', '64:ff9b::a00:1', 'example.org', ''):
            self.assertFalse(check.admissible(a), a)

    def test_addresses_drop_what_is_not_public(self):
        look = lambda *found: (lambda host, port, **k: [(0, 0, 0, '', (a, port)) for a in found])
        self.assertEqual(check.addresses('x.example.org', lookup=look('2606:4700::1', '10.0.0.1', '1.1.1.1', '1.1.1.1')), ['1.1.1.1', '2606:4700::1'])
        with self.assertRaises(check.Refused) as e: check.addresses('x.example.org', lookup=look('127.0.0.1', '192.168.1.1'))
        self.assertEqual(e.exception.code, 'no_public_address')
        def missing(*a, **k): raise socket.gaierror('none')
        with self.assertRaises(check.Refused) as e: check.addresses('x.example.org', lookup=missing)
        self.assertEqual(e.exception.code, 'no_address')


class Dns(unittest.TestCase):
    """dns_query against a server of the test, on 127.0.0.1."""
    def serve(self, answer, tcp_answer=None):
        for _ in range(50):                                    # one number for both: a port free for UDP can be taken for TCP by another program
            udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); udp.bind(('127.0.0.1', 0)); udp.settimeout(5); port = udp.getsockname()[1]
            tcp = socket.socket()
            try: tcp.bind(('127.0.0.1', port)); break
            except OSError: udp.close(); tcp.close()
        else: self.fail('no port free for both UDP and TCP')
        tcp.listen(1); tcp.settimeout(5)
        self.addCleanup(udp.close); self.addCleanup(tcp.close); self.seen = []
        def run():
            try:
                query, peer = udp.recvfrom(4096); self.seen.append(query); udp.sendto(answer(query), peer)
                if tcp_answer:
                    conn, _ = tcp.accept()
                    with conn:
                        size = struct.unpack('!H', conn.recv(2))[0]; query = conn.recv(size); reply = tcp_answer(query); conn.sendall(struct.pack('!H', len(reply)) + reply)
            except OSError: pass
        t = threading.Thread(target=run, daemon=True); t.start(); self.addCleanup(t.join, 6)
        return port

    def test_a_txt_answer_is_read_with_its_strings_joined(self):
        port = self.serve(lambda q: dns_reply(q, [(16, b'\x03abc\x04defg'), (16, b'\x05other'), (99, b'\x01\x02')]))
        code, answers = check.dns_query('_qmonitor-check.example.org', 'TXT', '127.0.0.1', port=port)
        self.assertEqual(code, 0); self.assertEqual(answers, [('_qmonitor-check.example.org', 'TXT', 'abcdefg'), ('_qmonitor-check.example.org', 'TXT', 'other')])
        flags, questions, additional = struct.unpack('!H', self.seen[0][2:4])[0], self.seen[0][4:6], self.seen[0][10:12]
        self.assertEqual((flags, questions, additional), (0x0100, b'\0\1', b'\0\1'))          # recursion asked for, one question, EDNS

    def test_name_servers_and_addresses_are_read_and_a_missing_name_gives_its_code(self):
        port = self.serve(lambda q: dns_reply(q, [(2, name_bytes('NS1.Example.net')), (2, b'\x03ns2\xc0\x0c'), (1, bytes([192, 0, 2, 7])), (28, bytes(15) + b'\x01')]))
        self.assertEqual(check.dns_query('example.org', 'NS', '127.0.0.1', recurse=False, port=port)[1],
                         [('example.org', 'NS', 'ns1.example.net'), ('example.org', 'NS', 'ns2.example.org'), ('example.org', 'A', '192.0.2.7'), ('example.org', 'AAAA', '::1')])
        self.assertEqual(struct.unpack('!H', self.seen[0][2:4])[0], 0)                          # no recursion asked of the zone's own server
        port = self.serve(lambda q: dns_reply(q, [], code=3))
        self.assertEqual(check.dns_query('nothing.example.org', 'TXT', '127.0.0.1', port=port), (3, []))

    def test_a_truncated_answer_is_asked_again_over_tcp(self):
        port = self.serve(lambda q: dns_reply(q, [], truncated=True), lambda q: dns_reply(q, [(16, b'\x04full')]))
        self.assertEqual(check.dns_query('example.org', 'TXT', '127.0.0.1', port=port)[1], [('example.org', 'TXT', 'full')])

    def test_an_answer_to_another_question_or_a_broken_one_is_an_error_not_a_crash(self):
        port = self.serve(lambda q: b'\0\0' + dns_reply(q, [(16, b'\x01a')])[2:] if q[:2] != b'\0\0' else dns_reply(b'\1\1' + q[2:], []))
        with self.assertRaises(check.DNS_ERRORS): check.dns_query('example.org', 'TXT', '127.0.0.1', port=port)
        good = dns_reply(b'\x12\x34' + struct.pack('!HHHHH', 0x0100, 1, 0, 0, 0) + name_bytes('example.org') + struct.pack('!HH', 16, 1), [(16, b'\x03abc'), (2, b'\x03ns1\xc0\x0c')])
        self.assertEqual(len(check._answers(good, 0x1234)[1]), 2)
        rng = random.Random(314)
        for _ in range(400):
            bad = bytearray(good[:rng.randrange(len(good))] if rng.random() < .5 else good)
            for _ in range(rng.randrange(4)):
                if len(bad) > 2: bad[rng.randrange(2, len(bad))] = rng.randrange(256)
            try: check._answers(bytes(bad), 0x1234)
            except check.DNS_ERRORS: pass

    def test_a_name_that_points_at_itself_does_not_loop(self):
        with self.assertRaises(check.DNS_ERRORS): check._read_name(b'\0' * 12 + b'\xc0\x0c', 12)


class FindTxt(unittest.TestCase):
    NAME = '_qmonitor-check.www.example.org'

    def net(self, zone_answer, resolver_txt=(), ns=('ns1.dns.example', 'ns2.dns.example'), ns_addresses=('198.51.100.1',), admit=lambda a: not a.startswith('10.')):
        asked = self.asked = []
        def query(name, kind, server, recurse=True):
            asked.append((name, kind, server, recurse))
            if server == 'resolver':
                if kind == 'NS': return 0, [(name, 'NS', n) for n in ns] if name == 'example.org' else []
                if isinstance(resolver_txt, Exception): raise resolver_txt
                return 0, [(name, 'TXT', v) for v in resolver_txt]
            return zone_answer(name, server)
        return {'query': query, 'lookup': lambda host, port, **k: [(0, 0, 0, '', (a, port)) for a in ns_addresses], 'resolv': ['resolver'], 'admit': admit}

    def test_the_servers_of_the_zone_are_asked_first_and_without_recursion(self):
        values, source = check.find_txt(self.NAME, **self.net(lambda name, server: (0, [(name, 'TXT', 'qmonitor-check=abc')])))
        self.assertEqual((values, source), (['qmonitor-check=abc'], 'authoritative'))
        zones = [a[0] for a in self.asked if a[1] == 'NS']
        self.assertEqual(zones, [self.NAME, 'www.example.org', 'example.org'])              # the closest zone; never the top-level domain alone
        direct = [a for a in self.asked if a[2] != 'resolver']
        self.assertTrue(direct); self.assertTrue(all(a == (self.NAME, 'TXT', '198.51.100.1', False) for a in direct)); self.assertLessEqual(len(direct), 3)

    def test_a_zone_that_says_the_record_is_missing_is_believed(self):
        self.assertEqual(check.find_txt(self.NAME, **self.net(lambda name, server: (3, []), resolver_txt=('stale',))), ([], 'authoritative'))

    def test_the_resolver_is_asked_when_the_zone_cannot_be(self):
        def down(name, server): raise TimeoutError()
        self.assertEqual(check.find_txt(self.NAME, **self.net(down, resolver_txt=('v',))), (['v'], 'resolver'))
        self.assertEqual(check.find_txt(self.NAME, **self.net(lambda n, s: (2, []), resolver_txt=('v',))), (['v'], 'resolver'))        # SERVFAIL
        self.assertEqual(check.find_txt(self.NAME, **self.net(lambda n, s: (0, [(n, 'CNAME', 'elsewhere.example')]), resolver_txt=('v',))), (['v'], 'resolver'))

    def test_a_name_server_on_a_private_address_is_never_asked(self):
        values, source = check.find_txt(self.NAME, **self.net(lambda name, server: self.fail('asked a private address'), resolver_txt=('v',), ns_addresses=('10.0.0.5',)))
        self.assertEqual((values, source), (['v'], 'resolver')); self.assertFalse([a for a in self.asked if a[2] != 'resolver'])
        with self.assertRaises(check.Refused):                                            # with the real rule: this machine, a private network
            check.find_txt(self.NAME, **{**self.net(lambda n, s: self.fail('asked'), resolver_txt=OSError('down'), ns_addresses=('127.0.0.1', '192.168.0.1')), 'admit': check.admissible})

    def test_without_any_dns_the_check_is_refused(self):
        def dead(name, kind, server, recurse=True): raise TimeoutError()
        calls = []
        with self.assertRaises(check.Refused) as e: check.find_txt(self.NAME, query=lambda *a, **k: (calls.append(a), dead(*a))[1], lookup=None, resolv=['r1', 'r2'])
        self.assertEqual(e.exception.code, 'dns_unavailable'); self.assertLessEqual(len(calls), 4)       # it does not insist on a resolver that is down

    def test_verified_needs_the_record_of_this_very_key(self):
        name, value = check.record('www.example.org', KEY)
        ok = lambda *values: self.net(lambda n, s: (0, [(n, 'TXT', v) for v in values]))
        self.assertEqual(check.verified('www.example.org', KEY, **ok('v=spf1 -all', value)), (True, 'authoritative'))
        self.assertEqual(check.verified('www.example.org', KEY, **ok(f' "{value.upper()}" ')), (True, 'authoritative'))
        for wrong in ((), ('qmonitor-check=',), (value[:-1],), (value + '0',), (check.record('www.example.org', 'f' * 32)[1],), (check.record('example.org', KEY)[1],)):
            self.assertEqual(check.verified('www.example.org', KEY, **ok(*wrong)), (False, 'authoritative'), wrong)


def parse_hello(record):
    """The fields of a ClientHello that the tests look at."""
    kind, _, size = struct.unpack('!BHH', record[:5]); message = record[5:]
    assert kind == 22 and size == len(message) and message[0] == 1 and int.from_bytes(message[1:4], 'big') == len(message) - 4
    i = 4 + 2 + 32; i += 1 + message[i]; suites = message[i + 2:i + 2 + struct.unpack('!H', message[i:i + 2])[0]]; i += 2 + len(suites); i += 1 + message[i]
    end = i + 2 + struct.unpack('!H', message[i:i + 2])[0]; i += 2; ext = {}
    while i < end:
        k, n = struct.unpack('!HH', message[i:i + 4]); ext[k] = message[i + 4:i + 4 + n]; i += 4 + n
    assert end == len(message)
    return suites, ext


def server_hello(group=None, version=0x0304, retry=False, extensions=True):
    ext = b''
    if version: ext += struct.pack('!HHH', 43, 2, version)
    if group: ext += struct.pack('!HHH', 51, 2, group) if retry else struct.pack('!HHHH', 51, 4 + 4, group, 4) + b'\1\2\3\4'
    body = b'\x03\x03' + (check.RETRY if retry else bytes(range(32))) + b'\x20' + bytes(32) + b'\x13\x01\x00' + (struct.pack('!H', len(ext)) + ext if extensions else b'')
    return b'\x02' + len(body).to_bytes(3, 'big') + body


class Hello(unittest.TestCase):
    def test_the_greeting_offers_every_mlkem_group_two_key_shares_and_only_tls_13(self):
        suites, ext = parse_hello(check.client_hello('www.example.org'))
        self.assertEqual(suites, b'\x13\x01\x13\x02\x13\x03')
        self.assertEqual(ext[0], b'\x00\x12\x00\x00\x0fwww.example.org'); self.assertEqual(ext[43], b'\x02\x03\x04')
        groups = struct.unpack('!13H', ext[10][2:]); self.assertEqual(struct.unpack('!H', ext[10][:2])[0], 26)
        self.assertEqual(groups, (0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x0200, 0x001D, 0x0017, 0x001E, 0x0018, 0x0019, 0x0100, 0x0101))      # the codes of the IANA register
        size, group, length = struct.unpack('!HHH', ext[51][:6]); share, second = ext[51][6:6 + length], ext[51][6 + length:]
        self.assertEqual((group, length, size), (0x11EC, 1184 + 32, len(ext[51]) - 2)); self.assertEqual(len(share), 1216)
        self.assertEqual(struct.unpack('!HH', second[:4]), (0x001D, 32)); self.assertEqual(len(second), 4 + 32)              # the second key share: X25519
        packed = share[:1152]                                                       # every ML-KEM coefficient below q, as a server checks
        for j in range(0, 1152, 3):
            a, b = packed[j] | ((packed[j + 1] & 0x0F) << 8), (packed[j + 1] >> 4) | (packed[j + 2] << 4)
            self.assertLess(a, 3329); self.assertLess(b, 3329)
        self.assertNotEqual(check.client_hello('www.example.org'), check.client_hello('www.example.org'))

    def test_the_greeting_is_the_one_of_the_engine(self):
        # The check says how the nightly measurement would count a site, so it offers what the engine offers: the same
        # groups in the same order, and a key for the same ones (those the engine marks with `*`).
        engine = HERE.parent / 'qmonitor' / 'public_tls_pilot.py'
        if not engine.is_file(): self.skipTest('the engine is not beside this folder')
        spec = re.search(r"^GROUPS\s*=\s*\(?((?:\s*'[^'\n]*')+)", engine.read_text(encoding='utf-8'), re.M)
        names = [name for part in ''.join(re.findall(r"'([^']*)'", spec.group(1))).split('/') for name in part.split(':')]
        ours = {'secp256r1': 'P-256', 'secp384r1': 'P-384', 'secp521r1': 'P-521'}; known = {**check.MLKEM, **check.CLASSICAL}
        self.assertEqual(len(names), 13); self.assertEqual(len(known), 13)
        _, ext = parse_hello(check.client_hello('www.example.org'))
        self.assertEqual([known[g] for g in struct.unpack('!13H', ext[10][2:])], [ours.get(n.lstrip('*'), n.lstrip('*')) for n in names])
        shares, rest = [], ext[51][2:]
        while rest: group, length = struct.unpack('!HH', rest[:4]); shares.append(known[group]); rest = rest[4 + length:]
        self.assertEqual(shares, [ours.get(n[1:], n[1:]) for n in names if n.startswith('*')]); self.assertEqual(shares, ['X25519MLKEM768', 'X25519'])

    def test_the_first_answer_of_a_server_is_read(self):
        self.assertEqual(check.read_hello(server_hello(0x11EC)), (False, 0x0304, 0x11EC))
        self.assertEqual(check.read_hello(server_hello(0x001D, retry=True)), (True, 0x0304, 0x001D))
        self.assertEqual(check.read_hello(server_hello(version=None)), (False, None, None))
        self.assertEqual(check.read_hello(server_hello(extensions=False)), (False, None, None))
        with self.assertRaises(ValueError): check.read_hello(b'\x0b' + server_hello(0x11EC)[1:])
        good, rng = server_hello(0x11EC), random.Random(314)
        for _ in range(400):
            bad = bytearray(good[:rng.randrange(1, len(good))] if rng.random() < .5 else good)
            for _ in range(rng.randrange(4)): bad[rng.randrange(len(bad))] = rng.randrange(256)
            try: check.read_hello(bytes(bad))
            except (ValueError, IndexError, struct.error): pass

    def probe_of(self, *records):
        """probe() against a server of the test that sends these bytes and closes."""
        listener = socket.socket(); listener.bind(('127.0.0.1', 0)); listener.listen(1); listener.settimeout(5); self.addCleanup(listener.close); got = []
        def run():
            try:
                conn, _ = listener.accept()
                with conn: got.append(conn.recv(4096)); conn.sendall(b''.join(records))
            except OSError: pass
        t = threading.Thread(target=run, daemon=True); t.start()
        out = check.probe('www.example.org', '127.0.0.1', timeout=3, port=listener.getsockname()[1]); t.join(5)
        self.assertEqual(got[0][:3], b'\x16\x03\x01')
        return out

    def test_what_the_server_chose_becomes_the_result(self):
        record = lambda message, kind=0x16: struct.pack('!BHH', kind, 0x0303, len(message)) + message
        self.assertEqual(self.probe_of(record(server_hello(0x11EC))), {'result': 'hybrid', 'group': 'X25519MLKEM768', 'detail': 'hello'})
        self.assertEqual(self.probe_of(record(server_hello(0x11EB, retry=True))), {'result': 'other_mlkem', 'group': 'SecP256r1MLKEM768', 'detail': 'retry'})
        self.assertEqual(self.probe_of(record(server_hello(0x0202, retry=True))), {'result': 'other_mlkem', 'group': 'MLKEM1024', 'detail': 'retry'})          # pure ML-KEM is ML-KEM
        self.assertEqual(self.probe_of(record(server_hello(0x001D))), {'result': 'classical', 'group': 'X25519', 'detail': 'hello'})                            # it took the second key share
        self.assertEqual(self.probe_of(record(server_hello(0x001D, retry=True))), {'result': 'classical', 'group': 'X25519', 'detail': 'retry'})
        self.assertEqual(self.probe_of(record(server_hello(0x4242)))['group'], '0x4242')
        self.assertEqual(self.probe_of(record(server_hello(version=None)))['result'], 'no_tls13')
        self.assertEqual(self.probe_of(record(b'\x02\x46', 0x15))['result'], 'no_tls13')          # alert: protocol_version
        self.assertEqual(self.probe_of(record(b'\x02\x28', 0x15))['result'], 'inconclusive')      # alert: handshake_failure
        hello = server_hello(0x11EC)
        self.assertEqual(self.probe_of(record(hello[:20]), record(hello[20:]))['result'], 'hybrid')   # a message split in two records
        for junk in (b'', b'HTTP/1.1 400 Bad Request\r\n\r\n', record(b'\x02\x00\x00\x02ab'), b'\x16\x03\x03\xff\xff'):
            self.assertEqual(self.probe_of(junk)['result'], 'inconclusive', junk)

    def test_a_site_that_does_not_answer_is_inconclusive(self):
        self.assertEqual(check.probe('www.example.org', '127.0.0.1', timeout=2, port=free_port())['result'], 'inconclusive')


@unittest.skipUnless(OPENSSL, 'no openssl program')
class Certificates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory(); cls.addClassCleanup(cls.dir.cleanup)

    def make(self, *key, days=30):
        base = os.path.join(self.dir.name, re.sub(r'\W', '_', '-'.join(key)))
        done = subprocess.run([OPENSSL, 'req', '-x509', '-newkey', key[0], *sum((['-pkeyopt', o] for o in key[1:]), []), '-nodes', '-keyout', base + '.key', '-out', base + '.pem',
                               '-subj', '/CN=www.example.org', '-addext', 'subjectAltName=DNS:www.example.org', '-days', str(days)], capture_output=True, text=True, timeout=60)
        if done.returncode: self.skipTest('this openssl does not make %s keys' % key[0])
        der = subprocess.run([OPENSSL, 'x509', '-in', base + '.pem', '-outform', 'DER'], capture_output=True, timeout=30, check=True).stdout
        return der, base

    def test_the_key_of_a_certificate_and_its_place_in_the_nist_dates(self):
        for key, name, status in ((('rsa', 'rsa_keygen_bits:2048'), 'RSA 2048', 'large'), (('rsa', 'rsa_keygen_bits:1024'), 'RSA 1024', 'weak'), (('rsa', 'rsa_keygen_bits:3072'), 'RSA 3072', 'large'),
                                  (('ec', 'ec_paramgen_curve:P-256'), 'ECDSA P-256', 'small'), (('ec', 'ec_paramgen_curve:P-384'), 'ECDSA P-384', 'large'),
                                  (('ec', 'ec_paramgen_curve:secp256k1'), 'ECDSA (other)', 'unlisted'), (('ed25519',), 'Ed25519', 'small'), (('ed448',), 'Ed448', 'large')):
            with self.subTest(name):
                found = check.certificate(self.make(*key)[0])
                self.assertEqual((found['key'], found['status']), (name, status)); self.assertRegex(found['not_after'], r'^20\d\d-\d\d-\d\d$')

    def test_a_post_quantum_certificate_is_recognized(self):
        self.assertEqual(check.certificate(self.make('mldsa65')[0])['key'], 'ML-DSA-65'); self.assertEqual(check.status('ML-DSA-65'), 'pqc')

    def test_the_expiry_date_is_the_certificate_s(self):
        import datetime
        expected = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=400)).date()
        found = datetime.date.fromisoformat(check.certificate(self.make('ed25519', days=400)[0])['not_after'])
        self.assertLessEqual(abs((found - expected).days), 1)

    def test_broken_certificates_raise_what_the_caller_expects(self):
        good, rng = self.make('ec', 'ec_paramgen_curve:P-256')[0], random.Random(314)
        for _ in range(400):
            bad = bytearray(good[:rng.randrange(len(good))] if rng.random() < .4 else good)
            for _ in range(rng.randrange(1, 4)):
                if bad: bad[rng.randrange(len(bad))] = rng.randrange(256)
            try: check.certificate(bytes(bad))
            except (ValueError, IndexError, TypeError): pass

    def serve(self, *options):
        """An `openssl s_server` on 127.0.0.1 with a self-signed certificate; its port."""
        _, base = self.make('ec', 'ec_paramgen_curve:P-256'); port = free_port()
        server = subprocess.Popen([OPENSSL, 's_server', '-accept', f'127.0.0.1:{port}', '-cert', base + '.pem', '-key', base + '.key', '-www', *options],
                                  stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(server.wait, 5); self.addCleanup(server.terminate)
        for _ in range(50):
            if server.poll() is not None: self.skipTest('this openssl does not serve with ' + ' '.join(options))
            try: socket.create_connection(('127.0.0.1', port), .2).close(); return port
            except OSError: time.sleep(.1)
        self.skipTest('openssl s_server did not start')

    def test_a_real_server_answers_the_hand_made_greeting(self):
        for options, result, group in ((('-groups', 'X25519MLKEM768'), 'hybrid', 'X25519MLKEM768'), (('-groups', 'X25519'), 'classical', 'X25519'),
                                       (('-groups', 'SecP256r1MLKEM768'), 'other_mlkem', 'SecP256r1MLKEM768'), (('-groups', 'P-384'), 'classical', 'P-384'), (('-tls1_2',), 'no_tls13', None),
                                       (('-groups', 'SecP384r1MLKEM1024'), 'other_mlkem', 'SecP384r1MLKEM1024'), (('-groups', 'MLKEM768'), 'other_mlkem', 'MLKEM768'),
                                       (('-groups', 'MLKEM1024'), 'other_mlkem', 'MLKEM1024'), (('-groups', 'MLKEM512'), 'other_mlkem', 'MLKEM512'),
                                       (('-groups', 'X25519MLKEM768:X25519'), 'hybrid', 'X25519MLKEM768'), (('-groups', 'X448'), 'classical', 'X448'),
                                       # As with the engine's greeting: a server that lists a pure group beside X25519 takes the X25519 key it was
                                       # sent; one that puts the pure group in a tuple of its own asks for it.
                                       (('-groups', 'MLKEM1024:X25519'), 'classical', 'X25519'), (('-groups', 'MLKEM1024/X25519'), 'other_mlkem', 'MLKEM1024')):
            with self.subTest(options):
                found = check.probe('www.example.org', '127.0.0.1', timeout=4, port=self.serve(*options))
                self.assertEqual((found['result'], found['group']), (result, group), found)

    def test_an_ordinary_handshake_reads_version_validity_and_key(self):
        found = check.handshake('www.example.org', '127.0.0.1', timeout=4, port=self.serve('-groups', 'X25519:P-256'))
        self.assertEqual(found['version'], 'TLSv1.3'); self.assertIs(found['valid'], False); self.assertEqual(found['error'], 'self_signed')
        self.assertEqual(found['certificate']['key'], 'ECDSA P-256')
        self.assertEqual(check.handshake('www.example.org', '127.0.0.1', timeout=4, port=self.serve('-tls1_2'))['version'], 'TLSv1.2')
        closed = check.handshake('www.example.org', '127.0.0.1', timeout=2, port=free_port())
        self.assertEqual((closed['version'], closed['error']), (None, 'connection'))


class Whole(unittest.TestCase):
    CERT = {'key': 'ECDSA P-256', 'status': 'small', 'not_after': '2027-02-26'}

    def run_check(self, version='TLSv1.3', valid=True, result='hybrid', addresses=('192.0.2.1',), dead=()):
        self.connected, self.asked = [], []
        def connect(host, address):
            self.connected.append(address)
            if address in dead: return {'version': None, 'valid': None, 'error': 'connection', 'certificate': None}
            return {'version': version, 'valid': valid, 'error': None if valid else 'expired', 'certificate': self.CERT}
        def ask(host, address): self.asked.append(address); return {'result': result, 'group': 'X25519MLKEM768' if result == 'hybrid' else 'X25519', 'detail': 'hello'}
        return check.check('www.example.org', resolve=lambda host: list(addresses), connect=connect, ask=ask)

    def test_how_the_observatory_would_count_the_site(self):
        for kwargs, counted in (({}, 'pqc'), ({'result': 'classical'}, 'no_pqc'), ({'result': 'no_tls13'}, 'no_pqc'), ({'result': 'other_mlkem'}, 'pqc'),
                                ({'result': 'inconclusive'}, 'not_conclusive'), ({'valid': False}, 'not_conclusive'), ({'version': 'TLSv1.2'}, 'no_pqc')):
            with self.subTest(kwargs): self.assertEqual(self.run_check(**kwargs)['observatory'], counted)

    def test_the_result_says_what_was_measured_and_nothing_else(self):
        r = self.run_check()
        self.assertEqual(set(r), {'domain', 'address', 'checked_at', 'tls', 'key_exchange', 'certificate', 'observatory'})
        self.assertEqual((r['domain'], r['address'], r['certificate'], r['tls']), ('www.example.org', '192.0.2.1', self.CERT, {'version': 'TLSv1.3', 'certificate_valid': True, 'certificate_error': None}))
        self.assertEqual(self.run_check(valid=False)['tls']['certificate_error'], 'expired'); json.dumps(r)

    def test_the_address_is_resolved_once_and_used_for_every_connection(self):
        r = self.run_check(addresses=('192.0.2.1', '192.0.2.2', '192.0.2.3'), dead=('192.0.2.1',))
        self.assertEqual((self.connected, self.asked, r['address']), (['192.0.2.1', '192.0.2.2'], ['192.0.2.2'], '192.0.2.2'))
        self.run_check(version='TLSv1.2'); self.assertEqual(self.asked, [])                    # no greeting for a site without TLS 1.3
        with self.assertRaises(check.Refused) as e: self.run_check(addresses=('192.0.2.1', '192.0.2.2', '192.0.2.3'), dead=('192.0.2.1', '192.0.2.2'))
        self.assertEqual(e.exception.code, 'unreachable'); self.assertEqual(self.connected, ['192.0.2.1', '192.0.2.2'])


class Limits(unittest.TestCase):
    def test_a_limit_counts_within_its_window_only(self):
        now = [0.0]; limit = service.Limiter(3, window=60, clock=lambda: now[0])
        self.assertEqual([limit.allow('a') for _ in range(4)], [True, True, True, False]); self.assertTrue(limit.allow('b'))
        now[0] = 59; self.assertFalse(limit.allow('a')); now[0] = 61; self.assertTrue(limit.allow('a'))

    def test_keys_nobody_asks_about_are_forgotten(self):
        now = [0.0]; limit = service.Limiter(3, window=60, clock=lambda: now[0])
        for i in range(5002): limit.allow(i)
        now[0] = 100; limit.allow('new'); self.assertLess(len(limit.events), 10)


class Record(unittest.TestCase):
    """The record of requests: who asked about which site and what happened. Never the key, never the result."""
    def setUp(self):
        import datetime
        self.dt = datetime; tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup); self.folder = pathlib.Path(tmp.name)
        self.now = [datetime.datetime(2026, 12, 31, 23, 59, 58, tzinfo=datetime.timezone.utc)]

    def journal(self, **kwargs): return service.Journal(self.folder, clock=lambda: self.now[0], **kwargs)

    def test_one_line_per_request_in_the_file_of_its_day(self):
        j = self.journal(); j.note('203.0.113.9', 'www.example.org', 'checked'); j.note('2001:db8::7', 'other.example.org', 'no-record')
        self.now[0] += self.dt.timedelta(seconds=5); j.note('203.0.113.9', 'www.example.org', 'failed:unreachable')
        self.assertEqual(sorted(f.name for f in self.folder.iterdir()), ['checks-2026-12-31.log', 'checks-2027-01-01.log'])
        self.assertEqual((self.folder / 'checks-2026-12-31.log').read_text(), '2026-12-31T23:59:58Z\t203.0.113.9\twww.example.org\tchecked\n2026-12-31T23:59:58Z\t2001:db8::7\tother.example.org\tno-record\n')
        self.assertEqual((self.folder / 'checks-2027-01-01.log').read_text(), '2027-01-01T00:00:03Z\t203.0.113.9\twww.example.org\tfailed:unreachable\n')
        self.assertEqual((self.folder / 'checks-2026-12-31.log').stat().st_mode & 0o777, 0o640)

    def test_what_is_older_than_twelve_months_is_deleted(self):
        self.assertEqual(service.KEEP_DAYS, 365)
        for name in ('checks-2025-12-30.log', 'checks-2025-12-31.log', 'checks-2026-01-01.log', 'checks-2026-12-30.log', 'notes.txt', 'checks-old.log'): (self.folder / name).write_text('x\n')
        self.journal().note('203.0.113.9', 'www.example.org', 'checked')
        self.assertEqual(sorted(f.name for f in self.folder.iterdir()), ['checks-2025-12-31.log', 'checks-2026-01-01.log', 'checks-2026-12-30.log', 'checks-2026-12-31.log', 'checks-old.log', 'notes.txt'])

    def test_a_flood_cannot_fill_the_disk_and_a_restart_does_not_reset_the_count(self):
        j = self.journal(cap=5)
        for i in range(9): j.note('203.0.113.9', 'www.example.org', 'limited')
        lines = (self.folder / 'checks-2026-12-31.log').read_text().splitlines()
        self.assertEqual(len(lines), 5); self.assertTrue(lines[-1].endswith('\tlog-full')); self.assertTrue(lines[-2].endswith('\tlimited'))
        again = self.journal(cap=5); again.note('203.0.113.9', 'www.example.org', 'checked')
        self.assertEqual(len((self.folder / 'checks-2026-12-31.log').read_text().splitlines()), 5)
        self.now[0] += self.dt.timedelta(days=1); again.note('203.0.113.9', 'www.example.org', 'checked')        # a new day starts a new count
        self.assertEqual((self.folder / 'checks-2027-01-01.log').read_text().count('\n'), 1)

    def test_without_a_folder_nothing_is_written_and_a_folder_that_fails_does_not_stop_the_service(self):
        service.Journal(None).note('203.0.113.9', 'www.example.org', 'checked'); self.assertEqual(list(self.folder.iterdir()), [])
        with contextlib.redirect_stderr(io.StringIO()) as err: service.Journal(self.folder / 'missing' / 'deeper', clock=lambda: self.now[0]).note('203.0.113.9', 'www.example.org', 'checked')
        self.assertIn('could not be written', err.getvalue()); self.assertNotIn('example.org', err.getvalue())


class Service(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup); self.folder = pathlib.Path(tmp.name)
        self.state = service.State(log=self.folder); self.calls = []
        self.state.verified = lambda domain, key: (self.calls.append(('verified', domain, key)), (domain == 'mine.example.org', 'authoritative'))[1]
        self.state.check = lambda domain: (self.calls.append(('check', domain)), {'domain': domain, 'key_exchange': {'result': 'hybrid'}})[1]
        old = service.STATE; service.STATE = self.state; self.addCleanup(setattr, service, 'STATE', old)
        self.server = service.ThreadingHTTPServer(('127.0.0.1', 0), service.Handler); self.server.daemon_threads = True; self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start(); self.addCleanup(self.server.server_close); self.addCleanup(self.server.shutdown)
        self.log = io.StringIO(); guard = contextlib.redirect_stderr(self.log); guard.__enter__(); self.addCleanup(guard.__exit__, None, None, None)

    def ask(self, method='POST', path='/check/api/run', body=None, headers=None, raw=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.port, timeout=10); self.addCleanup(conn.close)
        data = raw if raw is not None else json.dumps(body).encode() if body is not None else None
        conn.request(method, path, body=data, headers={'Content-Type': 'application/json', **(headers or {})} if method == 'POST' else (headers or {}))
        answer = conn.getresponse(); text = answer.read()
        return answer.status, (json.loads(text) if answer.getheader('Content-Type') == 'application/json' and text else text), answer

    def test_the_page_is_served_with_its_restrictions(self):
        status, text, answer = self.ask('GET', '/check/')
        self.assertEqual(status, 200); self.assertIn(b'<script src="app.js"></script>', text); self.assertEqual(answer.getheader('Content-Type'), 'text/html; charset=utf-8')
        policy = answer.getheader('Content-Security-Policy')
        for part in ("default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "form-action 'none'", "frame-ancestors 'none'"): self.assertIn(part, policy)
        self.assertEqual(answer.getheader('Cache-Control'), 'no-store, no-transform'); self.assertEqual(answer.getheader('Referrer-Policy'), 'no-referrer')
        self.assertEqual(self.ask('GET', '/check/app.js')[0], 200); self.assertEqual(self.ask('GET', '/check/style.css')[0], 200)
        self.assertEqual(self.ask('GET', '/')[0], 302); self.assertEqual(self.ask('HEAD', '/check/')[1], b'')
        for path in ('/check/service.py', '/check/../service.py', '/check/api/run', '/check/index.html', '/etc/passwd', '/check/x?lang=es'): self.assertEqual(self.ask('GET', path)[0], 404, path)
        self.assertEqual(self.ask('GET', '/check/?lang=es')[0], 200)                          # the language travels in the query

    def test_without_the_record_the_site_is_not_touched(self):
        status, body, _ = self.ask(body={'domain': 'other.example.org', 'key': KEY})
        name, value = check.record('other.example.org', KEY)
        self.assertEqual((status, body), (403, {'error': 'not_verified', 'dns': 'authoritative', 'record': {'name': name, 'value': value}}))
        self.assertEqual(self.calls, [('verified', 'other.example.org', KEY)])

    def test_with_the_record_the_result_comes_back(self):
        status, body, _ = self.ask(body={'domain': 'Mine.Example.org.', 'key': KEY}, headers={'Sec-Fetch-Site': 'same-origin', 'Origin': f'http://127.0.0.1:{self.port}'})
        self.assertEqual(status, 200); self.assertEqual(body, {'domain': 'mine.example.org', 'key_exchange': {'result': 'hybrid'}, 'dns': 'authoritative'})
        self.assertEqual(self.calls, [('verified', 'mine.example.org', KEY), ('check', 'mine.example.org')])

    def test_requests_that_are_not_the_page_s_are_refused_before_any_dns(self):
        good = {'domain': 'mine.example.org', 'key': KEY}
        for expected, kwargs in ((403, {'body': good, 'headers': {'Sec-Fetch-Site': 'cross-site'}}), (403, {'body': good, 'headers': {'Sec-Fetch-Site': 'same-site'}}),
                                 (403, {'body': good, 'headers': {'Origin': 'https://elsewhere.example'}}), (415, {'body': good, 'headers': {'Content-Type': 'text/plain'}}),
                                 (415, {'body': good, 'headers': {'Content-Type': 'application/x-www-form-urlencoded'}}), (413, {'raw': b'{"domain":"' + b'a' * 600 + b'"}'}),
                                 (400, {'raw': b'not json'}), (400, {'raw': b'[1,2]'}), (400, {'raw': b'\xff\xfe'}), (400, {'body': {'domain': 'mine.example.org'}}),
                                 (400, {'body': {**good, 'port': 8443}}), (400, {'body': {'domain': '127.0.0.1', 'key': KEY}}), (400, {'body': {'domain': 'localhost', 'key': KEY}}),
                                 (400, {'body': {'domain': ['mine.example.org'], 'key': KEY}}), (400, {'body': {'domain': 'mine.example.org', 'key': 'short'}}),
                                 (400, {'body': {'domain': 'mine.example.org', 'key': 5}}), (404, {'path': '/check/api/other', 'body': good}), (404, {'path': '/check/', 'body': good})):
            with self.subTest(kwargs): self.assertEqual(self.ask(**kwargs)[0], expected)
        self.assertEqual(self.calls, [])

    def test_the_limits_hold(self):
        for i in range(service.MAX_DOMAIN): self.assertEqual(self.ask(body={'domain': 'other.example.org', 'key': KEY})[0], 403)
        self.assertEqual(self.ask(body={'domain': 'other.example.org', 'key': KEY})[:2], (429, {'error': 'rate_limited'}))
        self.assertEqual(self.ask(body={'domain': 'another.example.org', 'key': KEY})[0], 403)             # another site is not affected
        for i in range(service.MAX_CLIENT): self.state.client.allow('127.0.0.1')
        self.assertEqual(self.ask(body={'domain': 'third.example.org', 'key': KEY})[0], 429)
        self.assertEqual(len(self.calls), service.MAX_DOMAIN + 1)

    def test_the_visitor_is_the_one_the_web_server_names(self):
        for i in range(service.MAX_CLIENT): self.state.client.allow('203.0.113.9')
        self.assertEqual(self.ask(body={'domain': 'other.example.org', 'key': KEY}, headers={'X-Real-IP': '203.0.113.9'})[0], 429)
        self.assertEqual(self.ask(body={'domain': 'other.example.org', 'key': KEY}, headers={'X-Real-IP': '203.0.113.10'})[0], 403)

    def test_no_more_than_two_checks_at_once(self):
        self.assertTrue(self.state.slots.acquire(blocking=False)); self.assertTrue(self.state.slots.acquire(blocking=False))
        self.assertEqual(self.ask(body={'domain': 'mine.example.org', 'key': KEY})[:2], (503, {'error': 'busy'})); self.assertEqual(self.calls, [])
        self.state.slots.release(); self.assertEqual(self.ask(body={'domain': 'mine.example.org', 'key': KEY})[0], 200)
        self.assertTrue(self.state.slots.acquire(blocking=False)); self.state.slots.release(); self.state.slots.release()      # the slot was given back

    def test_a_failure_inside_does_not_reach_the_visitor(self):
        def refuse(domain): raise check.Refused('unreachable', 'secret detail')
        def crash(domain): raise RuntimeError('secret detail')
        self.state.check = refuse; self.assertEqual(self.ask(body={'domain': 'mine.example.org', 'key': KEY})[:2], (502, {'error': 'unreachable'}))
        self.state.check = crash; self.assertEqual(self.ask(body={'domain': 'mine.example.org', 'key': KEY})[:2], (500, {'error': 'internal'}))
        def no_dns(domain, key): raise check.Refused('dns_unavailable')
        self.state.verified = no_dns; self.assertEqual(self.ask(body={'domain': 'mine.example.org', 'key': KEY})[:2], (502, {'error': 'dns_unavailable'}))
        self.assertTrue(self.state.slots.acquire(blocking=False)); self.assertTrue(self.state.slots.acquire(blocking=False))

    def record(self): return [line.split('\t')[1:] for f in sorted(self.folder.iterdir()) for line in f.read_text().splitlines()]

    def test_each_request_is_recorded_with_visitor_site_and_outcome_and_nothing_else(self):
        self.state.check = lambda domain: {'domain': domain, 'address': '192.0.2.44', 'key_exchange': {'result': 'hybrid', 'group': 'X25519MLKEM768'}, 'certificate': {'key': 'ECDSA P-256'}}
        self.ask(body={'domain': 'mine.example.org', 'key': KEY}, headers={'X-Real-IP': '203.0.113.9'})
        self.ask(body={'domain': 'other.example.org', 'key': KEY}, headers={'X-Real-IP': '2001:db8::7'})
        def refuse(domain): raise check.Refused('unreachable', 'detail')
        self.state.check = refuse; self.ask(body={'domain': 'mine.example.org', 'key': KEY}, headers={'X-Real-IP': '203.0.113.9'})
        self.state.slots.acquire(); self.state.slots.acquire(); self.ask(body={'domain': 'mine.example.org', 'key': KEY}, headers={'X-Real-IP': '203.0.113.9'}); self.state.slots.release(); self.state.slots.release()
        for i in range(service.MAX_CLIENT): self.state.client.allow('203.0.113.50')
        self.ask(body={'domain': 'mine.example.org', 'key': KEY}, headers={'X-Real-IP': '203.0.113.50'})
        self.assertEqual(self.record(), [['203.0.113.9', 'mine.example.org', 'checked'], ['2001:db8::7', 'other.example.org', 'no-record'], ['203.0.113.9', 'mine.example.org', 'failed:unreachable'],
                                         ['203.0.113.9', 'mine.example.org', 'busy'], ['203.0.113.50', 'mine.example.org', 'limited']])
        text = ''.join(f.read_text() for f in self.folder.iterdir())
        for secret in (KEY, 'qmonitor-check=', 'hybrid', 'X25519', 'ECDSA', '192.0.2.44', 'detail'): self.assertNotIn(secret, text)
        self.assertRegex(text.splitlines()[0], r'^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ\t203\.0\.113\.9\tmine\.example\.org\tchecked$')

    def test_requests_that_name_no_valid_site_are_not_recorded(self):
        for kwargs in ({'raw': b'not json'}, {'body': {'domain': '127.0.0.1', 'key': KEY}}, {'body': {'domain': 'mine.example.org', 'key': 'short'}}, {'body': {'domain': 'mine.example.org', 'key': KEY}, 'headers': {'Sec-Fetch-Site': 'cross-site'}}):
            self.ask(**kwargs)
        self.ask('GET', '/check/'); self.assertEqual(self.record(), [])

    def test_only_an_address_is_taken_from_the_web_server_s_header(self):
        for sent in ('not an address', '203.0.113.9\tinjected', '203.0.113.9, 10.0.0.1', '', ' 203.0.113.77 '):
            self.ask(body={'domain': 'other.example.org', 'key': KEY}, headers={'X-Real-IP': sent} if sent else {})
        self.assertEqual([r[0] for r in self.record()], ['127.0.0.1', '127.0.0.1', '127.0.0.1', '127.0.0.1', '203.0.113.77'])

    def test_the_output_of_the_service_never_carries_the_site_or_the_key(self):
        self.ask(body={'domain': 'mine.example.org', 'key': KEY}); self.ask(body={'domain': 'other.example.org', 'key': KEY})
        self.ask('GET', '/check/mine.example.org'); self.ask('GET', '/check/?d=mine.example.org&k=' + KEY); self.ask('GET', '/check/')
        time.sleep(.1); log = self.log.getvalue()
        self.assertIn('POST /check/api/run 200', log); self.assertIn('POST /check/api/run 403', log); self.assertEqual(log.count('GET /check/ 200'), 2); self.assertIn('GET - 404', log)
        for secret in ('example.org', KEY, 'qmonitor-check='): self.assertNotIn(secret, log)


class Page(unittest.TestCase):
    html = (HERE / 'page/index.html').read_text(); js = (HERE / 'page/app.js').read_text(); css = (HERE / 'page/style.css').read_text()

    def texts(self):
        node = shutil.which('node')
        if not node: self.skipTest('no node program')
        block = self.js[self.js.index('const T = {'):self.js.index('\n};', self.js.index('const T = {')) + 3]
        return json.loads(subprocess.run([node, '-e', block + 'process.stdout.write(JSON.stringify(T))'], capture_output=True, text=True, timeout=30, check=True).stdout)

    def test_every_text_exists_in_the_three_languages(self):
        T = self.texts()
        for key, value in T.items():
            self.assertEqual(len(value), 3, key); self.assertTrue(all(isinstance(v, str) and v.strip() for v in value), key)
            self.assertEqual(len({tuple(sorted(set(re.findall(r'\{\d\}', v)))) for v in value}), 1, key)            # the same values in each language
        used = set(re.findall(r'data-t="(\w+)"', self.html)) | set(re.findall(r"\bt\('(\w+)'", self.js)) | set(re.findall(r"key: '(\w+)'", self.js))
        self.assertFalse(used - set(T), used - set(T))
        states = re.findall(r"\['(?:good|warn|none)', '.', '(\w+)'\]", self.js); self.assertGreater(len(states), 12)
        for key in states: self.assertIn(key, T); self.assertIn(key + 'Text', T)                 # each state has its label and its explanation
        # 2026-12-31 (operator's request): a state that asks for something tells the next step. A next step belongs to a state
        # of the page; the states left without one are those where there is nothing for the reader to do.
        steps = {key[:-4] for key in T if key.endswith('Next')}; self.assertFalse(steps - set(states) - {'tlsInvalid'}, steps - set(states))
        asking = set(re.findall(r"\['warn', '!', '(\w+)'\]", self.js)) | {'tlsInvalid', 'kexNone', 'sigUnlisted'}
        self.assertEqual(asking - steps, {'obsNo', 'lifeEarly'}); self.assertFalse(steps & {'kexHybrid', 'sigPqc', 'lifeGood', 'planOk', 'planIn', 'obsPqc'})
        self.assertIn("if (next) { const p = E('p', undefined, 'next'); p.append(E('b', t('next')), ` ${next}`); row.append(p); }", self.js)
        # What the service and the check can answer has its text.
        for code in ('rate_limited', 'busy', 'no_address', 'no_public_address', 'unreachable', 'dns_unavailable', 'invalid_domain', 'failed', 'not_valid', *check.INVALID.values()): self.assertIn(code, T)

    def test_the_page_handles_every_result_the_check_can_give(self):
        for word in ('hybrid:', 'other_mlkem:', 'classical:', 'no_tls13:', 'pqc:', 'small:', 'large:', 'weak:', 'no_pqc:'): self.assertIn(word, self.js)
        for word in ('other_hybrid', 'uncertain', 'obsMaybe'): self.assertNotIn(word, self.js)                  # since engine 0.9.22 any group with ML-KEM is PQC: nothing is «uncertain»
        self.assertEqual({check.status(k) for k in ('ML-DSA-65', 'ECDSA P-256', 'Ed25519', 'ECDSA P-384', 'RSA 2048', 'RSA 1024', 'DSA', 'other')}, {'pqc', 'small', 'large', 'weak', 'unlisted'})

    def test_the_page_keeps_nothing_and_loads_nothing_from_elsewhere(self):
        for banned in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'localStorage', 'sessionStorage', 'indexedDB', 'cookie', 'sendBeacon', 'XMLHttpRequest', 'WebSocket', 'import('):
            self.assertNotIn(banned, self.js, banned)
        self.assertEqual(re.findall(r"fetch\('([^']+)'", self.js), ['api/run', '../qmonitor-tls-aggregates.json']); self.assertEqual(self.js.count('fetch('), 2)
        self.assertEqual(self.js.count("method: 'POST'"), 1); self.assertIn("JSON.stringify({domain: state.domain, key: state.key})", self.js)
        self.assertEqual(sorted(set(re.findall(r'(?:src|href)="([^"]+)"', self.html))), ['../', 'app.js', 'https://i-314.com', 'mailto:contact@i-314.com?subject=Q-MONITOR-314', 'style.css'])
        for banned in ('<form', '<iframe', '<img', ' style="', ' onclick', 'javascript:', '<script>'): self.assertNotIn(banned, self.html)
        self.assertEqual(self.html.count('<footer class="bottom"><a class="i314" href="https://i-314.com" target="_blank" rel="noopener noreferrer" title="i-314.com"><svg viewBox="0 0 100 100" aria-hidden="true" focusable="false">'), 1)   # the mark of I-314, linking to its site
        self.assertIn('a.i314{', self.css)
        self.assertNotIn('url(', self.css); self.assertNotIn('@import', self.css)
        self.assertIn('main{width:92%;', self.css)                                          # the page takes 92% of the screen (operator's request)

    def test_the_page_names_no_institution_of_the_catalogue(self):
        # The same guard as the dashboard: a word of the page that is also the name of a catalogued institution would stop an edition.
        folder = HERE.parent / 'public-edition'
        if not (folder / 'generate.py').is_file(): self.skipTest('the dashboard generator is not here')
        sys.path.insert(0, str(folder)); import generate
        try: generate.require_clean({'check/index.html': self.html, 'check/app.js': self.js, 'check/style.css': self.css})
        except FileNotFoundError: self.skipTest('the catalogue is not here')        # a copy of the code without the private catalogue

    def test_the_page_tells_what_the_service_records(self):
        T = self.texts()
        for told, kept in ((T['about4'][0], ('date and time', 'IP address', 'name of the site', 'whether the check was made', 'neither the key nor what your site negotiates')),
                           (T['about5'][0], ('security', 'prevent abuse', 'deletes it after 12 months', 'contact@i-314.com'))):
            for words in kept: self.assertIn(words, told)
        self.assertEqual(service.KEEP_DAYS, 365)                                             # the 12 months of the text
        for lang in range(3):
            self.assertIn('12', T['about5'][lang]); self.assertIn('IP', T['about4'][lang]); self.assertIn('contact@i-314.com', T['about5'][lang])
        self.assertNotIn('noindex', self.html)

    def test_the_page_says_the_certificate_stays_in_the_browser(self):
        T = self.texts()
        for key, words in (('certLead', ('read in your browser', 'not sent to any server', 'not stored')), ('about7', ('read in your browser', 'not sent to our server', 'nothing about it is recorded')),
                           ('certNote', ('does not verify who issued it', 'not the verified measurement', 'Nothing was sent or stored')), ('certPrivate', ('private key', 'did not leave your browser', 'emptied'))):
            for w in words: self.assertIn(w, T[key][0], key)
        for key in ('certLead', 'about7'):
            self.assertIn('navegador', T[key][1]); self.assertIn('navegador', T[key][2])
        self.assertEqual(self.html.count('data-t="about7"'), 1); self.assertEqual(self.html.count('<textarea id="certText"'), 1); self.assertEqual(self.html.count('type="file"'), 1)
        self.assertNotIn('name=', self.html.split('<section class="panel" id="cert">')[1].split('</section>')[0])    # no field has a name: there is no form to send

    def test_the_page_says_that_examples_and_sums_stay_in_the_browser(self):
        T = self.texts()
        for key, words in (('about8', ('run in your browser', 'is not sent')), ('planNote', ('Mosca', 'not a forecast', 'made in your browser', 'not sent or stored')),
                           ('exampleNote', ('Example', 'not the measurement of any site', 'Nothing was sent')), ('certExampleNote', ('Example', 'not a real certificate', 'Nothing was sent'))):
            for w in words: self.assertIn(w, T[key][0], key)
        for key in ('about8', 'planNote'): self.assertIn('navegador', T[key][1]); self.assertIn('navegador', T[key][2])
        self.assertEqual(self.html.count('data-t="about8"'), 1); plan = self.html.split('<section class="panel" id="plan">')[1].split('</section>')[0]
        self.assertNotIn('name=', plan); self.assertEqual(len(re.findall(r'<input id="plan[YX]|<input id="planOwn|<select id="planZ"', plan)), 4)
        # No break date of our own: the only dates are the ones of the dashboard, or the year the visitor writes.
        self.assertNotRegex(' '.join(T['planNote'] + T['planLead'] + T['planOutText']), r'20[2-9]\d')

    def test_the_dates_of_the_calculator_are_the_ones_of_the_dashboard(self):
        T = self.texts(); dates = dict(re.findall(r"\['(\w+)', '(\d{4}-\d\d-\d\d)'\]", SUMS))
        self.assertEqual(dates, {'nist27': '2027-12-31', 'nist32': '2032-12-31', 'eu30': '2030-12-31', 'eu35': '2035-12-31', 'uk31': '2031-01-01', 'uk35': '2035-01-01', 'ca31': '2031-12-31', 'ca35': '2035-12-31'})
        said = {'nist27': '31 Dec 2027', 'nist32': '31 Dec 2032', 'eu30': '31 Dec 2030', 'eu35': '31 Dec 2035', 'uk31': '1 Jan 2031', 'uk35': '2035', 'ca31': 'end of 2031', 'ca35': 'end of 2035'}
        for key, words in said.items():
            self.assertIn(words, T[key][0], key); self.assertIn(dates[key][:4], T[key][1]); self.assertIn(dates[key][:4], T[key][2])
        self.assertIn('counted from its first day', T['planHint'][0])                    # how a year without a day is read
        board = HERE.parent / 'public-edition/assets/index.html'
        if not board.is_file(): self.skipTest('the dashboard is not here')
        block = board.read_text().split('<div class="method-grid terms dates" lang="en">', 1)[1].split('\n</div>', 1)[0]
        for words in ('<dt>31 Dec 2027</dt>', '<dt>31 Dec 2032</dt>', '<dt>31 Dec 2030</dt>', '<dt>31 Dec 2035</dt>', '<dt>2031</dt>', '<dt>2035</dt>', '<dt>End of 2031</dt>', '<dt>End of 2035</dt>'): self.assertIn(words, block)
        self.assertIn('by 1 January 2031', board.read_text())                            # the day the United Kingdom's date is counted to

    def test_the_page_says_it_is_for_your_own_domains_and_why_the_record_is_asked(self):
        # Asked by the operator on 2026-12-31, after visitors typed the name of a site that was not theirs: said at the
        # top, under the field, where the record is asked for, and when the record is not found (either answer of the DNS).
        for words in ('This tool analyses your own domains, not those of third parties: that is why it asks for a TXT record', 'La herramienta analiza dominios propios, no de terceros: por eso pide un registro TXT',
                      'A ferramenta analisa domínios próprios, não de terceiros: por isso pede um registro TXT', 'it has to be a domain of yours', 'tiene que ser un dominio suyo', 'tem de ser um domínio seu',
                      'the site of a third party is neither contacted nor analysed', 'el sitio de un tercero no se contacta ni se analiza', 'o site de um terceiro não é contatado nem analisado'): self.assertEqual(self.js.count(words), 1, words)
        for words in ('If the domain is not yours, this tool cannot analyse it.', 'Si el dominio no es suyo, esta herramienta no puede analizarlo.', 'Se o domínio não é seu, esta ferramenta não pode analisá-lo.'): self.assertEqual(self.js.count(words), 2, words)

    def test_a_printed_result_is_the_result_alone_and_dark_on_white(self):
        self.assertEqual(sorted(re.findall(r'<button type="button" class="ghost" data-print="(\w+)" data-t="print"></button>', self.html)), ['certResult', 'planResult', 'result'])
        paper = self.css[self.css.index('@media print{'):]
        for rule in ('--bg:#fff', '--ink:#14161a', 'body[data-print="result"] main>:not(#result),', 'body[data-print="certResult"] main>:not(#cert),',
                     'body[data-print="planResult"] main>:not(#plan){', '.top,button,#embed,.actions,', '.finding{break-inside:avoid;'): self.assertIn(rule, paper)
        # One sheet, upright or sideways: two cards abreast whatever the paper, no block cut by the end of the page, and
        # the line that says where and when it was printed closing the sheet inside the footer, never alone on a new one.
        for rule in ('#findings,#certFindings,#planFindings{grid-template-columns:repeat(2,minmax(0,1fr));', 'h2,h3{break-after:avoid}', '#compare,#certCompare,#certNotes,.note,.msg,li{break-inside:avoid}',
                     '.printonly{display:inline}', 'break-before:avoid;break-inside:avoid}', 'print-color-adjust:exact'): self.assertIn(rule, paper)
        self.assertNotIn('@page', self.css)                                               # paper and orientation stay the reader's choice
        self.assertIn('.printonly{display:none}', self.css[:self.css.index('@media print{')]); self.assertEqual(self.html.count('id="printLine"'), 1)
        self.assertIn('</a><p class="printonly" id="printLine"></p> © I-314 S.A.</footer>', self.html)
        # The address of the page carries the key of a check and browsers print the address: it is taken off first.
        self.assertIn("function paper(which) { toPrint = which; bare(); setTimeout(() => window.print(), 80); }", self.js)
        self.assertIn("history.replaceState(null, '', location.pathname + location.search)", self.js); self.assertEqual(self.js.count('window.print()'), 1)

    def test_the_page_and_the_service_agree_on_names(self):
        self.assertIn(check.HOST.pattern.replace(r'\Z', '$'), self.js); self.assertIn(check.KEY.pattern, self.js)
        self.assertIn('`qmonitor-check:v1:${domain}:${key}`', self.js); self.assertIn("`_qmonitor-check.${domain}`", self.js); self.assertIn("'qmonitor-check=' +", self.js)

    def test_the_browser_shows_the_record_the_service_looks_for(self):
        browser = shutil.which('chromium') or shutil.which('chromium-browser') or shutil.which('google-chrome')
        if not browser: self.skipTest('no browser program')
        server = service.ThreadingHTTPServer(('127.0.0.1', 0), service.Handler); server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start(); self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        with tempfile.TemporaryDirectory() as profile, contextlib.redirect_stderr(io.StringIO()):
            dom = subprocess.run([browser, '--headless=new', '--no-sandbox', '--disable-gpu', f'--user-data-dir={profile}', '--virtual-time-budget=6000', '--dump-dom',
                                  f'http://127.0.0.1:{server.server_address[1]}/check/?lang=es#d=WWW.Example.org&k={KEY}'], capture_output=True, text=True, timeout=90).stdout
        name, value = check.record('www.example.org', KEY)
        self.assertIn(f'<code id="recName">{name}</code>', dom); self.assertIn(f'<code id="recValue">{value}</code>', dom)
        self.assertIn('<html lang="es">', dom); self.assertIn('2 · Demuestre que es suyo', dom); self.assertIn('<section class="panel" id="result" hidden="">', dom)
        self.assertNotRegex(dom, r'id="step2" hidden')


def read(texts):
    """readCertificate() of the page for each text, run by node."""
    done = subprocess.run([NODE, '-e', PURE + "\nlet s='';process.stdin.on('data',d=>s+=d).on('end',()=>process.stdout.write(JSON.stringify(JSON.parse(s).map(readCertificate))))"],
                          input=json.dumps(texts), capture_output=True, text=True, timeout=120)
    if done.returncode: raise AssertionError(done.stderr[-2000:])
    return json.loads(done.stdout)


class Maker:        # certificates made here with openssl, for the reader of the page
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.TemporaryDirectory(); cls.addClassCleanup(cls.dir.cleanup); cls.n = 0

    def make(self, *key, subj='/CN=www.example.org', ext=('subjectAltName=DNS:www.example.org',), more=()):
        """A self-signed certificate: (PEM text, DER bytes, path of its private key)."""
        type(self).n += 1; base = os.path.join(self.dir.name, 'c%d' % self.n)
        done = subprocess.run([OPENSSL, 'req', '-x509', '-newkey', key[0], *sum((['-pkeyopt', o] for o in key[1:]), []), '-nodes', '-keyout', base + '.key', '-out', base + '.pem',
                               '-subj', subj, *sum((['-addext', e] for e in ext), []), '-days', '30', *more], capture_output=True, text=True, timeout=60)
        if done.returncode: self.skipTest('this openssl does not make that certificate: ' + done.stderr.strip()[-120:])
        der = subprocess.run([OPENSSL, 'x509', '-in', base + '.pem', '-outform', 'DER'], capture_output=True, timeout=30, check=True).stdout
        return pathlib.Path(base + '.pem').read_text(), der, base + '.key'


@unittest.skipUnless(NODE and OPENSSL, 'node and openssl are needed')
class PastedCertificate(Maker, unittest.TestCase):
    """The certificate of an internal system, read by the page itself (app.js, between its `certificate` marks)."""
    def test_the_browser_reads_what_the_service_reads(self):
        made = []
        for key in (('rsa', 'rsa_keygen_bits:2048'), ('rsa', 'rsa_keygen_bits:1024'), ('rsa', 'rsa_keygen_bits:3072'), ('rsa', 'rsa_keygen_bits:4096'), ('ec', 'ec_paramgen_curve:P-256'),
                    ('ec', 'ec_paramgen_curve:P-384'), ('ec', 'ec_paramgen_curve:P-521'), ('ec', 'ec_paramgen_curve:secp256k1'), ('ed25519',), ('ed448',), ('mldsa44',), ('mldsa65',), ('mldsa87',)):
            try: made.append((key, *self.make(*key)[:2]))
            except unittest.SkipTest: pass
        self.assertGreaterEqual(len(made), 8)
        for (key, pem, der), found in zip(made, read([m[1] for m in made])):
            with self.subTest(key):
                theirs = check.certificate(der); mine = found['info']
                self.assertEqual((mine['key'], mine['status'], mine['not_after'][:10]), (theirs['key'], theirs['status'], theirs['not_after']))
                self.assertEqual(mine['names'], ['www.example.org']); self.assertTrue(mine['self_signed']); self.assertEqual(found['count'], 1)
                self.assertRegex(mine['not_before'], r'^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ$'); self.assertLess(mine['not_before'], mine['not_after'])
        self.assertIn('pqc', {f['info']['status'] for f in read([m[1] for m in made])} | ({'pqc'} if not any(k[0].startswith('mldsa') for k, *_ in made) else set()))

    def test_the_names_are_the_listed_ones_and_the_common_name_only_without_them(self):
        many = self.make('ed25519', subj='/CN=ignored.example.org', ext=('subjectAltName=DNS:intranet.example.org,DNS:*.corp.example.org,IP:192.0.2.7,DNS:a.example.org,DNS:b.example.org,DNS:c.example.org',))[0]
        none = self.make('ed25519', subj='/O=Example/CN=erp.example.org', ext=())[0]
        nameless = self.make('ed25519', subj='/O=Example', ext=())[0]
        a, b, c = read([many, none, nameless])
        self.assertEqual(a['info']['names'], ['intranet.example.org', '*.corp.example.org', 'a.example.org', 'b.example.org', 'c.example.org'])      # the IP address is not a name
        self.assertEqual(b['info']['names'], ['erp.example.org']); self.assertEqual(c['info']['names'], [])

    def test_a_name_cannot_carry_what_hides_or_reorders_text(self):
        odd = self.make('ed25519', subj='/CN=a\u202eb\u200bc d.example.org', ext=(), more=('-utf8',))[0]
        self.assertEqual(read([odd])[0]['info']['names'], ['abcd.example.org'])

    def test_an_authority_and_a_self_signed_certificate_are_told_apart(self):
        # `openssl req -x509` marks its certificate as an authority's by default, as many self-signed internal ones are.
        own = read([self.make('ed25519')[0]])[0]['info']; self.assertTrue(own['self_signed'] and own['authority'])
        leaf = read([self.make('ed25519', ext=('subjectAltName=DNS:www.example.org', 'basicConstraints=critical,CA:FALSE'))[0]])[0]['info']
        self.assertTrue(leaf['self_signed']); self.assertFalse(leaf['authority'])

    def test_the_dates_are_the_certificate_s(self):
        old = self.make('ed25519', more=('-not_before', '20200102030405Z', '-not_after', '20210102030405Z'))[0]
        info = read([old])[0]['info']; self.assertEqual((info['not_before'], info['not_after']), ('2020-01-02T03:04:05Z', '2021-01-02T03:04:05Z'))

    def test_a_private_key_is_refused_before_anything_else(self):
        pem, _, key = self.make('ec', 'ec_paramgen_curve:P-256'); secret = pathlib.Path(key).read_text()
        self.assertIn('PRIVATE KEY-----', secret)
        # The first line of each kind of private key, put together here: this file carries no key and not even the mark of one.
        marks = ['-----BEGIN %sPRIVATE KEY-----\nAAAA' % kind for kind in ('', 'RSA ', 'EC ', 'ENCRYPTED ', 'OPENSSH ')]
        for text in (secret, pem + secret, secret + pem, *marks, 'x' * 500000 + secret):
            self.assertEqual(read([text])[0], {'error': 'certPrivate'})

    def test_what_is_not_a_certificate_gets_its_message_and_never_an_exception(self):
        pem, der, key = self.make('ec', 'ec_paramgen_curve:P-256'); body = pem.split('-----')[2]
        request = subprocess.run([OPENSSL, 'req', '-new', '-key', key, '-subj', '/CN=x'], capture_output=True, text=True, timeout=30, check=True).stdout
        public = subprocess.run([OPENSSL, 'pkey', '-in', key, '-pubout'], capture_output=True, text=True, timeout=30, check=True).stdout
        for text in ('', 'hello', request, public, body, '-----BEGIN CERTIFICATE-----\n' + body, '<script>alert(1)</script>'): self.assertEqual(read([text])[0], {'error': 'certNone'}, text[:40])
        for text in ('-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----', '-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----', '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----',
                     pem.replace(body, body[:len(body) // 2]), '-----BEGIN CERTIFICATE-----\n' + public.split('-----')[2] + '-----END CERTIFICATE-----'):
            self.assertEqual(read([text])[0], {'error': 'certNone'} if '%%%' in text else {'error': 'certBroken'}, text[:60])
        import base64
        self.assertEqual(read(['-----BEGIN CERTIFICATE-----\n' + base64.b64encode(b'\x30\x83\x01\x86\xa1' + bytes(100001)).decode() + '\n-----END CERTIFICATE-----'])[0], {'error': 'certBig'})
        self.assertEqual(read(['x' * 400001])[0], {'error': 'certBig'})
        self.assertEqual(read([pem + '\n' + pem + '\nnotes'])[0]['count'], 2)                      # a chain: the first one is read

    def test_damaged_certificates_never_break_the_reader(self):
        import base64
        good, rng, texts = self.make('rsa', 'rsa_keygen_bits:2048')[1], random.Random(314), []
        for _ in range(600):
            bad = bytearray(good[:rng.randrange(len(good))] if rng.random() < .4 else good)
            for _ in range(rng.randrange(1, 4)):
                if bad: bad[rng.randrange(len(bad))] = rng.randrange(256)
            texts.append('-----BEGIN CERTIFICATE-----\n' + base64.b64encode(bytes(bad)).decode() + '\n-----END CERTIFICATE-----')
        found = read(texts); self.assertEqual(len(found), 600)
        for f in found:
            self.assertTrue(f.get('error') == 'certBroken' or set(f) == {'info', 'count'}, f)
            if 'info' in f: self.assertEqual(set(f['info']), {'key', 'status', 'not_before', 'not_after', 'names', 'authority', 'self_signed'})
        self.assertGreater(sum('error' in f for f in found), 200)

    def test_the_reader_touches_neither_the_page_nor_the_network(self):
        for word in ('fetch', 'document', '$(', 'state', 'location', 'navigator', 'XMLHttpRequest', 'WebSocket', 'postMessage', 'console'): self.assertNotIn(word, PURE, word)
        after = JS[JS.index('// <<< certificate'):]
        for name in ('certShow', 'certRun', 'certFile', 'certFindings', 'certCompare', 'certPaint'):                 # what draws it sends nothing either
            body = after[after.index('function ' + name):]; body = body[:body.index('\n}\n') if '\n}\n' in body[:4000] and not body.split('\n', 1)[0].rstrip().endswith('}') else body.index('\n')]
            for word in ('fetch', 'XMLHttpRequest', 'sendBeacon', 'WebSocket', 'location', 'history'): self.assertNotIn(word, body, (name, word))
        self.assertEqual(JS.count('fetch('), 2)
        # The one request with data carries the site and its key; from the badge's own button it also says that a badge is asked for. Nothing else.
        self.assertIn("body: embed ? JSON.stringify({domain: state.domain, key: state.key, badge: true}) : JSON.stringify({domain: state.domain, key: state.key})", JS)


class Driven:        # the page in a headless browser, served here with the restrictions of the service
    def drive(self, script, lang='es', address='', paper=None):
        """The page in a headless browser, with `script` run after the page's own; the DOM and every request the server got.
        With `paper` (a size for @page) the page is printed on it instead, and the number of sheets comes in place of the DOM."""
        seen, files = [], {'/check/': ((PAGE / 'index.html').read_text().replace('<script src="app.js"></script>', '<script src="app.js"></script><script src="drive.js"></script>'), 'text/html; charset=utf-8'),
                           '/check/app.js': (JS, 'text/javascript; charset=utf-8'), '/check/style.css': ((PAGE / 'style.css').read_text() + (f'@page{{size:{paper}}}' if paper else ''), 'text/css; charset=utf-8'), '/check/drive.js': (script, 'text/javascript; charset=utf-8'),
                           '/qmonitor-tls-aggregates.json': (json.dumps({'infra': {'shared': {'pqc': 3, 'valid': 4}, 'other': {'pqc': 1, 'valid': 4}}, 'algorithms': {'signature': {'rsa_pss_rsae_sha256': 7, 'ecdsa_secp256r1_sha256': 1}},
                                                                         'country': {}, 'sector': {}, 'countries': {}, 'cut_utc': '2026-12-31T13:51:00Z', 'minimum': 5, 'low_coverage_pct': 40}), 'application/json')}

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def answer(self):
                size = int(self.headers.get('Content-Length') or 0); seen.append((self.command, self.path, self.rfile.read(size).decode('latin-1') if size else ''))
                body, kind = files.get(self.path.split('?')[0], ('', 'text/plain')); body = body.encode()
                self.send_response(200 if self.path.split('?')[0] in files else 404); self.send_header('Content-Type', kind); self.send_header('Content-Length', str(len(body)))
                self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"); self.end_headers(); self.wfile.write(body)
            do_GET = do_POST = do_PUT = answer
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler); server.daemon_threads = True
        threading.Thread(target=server.serve_forever, daemon=True).start(); self.addCleanup(server.server_close); self.addCleanup(server.shutdown)
        with tempfile.TemporaryDirectory() as profile, contextlib.redirect_stderr(io.StringIO()):
            sheet = pathlib.Path(profile) / 'sheet.pdf'
            dom = subprocess.run([BROWSER, '--headless=new', '--no-sandbox', '--disable-gpu', f'--user-data-dir={profile}', '--virtual-time-budget=6000', *((f'--print-to-pdf={sheet}', '--no-pdf-header-footer') if paper else ('--dump-dom',)),
                                  f'http://127.0.0.1:{server.server_address[1]}/check/?lang={lang}{address}'], capture_output=True, text=True, timeout=90).stdout
            if paper: dom = len(re.findall(rb'/Type\s*/Page\b', sheet.read_bytes()))
        return dom, seen


@unittest.skipUnless(BROWSER and OPENSSL, 'a browser and openssl are needed')
class PastedInTheBrowser(Driven, Maker, unittest.TestCase):
    PASTE = "const f=document.getElementById('certText');f.value=%s;document.getElementById('certRun').click();document.body.dataset.left=String(f.value.length);"

    def test_a_pasted_certificate_is_shown_and_nothing_of_it_is_sent(self):
        pem, der, _ = self.make('ec', 'ec_paramgen_curve:P-256', subj='/CN=intranet.example.org', ext=('subjectAltName=DNS:intranet.example.org,DNS:erp.example.org',))
        dom, seen = self.drive(self.PASTE % json.dumps(pem + pem))
        self.assertIn('<html lang="es">', dom); self.assertIn('Sistemas internos: analice un certificado', dom); self.assertRegex(dom, r'<div id="certResult">')
        self.assertIn('<p class="note" id="certFor">Certificado para: intranet.example.org, erp.example.org</p>', dom)
        for text in ('Se pegaron 2 certificados; se leyó el primero.', 'Emisor y titular son el mismo: es autofirmado.', '· ECDSA P-256', 'Clásica · plazo 2027', 'NIST: desaconsejada ahora, no admitida después del 31 de diciembre de 2027.',
                     'Vigente', 'Rige desde el ', 'Firmas post-cuánticas entre los sitios web medidos: 0 de 8.', 'Esto es lo que declara el certificado pegado.'): self.assertIn(text, dom)
        self.assertIn('<p class="msg bad" id="certError" role="alert" hidden="">', dom); self.assertIn('<section class="panel" id="result" hidden="">', dom)
        # What the server saw: the page's own files and the published figures. No request carries a body, a query beyond the language, or any piece of the certificate.
        self.assertEqual(sorted({(m, p) for m, p, _ in seen} - {('GET', '/favicon.ico')}), [('GET', '/check/?lang=es'), ('GET', '/check/app.js'), ('GET', '/check/drive.js'), ('GET', '/check/style.css'), ('GET', '/qmonitor-tls-aggregates.json')])
        self.assertEqual([b for _, _, b in seen if b], []); body = pem.split('-----')[2].replace('\n', '')
        for _, path, _ in seen: self.assertNotIn(body[:24], path); self.assertNotIn('intranet', path)

    def test_a_pasted_private_key_is_refused_and_the_field_is_emptied(self):
        _, _, key = self.make('ec', 'ec_paramgen_curve:P-256')
        dom, seen = self.drive(self.PASTE % json.dumps(pathlib.Path(key).read_text()), lang='en')
        self.assertIn('data-left="0"', dom); self.assertIn('<p class="msg bad" id="certError" role="alert">That is a private key: never paste one into a website.', dom)
        self.assertIn('<div id="certResult" hidden="">', dom)
        self.assertEqual(sorted({(m, p) for m, p, _ in seen} - {('GET', '/favicon.ico')}), [('GET', '/check/?lang=en'), ('GET', '/check/app.js'), ('GET', '/check/drive.js'), ('GET', '/check/style.css')])

    def test_markup_in_a_name_is_shown_as_text(self):
        pem = self.make('ed25519', subj='/CN=<img src=x onerror=alert(1)>', ext=())[0]
        dom, _ = self.drive(self.PASTE % json.dumps(pem), lang='pt')
        self.assertIn('Certificado para: &lt;imgsrc=xonerror=alert(1)&gt;</p>', dom); self.assertNotIn('<img', dom)



def sums(code):
    """An expression run by node after the arithmetic of the calculator; its value."""
    done = subprocess.run([NODE, '-e', SUMS + '\nprocess.stdout.write(JSON.stringify(' + code + '))'], capture_output=True, text=True, timeout=60)
    if done.returncode: raise AssertionError(done.stderr[-2000:])
    return json.loads(done.stdout)


@unittest.skipUnless(NODE, 'node is needed')
class Margin(unittest.TestCase):
    """The margin calculator (app.js, between its `margin` marks): years against an official date."""
    def test_a_migration_is_on_time_or_late_by_whole_months(self):
        m = sums("margin(new Date('2026-12-31T15:00:00Z'), 8, 10, '2032-12-31')")
        self.assertEqual((m['late'], m['gap'], m['beyond'], m['over']), (True, 24, True, 144)); self.assertEqual((m['end'][:10], m['secret'][:10], m['start_by'][:10]), ('2034-12-31', '2044-12-31', '2024-12-31'))
        m = sums("margin(new Date('2026-12-31T15:00:00Z'), 3, 2, '2035-12-31')")
        self.assertEqual((m['late'], m['gap'], m['beyond'], m['over'], m['end'][:10], m['secret'][:10], m['start_by'][:10]), (False, 72, False, 0, '2029-12-31', '2031-12-31', '2032-12-31'))
        m = sums("margin(new Date('2027-03-10T09:00:00Z'), 4, 6, '2032-12-31')")              # on time, and the secret outlives the date
        self.assertEqual((m['late'], m['gap'], m['beyond'], m['over']), (False, 21, True, 50))

    def test_the_last_day_is_still_on_time_and_the_day_after_is_not(self):
        self.assertEqual(sums("[margin(new Date('2026-12-31T23:00:00Z'), 6, 0, '2032-12-31'), margin(new Date('2027-01-01T00:30:00Z'), 6, 0, '2032-12-31')].map(m => [m.late, m.beyond, m.gap])"), [[False, False, 0], [True, True, 0]])
        # A year given without a day counts from its first day: a migration that ends on 2 January 2031 is late for «1 January 2031».
        self.assertEqual(sums("[margin(new Date('2027-01-01T10:00:00Z'), 4, 0, '2031-01-01').late, margin(new Date('2027-01-02T10:00:00Z'), 4, 0, '2031-01-01').late]"), [False, True])

    def test_only_whole_years_within_their_range_are_taken(self):
        got = sums("['5', ' 5 ', '50', '51', '0', '5.5', '-1', '1e1', '', 'cinco', '05', '5 años'].map(v => wholeYears(v, 1, 50))")
        self.assertEqual(got, [5, 5, 50, None, None, None, None, None, None, None, 5, None]); self.assertEqual(sums("[wholeYears('0', 0, 100), wholeYears('2030', 2027, 2100), wholeYears('2026', 2027, 2100)]"), [0, 2030, None])

    def test_the_sum_touches_neither_the_page_nor_the_network(self):
        for word in ('fetch', 'document', '$(', 'state', 'location', 'navigator', 'XMLHttpRequest', 'WebSocket', 'postMessage', 'console', 'Date.now'): self.assertNotIn(word, SUMS, word)
        after = JS[JS.index('function planPaint'):]; body = after[:after.index('\n}\n')]
        for word in ('fetch', 'XMLHttpRequest', 'sendBeacon', 'WebSocket', 'location', 'history', 'published'): self.assertNotIn(word, body, word)


@unittest.skipUnless(BROWSER, 'a browser is needed')
class InTheBrowser(Driven, unittest.TestCase):
    """Examples, the margin calculator and printing, driven in a real browser: what is shown and what leaves it."""
    FILES = [('GET', '/check/app.js'), ('GET', '/check/drive.js'), ('GET', '/check/style.css')]

    def requests(self, seen): return sorted({(m, p) for m, p, _ in seen} - {('GET', '/favicon.ico')})

    def test_the_example_of_a_site_is_marked_as_one_and_contacts_nobody(self):
        dom, seen = self.drive("document.getElementById('example').click();")
        self.assertIn('<p class="msg example" id="exampleNote" data-t="exampleNote">Ejemplo: no es la medición de ningún sitio.', dom)
        self.assertIn('<p class="note" id="measured" hidden="">', dom); self.assertIn('<p class="note" id="quick" data-t="quick" hidden="">', dom); self.assertRegex(dom, r'<section class="panel" id="result">')
        for text in ('Clásico', '· X25519', 'Clásica · plazo 2027', '· ECDSA P-256', 'Sin PQC', '<p class="next"><b>Próximo paso</b> Active el grupo híbrido X25519MLKEM768 donde termina el TLS de su sitio.',
                     '<p class="next"><b>Próximo paso</b> Renueve el certificado antes del 31 de diciembre de 2027', 'en infraestructura compartida (75,0%)'): self.assertIn(text, dom)
        self.assertEqual(dom.count('<p class="next">'), 2)                               # the valid certificate and the count of the observatory ask for nothing
        # Nothing went to the service: the page's files and the published figures, all of them read without a body.
        self.assertEqual(self.requests(seen), sorted([('GET', '/check/?lang=es'), *self.FILES, ('GET', '/qmonitor-tls-aggregates.json')])); self.assertEqual([b for _, _, b in seen if b], [])

    def test_a_real_check_takes_the_place_of_the_example(self):
        dom, _ = self.drive("document.getElementById('example').click();document.getElementById('domain').value='www.example.org';document.getElementById('start').click();", lang='en')
        self.assertIn('<section class="panel" id="result" hidden="">', dom); self.assertNotRegex(dom, r'id="step2" hidden')

    def test_the_example_of_a_certificate_is_marked_as_one(self):
        dom, seen = self.drive("document.getElementById('certExample').click();", lang='pt')
        self.assertIn('<p class="msg example" id="certExampleNote" data-t="certExampleNote">Exemplo: não é um certificado real.', dom); self.assertIn('<p class="note" id="certNote" data-t="certNote" hidden="">', dom)
        for text in ('Certificado para: intranet.example.org, erp.example.org', '· RSA 2048', 'Clássica · horizonte 2032', '<p class="next"><b>Próximo passo</b> Nada urgente.', 'Vigente'): self.assertIn(text, dom)
        self.assertEqual(self.requests(seen), sorted([('GET', '/check/?lang=pt'), *self.FILES, ('GET', '/qmonitor-tls-aggregates.json')]))

    FILL = "const set=(id,v)=>{const e=document.getElementById(id);e.value=v;e.dispatchEvent(new Event('input'));};set('planY','%s');set('planX','%s');const z=document.getElementById('planZ');z.value='%s';z.dispatchEvent(new Event('change'));%s"

    def test_the_calculator_gives_the_margin_and_sends_nothing(self):
        dom, seen = self.drive(self.FILL % (3, 2, 'eu35', ''))
        self.assertRegex(dom, r'<div id="planResult">'); self.assertIn('<p class="msg bad" id="planError" role="alert" hidden="">', dom)
        for text in ('Migración: 3 años · secreto: 2 años · plazo: Unión Europea · 31 dic 2035 · casos de uso de riesgo medio migrados · calculado el ', 'A tiempo', 'Si empieza hoy, una migración de 3 años termina el ',
                     'El plazo elegido es el 31 de diciembre de 2035', 'es el último día para empezar.', 'Dentro del plazo', 'Los plazos oficiales no son un pronóstico'): self.assertIn(text, dom)
        self.assertEqual(dom.split('<div id="planFindings">')[1].split('</section>')[0].count('<p class="next">'), 0)
        self.assertEqual(self.requests(seen), sorted([('GET', '/check/?lang=es'), *self.FILES]))               # not even the published figures: the sum needs nothing from outside
        for _, path, _ in seen: self.assertNotIn('plan', path)

    def test_a_late_migration_is_told_with_its_next_step(self):
        dom, _ = self.drive(self.FILL % (30, 20, 'nist27', ''), lang='en')
        for text in ('Late', 'To arrive on time it had to start by ', 'Beyond the date', '<p class="next"><b>Next step</b> Shorten the migration or bring forward its most exposed parts.',
                     '<p class="next"><b>Next step</b> Start with the key exchange:', 'date: NIST · 31 Dec 2027 · last day for curves under 384 bits'): self.assertIn(text, dom)

    def test_a_year_of_one_s_own_and_what_is_not_a_number(self):
        dom, _ = self.drive(self.FILL % (2, 1, 'own', "set('planOwn','2090');"), lang='en')
        self.assertIn('date: 2090 · worked out on ', dom); self.assertIn('The date chosen is December 31, 2090', dom); self.assertNotRegex(dom, r'id="planOwnBox" hidden')
        dom, _ = self.drive(self.FILL % ('cinco', 2, 'nist32', ''), lang='en')
        self.assertIn('<div id="planResult" hidden="">', dom); self.assertIn('<p class="msg bad" id="planError" role="alert">Write whole years: from 1 to 50 for the migration', dom)
        dom, _ = self.drive(self.FILL % ('', '', 'nist32', ''))                                     # nothing typed: neither a result nor a complaint
        self.assertIn('<div id="planResult" hidden="">', dom); self.assertIn('<p class="msg bad" id="planError" role="alert" hidden="">', dom)

    def test_printing_takes_the_key_off_the_address_and_puts_it_back(self):
        script = ("toPrint='result';dispatchEvent(new Event('beforeprint'));document.body.dataset.during=location.hash+'|'+document.body.dataset.print+'|'+document.getElementById('printLine').textContent.slice(0,40);"
                  "dispatchEvent(new Event('afterprint'));document.body.dataset.after=location.hash+'|'+String(document.body.dataset.print);")
        dom, _ = self.drive(script, lang='en', address='#d=www.example.org&k=' + KEY)
        self.assertIn('data-during="|result|Printed from qmonitor.i-314.com/check on"', dom); self.assertIn(f'data-after="#d=www.example.org&amp;k={KEY}|undefined"', dom)

    def test_a_printed_result_is_one_sheet_upright_or_sideways(self):
        # The result with most to say, three findings with a next step each, on the shortest sheet: letter paper sideways.
        script = ("Object.assign(state,{message:null,example:false,result:{domain:'www.example.org',address:'192.0.2.10',checked_at:later(0),tls:{version:'TLSv1.3',certificate_valid:false,certificate_error:'unknown_issuer'},"
                  "key_exchange:{result:'classical',group:'X25519'},certificate:{key:'RSA 1024',status:'weak',not_after:later(200)},observatory:'no_pqc'}});published();paint();toPrint='result';")
        jobs = [('en', 'letter landscape'), ('es', 'letter landscape'), ('pt', 'letter landscape'), ('es', 'A4 portrait'), ('es', 'A5 landscape')]
        with concurrent.futures.ThreadPoolExecutor(len(jobs)) as pool: sheets = list(pool.map(lambda job: self.drive(script, lang=job[0], paper=job[1])[0], jobs))
        self.assertEqual(sheets[:4], [1, 1, 1, 1])
        self.assertGreater(sheets[4], 1)                                                  # on a sheet too small it does run over: what was counted is the result itself


if __name__ == '__main__': unittest.main()
