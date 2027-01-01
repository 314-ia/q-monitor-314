#!/usr/bin/env python3
"""Q-MONITOR-314 · self-check: what one public website negotiates, asked for by whoever controls its DNS.

Standard library only, Python 3.11 or newer. It runs where the observatory's engine cannot, because it needs no
OpenSSL 3.5: the post-quantum key exchange is read from the server's first answer to a hand-built TLS 1.3
ClientHello, and the certificate from an ordinary handshake. It is a quick check, not the observatory's verified
measurement.

Who may ask. A check is made only for a host whose DNS carries the TXT record of the key that comes with the
request (`record`). The key is chosen by the person's browser and never stored here; the record holds its digest.

What a check does on the network: DNS questions about the host, then two connections to port 443 of one public
address of the site (three if its certificate does not validate). No web request, no login, nothing is completed
beyond the handshake.

    python3 check.py HOST KEY     the check, after finding the TXT record of that key
    python3 check.py HOST         for the operator: the same without asking for the record
"""
import datetime, hashlib, ipaddress, json, re, secrets, socket, ssl, struct, sys

LABEL, PREFIX = '_qmonitor-check', 'qmonitor-check='
HOST = re.compile(r'(?=.{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?')
KEY = re.compile(r'[0-9a-f]{32}')
TIMEOUT = 6
DNS_ERRORS = (OSError, ValueError, struct.error, IndexError)


class Refused(Exception):
    """A check that is not made. `code` is what the page explains to the person."""
    def __init__(self, code, detail=''):
        super().__init__(code); self.code, self.detail = code, detail


def hostname(text):
    """The host as it is used everywhere else: ASCII, lower case, no trailing dot. An address is not a host."""
    host = text.strip().lower().rstrip('.') if isinstance(text, str) else ''
    if not HOST.fullmatch(host): raise Refused('invalid_domain')
    return host


def record(domain, key):
    """(name, value) of the TXT record that allows checks of `domain` to whoever holds `key`."""
    if not isinstance(key, str) or not KEY.fullmatch(key): raise Refused('invalid_key')
    return f'{LABEL}.{domain}', PREFIX + hashlib.sha256(f'qmonitor-check:v1:{domain}:{key}'.encode()).hexdigest()[:40]


WRAPPED = (ipaddress.ip_network('64:ff9b::/96'), ipaddress.ip_network('64:ff9b:1::/48'))     # IPv4 addresses carried inside IPv6 ones


def admissible(address):
    """Only public addresses are ever contacted: never this machine, a private network, a group address or an IPv4
    address wrapped in an IPv6 one. Written out in full: what `is_global` covers changes between Python versions."""
    try: ip = ipaddress.ip_address(address)
    except ValueError: return False
    if ip.version == 6 and (ip.ipv4_mapped or ip.sixtofour or ip.teredo or any(ip in n for n in WRAPPED)): return False
    return ip.is_global and not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified)


def _exact(sock, size):
    data = b''
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk: raise ConnectionError('closed')
        data += chunk
    return data


# ---- DNS: one question to one server ----

TYPES = {'A': 1, 'NS': 2, 'CNAME': 5, 'TXT': 16, 'AAAA': 28}


def _read_name(buf, i, hops=0):
    labels = []
    while True:
        n = buf[i]
        if n == 0: i += 1; break
        if n & 0xC0 == 0xC0:
            if hops > 8: raise ValueError('compression loop')
            labels.append(_read_name(buf, ((n & 0x3F) << 8) | buf[i + 1], hops + 1)[0]); i += 2; break
        if n & 0xC0: raise ValueError('label')
        labels.append(buf[i + 1:i + 1 + n].decode('ascii', 'replace').lower()); i += 1 + n
    return '.'.join(l for l in labels if l), i


def _answers(reply, ident):
    ident_back, flags, questions, count = struct.unpack('!HHHH', reply[:8])
    if ident_back != ident or not flags & 0x8000: raise ValueError('not the answer')
    names, out, i = {v: k for k, v in TYPES.items()}, [], 12
    for _ in range(questions): i = _read_name(reply, i)[1] + 4
    for _ in range(count):
        owner, i = _read_name(reply, i)
        kind, _, _, size = struct.unpack('!HHIH', reply[i:i + 10]); i += 10
        data, kind = reply[i:i + size], names.get(kind)
        if len(data) != size: raise ValueError('short answer')
        if kind == 'TXT':
            parts, j = [], 0
            while j < size: parts.append(data[j + 1:j + 1 + data[j]]); j += 1 + data[j]
            out.append((owner, kind, b''.join(parts).decode('utf-8', 'replace')))
        elif kind in ('NS', 'CNAME'): out.append((owner, kind, _read_name(reply, i)[0]))
        elif kind: out.append((owner, kind, str(ipaddress.ip_address(data))))
        i += size
    return flags & 0x0F, out


def dns_query(name, kind, server, recurse=True, timeout=2.5, port=53):
    """(response code, [(owner, type, value)…]) for one question. A truncated answer is asked again over TCP."""
    ident = secrets.randbits(16)
    question = b''.join(bytes([len(l)]) + l for l in name.encode('ascii').split(b'.')) + b'\0' + struct.pack('!HH', TYPES[kind], 1)
    # One additional record: EDNS, so that a long TXT set fits in one datagram.
    query = struct.pack('!HHHHHH', ident, 0x0100 if recurse else 0, 1, 0, 0, 1) + question + b'\0' + struct.pack('!HHIH', 41, 1232, 0, 0)
    with socket.socket(socket.AF_INET6 if ':' in server else socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout); s.connect((server, port)); s.send(query); reply = s.recv(4096)
    if len(reply) >= 4 and reply[2] & 0x02:
        with socket.create_connection((server, port), timeout) as s:
            s.sendall(struct.pack('!H', len(query)) + query); reply = _exact(s, struct.unpack('!H', _exact(s, 2))[0])
    return _answers(reply, ident)


def resolvers(path='/etc/resolv.conf'):
    try:
        with open(path, encoding='ascii', errors='replace') as f: lines = f.read().splitlines()
    except OSError: lines = []
    found = [l.split()[1].split('%')[0] for l in lines if l.startswith('nameserver') and len(l.split()) > 1]
    return found[:3] or ['127.0.0.53']


def find_txt(name, *, query=dns_query, lookup=socket.getaddrinfo, resolv=None, admit=admissible):
    """(TXT values of `name`, where they were read: 'authoritative' or 'resolver').

    The zone's own servers are asked first. A resolver may remember "no such record" for hours, and the person has
    just added it: with the zone's servers the record is seen as soon as it is published."""
    servers = resolv or resolvers()

    def ask(n, kind):
        last = OSError('no resolver')
        for server in servers:
            try: return query(n, kind, server)
            except DNS_ERRORS as e: last = e
        raise last

    labels, zone_servers = name.split('.'), []
    for k in range(len(labels) - 1):                      # the closest enclosing zone; never a top-level domain alone
        zone = '.'.join(labels[k:])
        try: found = [v for owner, kind, v in ask(zone, 'NS')[1] if kind == 'NS' and owner == zone]
        except DNS_ERRORS: break                           # no resolver answers: the last question below settles it
        if found: zone_servers = found; break
    values, answered, asked = set(), False, 0
    for server in zone_servers[:4]:
        if asked >= 3: break
        try: addresses = sorted({a[4][0] for a in lookup(server, 53, type=socket.SOCK_DGRAM)}, key=lambda a: ':' in a)
        except OSError: continue
        for address in [a for a in addresses if admit(a)][:1]:
            asked += 1
            try: code, answers = query(name, 'TXT', address, recurse=False)
            except DNS_ERRORS: continue
            if code not in (0, 3): continue
            if any(kind == 'CNAME' for _, kind, _ in answers): answered = False; asked = 3; break   # an alias: follow it with the resolver
            answered = True; values.update(v for _, kind, v in answers if kind == 'TXT')
    if answered: return sorted(values), 'authoritative'
    try: return sorted(v for _, kind, v in ask(name, 'TXT')[1] if kind == 'TXT'), 'resolver'
    except DNS_ERRORS: raise Refused('dns_unavailable') from None


def verified(domain, key, **net):
    """(whether the DNS of `domain` carries the record of `key`, where it was read)."""
    name, value = record(domain, key)
    values, source = find_txt(name, **net)
    return any(v.strip().strip('"').lower() == value for v in values), source


def addresses(host, lookup=socket.getaddrinfo, admit=admissible):
    try: found = list(dict.fromkeys(a[4][0] for a in lookup(host, 443, type=socket.SOCK_STREAM)))
    except OSError: raise Refused('no_address') from None
    good = sorted((a for a in found if admit(a)), key=lambda a: ':' in a)
    if not good: raise Refused('no_public_address' if found else 'no_address')
    return good


# ---- The certificate, from an ordinary handshake ----

KEYS = {'1.2.840.113549.1.1.1': 'RSA', '1.2.840.113549.1.1.10': 'RSA', '1.2.840.10045.2.1': 'EC', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
        '1.2.840.10040.4.1': 'DSA', '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87'}
CURVES = {'1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521', '1.3.132.0.33': 'P-224'}
INVALID = {10: 'expired', 9: 'not_yet_valid', 18: 'self_signed', 19: 'self_signed', 20: 'unknown_issuer', 21: 'unknown_issuer', 62: 'name_mismatch'}


def _tlv(buf, i):
    tag, n = buf[i], buf[i + 1]; i += 2
    if n & 0x80:
        k = n & 0x7F
        if not 1 <= k <= 4: raise ValueError('DER length')
        n = int.from_bytes(buf[i:i + k], 'big'); i += k
    if i + n > len(buf): raise ValueError('DER short')
    return tag, i, i + n


def _items(buf, start, end):
    out = []
    while start < end:
        tag, a, b = _tlv(buf, start); out.append((tag, a, b)); start = b
    return out


def _oid(raw):
    first = min(raw[0] // 40, 2); parts, n = [first, raw[0] - 40 * first], 0
    for byte in raw[1:]:
        n = (n << 7) | (byte & 0x7F)
        if not byte & 0x80: parts.append(n); n = 0
    return '.'.join(map(str, parts))


def status(key):
    """Where NIST's transition timelines of 2026-12-30 put a signature key: the codes the page explains."""
    if key.startswith('ML-DSA'): return 'pqc'
    if key in ('ECDSA P-256', 'ECDSA P-224', 'Ed25519'): return 'small'          # deprecated now, disallowed after 2027
    if key in ('ECDSA P-384', 'ECDSA P-521', 'Ed448'): return 'large'            # deprecated from 2029, planned out after 2032
    if key.startswith('RSA '): return 'large' if int(key.split()[1]) >= 2048 else 'weak'             # under the 2048-bit minimum
    return 'unlisted'


def certificate(der):
    """Public key and expiry of a certificate, read from its DER bytes."""
    _, a, b = _tlv(der, 0); tbs = _items(der, *_items(der, a, b)[0][1:])
    k = 1 if tbs[0][0] == 0xA0 else 0                     # the version field is optional
    end = _items(der, *tbs[k + 3][1:])[1]; spki = _items(der, *tbs[k + 5][1:]); algorithm = _items(der, *spki[0][1:])
    kind = KEYS.get(_oid(der[algorithm[0][1]:algorithm[0][2]]), 'other')
    if kind == 'RSA':
        modulus = _items(der, *_tlv(der, spki[1][1] + 1)[1:])[0]
        key = 'RSA %d' % int.from_bytes(der[modulus[1]:modulus[2]], 'big').bit_length()
    elif kind == 'EC':
        curve = CURVES.get(_oid(der[algorithm[1][1]:algorithm[1][2]])) if len(algorithm) > 1 and algorithm[1][0] == 6 else None
        key = 'ECDSA ' + curve if curve else 'ECDSA (other)'      # the same words as the page (its certificate reader)
    else: key = kind
    stamp = der[end[1]:end[2]].decode('ascii')
    if end[0] != 0x18: stamp = ('20' if stamp[:2] < '50' else '19') + stamp      # UTCTime has two digits for the year
    return {'key': key, 'status': status(key), 'not_after': f'{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]}'}


def handshake(host, address, timeout=TIMEOUT, port=443):
    """An ordinary handshake with the site's name: protocol version, whether the certificate validates, and its key.
    If it does not validate, one more connection reads it anyway, so the person learns what is being presented."""
    out = {'version': None, 'valid': None, 'error': None, 'certificate': None}
    for verify in (True, False):
        context = ssl.create_default_context()
        if not verify: context.check_hostname = False; context.verify_mode = ssl.CERT_NONE
        try:
            with socket.create_connection((address, port), timeout) as raw, context.wrap_socket(raw, server_hostname=host) as s:
                out['version'] = s.version(); out['valid'] = out['valid'] is None
                try: out['certificate'] = certificate(s.getpeercert(True))
                except (ValueError, IndexError, TypeError): out['certificate'] = None
                return out
        except ssl.SSLCertVerificationError as e:
            out['valid'], out['error'] = False, INVALID.get(e.verify_code, 'not_valid')
        except ssl.SSLError:
            out['error'] = out['error'] or 'tls'; return out
        except OSError:
            out['error'] = out['error'] or 'connection'; return out
    return out


# ---- The key exchange, from the server's first answer ----

# The groups of the greeting, in the order of the observatory's engine since its version 0.9.22 (2 January 2027):
# every group with ML-KEM that OpenSSL 3.5 knows, hybrid and pure, then the classical ones.
MLKEM = {0x11EC: 'X25519MLKEM768', 0x11EB: 'SecP256r1MLKEM768', 0x11ED: 'SecP384r1MLKEM1024', 0x0201: 'MLKEM768', 0x0202: 'MLKEM1024', 0x0200: 'MLKEM512'}
CLASSICAL = {0x001D: 'X25519', 0x0017: 'P-256', 0x001E: 'X448', 0x0018: 'P-384', 0x0019: 'P-521', 0x0100: 'ffdhe2048', 0x0101: 'ffdhe3072'}
RETRY = hashlib.sha256(b'HelloRetryRequest').digest()     # the random of a HelloRetryRequest (RFC 8446, 4.1.3)


def _mlkem768_key():
    """Bytes with the form of an ML-KEM-768 encapsulation key (FIPS 203): 768 coefficients below q = 3329, twelve
    bits each, then a 32-byte seed. The handshake is never completed, so no real key pair is needed; the form has
    to be right because a server checks it before it answers."""
    c, out = [secrets.randbelow(3329) for _ in range(768)], bytearray()
    for a, b in zip(c[0::2], c[1::2]): out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out) + secrets.token_bytes(32)


def client_hello(host):
    """A TLS 1.3 ClientHello with the groups and the key shares of the observatory's greeting: every ML-KEM group and
    the classical ones, and a key for X25519MLKEM768 and for X25519. A server answers it as it answers the nightly
    measurement, which also admits TLS 1.2; a site without TLS 1.3 never gets this greeting (see `check`)."""
    ext = lambda kind, body: struct.pack('!HH', kind, len(body)) + body
    vec = lambda fmt, body: struct.pack(fmt, len(body)) + body
    hybrid = _mlkem768_key() + secrets.token_bytes(32)     # the ML-KEM key, then the X25519 one
    shares = struct.pack('!HH', 0x11EC, len(hybrid)) + hybrid + struct.pack('!HH', 0x001D, 32) + secrets.token_bytes(32)
    groups = b''.join(struct.pack('!H', g) for g in (*MLKEM, *CLASSICAL))
    schemes = b''.join(struct.pack('!H', s) for s in (0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807))
    extensions = b''.join((
        ext(0, vec('!H', b'\0' + vec('!H', host.encode('ascii')))),            # server_name
        ext(10, vec('!H', groups)),                                            # supported_groups
        ext(13, vec('!H', schemes)),                                           # signature_algorithms
        ext(16, vec('!H', vec('!B', b'h2') + vec('!B', b'http/1.1'))),         # application protocols
        ext(43, vec('!B', b'\x03\x04')),                                       # supported_versions: TLS 1.3 only
        ext(45, vec('!B', b'\x01')),                                           # psk_key_exchange_modes
        ext(51, vec('!H', shares))))                                           # key_share
    body = (b'\x03\x03' + secrets.token_bytes(32) + vec('!B', secrets.token_bytes(32)) + vec('!H', b'\x13\x01\x13\x02\x13\x03')
            + b'\x01\x00' + vec('!H', extensions))
    message = b'\x01' + len(body).to_bytes(3, 'big') + body
    return b'\x16\x03\x01' + struct.pack('!H', len(message)) + message


def _first_message(sock):
    """('hello', the server's first handshake message) or ('alert', its description)."""
    data = b''
    for _ in range(4):
        kind, _, size = struct.unpack('!BHH', _exact(sock, 5))
        if size > 16640: raise ValueError('record')
        chunk = _exact(sock, size)
        if kind == 0x15: return 'alert', chunk[1] if len(chunk) > 1 else None
        if kind != 0x16: raise ValueError('record type')
        data += chunk
        if len(data) >= 4 and len(data) >= 4 + int.from_bytes(data[1:4], 'big'): return 'hello', data
    raise ValueError('no ServerHello')


def read_hello(message):
    """(is it a retry request, version chosen, group chosen) of a ServerHello."""
    if message[0] != 2: raise ValueError('not a ServerHello')
    i = 6; retry = message[i:i + 32] == RETRY; i += 32
    i += 1 + message[i]                                   # session id
    i += 3                                                # cipher suite and compression
    version = group = None
    if i + 2 <= len(message):                             # an older server may send no extensions at all
        end = i + 2 + struct.unpack('!H', message[i:i + 2])[0]; i += 2
        while i + 4 <= end:
            kind, size = struct.unpack('!HH', message[i:i + 4]); body = message[i + 4:i + 4 + size]; i += 4 + size
            if kind == 43 and len(body) == 2: version = struct.unpack('!H', body)[0]
            if kind == 51 and len(body) >= 2: group = struct.unpack('!H', body[:2])[0]
    return retry, version, group


def probe(host, address, timeout=TIMEOUT, port=443):
    """What the server chooses from the observatory's greeting (`client_hello`). The connection is dropped after its
    first message: nothing is decrypted.

    result: hybrid        it took X25519MLKEM768
            other_mlkem   it asked for another group with ML-KEM, hybrid or pure
            classical     it chose or asked for a classical group
            no_tls13      it does not speak TLS 1.3
            inconclusive  no readable answer"""
    out = lambda result, group=None, detail=None: {'result': result, 'group': group, 'detail': detail}
    try:
        with socket.create_connection((address, port), timeout) as s:
            s.sendall(client_hello(host)); kind, value = _first_message(s)
        if kind == 'alert': return out('no_tls13' if value == 70 else 'inconclusive', detail='alert %s' % value)
        retry, version, group = read_hello(value)
    except (OSError, ValueError, struct.error, IndexError):
        return out('inconclusive', detail='no answer')
    if version != 0x0304: return out('no_tls13', detail='older version')
    if group is None: return out('inconclusive', detail='no group')
    name = MLKEM.get(group) or CLASSICAL.get(group) or '0x%04x' % group
    return out('hybrid' if group == 0x11EC else 'other_mlkem' if group in MLKEM else 'classical', name, 'retry' if retry else 'hello')


# ---- The whole check ----

def check(domain, *, resolve=addresses, connect=handshake, ask=probe):
    """The check of a host that was already allowed. The address is resolved once and used for every connection."""
    first = address = None
    for address in resolve(domain)[:2]:
        first = connect(domain, address)
        if first['version']: break
    if not first or not first['version']: raise Refused('unreachable', (first or {}).get('error') or '')
    exchange = ask(domain, address) if first['version'] == 'TLSv1.3' else {'result': 'no_tls13', 'group': None, 'detail': first['version']}
    # How the nightly measurement would count this site: it needs a verified identity, and any group with ML-KEM is PQC.
    counted = ('not_conclusive' if not first['valid'] or exchange['result'] == 'inconclusive' else
               {'hybrid': 'pqc', 'other_mlkem': 'pqc'}.get(exchange['result'], 'no_pqc'))
    return {'domain': domain, 'address': address, 'checked_at': datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds'),
            'tls': {'version': first['version'], 'certificate_valid': first['valid'], 'certificate_error': None if first['valid'] else first['error']},
            'key_exchange': exchange, 'certificate': first['certificate'], 'observatory': counted}


def main(argv):
    if len(argv) not in (2, 3): print(__doc__, file=sys.stderr); return 2
    try:
        domain = hostname(argv[1])
        if len(argv) == 3:
            allowed, source = verified(domain, argv[2])
            if not allowed:
                name, value = record(domain, argv[2])
                print(json.dumps({'error': 'not_verified', 'dns': source, 'record': {'name': name, 'value': value}}, indent=1)); return 1
        print(json.dumps(check(domain), indent=1))
    except Refused as e:
        print(json.dumps({'error': e.code, 'detail': e.detail}, indent=1)); return 1
    return 0


if __name__ == '__main__': sys.exit(main(sys.argv))
