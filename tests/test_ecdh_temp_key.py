"""Classical NIST curves in the key exchange (December 2026): OpenSSL reports them as "Peer Temp Key: ECDH, <curve>, N bits".

Until then the decoder accepted only "NAME, N bits", so a session negotiated with P-256, P-384 or P-521 ended as
TLS_GROUP_FORMAT_UNRECOGNIZED. Loopback and fixtures only; no external contact.
"""
import socket, subprocess, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import native_observation as n, public_tls_pilot as p

RAW = (b'Certificate chain\n 0 s:CN=example.com\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n---\nServer certificate\n---\n'
       b'Verification: OK\nVerify return code: 0 (ok)\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol: TLSv1.3\n'
       b'Verified peername: example.com\nPeer signature type: rsa_pss_rsae_sha256\n')


class EcdhTempKeyTests(unittest.TestCase):
    def decode(self, line):
        with patch.object(p.ci, 'inspect', return_value={'test': True}):
            return p.decode_session(RAW + line + b'\n', 0, 'example.com')

    def test_nist_curves_are_decoded_as_classical_under_their_tls_names(self):
        for line, name, bits in ((b'Peer Temp Key: ECDH, prime256v1, 256 bits', 'secp256r1', 256), (b'Peer Temp Key: ECDH, secp384r1, 384 bits', 'secp384r1', 384),
                                 (b'Peer Temp Key : ECDH,  secp521r1, 521 bits ', 'secp521r1', 521)):
            _, summary, params, _ = self.decode(line)
            self.assertEqual((params['group'], params['key_exchange'], params['verified_handshake']), (name, 'CLASSICAL_OBSERVED', True))
            self.assertIn('Peer Temp Key: %s, %d bits\n' % (name, bits), summary)
            # What a stored record is checked against when the history is read again.
            self.assertEqual(n.parse_summary(summary.encode(), 0, 'example.com'), params)

    def test_what_was_decoded_before_is_decoded_the_same(self):
        self.assertEqual(self.decode(b'Peer Temp Key: X25519, 253 bits')[2]['group'], 'X25519')
        _, summary, params, _ = self.decode(b'Negotiated TLS1.3 group: X25519MLKEM768')
        self.assertEqual((params['group'], params['key_exchange']), ('X25519MLKEM768', 'HYBRID_PQC_OBSERVED')); self.assertIn('Negotiated TLS1.3 group: X25519MLKEM768\n', summary)

    def test_anything_else_in_that_form_is_still_refused(self):
        for line in (b'Peer Temp Key: ECDH, brainpoolP256r1, 256 bits', b'Peer Temp Key: ECDH, X25519, 253 bits', b'Peer Temp Key: ECDH, prime256v1',
                     b'Negotiated TLS1.3 group: ECDH, prime256v1', b'Negotiated TLS1.3 group: ECDH, prime256v1, 256 bits', b'Peer Temp Key: ECDH, ECDH, prime256v1, 256 bits',
                     b'Peer Temp Key: ECDH prime256v1, 256 bits', b'Peer Temp Key: DH, prime256v1, 256 bits'):
            with self.assertRaisesRegex(ValueError, 'Formato de grupo no reconocido', msg=line): self.decode(line)
        # A finite-field exchange has the old form and no known name: the classifier, not the format, leaves it out.
        with self.assertRaisesRegex(ValueError, 'Clasificador TLS no concluyente'): self.decode(b'Peer Temp Key: DH, 2048 bits')

    def test_real_client_against_a_loopback_server_of_each_curve(self):
        exe, _ = n.require_openssl()
        with tempfile.TemporaryDirectory() as d:
            root = Path(d); cert = root / 'cert.pem'; key = root / 'key.pem'
            r = n.invoke([exe, 'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-subj', '/CN=a.example.com', '-addext', 'subjectAltName=DNS:a.example.com',
                          '-addext', 'basicConstraints=critical,CA:FALSE', '-days', '1', '-keyout', str(key), '-out', str(cert)])
            self.assertEqual(r.returncode, 0)
            for offered, name in (('P-256', 'secp256r1'), ('P-384', 'secp384r1'), ('P-521', 'secp521r1'), ('X25519', 'X25519'), ('X25519MLKEM768', 'X25519MLKEM768')):
                with socket.socket() as sock: sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
                srv = subprocess.Popen([exe, 's_server', '-accept', f'127.0.0.1:{port}', '-cert', str(cert), '-key', str(key), '-groups', offered],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=n.ENV)
                try:
                    n.wait_accept(srv)
                    args = p.command(exe, 'a.example.com', '93.184.216.34', cert); args[args.index('-connect') + 1] = f'127.0.0.1:{port}'
                    r = n.invoke(args, timeout=10)
                    _, summary, params, _ = p.decode_session(r.stdout, r.returncode, 'a.example.com')
                    self.assertEqual(params['group'], name, offered)
                    self.assertEqual(params['key_exchange'], 'HYBRID_PQC_OBSERVED' if 'MLKEM' in name else 'CLASSICAL_OBSERVED', offered)
                    self.assertEqual(n.parse_summary(summary.encode(), 0, 'a.example.com'), params)
                finally:
                    srv.terminate(); srv.communicate(timeout=5)


if __name__ == '__main__': unittest.main()
