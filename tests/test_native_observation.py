import json
import tempfile
import unittest
from pathlib import Path
from qmonitor import native_observation as n

S=b'CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nSignature type: rsa_pss_rsae_sha256\nVerification: OK\nVerified peername: localhost\nNegotiated TLS1.3 group: X25519MLKEM768\n'
class NativeObservationTest(unittest.TestCase):
    def test_hybrid_separate_auth(self):
        r=n.parse_summary(S,0);self.assertTrue(r['verified_handshake']);self.assertEqual(r['key_exchange'],'HYBRID_PQC_OBSERVED');self.assertEqual(r['authentication'],'CLASSICAL_OBSERVED')
    def test_classical(self):
        r=n.parse_summary(S.replace(b'Negotiated TLS1.3 group: X25519MLKEM768',b'Peer Temp Key: X25519, 253 bits'),0);self.assertTrue(r['verified_handshake']);self.assertEqual(r['key_exchange'],'CLASSICAL_OBSERVED')
    def test_mldsa(self):
        self.assertEqual(n.parse_summary(S.replace(b'rsa_pss_rsae_sha256',b'mldsa65'),0)['authentication'],'ML_DSA_OBSERVED')
    def test_failure(self):
        for s,rc in ((S,1),(S.replace(b'Verification: OK',b'Verification: FAILED'),0),(S.replace(b'localhost',b'other'),0),(S.replace(b'TLSv1.3',b'TLSv1.2'),0)):
            r=n.parse_summary(s,rc);self.assertFalse(r['verified_handshake']);self.assertEqual(r['key_exchange'],'INDETERMINATE')
    def test_unknown_and_conflict(self):
        self.assertEqual(n.parse_summary(S.replace(b'X25519MLKEM768',b'unknown'),0)['key_exchange'],'INDETERMINATE')
        self.assertFalse(n.parse_summary(S+b'Negotiated TLS1.3 group: X25519\n',0)['verified_handshake'])
        self.assertFalse(n.parse_summary(S+b'Peer Temp Key: X25519, 253 bits\n',0)['verified_handshake'])
    def test_report_exclusive(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'report'; n.write_report(p,{'x':1});self.assertEqual(p.stat().st_mode&0o777,0o600);self.assertEqual(json.loads(p.read_text()),{'x':1})
            with self.assertRaises(FileExistsError): n.write_report(p,{'x':2})
    def test_hash_canonical(self):
        self.assertEqual(n.sha(n.canonical({'b':2,'a':1})),n.sha(n.canonical({'a':1,'b':2})))
