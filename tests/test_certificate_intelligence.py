import unittest
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.x509.oid import NameOID
from qmonitor import certificate_intelligence as ci

HOST='fixture.example'; REF='https://fixture.example/public-certificate'
class CertificateIntelligenceTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.issuer=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.subject=ec.generate_private_key(ec.SECP256R1())
    def cert(self, names=(HOST,), ca=False):
        now=datetime.now(timezone.utc)
        b=x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,HOST)])).issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'fixture issuer')])).public_key(self.subject.public_key()).serial_number(1).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=ca,path_length=None),critical=True)
        if names: b=b.add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]),critical=False)
        return b.sign(self.issuer,hashes.SHA256())
    def test_separate_subject_issuer(self):
        r=ci.inspect(self.cert().public_bytes(serialization.Encoding.PEM),HOST,REF)
        self.assertEqual(r['subject_public_key']['algorithm'],'EC');self.assertEqual(r['issuer_signature_algorithm']['algorithm'],'RSA');self.assertFalse(r['tls_handshake_observed']);self.assertFalse(r['publication_eligible'])
    def test_exact_san(self):
        for names in [(),('*.example',),('another.example',)]:
            with self.assertRaises(ValueError):ci.inspect(self.cert(names).public_bytes(serialization.Encoding.PEM),HOST,REF)
    def test_ca_rejected(self):
        with self.assertRaises(ValueError):ci.inspect(self.cert(ca=True).public_bytes(serialization.Encoding.PEM),HOST,REF)
    def test_no_chain_or_trailing(self):
        c=self.cert();p=c.public_bytes(serialization.Encoding.PEM);d=c.public_bytes(serialization.Encoding.DER)
        for raw in [p+p,p+b'extra',d+b'extra']:
            with self.assertRaises(ValueError):ci.inspect(raw,HOST,REF)
    def test_der_pem_replay(self):
        c=self.cert();p=c.public_bytes(serialization.Encoding.PEM);d=c.public_bytes(serialization.Encoding.DER)
        a=ci.inspect(p,HOST,REF);b=ci.inspect(d,HOST,REF)
        self.assertEqual(a['certificate_der_sha256'],b['certificate_der_sha256']);self.assertNotEqual(a['artifact_sha256'],b['artifact_sha256']);self.assertEqual(ci.verify(p,a)['status'],'REPLAY_PASS')
        a['publication_eligible']=True
        with self.assertRaises(ValueError):ci.verify(p,a)
    def test_oid_allowlist(self):
        self.assertEqual(ci.label('2.16.840.1.101.3.4.3.18',ci.SUBJECT)['algorithm'],'ML-DSA-65');self.assertEqual(ci.label('2.16.840.1.101.3.4.4.2',ci.SUBJECT)['family'],'PQC_KEM');self.assertEqual(ci.label('2.16.840.1.101.3.4.4.2',ci.SIGNATURE)['family'],'UNRECOGNIZED');self.assertIsNone(ci.label('1.2.3.4',ci.SUBJECT)['algorithm'])
    def test_ref_rejected(self):
        p=self.cert().public_bytes(serialization.Encoding.PEM)
        for ref in ['http://fixture.example','https://a:b@fixture.example','https://fixture.example:444/']:
            with self.assertRaises(ValueError):ci.inspect(p,HOST,ref)
    def test_real_mldsa_subject_rsa_issuer(self):
        import tempfile
        import subprocess
        from pathlib import Path
        from qmonitor.native_observation import require_openssl
        try: exe,_=require_openssl()
        except ValueError: self.skipTest('OpenSSL >=3.5 requerido para fixture PQC real')
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            def run(*args):
                subprocess.run([exe,*args],cwd=root,check=True,capture_output=True,timeout=15)
            run('req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=Lab CA','-days','1','-keyout','ca.key','-out','ca.pem')
            run('req','-new','-newkey','ML-DSA-65','-nodes','-subj','/CN=fixture.example','-keyout','leaf.key','-out','leaf.csr')
            (root/'ext.cnf').write_text('subjectAltName=DNS:fixture.example\nbasicConstraints=critical,CA:FALSE\n')
            run('x509','-req','-in','leaf.csr','-CA','ca.pem','-CAkey','ca.key','-set_serial','42','-days','1','-extfile','ext.cnf','-out','leaf.pem')
            r=ci.inspect((root/'leaf.pem').read_bytes(),HOST,REF)
            self.assertEqual(r['subject_public_key']['algorithm'],'ML-DSA-65')
            self.assertEqual(r['issuer_signature_algorithm']['algorithm'],'RSA')
            self.assertFalse(r['chain_verified']);self.assertFalse(r['tls_handshake_observed'])

    def test_wildcard_single_label(self):
        raw=self.cert(('*.i-314.com',)).public_bytes(serialization.Encoding.DER)
        r=ci.inspect(raw,'qlab.i-314.com','https://qlab.i-314.com/')
        self.assertEqual(r['dns_san_match'],'WILDCARD');self.assertFalse(r['exact_dns_san'])
        self.assertEqual(ci.verify(raw,r)['status'],'REPLAY_PASS')
        for h in ('i-314.com','api.qlab.i-314.com','qlab.other-i-314.com'):
            with self.assertRaises(ValueError):ci.inspect(raw,h,'https://'+h+'/')
    def test_invalid_wildcards(self):
        for name in ('q*.i-314.com','*.*.i-314.com','qlab.*.com','*.com'):
            raw=self.cert((name,)).public_bytes(serialization.Encoding.DER)
            with self.assertRaises(ValueError):ci.inspect(raw,'qlab.i-314.com','https://qlab.i-314.com/')
    def test_exact_precedes_wildcard_case_insensitive(self):
        raw=self.cert(('*.I-314.COM','QLAB.I-314.COM')).public_bytes(serialization.Encoding.DER)
        r=ci.inspect(raw,'qlab.i-314.com','https://qlab.i-314.com/')
        self.assertEqual(r['dns_san_match'],'EXACT');self.assertTrue(r['exact_dns_san'])
    def test_legacy_replay_and_version_rejection(self):
        raw=self.cert().public_bytes(serialization.Encoding.DER)
        r=ci.inspect(raw,HOST,REF,engine=ci.LEGACY_ENGINE)
        self.assertNotIn('dns_san_match',r);self.assertEqual(ci.verify(raw,r)['status'],'REPLAY_PASS')
        r['engine']='unknown'
        with self.assertRaises(ValueError):ci.verify(raw,r)
