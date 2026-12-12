import os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import public_evidence as pe, native_ledger as l, attestation as a, native_observation as n
from test_field_observation import FieldTest, HOST, REF
fixture=FieldTest().make_report
del FieldTest

class PublicEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name);self.root=self.base/'native-ledger';self.keys=self.base/'attestation';self.path=self.base/'report.json';self.k=a.generate(self.keys)
        l.register(self.root,HOST,REF,'Secret operator','Secret scope and approval',24)
        self.r=fixture();a.write_atomic(self.path,n.canonical(self.r));self.bundle=l.sign(self.root,self.keys,self.path,'Secret reviewer','Secret private review')
        self.report_id=self.r['report_sha256']
    def publish(self,approved=True,pin=None): return pe.publish(self.base,self.report_id,pin or self.k,'Secret publisher','Secret public approval',approved)
    def test_signature_real_and_redaction(self):
        before=self.bundle.read_bytes();s=self.publish();raw=pe.release_path(self.base).read_bytes();e=pe.verify(raw,self.k)
        self.assertEqual(s,e['summary']);self.assertEqual(len(a.unb64(e['signature_b64'])),3309);self.assertEqual(s['report_sha256'],self.report_id);self.assertEqual(s['hostname'],HOST)
        for hidden in (b'Secret',REF.encode(),b'8.8.8.8',b'transcript',b'authorization',b'private.pem',b'resolved_addresses'):
            self.assertNotIn(hidden,raw)
        self.assertEqual(self.bundle.read_bytes(),before);self.assertFalse(l.history(self.root,self.keys)[0]['publication_eligible']);self.assertFalse(s['catalogue_included']);self.assertFalse(s['timestamp_trusted'])
    def test_no_approval_wrong_pin(self):
        with self.assertRaises(ValueError):self.publish(False)
        with self.assertRaises(ValueError):self.publish(pin='0'*64)
        self.assertFalse(pe.release_path(self.base).exists())
    def test_no_overwrite(self):
        self.publish();path=pe.release_path(self.base);before=path.read_bytes()
        with self.assertRaises(FileExistsError):self.publish()
        self.assertEqual(path.read_bytes(),before)
    def test_tampered_summary_and_signature(self):
        self.publish();raw=pe.release_path(self.base).read_bytes();e=a.parse(raw);e['summary']['cipher']='TLS_AES_128_GCM_SHA256'
        with self.assertRaises(ValueError):pe.verify(a.canonical(e),self.k)
        e=a.parse(raw);sig=bytearray(a.unb64(e['signature_b64']));sig[0]^=1;e['signature_b64']=a.b64(sig)
        with self.assertRaises(ValueError):pe.verify(a.canonical(e),self.k)
    def test_extra_fields_and_catalogue_inference(self):
        s=self.publish();s['private']='hidden'
        with self.assertRaises(ValueError):pe.validate_summary(s)
        del s['private'];s['catalogue_included']=True
        with self.assertRaises(ValueError):pe.validate_summary(s)
    def test_wrong_trust_or_embedded_key(self):
        self.publish();raw=pe.release_path(self.base).read_bytes()
        for pin in ('','0'*64):
            with self.assertRaises(ValueError):pe.verify(raw,pin)
        e=a.parse(raw);e['public_key_b64']=a.b64(a.unb64(e['public_key_b64'])+b'Secret')
        with self.assertRaises(ValueError):pe.verify(a.canonical(e),self.k)
    def test_revoked_source_or_auth(self):
        l.revoke(self.root,REF,'Scope withdrawn')
        with self.assertRaises(ValueError):self.publish()
        self.assertFalse(pe.release_path(self.base).exists())
    def test_revoked_key(self):
        a.revoke(self.keys,self.k,'Key revoked')
        with self.assertRaises(ValueError):self.publish()
    def test_private_tamper(self):
        self.bundle.write_bytes(b'{}')
        with self.assertRaises((ValueError,KeyError)):self.publish()
    def test_withdraw(self):
        self.publish();path=pe.release_path(self.base)
        with self.assertRaises(ValueError):pe.withdraw(self.base,self.k,self.report_id)
        with self.assertRaises(ValueError):pe.withdraw(self.base,self.k,'0'*64,True)
        self.assertTrue(path.exists());pe.withdraw(self.base,self.k,self.report_id,True);self.assertFalse(path.exists());self.assertTrue(self.bundle.exists())
    def test_symlink_rejected(self):
        self.publish();path=pe.release_path(self.base);copy=path.with_name('copy.json');path.rename(copy);path.symlink_to(copy)
        with self.assertRaises(OSError):pe.load(path,self.k)

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask': raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado en entorno de validación')
class PublicEvidenceWebTest(unittest.TestCase):
    def test_public_routes_and_no_private_access(self):
        from qmonitor import publication
        from test_publication import PublicTest
        f=PublicEvidenceTest();f.setUp();self.addCleanup(f.doCleanups)
        f.publish();base=f.base;path=base/'public'/'catalogue.json';raw=PublicTest().raw();publication.publish(raw,path,a.sha(raw),True);before=path.read_bytes()
        with patch.dict(os.environ,{'QMONITOR_MODE':'public','QMONITOR_INSTANCE':str(base),'QMONITOR_PUBLIC_FILE':str(path),pe.PIN_ENV:f.k}):
            with patch.object(a,'private_read',side_effect=AssertionError('No private access')),patch('qmonitor.core.managed_connect',side_effect=AssertionError('No DB')):
                c=create_app().test_client();r=c.get('/native-evidence');self.assertEqual(r.status_code,200);self.assertIn(b'Native Evidence #001',r.data);self.assertIn(b'SIGNATURE VALID',r.data);self.assertNotIn(b'Secret',r.data)
                self.assertEqual(c.get('/native-evidence.json').status_code,200);self.assertEqual(c.get('/native-evidence-key.pem').status_code,200);self.assertIn(b'N/D',c.get('/').data);self.assertEqual(c.post('/native-evidence').status_code,405);self.assertEqual(c.get('/native-ledger').status_code,404)
                pe.release_path(base).write_bytes(b'{}');self.assertEqual(c.get('/native-evidence.json').status_code,503);self.assertEqual(c.get('/native-evidence').status_code,503)
            self.assertEqual(path.read_bytes(),before)
