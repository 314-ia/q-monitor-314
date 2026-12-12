import tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import native_ledger as l, attestation as a, field_observation as f, native_observation as n
from test_field_observation import FieldTest, REF, HOST
# Import the fixture class without exposing it to unittest discovery a second time.
fixture=FieldTest().make_report
del FieldTest

class NativeLedgerTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.base=Path(self.tmp.name);self.root=self.base/'ledger';self.keys=self.base/'keys';self.path=self.base/'report.json'
        self.k=a.generate(self.keys);self.pub=(self.keys/'keys'/self.k/'public.pem').read_bytes()
    def approve(self): return l.register(self.root,HOST,REF,'operator','Internal approval record',24)
    def report(self,**changes):
        r=fixture();r.update(changes);r.pop('report_sha256');r['report_sha256']=n.sha(n.canonical(r));a.write_atomic(self.path,n.canonical(r)+b'\n');return r
    def sign(self): return l.sign(self.root,self.keys,self.path,'reviewer','Private pilot reviewed')
    def test_real_signature_and_exact_bytes(self):
        self.approve();r=self.report();p=self.sign();raw=p.read_bytes();v=l.verify(raw,self.pub,self.k)
        self.assertEqual(v['signature'],'VALID');self.assertEqual(v['report_sha256'],r['report_sha256']);self.assertFalse(v['publication_eligible'])
        obj=a.parse(a.unb64(a.parse(raw)['artifact_b64']));self.assertEqual(a.unb64(obj['report_b64']),self.path.read_bytes());self.assertEqual(p.stat().st_mode&0o777,0o600)
    def test_duplicate(self):
        self.approve();self.report();p=self.sign();before=p.read_bytes()
        with self.assertRaises(FileExistsError):self.sign()
        self.assertEqual(p.read_bytes(),before)
    def test_placeholder(self):
        with self.assertRaises(ValueError):l.register(self.root,HOST,'REFERENCIA_REAL','operator','Internal approval record',24)
        self.report(authorization_ref='REFERENCIA_REAL')
        with self.assertRaises(ValueError):self.sign()
    def test_no_retroactive_approval(self):
        self.report();self.approve()
        with self.assertRaises(ValueError):self.sign()
    def test_revoked_authorization(self):
        self.approve();self.report();l.revoke(self.root,REF,'Scope withdrawn')
        with self.assertRaises(ValueError):self.sign()
    def test_scope_mismatch(self):
        l.register(self.root,'i-314.com',REF,'operator','Internal approval record',24);self.report()
        with self.assertRaises(ValueError):self.sign()
    def test_tamper_and_wrong_key(self):
        self.approve();self.report();p=self.sign();raw=p.read_bytes();e=a.parse(raw);sig=bytearray(a.unb64(e['signature_b64']));sig[0]^=1;e['signature_b64']=a.b64(sig)
        with self.assertRaises(ValueError):l.verify(a.canonical(e),self.pub,self.k)
        with self.assertRaises(ValueError):l.verify(raw,self.pub,'0'*64)
    def test_history_key_rotation_and_revocation(self):
        self.approve();self.report();self.sign();a.generate(self.keys,True)
        self.assertEqual(l.history(self.root,self.keys)[0]['local_key_status'],'RETIRED')
        a.revoke(self.keys,self.k,'test reason');v=l.history(self.root,self.keys)[0];self.assertEqual(v['local_key_status'],'REVOKED');self.assertEqual(v['signature'],'VALID')
    def test_observe_requires_registered_reference(self):
        with patch.object(f,'save_observation') as call:
            with self.assertRaises(FileNotFoundError):l.observe_registered(self.root,REF,self.path)
            call.assert_not_called();self.approve();l.observe_registered(self.root,REF,self.path);call.assert_called_once_with(self.path,HOST,True,REF)
            l.revoke(self.root,REF,'Scope withdrawn')
            with self.assertRaises(ValueError):l.observe_registered(self.root,REF,self.path)
            self.assertEqual(call.call_count,1)
    def test_expired_and_failed_handshake(self):
        auth=self.approve();self.report(started_at=auth['expires_at'],finished_at=auth['expires_at'])
        with self.assertRaises(ValueError):self.sign()
        self.path.unlink();r=fixture(timeout=True);a.write_atomic(self.path,n.canonical(r));v=l.verify(self.sign().read_bytes(),self.pub,self.k);self.assertFalse(v['verified_handshake']);self.assertEqual(v['key_exchange'],'INDETERMINATE')
    def test_tampered_history(self):
        self.approve();self.report();p=self.sign();p.write_bytes(b'{}');self.assertEqual(l.history(self.root,self.keys)[0]['signature'],'UNVERIFIED')
    def test_overview_no_write(self):
        self.assertEqual(l.overview(self.root)['records'],0);self.assertFalse(self.root.exists())

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask': raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado en entorno de validación')
class NativeLedgerWebTest(unittest.TestCase):
    def test_isolation_and_read_only(self):
        import os
        for mode,expected in [('public',404),('demo',403),('research',302)]:
            with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_MODE':mode,'QMONITOR_INSTANCE':t,'QMONITOR_PUBLIC_FILE':str(Path(t)/'catalogue.json')}):
                app=create_app();app.testing=True;c=app.test_client()
                self.assertEqual(c.get('/native-ledger').status_code,expected)
                if mode=='research':
                    with c.session_transaction() as session: session['admin']=True
                    r=c.get('/native-ledger');self.assertEqual(r.status_code,200);self.assertIn(b'Native evidence',r.data)
                    with c.session_transaction() as session: token=session['csrf']
                    self.assertEqual(c.post('/native-ledger',data={'csrf':token}).status_code,405)
                self.assertFalse((Path(t)/'native-ledger').exists())
