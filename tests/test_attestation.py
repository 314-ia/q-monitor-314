import json, os, tempfile, unittest
from datetime import date
from pathlib import Path
from qmonitor import attestation as a, core, monitor, science
from qmonitor.demo import csv_bytes

class AttestationTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)/'attestation'
        self.db=core.connect(':memory:');core.init(self.db);science.init(self.db);monitor.init(self.db)
        row=dict(zip(core.REG_FIELDS,['A','Fixture','AR','FINTECH','PRIVATE','example.com','','true','']))
        core.import_registry(self.db,csv_bytes(core.REG_FIELDS,[row]))
        self.k=a.generate(self.root);self.pub=(self.root/'keys'/self.k/'public.pem').read_bytes()
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def snapshot(self):
        monitor.capture(self.db)
        return a.attest(self.root,self.db,'LONGITUDINAL_SNAPSHOT',1)
    def add_evidence(self,approve=True):
        r=dict(zip(core.EV_FIELDS,['A','WEB','KEY_ESTABLISHMENT','X25519MLKEM768','NEGOTIATED','UNKNOWN',core.utc_day().isoformat(),'ACADEMIC_DATASET','fixture','fixture','fixture','fixture']))
        core.import_evidence(self.db,csv_bytes(core.EV_FIELDS,[r]))
        if approve:core.review(self.db,1,'APPROVED','fixture','fixture')
    def test_real_signature_snapshot(self):
        p=self.snapshot();m=a.verify_bundle(p.read_bytes(),self.pub)
        self.assertEqual(m['algorithm'],'ML-DSA-65');self.assertEqual(m['key_id'],self.k)
        self.assertEqual(len(a.unb64(a.parse(p.read_bytes())['signature_b64'])),3309)
        self.assertEqual(a.overview(self.root)['bundles'],1)
        self.assertEqual(p.stat().st_mode & 0o777,0o600)
    def test_tamper_artifact(self):
        e=a.parse(self.snapshot().read_bytes());e['artifact_b64']=a.b64(b'{}')
        with self.assertRaises(ValueError):a.verify_bundle(a.canonical(e),self.pub)
    def test_tamper_manifest(self):
        e=a.parse(self.snapshot().read_bytes());e['manifest']['created_at']='2000-01-01T00:00:00Z'
        with self.assertRaises(ValueError):a.verify_bundle(a.canonical(e),self.pub)
    def test_tamper_signature(self):
        e=a.parse(self.snapshot().read_bytes());sig=bytearray(a.unb64(e['signature_b64']));sig[0]^=1;e['signature_b64']=a.b64(sig)
        with self.assertRaises(ValueError):a.verify_bundle(a.canonical(e),self.pub)
    def test_wrong_key_rotation_and_revocation(self):
        p=self.snapshot();old=self.k;new=a.generate(self.root,True);pub=(self.root/'keys'/new/'public.pem').read_bytes()
        self.assertNotEqual(old,new);self.assertEqual(a.state(self.root)['keys'][old]['status'],'RETIRED')
        with self.assertRaises(ValueError):a.verify_bundle(p.read_bytes(),pub)
        a.verify_bundle(p.read_bytes(),self.pub)
        a.revoke(self.root,new,'fixture');self.assertIsNone(a.state(self.root)['active'])
        with self.assertRaises(ValueError):a.attest(self.root,self.db,'LONGITUDINAL_SNAPSHOT',1)
    def test_evidence_approval_and_revocation(self):
        self.add_evidence(False)
        with self.assertRaises(ValueError):a.attest(self.root,self.db,'EVIDENCE_RECORD',1)
        core.review(self.db,1,'APPROVED','fixture','fixture');p=a.attest(self.root,self.db,'EVIDENCE_RECORD',1)
        self.assertEqual(a.verify_bundle(p.read_bytes(),self.pub)['kind'],'EVIDENCE_RECORD')
        core.review(self.db,1,'REJECTED','fixture','fixture')
        with self.assertRaises(ValueError):a.attest(self.root,self.db,'EVIDENCE_RECORD',1)
        a.verify_bundle(p.read_bytes(),self.pub)
    def test_tampered_database(self):
        monitor.capture(self.db)
        with self.db:self.db.execute("UPDATE monitor_snapshots SET digest='bad'")
        with self.assertRaises(ValueError):a.attest(self.root,self.db,'LONGITUDINAL_SNAPSHOT',1)
    def test_demo_rejected(self):
        monitor.capture(self.db)
        row=dict(zip(core.REG_FIELDS,['DEMO-A','Fixture','AR','FINTECH','PRIVATE','example.com','','true','']))
        core.import_registry(self.db,csv_bytes(core.REG_FIELDS,[row]))
        with self.assertRaises(ValueError):a.attest(self.root,self.db,'LONGITUDINAL_SNAPSHOT',1)
    def test_permissions_and_no_overwrite(self):
        path=self.root/'keys'/self.k/'private.pem';self.assertEqual(path.stat().st_mode & 0o777,0o600)
        with self.assertRaises(ValueError):a.generate(self.root)
        monitor.capture(self.db);os.chmod(path,0o644)
        with self.assertRaises(ValueError):a.attest(self.root,self.db,'LONGITUDINAL_SNAPSHOT',1)
    def test_duplicate_json_and_classic_key(self):
        with self.assertRaises(ValueError):a.parse(b'{"x":1,"x":2}')
        private=a.run('genpkey','-algorithm','ED25519');pub=a.run('pkey','-pubout',data=private)
        with self.assertRaises(ValueError):a.key_id(pub)
