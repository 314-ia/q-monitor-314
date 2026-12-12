import json, tempfile, unittest
from pathlib import Path
from datetime import date,timedelta
from unittest.mock import patch
from qmonitor import core,collect,monitor,document_acquisition as doc
from qmonitor.demo import csv_bytes

class DocumentAcquisitionTest(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.root=Path(self.t.name)
        with core.managed_connect(self.root/'research.sqlite3') as db:
            core.init(db);monitor.init(db)
            core.import_registry(db,csv_bytes(core.REG_FIELDS,[dict(zip(core.REG_FIELDS,['A','Fixture','AR','FINTECH','PRIVATE','example.com','','true',''])),dict(zip(core.REG_FIELDS,['B','Other','ES','FINTECH','PRIVATE','example.com','','true','']))]))
        self.policy={'schema':1,'sources':{'document_file':{'enabled':True,'kind':'DOCUMENT_FILE','countries':['AR'],'legal_ref':'TEST ONLY','license_ref':'TEST ONLY','approved_by':'fixture','valid_until':(core.utc_day()+timedelta(days=1)).isoformat(),'collection_allowed':True,'aggregate_publication_allowed':True,'allowed_source_hosts':['data.example.com']}}}
        self.save();self.text=self.root/'source.txt';self.text.write_text('Pilot of ML-KEM-768 only. No production deployment.');self.ref='https://data.example.com/doc';self.obs=core.utc_day().isoformat()
    def tearDown(self): self.t.cleanup()
    def save(self): (self.root/'sources.json').write_text(json.dumps(self.policy))
    def ingest(self,k='A',ref=None): return doc.ingest(self.root,k,ref or self.ref,self.obs,self.text)
    def prepare(self,ident,**kw):
        args=dict(start=0,end=25,algorithm='ML-KEM-768',function='KEY_ESTABLISHMENT',claim='PILOT',source_type='OFFICIAL_DOCUMENT',service='TLS pilot',scope='Pilot only',reviewer='fixture',reason='context reviewed',out=self.root/'prepared',confirm=True);args.update(kw);return doc.prepare(self.root,ident,**args)
    def test_intake_offline_and_immutable(self):
        before=(self.root/'research.sqlite3').read_bytes()
        with patch('socket.create_connection',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('DNS')):
            r=self.ingest();self.assertEqual(r['status'],'ARCHIVED_PRIVATE_DRAFT');self.assertEqual(self.ingest()['status'],'UNCHANGED');self.assertEqual(doc.status(self.root)['archived'],1)
        folder=self.root/'document-acquisition'/r['id'];self.assertEqual((folder/'original.txt').read_bytes(),self.text.read_bytes());self.assertEqual(folder.stat().st_mode&0o777,0o700);self.assertEqual((folder/'report.json').stat().st_mode&0o777,0o600);self.assertEqual(before,(self.root/'research.sqlite3').read_bytes())
    def test_no_match_not_negative(self):
        self.text.write_text('Ordinary notice.');r=self.ingest();self.assertEqual(r['mentions'],0);self.assertEqual(doc.status(self.root)['without_mentions'],1)
    def test_tampered_original(self):
        r=self.ingest();(self.root/'document-acquisition'/r['id']/'original.txt').write_text('altered');self.assertEqual(doc.status(self.root)['integrity_failed'],1)
        with self.assertRaises(ValueError): doc.show(self.root,r['id'])
    def test_policy(self):
        with self.assertRaises(ValueError): self.ingest('B')
        with self.assertRaises(ValueError): self.ingest(ref='https://wrong.example.com/doc')
        self.policy['sources']['document_file']['enabled']=False;self.save()
        with self.assertRaises(ValueError): self.ingest()
    def test_policy_change_blocks_preparation(self):
        r=self.ingest();self.policy['sources']['document_file']['license_ref']='CHANGED';self.save()
        with self.assertRaises(ValueError): self.prepare(r['id'])
    def test_explicit_review_and_classification(self):
        ident=self.ingest()['id']
        for kw in ({'confirm':False},{'claim':'NEGOTIATED'},{'claim':'NOT_OBSERVED'},{'function':'AUTHENTICATION'},{'end':999}):
            with self.assertRaises(ValueError): self.prepare(ident,**kw)
    def test_prepare_and_existing_queue(self):
        ident=self.ingest()['id'];out=self.root/'prepared';r=self.prepare(ident);self.assertEqual(r['status'],'PREPARED_FOR_PENDING_REVIEW');raw=(out/'claims.json').read_bytes();item=json.loads(raw)['claims'][0];self.assertEqual(item['excerpt'],self.text.read_text()[:25]);self.assertIn(ident,item['scope']);self.assertEqual(doc.collect.hash_bytes(raw),json.loads((out/'review.json').read_bytes())['artifact_sha256'])
        with core.managed_connect(self.root/'research.sqlite3') as db:
            self.assertEqual(db.execute('SELECT count(*) FROM evidence').fetchone()[0],0);monitor.enqueue(db,self.root,'document_file','A',raw);self.assertEqual(monitor.process_one(db,self.root)['status'],'PENDING_REVIEW');self.assertEqual(db.execute('SELECT count(*) FROM reviews').fetchone()[0],0);self.assertEqual(db.execute('SELECT claim FROM evidence').fetchone()[0],'PILOT')
        with self.assertRaises(ValueError): self.prepare(ident)
    def test_reject_symlink(self):
        target=self.root/'link';target.symlink_to(self.text)
        with self.assertRaises(OSError): doc.ingest(self.root,'A',self.ref,self.obs,target)
    def test_no_catalogue(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertFalse(doc.status(t)['research_db_present'])
            with self.assertRaises(ValueError):doc.ingest(t,'A',self.ref,self.obs,self.text)

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as e:
    if e.name!='flask': raise
    create_app=None
@unittest.skipIf(create_app is None,'Flask no instalado en entorno de validación')
class DocumentAcquisitionWebTest(unittest.TestCase):
    def test_modes(self):
        for mode,expected in [('public',404),('demo',403),('research',302)]:
            with tempfile.TemporaryDirectory() as t,patch.dict('os.environ',{'QMONITOR_INSTANCE':t,'QMONITOR_MODE':mode}):
                c=create_app().test_client();self.assertEqual(c.get('/document-acquisition').status_code,expected)
                if mode=='research':
                    with c.session_transaction() as s:s['admin']=True
                    self.assertEqual(c.get('/document-acquisition').status_code,200)
