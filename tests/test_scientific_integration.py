import os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from datetime import timedelta
from qmonitor import scientific_integration as s, evidence_revocation as rev, advanced_science as adv, native_ledger as l, attestation as a, core
import test_advanced_science as fixtures

class IntegrationTest(unittest.TestCase):
    def setUp(self):
        self.fixture=fixtures.AdvancedTest();self.fixture.setUp();self.cat=self.fixture.cat;self.now=self.fixture.now;self.row=self.fixture.r
    def calc(self,n=(),i=()):return s.inventory(self.cat,n,i,self.now)
    def imported(self,**kw):return {**self.row,'catalogue_sha256':self.cat['source_sha256'],'native_capture_verified':False,'source_kind':'OWNER_SUPPLIED',**kw}
    def test_empty(self):
        v=self.calc();self.assertEqual(v['domains'],2);self.assertIsNone(v['sources']['native']['overall']['PQAI_exchange_observed']['percent']);self.assertFalse(v['publication_enabled'])
    def test_source_discordance(self):
        v=self.calc([self.row],[self.imported(key_exchange='CLASSICAL_OBSERVED')]);self.assertEqual(v['cross_source']['exchange_different'],1);self.assertEqual(v['cross_source']['authentication_different'],0);self.assertNotIn('overall',v)
    def test_equal_time_conflict(self):
        v=self.calc([self.row,{**self.row,'key_exchange':'CLASSICAL_OBSERVED'}]);self.assertEqual(v['sources']['native']['quality']['conflicting_latest_domains'],1)
    def test_exclusion_both(self):
        v=self.calc([{**self.row,'local_evidence_revoked':True}],[self.imported(local_evidence_revoked=True)]);self.assertEqual(v['cross_source']['overlapping_domains'],0)
        for x in v['sources'].values():self.assertEqual(x['individually_excluded'],1);self.assertEqual(x['overall']['domains_with_recent_record'],0)
    def test_local_marker(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);(root/'native-ledger').mkdir(mode=0o700);(root/'native-ledger'/'records').mkdir(mode=0o700);ident='a'*64;row={**self.row,'report_sha256':ident}
            with patch('qmonitor.native_ledger.history',return_value=[row]):
                with self.assertRaises(ValueError):s.exclude(root,self.cat,'native',ident,'Reviewer','Reason long')
                self.assertFalse(rev.excluded(root,'native',ident));s.exclude(root,self.cat,'native',ident,'Reviewer','Reason long',True)
                self.assertTrue(rev.excluded(root,'native',ident));self.assertFalse(rev.excluded(root,'imported',ident))
                with self.assertRaises(FileExistsError):s.exclude(root,self.cat,'native',ident,'Reviewer','Reason long',True)
                rev.marker(root,'native',ident).write_text('damaged');self.assertTrue(rev.excluded(root,'native',ident))
    def test_missing_record(self):
        with tempfile.TemporaryDirectory() as t:
            with self.assertRaises(ValueError):s.exclude(Path(t),self.cat,'native','a'*64,'Reviewer','Reason long',True)
    def test_offline(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);p=root/'csv';p.write_bytes(self.fixture.raw)
            with patch('socket.socket',side_effect=AssertionError('network')):v=s.load(root,p,self.now)
            self.assertFalse(v['documentary']['database_present']);self.assertEqual(list(root.iterdir()),[p])
    def test_documentary_unlinked_and_rejected(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            with core.managed_connect(root/'research.sqlite3') as db:
                core.init(db);core.import_registry(db,self.fixture.raw)
                r=dict(zip(core.EV_FIELDS,['A','TLS','KEY_ESTABLISHMENT','ML-KEM-768','PILOT','UNKNOWN',self.now.date().isoformat(),'OFFICIAL_DOCUMENT','https://example.org','pilot','license','scope']))
                from qmonitor.demo import csv_bytes
                core.import_evidence(db,csv_bytes(core.EV_FIELDS,[r]));eid=db.execute('SELECT id FROM evidence').fetchone()[0];core.review(db,eid,'APPROVED','reviewer','reason')
            cut=l.now()+timedelta(seconds=1);v=s.documentary(root,self.cat,cut);self.assertEqual(v['states']['approved_unlinked'],1);self.assertEqual(v['linked_institutions'],0)
            with core.managed_connect(root/'research.sqlite3') as db:core.review(db,eid,'REJECTED','reviewer','reason')
            self.assertEqual(s.documentary(root,self.cat,l.now()+timedelta(seconds=1))['states']['rejected'],1)

    def test_real_native_exclusion(self):
        from qmonitor import native_observation as n, public_evidence as pub
        import test_native_ledger as fixture
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);store=root/'native-ledger';keys=root/'attestation';a.generate(keys)
            l.register(store,fixture.HOST,fixture.REF,'operator','Internal approval record',24)
            report=fixture.fixture();path=root/'report.json';a.write_atomic(path,n.canonical(report)+b'\n')
            bundle=l.sign(store,keys,path,'reviewer','Private pilot reviewed');before=bundle.read_bytes();ident=report['report_sha256']
            self.assertFalse(l.history(store,keys)[0]['local_evidence_revoked'])
            s.exclude(root,self.cat,'native',ident,'reviewer','local exclusion test',True)
            row=l.history(store,keys)[0];self.assertEqual(row['signature'],'VALID');self.assertTrue(row['local_evidence_revoked']);self.assertEqual(bundle.read_bytes(),before)
            with self.assertRaises(ValueError):pub.source_summary(store,keys,ident)
    def test_linked_document_and_tamper(self):
        import test_document_acquisition as fixture
        from qmonitor import monitor, campaign
        from qmonitor.demo import csv_bytes
        f=fixture.DocumentAcquisitionTest();f.setUp();self.addCleanup(f.tearDown)
        ident=f.ingest()['id'];f.prepare(ident);raw=(f.root/'prepared'/'claims.json').read_bytes()
        with core.managed_connect(f.root/'research.sqlite3') as db:
            monitor.enqueue(db,f.root,'document_file','A',raw);monitor.process_one(db,f.root)
            eid=db.execute('SELECT id FROM evidence').fetchone()[0];core.review(db,eid,'APPROVED','reviewer','reason')
            records=[dict(zip(core.REG_FIELDS,[r['id'],r['name'],r['country'],r['sector'],r['ownership'],r['domain'],r['official_source'],'true',r['subsector']])) for r in db.execute('SELECT * FROM institutions')]
        cat=campaign.catalogue(csv_bytes(core.REG_FIELDS,records));cut=l.now()+timedelta(seconds=1)
        self.assertEqual(s.documentary(f.root,cat,cut)['states']['approved_archive_linked'],1)
        (f.root/'document-acquisition'/ident/'original.txt').write_text('tampered')
        self.assertEqual(s.documentary(f.root,cat,cut)['states']['integrity_or_link_failed'],1)

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask':raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado')
class IntegrationWebTest(unittest.TestCase):
    def test_isolation(self):
        for mode,expected in [('public',404),('demo',403),('research',302)]:
            with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_MODE':mode,'QMONITOR_INSTANCE':t,'QMONITOR_PUBLIC_FILE':str(Path(t)/'catalogue.json')}):
                app=create_app();app.testing=True;client=app.test_client();self.assertEqual(client.get('/scientific-integration').status_code,expected)
                if mode=='research':
                    with client.session_transaction() as session:session['admin']=True
                    fixture=IntegrationTest();fixture.setUp();info=fixture.calc();info['documentary']={'linked_institutions':0,'states':{},'claims':{}}
                    with patch('qmonitor.scientific_integration.load',return_value=info):self.assertIn(b'Scientific',client.get('/scientific-integration').data)
