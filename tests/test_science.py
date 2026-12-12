import json,tempfile,unittest
from pathlib import Path
from datetime import date,timedelta
from qmonitor import core,collect,science,provider
from qmonitor.demo import csv_bytes,seed

class ScienceTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.db=core.connect(':memory:');core.init(self.db);science.init(self.db)
        core.import_registry(self.db,csv_bytes(core.REG_FIELDS,[dict(zip(core.REG_FIELDS,['A','Fixture','AR','FINTECH','PRIVATE','example.com','','true','']))]))
        self.policy={'schema':1,'sources':{k:{'enabled':True,'kind':v,'countries':['AR'],'legal_ref':'FIXTURE','license_ref':'FIXTURE','approved_by':'test','valid_until':(core.utc_day()+timedelta(days=1)).isoformat(),'collection_allowed':True,'aggregate_publication_allowed':True,'allowed_source_hosts':['source.example.com']} for k,v in collect.KINDS.items()}}
        self.save()
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def save(self):(self.root/'sources.json').write_text(json.dumps(self.policy))
    def add(self,claim='NEGOTIATED',alg='X25519MLKEM768',days=0,approval=True,attr='UNKNOWN',function='KEY_ESTABLISHMENT',source='LICENSED_DATASET'):
        r=dict(zip(core.EV_FIELDS,['A','example.com',function,alg,claim,attr,(core.utc_day()-timedelta(days=days)).isoformat(),source,'https://source.example.com/record','Fixture','Fixture','Public endpoint']))
        core.import_evidence(self.db,csv_bytes(core.EV_FIELDS,[r])); e=dict(self.db.execute('SELECT * FROM evidence WHERE digest=?',(core.digest(r),)).fetchone())
        if approval:core.review(self.db,e['id'],'APPROVED','test','fixture')
        return e
    def analyze(self):return science.analyze(self.db)
    def attach(self,e,p='edge-a',review=False,change=None):
        item={'evidence_digest':e['digest'],'provider_id':p,'service':e['service'],'function':e['function'],'observed_on':e['observed_on'],'source_ref':'https://source.example.com/provider','excerpt':'Explicit fixture attribution'};item.update(change or {})
        provider.ingest(self.db,self.root,'A',json.dumps({'schema':1,'assertions':[item]}).encode());aid=self.db.execute('SELECT max(id) FROM provider_assertions').fetchone()[0]
        if review:science.provider_review(self.db,aid,'APPROVED','fixture')
        return aid
    def test_zero_denominator(self):self.assertIsNone(science.analyze(self.db,'ES')['metrics'][0]['rate'])
    def test_no_evidence(self):self.assertEqual(self.analyze()['profiles']['A']['coverage'],0)
    def test_pending(self):self.add(approval=False);r=self.analyze();self.assertEqual(r['states'],{'PENDING':1});self.assertFalse(r['algorithms'])
    def test_stale(self):self.add(days=91);self.assertEqual(self.analyze()['states'],{'STALE':1})
    def test_superseded(self):self.add(days=1);self.add('SUPPORTED');r=self.analyze();self.assertEqual(r['states'],{'CURRENT':1,'SUPERSEDED':1});self.assertEqual(r['base']['summary']['positive'],0)
    def test_conflict(self):self.add();self.add('NOT_OBSERVED','NONE');r=self.analyze();self.assertEqual(r['states'],{'CONFLICT':2});self.assertFalse(r['algorithms'])
    def test_unique_count(self):self.add();self.add('SUPPORTED');r=self.analyze();self.assertEqual(r['algorithms'][0]['negotiated'],1);self.assertEqual(r['algorithms'][0]['supported'],1)
    def test_unknown_provider(self):self.add();r=self.analyze();self.assertEqual(r['provider_unresolved'],1);self.assertEqual(r['providers'],[])
    def test_provider_pending_then_approved(self):
        e=self.add();aid=self.attach(e);self.assertEqual(self.analyze()['providers'],[]);science.provider_review(self.db,aid,'APPROVED','fixture');self.assertEqual(self.analyze()['providers'],[('edge-a',1)]);self.assertEqual(self.analyze()['base']['summary']['buckets']['unattributed'],1)
    def test_provider_revoked(self):
        aid=self.attach(self.add(),review=True);science.provider_review(self.db,aid,'REJECTED','withdrawn');self.assertEqual(self.analyze()['providers'],[])
    def test_provider_conflict(self):
        e=self.add();self.attach(e,review=True);self.attach(e,'edge-b',review=True);self.assertEqual(self.analyze()['providers'],[]);self.assertEqual(self.analyze()['provider_unresolved'],1)
    def test_provider_mismatch(self):
        with self.assertRaises(ValueError):self.attach(self.add(),change={'service':'other'})
    def test_provider_policy_block(self):
        self.policy['sources']['provider_file']['enabled']=False;self.save()
        with self.assertRaises(ValueError):self.attach(self.add())
    def test_provider_institutional_conflict(self):
        with self.assertRaises(ValueError):self.attach(self.add(attr='INSTITUTIONAL'))
    def test_document_import(self):
        item={'institution_id':'A','domain':'example.com','source_ref':'https://source.example.com/doc','observed_on':core.utc_day().isoformat(),'claim':'DEPLOYMENT_REPORTED','source_type':'OFFICIAL_DOCUMENT','algorithm':'ML-DSA-65','function':'SIGNATURE','excerpt':'fixture','scope':'defined deployment','service':'documents'};p=self.root/'doc.json';p.write_text(json.dumps({'schema':1,'claims':[item]}));res=collect.collect(self.db,self.root,'document_file','A',p);self.assertEqual(res['inserted'],1);eid=self.db.execute('SELECT id FROM evidence').fetchone()[0];core.review(self.db,eid,'APPROVED','test','fixture');r=self.analyze();self.assertEqual(r['base']['summary']['reported'],1);self.assertEqual(r['base']['summary']['positive'],0)
    def test_classic_tls_fields(self):
        item={'hostname':'example.com','record_id':'fixture','source_ref':'https://source.example.com/tls','observed_on':core.utc_day().isoformat(),'protocol':'TLS1.3','selected_group':'X25519','handshake_completed':True,'authentication_algorithm':'ECDSA','cipher_suite':'TLS_AES_256_GCM_SHA384'};p=self.root/'tls.json';p.write_text(json.dumps({'schema':1,'observations':[item]}));res=collect.collect(self.db,self.root,'tls_dataset','A',p);self.assertEqual(res['inserted'],4)
        for e in self.db.execute('SELECT id FROM evidence').fetchall():core.review(self.db,e['id'],'APPROVED','test','fixture')
        self.assertEqual(self.analyze()['base']['summary']['positive'],0);self.assertEqual(len(self.analyze()['algorithms']),4)
    def test_demo_baseline(self):
        db=core.connect(':memory:');core.init(db);science.init(db);seed(db);r=science.analyze(db);self.assertEqual((r['base']['summary']['n'],r['base']['summary']['positive']),(672,376));self.assertFalse(r['providers']);db.close()
