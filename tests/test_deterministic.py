import json,os,tempfile,unittest
from pathlib import Path
from datetime import date,timedelta
from unittest.mock import patch
from qmonitor import core,collect,deterministic as det,ai_research as ai
from qmonitor.demo import csv_bytes

class DeterministicTest(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.root=Path(self.t.name);self.manifest=self.root/'manifest.json'
        with core.managed_connect(self.root/'research.sqlite3') as db:
            core.init(db);core.import_registry(db,csv_bytes(core.REG_FIELDS,[dict(zip(core.REG_FIELDS,['A','Fixture','AR','FINTECH','PRIVATE','example.com','','true',''])),dict(zip(core.REG_FIELDS,['B','Other','ES','FINTECH','PRIVATE','example.com','','true','']))]))
        self.policy={'schema':1,'sources':{k:{'enabled':True,'kind':v,'countries':['AR'],'legal_ref':'TEST ONLY','license_ref':'TEST ONLY','approved_by':'fixture','valid_until':(core.utc_day()+timedelta(days=1)).isoformat(),'collection_allowed':True,'aggregate_publication_allowed':True,'allowed_source_hosts':['data.example.com']} for k,v in collect.KINDS.items()}}
        self.save();self.item={'institution_id':'A','kind':'document_text','file':'doc.txt','source_ref':'https://data.example.com/doc','observed_on':core.utc_day().isoformat()};(self.root/'doc.txt').write_text('No deployment of ML-KEM-768. Pilot of ML-DSA-65 only.')
        self.obs={'hostname':'example.com','record_id':'fixture','source_ref':'https://data.example.com/record','observed_on':core.utc_day().isoformat(),'protocol':'TLS1.3','accepted_groups':['MLKEM768'],'selected_group':'X25519MLKEM768','handshake_completed':True}
    def tearDown(self):self.t.cleanup()
    def save(self):(self.root/'sources.json').write_text(json.dumps(self.policy))
    def batch(self,items):
        self.manifest.write_text(json.dumps({'schema':1,'items':items}));return det.analyze_batch(self.root,self.manifest)
    def tls(self):
        (self.root/'tls.json').write_text(json.dumps({'schema':1,'observations':[self.obs]}));return {'institution_id':'A','kind':'tls_dataset','file':'tls.json'}
    def test_document_literal_no_adoption(self):
        with patch('socket.create_connection',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('DNS')):
            r=self.batch([self.item]);a=r['results'][0];self.assertEqual(a['status'],'DOCUMENT_MENTIONS_ONLY');self.assertEqual(len(a['hits']),2);self.assertNotIn('candidates',a);self.assertEqual(r['llm_calls'],0)
        for h in a['hits']: self.assertEqual((self.root/'doc.txt').read_text()[h['start']:h['end']],h['literal'])
        digest=r.pop('report_sha256');self.assertEqual(digest,core.digest(r))
    def test_no_match_not_negative(self):
        (self.root/'doc.txt').write_text('Generic notice.');r=self.batch([self.item]);self.assertEqual(r['results'][0]['status'],'NO_RULE_MATCH')
    def test_tls_completed_and_no_db_writes(self):
        before=(self.root/'research.sqlite3').read_bytes();r=self.batch([self.tls()]);rows=r['results'][0]['candidates'];self.assertEqual({x['claim'] for x in rows},{'SUPPORTED','NEGOTIATED'});self.assertEqual({x['attribution'] for x in rows},{'UNKNOWN'});self.assertEqual({x['institution_id'] for x in rows},{'A'});self.assertEqual(before,(self.root/'research.sqlite3').read_bytes())
    def test_tls_incomplete(self):
        self.obs['handshake_completed']=False;r=self.batch([self.tls()]);self.assertEqual([x['claim'] for x in r['results'][0]['candidates']],['SUPPORTED'])
    def test_policy_and_jurisdiction(self):
        r=self.batch([dict(self.item,institution_id='B')]);self.assertEqual(r['counts'],{'REJECTED':1});self.policy['sources']['document_file']['enabled']=False;self.save();self.assertEqual(self.batch([self.item])['counts'],{'REJECTED':1})
    def test_source_and_domain_mismatch(self):
        self.obs['hostname']='wrong.example.com';r=self.batch([dict(self.item,source_ref='https://wrong.example.com/x'),self.tls()]);self.assertEqual(r['counts'],{'REJECTED':2})
    def test_duplicate_and_determinism(self):
        r=self.batch([self.item,self.item]);self.assertEqual(r['counts']['DUPLICATE_IN_BATCH'],1);self.assertEqual(r,self.batch([self.item,self.item]))
    def test_bad_paths_and_network_kind(self):
        r=self.batch([dict(self.item,file='../outside.txt'),dict(self.item,kind='ct_crtsh')]);self.assertEqual(r['counts'],{'REJECTED':2})
    def test_strict_json(self):
        with self.assertRaises(ValueError):det.strict_json('{"x":1,"x":2}')
    def test_report_private_and_no_overwrite(self):
        p=self.root/'report.json';det.write_report(p,self.batch([self.item]));self.assertEqual(p.stat().st_mode&0o777,0o600)
        with self.assertRaises(FileExistsError):det.write_report(p,{})
    def test_ai_gate_no_network(self):
        with patch.dict(os.environ,{'QMONITOR_ENABLE_AI':'0','OPENAI_API_KEY':'dummy'}),patch.object(ai,'build_opener') as net:
            with self.assertRaises(ValueError):ai.openai_call({})
            net.assert_not_called()

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as e:
    if e.name!='flask':raise
    create_app=None
@unittest.skipIf(create_app is None,'Flask no instalado en entorno de validación')
class DeterministicWebTest(unittest.TestCase):
    def test_modes(self):
        for mode,expected in [('public',404),('demo',403),('research',302)]:
            with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_INSTANCE':t,'QMONITOR_MODE':mode}):
                c=create_app().test_client();self.assertEqual(c.get('/deterministic').status_code,expected)
                if mode=='research':
                    with c.session_transaction() as s:s['admin']=True
                    self.assertEqual(c.get('/deterministic').status_code,200)
