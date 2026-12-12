import json, tempfile, unittest, os
from datetime import date
from pathlib import Path
from unittest.mock import patch
from qmonitor import ai_research as ai, core, collect
from qmonitor.demo import csv_bytes

DOC=b'Fixture Bank reports a pilot using ML-KEM-768 for key establishment.'
CAND={'claim':'PILOT','algorithm':'ML-KEM-768','function':'KEY_ESTABLISHMENT','excerpt':DOC.decode(),'service':'pilot','scope':'reported pilot only'}
NONE={'claim':'NONE','algorithm':'NONE','function':'NONE','excerpt':'','service':'','scope':''}
YES={'decision':'ACCEPT','reason':'fixture accepts'}
NO={'decision':'REJECT','reason':'fixture rejects'}
class AIResearchTest(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();self.addCleanup(self.t.cleanup);self.root=Path(self.t.name)
        with core.managed_connect(self.root/'research.sqlite3') as db:
            core.init(db);core.import_registry(db,csv_bytes(core.REG_FIELDS,[dict(zip(core.REG_FIELDS,['REAL-1','Fixture Bank','AR','BANKING','PRIVATE','fixture.org','https://fixture.org','true','']))]))
        policy={'schema':1,'sources':{'document_file':{'kind':'DOCUMENT_FILE','enabled':True,'collection_allowed':True,'aggregate_publication_allowed':True,'countries':['AR'],'legal_ref':'fixture','license_ref':'fixture','approved_by':'fixture','valid_until':'2099-12-31','allowed_source_hosts':['fixture.org'],'ai_processing_allowed':True,'ai_processing_ref':'fixture only'}}}
        self.policy=policy;self.write_policy()
    def write_policy(self): (self.root/'sources.json').write_text(json.dumps(self.policy))
    def enqueue(self,db,doc=DOC,ref='https://fixture.org/report',k='REAL-1'):
        return ai.enqueue(db,self.root,k,ref,core.utc_day().isoformat(),'OFFICIAL_DOCUMENT',doc,'fixture authorization')
    def runstage(self,db,j,out):
        return ai.run_one(db,self.root,j,'fixture-model',lambda body:(out,'resp-fixture',{'total_tokens':10}))
    def test_pipeline_draft_not_imported(self):
        with ai.open_queue(self.root) as db:
            j=self.enqueue(db);self.assertEqual(self.enqueue(db),j)
            self.assertEqual(self.runstage(db,j,CAND),'QUEUED');self.assertEqual(self.runstage(db,j,YES),'QUEUED');self.assertEqual(self.runstage(db,j,YES),'PENDING_HUMAN')
            obj=ai.draft(db,self.root,j,'human fixture review');self.assertEqual(obj['claims'][0]['claim'],'PILOT');self.assertEqual(obj['ai_provenance']['status'],'DRAFT_NOT_APPROVED');self.assertEqual(len(obj['ai_provenance']['attempts']),3)
            _,p=ai.permission(self.root,ai.identity(self.root,'REAL-1'),'https://fixture.org/report');self.assertEqual(len(collect.document_rows(ai.identity(self.root,'REAL-1'),p,json.dumps(obj))),1)
        with core.managed_connect(self.root/'research.sqlite3') as db:self.assertEqual(db.execute('SELECT count(*) FROM evidence').fetchone()[0],0)
        self.assertEqual(ai.status(self.root)['usage']['total_tokens'],30);self.assertFalse((self.root/'public').exists())
    def test_default_block_and_ai_rights(self):
        self.policy['sources']['document_file']['ai_processing_allowed']=False;self.write_policy()
        with ai.open_queue(self.root) as db:
            with self.assertRaises(ValueError):self.enqueue(db)
        self.assertEqual(ai.status(self.root)['attempts'],0)
    def test_source_identity_and_bounds(self):
        with ai.open_queue(self.root) as db:
            for kwargs in ({'ref':'https://other.org/'},{'k':'DEMO-1'},{'doc':b'x'*16001},{'doc':b'SYNTHETIC://x'}):
                with self.assertRaises(ValueError):self.enqueue(db,**kwargs)
    def test_policy_changed_before_execution(self):
        with ai.open_queue(self.root) as db:
            j=self.enqueue(db);self.policy['sources']['document_file']['license_ref']='changed';self.write_policy()
            with self.assertRaises(ValueError):self.runstage(db,j,CAND)
        self.assertEqual(ai.status(self.root)['attempts'],0)
    def test_fabricated_quote_and_retry(self):
        with ai.open_queue(self.root) as db:
            j=self.enqueue(db)
            with self.assertRaises(ValueError):self.runstage(db,j,dict(CAND,excerpt='fabricated'))
            ai.retry(db,j);self.assertEqual(self.runstage(db,j,CAND),'QUEUED')
        self.assertEqual(ai.status(self.root)['attempts'],2)
    def test_no_candidate_is_not_negative(self):
        with ai.open_queue(self.root) as db:
            j=self.enqueue(db);self.runstage(db,j,NONE);self.runstage(db,j,YES);self.assertEqual(self.runstage(db,j,YES),'NO_CANDIDATE')
            with self.assertRaises(ValueError):ai.draft(db,self.root,j,'human')
    def test_reviewer_rejects(self):
        with ai.open_queue(self.root) as db:
            j=self.enqueue(db);self.runstage(db,j,CAND);self.assertEqual(self.runstage(db,j,NO),'REJECTED_BY_AGENT')
            with self.assertRaises(ValueError):ai.draft(db,self.root,j,'human')
    def test_budget_and_pause(self):
        with ai.open_queue(self.root) as db:
            j=self.enqueue(db);ai.pause(db,j)
            with self.assertRaises(ValueError):self.runstage(db,j,CAND)
            ai.retry(db,j)
            with patch.object(ai,'MAX_CALLS',1):
                self.runstage(db,j,CAND)
                with self.assertRaises(ValueError):self.runstage(db,j,YES)
        self.assertEqual(ai.status(self.root)['attempts'],1)
    def test_request_no_tools_and_untrusted(self):
        with ai.open_queue(self.root) as db:
            j=self.enqueue(db);row=db.execute('SELECT * FROM jobs WHERE id=?',(j,)).fetchone();b=ai.request_body('fixture-model',0,row,None)
            self.assertNotIn('tools',b);self.assertFalse(b['store']);self.assertTrue(b['text']['format']['strict']);self.assertIn('untrusted',b['instructions']);self.assertNotIn('Authorization',b)
    def test_fail_closed_invalid_outputs(self):
        for out in (dict(CAND,claim='NEGOTIATED'),dict(CAND,algorithm='RSA'),dict(CAND,function='SIGNATURE'),dict(NONE,excerpt='text'),dict(CAND,extra='x')):
            with self.assertRaises(ValueError):ai.validate(0,out,DOC.decode())
        with self.assertRaises(ValueError):ai.json_strict('{"a":1,"a":2}')
    def test_tampered_doc(self):
        with ai.open_queue(self.root) as db:
            j=self.enqueue(db);db.execute('UPDATE jobs SET document=? WHERE id=?',('altered',j));db.commit()
            with self.assertRaises(ValueError):self.runstage(db,j,CAND)
    def test_interrupted_reservation(self):
        with ai.open_queue(self.root) as db:
            j=self.enqueue(db)
            def stop(body):raise KeyboardInterrupt()
            with self.assertRaises(KeyboardInterrupt):ai.run_one(db,self.root,j,'fixture-model',stop)
            ai.retry(db,j);self.runstage(db,j,CAND)
        self.assertEqual(ai.status(self.root)['attempts'],2)
    def test_private_permissions_and_lock(self):
        with ai.worker_lock(self.root):
            with self.assertRaises(ValueError):
                with ai.worker_lock(self.root):pass
            with ai.open_queue(self.root):pass
        self.assertEqual(ai.queue_path(self.root).stat().st_mode&0o777,0o600)

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as e:
    if e.name!='flask':raise
    create_app=None
@unittest.skipIf(create_app is None,'Flask no instalado en entorno de validación')
class AIWebTest(unittest.TestCase):
    def test_research_only(self):
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_INSTANCE':t,'QMONITOR_MODE':'research'}):
            c=create_app().test_client();self.assertEqual(c.get('/ai-research').status_code,302)
            with c.session_transaction() as session:session['admin']=True
            r=c.get('/ai-research');self.assertEqual(r.status_code,200);self.assertIn(b'AI research',r.data);self.assertFalse(ai.queue_path(t).exists());self.assertEqual(c.post('/ai-research').status_code,400)
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_INSTANCE':t,'QMONITOR_MODE':'demo'}):self.assertEqual(create_app().test_client().get('/ai-research').status_code,403)
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_INSTANCE':t,'QMONITOR_MODE':'public'}):self.assertEqual(create_app().test_client().get('/ai-research').status_code,404)
