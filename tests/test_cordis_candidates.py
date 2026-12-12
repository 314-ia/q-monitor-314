import json, hashlib, unittest
from unittest.mock import patch
from qmonitor import core, cordis_candidates as c
from qmonitor.demo import csv_bytes
import test_documentary_metrics as fixture

class ResearchParticipationTest(unittest.TestCase):
    def setUp(self):
        self.f=fixture.DocumentaryMetricsTest();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.root=self.f.root
    def import_doc(self,**kw):return self.f.import_doc(**kw)
    def calc(self):return self.f.calc()
    def test_research_is_not_pilot_or_adoption(self):
        self.import_doc(generic=True,claim='RESEARCH_PARTICIPATION')
        o=self.calc()['metrics']['overall']
        self.assertEqual(o['claims'],{'DEPLOYMENT_REPORTED':0,'PILOT':0,'PLANNED':0,'RESEARCH_PARTICIPATION':1})
        self.assertEqual(o['with_eligible_documentary_evidence'],1)
        self.assertEqual(o['with_named_pqc_algorithm'],0)
        with core.managed_connect(self.root/'research.sqlite3') as db:
            m=core.metrics(db)['summary'];self.assertEqual(m['positive'],0);self.assertEqual(m['reported'],0)
    def test_research_requires_unspecified_algorithm(self):
        ident=self.f.f.ingest()['id']
        with self.assertRaises(ValueError):self.f.f.prepare(ident,claim='RESEARCH_PARTICIPATION')
        row=dict(zip(core.EV_FIELDS,['A','TLS','KEY_ESTABLISHMENT','ML-KEM-768','RESEARCH_PARTICIPATION','UNKNOWN',self.f.f.obs,'OFFICIAL_DOCUMENT',self.f.f.ref,'test','test','test']))
        with core.managed_connect(self.root/'research.sqlite3') as db:
            with self.assertRaises(ValueError):core.import_evidence(db,csv_bytes(core.EV_FIELDS,[row]))

class CordisTest(unittest.TestCase):
    def setUp(self):
        self.rows=[dict(zip(core.REG_FIELDS,[i,n,p,'BANKING','PRIVATE',dom,'','true',''])) for i,n,p,dom in [('A','CaixaBank','ES','example.com'),('B','CaixaBank Tech','ES','example.com'),('C','Telefonica Espana','ES','example.net'),('D','CaixaBank','DE','example.org')]]
        self.csv=csv_bytes(core.REG_FIELDS,self.rows)
        self.data={'id':'101225759','title':'PQC research','relations':{'associations':[{'contenttype':'organization','legalName':n,'address':{'country':p},'attributes':{'type':'participant'}} for n,p in [('CAIXABANK SA','ES'),('CAIXABANK TECH SL','ES'),('TELEFONICA INNOVACION DIGITAL SL','ES'),('CAIXABANK SA','DE'),('OTHER','EL')]]}}
    def calc(self):
        raw=json.dumps(self.data).encode()
        with patch('socket.create_connection',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('DNS')):
            return c.analyse(raw,self.csv,'101225759',hashlib.sha256(raw).hexdigest())
    def test_candidates_no_group_or_country_propagation(self):
        d=self.calc();self.assertFalse(d['publication_eligible']);self.assertEqual([[x['id'] for x in r['candidates']] for r in d['participants']],[['A'],['B'],[],['D'],[]]);self.assertEqual(d['participants'][-1]['catalogue_country'],'GR');self.assertTrue(all(not r['approved'] for r in d['participants']))
    def test_wrong_hash_and_project(self):
        raw=json.dumps(self.data).encode()
        with self.assertRaises(ValueError):c.analyse(raw,self.csv,'101225759','0'*64)
        with self.assertRaises(ValueError):c.analyse(raw,self.csv,'123',hashlib.sha256(raw).hexdigest())
    def test_ambiguous_match_not_approved(self):
        self.rows.append({**self.rows[0],'institution_id':'E'});self.csv=csv_bytes(core.REG_FIELDS,self.rows)
        self.assertEqual(self.calc()['participants'][0]['state'],'AMBIGUOUS_IDENTITY')
