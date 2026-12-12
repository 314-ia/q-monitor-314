import os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import global_intelligence as g
import test_advanced_science as fixture

class GlobalIntelligenceTest(unittest.TestCase):
    def setUp(self):
        f=fixture.AdvancedTest();f.setUp();self.cat=f.cat;self.raw=f.raw;self.now=f.now;self.r=f.r
    def calc(self,n=(),i=(),**kw):return g.compute(self.cat,n,i,self.now,**kw)
    def test_empty(self):
        v=self.calc();self.assertEqual(v['summary']['state'],'MISSING');self.assertIsNone(v['summary']['value']['percent']);self.assertEqual(v['matrix']['AR']['ENERGY']['state'],'EMPTY');self.assertEqual(v['summary']['statistics']['MCI_exchange']['percent'],0)
    def test_shared(self):
        v=self.calc([self.r]);self.assertEqual(v['summary']['statistics']['domains'],2);self.assertEqual(v['summary']['value']['percent'],100);self.assertEqual(v['countries']['AR']['value']['numerator'],1);self.assertEqual(v['countries']['ES']['value']['numerator'],1);self.assertEqual(v['summary']['value']['numerator'],1)
    def test_zero(self):
        v=self.calc([{**self.r,'key_exchange':'CLASSICAL_OBSERVED'}]);self.assertEqual(v['countries']['AR']['state'],'ZERO');self.assertEqual(v['countries']['JP']['state'],'MISSING')
    def test_inconclusive(self):
        v=self.calc([{**self.r,'verified_handshake':False}]);self.assertEqual(v['countries']['AR']['state'],'INDETERMINATE');self.assertIsNone(v['countries']['AR']['value']['percent'])
    def test_conflict_exclusion(self):
        v=self.calc([self.r,{**self.r,'key_exchange':'CLASSICAL_OBSERVED'}]);self.assertEqual(v['countries']['AR']['state'],'INDETERMINATE');self.assertEqual(v['record_quality_global']['conflicting_latest_domains'],1)
        self.assertEqual(self.calc([{**self.r,'local_evidence_revoked':True}])['summary']['state'],'MISSING')
    def test_filters(self):
        v=self.calc([self.r],country='AR',region='LATAM',sector='BANKING');self.assertEqual(v['summary']['institutions'],1);self.assertEqual(v['summary']['statistics']['domains'],1);self.assertEqual(v['countries']['ES']['state'],'EMPTY')
        self.assertEqual(self.calc([self.r],country='AR',region='ASIA')['summary']['state'],'EMPTY')
        for opts in ({'source':'x'},{'metric':'x'},{'days':0},{'country':'XX'},{'sector':'x'}):
            with self.assertRaises(ValueError):self.calc(**opts)
    def test_sources(self):
        i={**self.r,'catalogue_sha256':self.cat['source_sha256'],'native_capture_verified':False,'source_kind':'OWNER_SUPPLIED','key_exchange':'CLASSICAL_OBSERVED'}
        self.assertEqual(self.calc([self.r],[i],source='native')['summary']['value']['percent'],100)
        self.assertEqual(self.calc([self.r],[i],source='imported')['summary']['value']['percent'],0)
    def test_metrics(self):
        self.assertEqual(self.calc([self.r],metric='authentication')['summary']['state'],'ZERO');self.assertEqual(self.calc([self.r],metric='coverage')['summary']['value']['percent'],50);self.assertEqual(self.calc([self.r],metric='gap')['summary']['value']['percent'],100);self.assertEqual(self.calc([{**self.r,'key_exchange':'CLASSICAL_OBSERVED'}],metric='gap')['summary']['state'],'NOT_APPLICABLE')
    def test_provider(self):
        p={'example.org':('MATCH','Provider A',True)};v=self.calc([self.r],provider_selected=p);self.assertEqual(v['provider']['all_matched']['hhi_10000'],10000);self.assertEqual(v['provider']['all_matched']['matched_domains'],1);self.assertIsNone(self.calc(source='imported',provider_selected=p)['provider'])
    def test_offline(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);p=root/'csv';p.write_bytes(self.raw)
            with patch('socket.socket',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('dns')):v=g.load(root,p)
            self.assertEqual(v['network_calls'],0);self.assertFalse(v['publication_enabled']);self.assertEqual(list(root.iterdir()),[p])

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask':raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado')
class GlobalIntelligenceWebTest(unittest.TestCase):
    def test_isolation(self):
        for mode,expected in [('public',404),('demo',403),('research',302)]:
            with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_MODE':mode,'QMONITOR_INSTANCE':t,'QMONITOR_PUBLIC_FILE':str(Path(t)/'catalogue.json')}):
                app=create_app();app.testing=True;client=app.test_client();self.assertEqual(client.get('/global-intelligence').status_code,expected)
                if mode=='research':
                    with client.session_transaction() as session:session['admin']=True
                    f=GlobalIntelligenceTest();f.setUp()
                    with patch('qmonitor.global_intelligence.load',return_value=f.calc()):
                        r=client.get('/global-intelligence');self.assertEqual(r.status_code,200);self.assertIn(b'Sin cat',r.data);self.assertIn(b'N/D',r.data);self.assertEqual(client.get('/global-intelligence?days=0').status_code,400)
                    with patch('qmonitor.global_intelligence.load',side_effect=ValueError('bad')):self.assertIn(b'no disponible',client.get('/global-intelligence').data)
