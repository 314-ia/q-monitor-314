import os,tempfile,unittest
from pathlib import Path
from datetime import timedelta
from unittest.mock import patch
from qmonitor import advanced_science as s, campaign as c, core, native_ledger as l
from qmonitor.demo import csv_bytes

class AdvancedTest(unittest.TestCase):
    def setUp(self):
        def row(k,country,region,domain,enabled='true'):
            return dict(zip(core.REG_FIELDS+['Region'],[k,'Institution '+k,country,'BANKING','PRIVATE',domain,'',enabled,'',region]))
        self.raw=csv_bytes(core.REG_FIELDS+['Region'],[row('A','AR','LATAM','example.org'),row('B','ES','EUROPA','example.org'),row('C','JP','ASIA','other.org'),row('D','GB','EUROPA','disabled.org','false')]);self.cat=c.catalogue(self.raw);self.now=l.now()
        self.r={'signature':'VALID','local_key_status':'ACTIVE','local_authorization_revoked':False,'hostname':'example.org','observed_at':l.iso(self.now-timedelta(hours=1)),'verified_handshake':True,'key_exchange':'HYBRID_PQC_OBSERVED','authentication':'CLASSICAL_OBSERVED'}
    def calc(self,n=(),i=(),days=30):return s.compute(self.cat,n,i,self.now,days)
    def overall(self,n=(),i=(),source='native'):return self.calc(n,i)['sources'][source]['overall']
    def test_empty(self):
        o=self.overall();self.assertEqual(o['MCI_exchange'],{'numerator':0,'denominator':2,'percent':0.0});self.assertIsNone(o['PQAI_exchange_observed']['percent']);self.assertIsNone(o['PQAG_hybrid_with_classical_auth']['percent'])
    def test_coverage_and_gap(self):
        o=self.overall([self.r]);self.assertEqual(o['MCI_exchange']['percent'],50);self.assertEqual(o['PQAI_exchange_observed']['percent'],100);self.assertEqual(o['PQAI_authentication_observed']['percent'],0);self.assertEqual(o['PQAG_hybrid_with_classical_auth']['percent'],100)
    def test_shared_domain(self):
        v=self.calc([self.r,self.r]);self.assertEqual(v['unique_domains'],2);self.assertEqual(v['enabled_institutions'],3);self.assertEqual(v['sources']['native']['overall']['domains_with_recent_record'],1)
        for region in ('LATAM','EUROPA'):self.assertEqual(v['sources']['native']['strata']['region'][region]['MCI_exchange']['numerator'],1)
    def test_latest_failure_no_backfill(self):
        o=self.overall([self.r,{**self.r,'observed_at':l.iso(self.now),'verified_handshake':False}]);self.assertEqual(o['exchange']['indeterminate_recent'],1);self.assertIsNone(o['PQAI_exchange_observed']['percent'])
    def test_latest_classical(self):
        o=self.overall([self.r,{**self.r,'observed_at':l.iso(self.now),'key_exchange':'CLASSICAL_OBSERVED'}]);self.assertEqual(o['PQAI_exchange_observed']['percent'],0)
    def test_conflicting_latest(self):
        rows=[self.r,{**self.r,'authentication':'ML_DSA_OBSERVED'}];v=self.calc(rows);self.assertEqual(v['sources']['native']['record_quality']['conflicting_latest_domains'],1);self.assertEqual(self.overall(rows)['joint_conclusive'],0);self.assertEqual(self.calc(rows),self.calc(rows[::-1]))
    def test_exclusions(self):
        v=self.calc([{**self.r,'signature':'UNVERIFIED'},{**self.r,'local_key_status':'REVOKED'},{**self.r,'local_authorization_revoked':True},{**self.r,'hostname':'disabled.org'},{**self.r,'hostname':'i-314.com'},{**self.r,'observed_at':'invalid'},{**self.r,'observed_at':l.iso(self.now+timedelta(seconds=1))},{**self.r,'observed_at':l.iso(self.now-timedelta(days=31))}]);q=v['sources']['native']['record_quality'];self.assertEqual((q['excluded_integrity_or_scope'],q['outside_enabled_catalogue'],q['excluded_invalid_time'],q['excluded_future'],q['excluded_stale']),(3,2,1,1,1));self.assertEqual(v['sources']['native']['overall']['domains_with_recent_record'],0)
    def test_boundary(self):
        o=self.overall([{**self.r,'observed_at':l.iso(self.now-timedelta(days=30)),'local_key_status':'RETIRED'}]);self.assertEqual(o['domains_with_recent_record'],1)
        for days in (0,366,True):
            with self.assertRaises(ValueError):self.calc(days=days)
    def test_separate_import(self):
        i={**self.r,'catalogue_sha256':self.cat['source_sha256'],'native_capture_verified':False,'source_kind':'OWNER_SUPPLIED','key_exchange':'CLASSICAL_OBSERVED','authentication':'ML_DSA_OBSERVED'}
        v=self.calc([self.r],[i]);self.assertEqual(v['sources']['native']['overall']['PQAI_exchange_observed']['percent'],100);self.assertEqual(v['sources']['imported']['overall']['PQAI_exchange_observed']['percent'],0);self.assertEqual(v['sources']['imported']['overall']['PQAI_authentication_observed']['percent'],100);self.assertNotIn('overall',v)
        for change in ({'catalogue_sha256':'0'*64},{'native_capture_verified':True},{'source_kind':'UNKNOWN'}):self.assertEqual(self.overall(i=[{**i,**change}],source='imported')['domains_with_recent_record'],0)
    def test_unknown_auth_not_in_gap(self):
        o=self.overall([{**self.r,'authentication':'INDETERMINATE'}]);self.assertEqual(o['MCI_exchange']['percent'],50);self.assertEqual(o['MCI_authentication']['percent'],0);self.assertIsNone(o['PQAG_hybrid_with_classical_auth']['percent'])
    def test_offline_read_only(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t);csv=root/'csv';csv.write_bytes(self.raw)
            with patch('socket.socket',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('dns')):
                v=s.load(root,csv,self.now);self.assertEqual(v['llm_calls'],0);self.assertFalse(v['publication_enabled']);self.assertFalse(v['network_execution_enabled']);self.assertEqual(list(root.iterdir()),[csv])

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask':raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado')
class AdvancedWebTest(unittest.TestCase):
    def test_isolation(self):
        for mode,expected in [('public',404),('demo',403),('research',302)]:
            with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_MODE':mode,'QMONITOR_INSTANCE':t,'QMONITOR_PUBLIC_FILE':str(Path(t)/'catalogue.json')}):
                app=create_app();app.testing=True;client=app.test_client();self.assertEqual(client.get('/advanced-science').status_code,expected)
                if mode=='research':
                    with client.session_transaction() as session:session['admin']=True
                    fixture=AdvancedTest();fixture.setUp()
                    with patch('qmonitor.advanced_science.load',return_value=fixture.calc()):
                        r=client.get('/advanced-science');self.assertEqual(r.status_code,200);self.assertIn(b'Advanced',r.data);self.assertIn(b'N/D',r.data)
                    with patch('qmonitor.advanced_science.load',side_effect=ValueError('invalid')):
                        r=client.get('/advanced-science');self.assertEqual(r.status_code,200);self.assertIn(b'Cat',r.data)
                    with client.session_transaction() as session:token=session['csrf']
                    self.assertEqual(client.post('/advanced-science',data={'csrf':token}).status_code,405)
                self.assertFalse((Path(t)/'campaign-evidence').exists())
