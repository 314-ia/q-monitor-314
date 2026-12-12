import os,tempfile,unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from qmonitor import dependency_science as d, campaign as c, core, native_ledger as l, attestation as a
from qmonitor.demo import csv_bytes
from test_field_observation import FieldTest, HOST, REF
fixture=FieldTest().make_report
del FieldTest

class DependencyTest(unittest.TestCase):
    def setUp(self):
        def row(k,country,region,domain):return dict(zip(core.REG_FIELDS+['Region'],[k,'Institution '+k,country,'BANKING','PRIVATE',domain,'','true','',region]))
        self.raw=csv_bytes(core.REG_FIELDS+['Region'],[row('A','AR','LATAM','example.org'),row('B','ES','EUROPA','example.org'),row('C','JP','ASIA','other.org'),row('D','JP','ASIA','third.org')]);self.cat=c.catalogue(self.raw);self.now=l.time_value('2026-12-08T20:00:00+00:00')
    def reg(self,ranges=None,**kw):
        obj={'schema':1,'reviewer':'Test reviewer','license_ref':'Test licence','source_url':'https://example.org/ranges','valid_from':l.iso(self.now-timedelta(days=10)),'valid_until':l.iso(self.now+timedelta(days=10)),'ranges':ranges if ranges is not None else [{'provider':'Provider A','cidr':'8.8.8.0/24'},{'provider':'Provider B','cidr':'1.1.1.0/24'}],**kw};raw=a.canonical(obj);return d.registry(raw,a.sha(raw))
    def row(self,host='example.org',ip='8.8.8.8',age=1,**kw):
        return {'signature':'VALID','local_key_status':'ACTIVE','local_authorization_revoked':False,'hostname':host,'observed_at':l.iso(self.now-timedelta(days=age)),'verified_handshake':True,'key_exchange':'HYBRID_PQC_OBSERVED','selected_address':ip,**kw}
    def calc(self,rows=(),reg=None,days=30):return d.compute(self.cat,rows,self.now,days,reg)
    def test_empty_and_no_registry(self):
        v=self.calc([self.row()])['catalogue'];self.assertEqual(v['states']['NO_REGISTRY'],1);self.assertEqual(v['association_coverage']['percent'],0);self.assertIsNone(v['all_matched']['hhi_10000']);self.assertIsNone(v['all_matched']['shannon_bits']);self.assertEqual(v['hybrid_observed_domains'],1)
    def test_concentration(self):
        v=self.calc([self.row(),self.row('other.org','1.1.1.1'),self.row('third.org',key_exchange='CLASSICAL_OBSERVED')],self.reg())['catalogue'];m=v['all_matched'];self.assertEqual(m['matched_domains'],3);self.assertAlmostEqual(m['hhi_10000'],5555.5556);self.assertAlmostEqual(m['shannon_bits'],.918296);self.assertAlmostEqual(m['effective_provider_labels'],1.889882);self.assertEqual(m['cr1']['percent'],66.6667);self.assertEqual(m['cr3']['percent'],100);self.assertEqual(v['hybrid_matched']['hhi_10000'],5000);self.assertEqual(v['hybrid_matched']['shannon_bits'],1)
    def test_single_and_shared(self):
        v=self.calc([self.row(),self.row(age=2)],self.reg());self.assertEqual(v['catalogue']['all_matched']['hhi_10000'],10000);self.assertEqual(v['catalogue']['all_matched']['effective_provider_labels'],1);self.assertEqual(v['catalogue']['all_matched']['matched_domains'],1)
        self.assertEqual(v['strata']['country']['AR']['all_matched']['matched_domains'],1);self.assertEqual(v['strata']['country']['ES']['all_matched']['matched_domains'],1)
    def test_conflicting_and_duplicate_ranges(self):
        r=[{'provider':'Provider A','cidr':'8.8.8.0/24'},{'provider':'Provider A','cidr':'8.8.8.8/32'}];self.assertEqual(self.calc([self.row()],self.reg(r))['catalogue']['states']['MATCH'],1);r.append({'provider':'Provider B','cidr':'8.8.8.8/32'});self.assertEqual(self.calc([self.row()],self.reg(r))['catalogue']['states']['CONFLICT'],1)
    def test_no_match_stale_and_future(self):
        v=self.calc([self.row(ip='9.9.9.9'),self.row('other.org',age=12),self.row('third.org',age=-1)],self.reg());self.assertEqual(v['catalogue']['states']['NO_MATCH'],1);self.assertEqual(v['catalogue']['states']['OUTSIDE_REGISTRY_VALIDITY'],1);self.assertEqual(v['quality']['outside_window'],1)
    def test_latest_inconclusive_and_conflict(self):
        self.assertEqual(self.calc([self.row(age=2),self.row(verified_handshake=False)],self.reg())['catalogue']['states']['INCONCLUSIVE'],1)
        rows=[self.row(),self.row(ip='1.1.1.1')];self.assertEqual(self.calc(rows,self.reg()),self.calc(rows[::-1],self.reg()));self.assertEqual(self.calc(rows,self.reg())['catalogue']['states']['CONFLICT'],1)
    def test_revoked_and_unverified(self):
        v=self.calc([self.row(signature='UNVERIFIED'),self.row(local_key_status='REVOKED'),self.row(local_authorization_revoked=True)],self.reg());self.assertEqual(v['quality']['excluded_integrity_or_scope'],3);self.assertEqual(v['catalogue']['states']['MISSING'],3)
    def test_pilot_separate(self):
        v=self.calc([self.row('i-314.com'),self.row('not-in-scope.org')],self.reg());self.assertEqual(v['catalogue']['all_matched']['matched_domains'],0);self.assertEqual(v['pilot_outside_catalogue']['all_matched']['matched_domains'],1);self.assertEqual(v['quality']['outside_scope'],1)
    def test_registry_reject(self):
        for kwargs in ({'source_url':'http://example.org'},{'valid_until':l.iso(self.now+timedelta(days=100))},{'schema':True},{'ranges':[{'provider':'Provider A','cidr':'10.0.0.0/24'}]},{'ranges':[{'provider':'Provider A','cidr':'8.8.8.8/24'}]}):
            with self.assertRaises(ValueError):self.reg(**kwargs)
        with self.assertRaises(ValueError):d.registry(b'{}','0'*64)
        for days in (0,366,True):
            with self.assertRaises(ValueError):self.calc(days=days)
    def test_offline_readonly(self):
        with tempfile.TemporaryDirectory() as x:
            root=Path(x);csv=root/'csv';csv.write_bytes(self.raw)
            with patch('socket.socket',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('dns')):
                v=d.load(root,csv,self.now);self.assertFalse(v['network_execution_enabled']);self.assertFalse(v['publication_enabled']);self.assertEqual(v['llm_calls'],0);self.assertEqual(list(root.iterdir()),[csv]);self.assertIsNone(v['registry_sha256'])
            with self.assertRaises(ValueError):d.load(root,csv,self.now,registry_path=csv)
    def test_real_signed_ledger(self):
        with tempfile.TemporaryDirectory() as x:
            root=Path(x);ledger=root/'native-ledger';keys=root/'attestation';csv=root/'csv';csv.write_bytes(self.raw)
            l.register(ledger,HOST,REF,'operator','Own endpoint test permission',24);a.generate(keys);r=fixture();p=root/'report.json';a.write_atomic(p,a.canonical(r));bundle=l.sign(ledger,keys,p,'reviewer','Reviewed private evidence')
            now=l.now();reg={'schema':1,'reviewer':'Test reviewer','license_ref':'Test licence','source_url':'https://example.org/ranges','valid_from':l.iso(now-timedelta(hours=1)),'valid_until':l.iso(now+timedelta(hours=1)),'ranges':[{'provider':'Fixture provider','cidr':'8.8.8.0/24'}]};raw=a.canonical(reg);rp=root/'ranges.json';rp.write_bytes(raw)
            def run():return d.load(root,csv,now,registry_path=rp,expected_registry_sha256=a.sha(raw))
            v=run();self.assertEqual(v['pilot_outside_catalogue']['all_matched']['matched_domains'],1);self.assertEqual(v['catalogue']['all_matched']['matched_domains'],0);self.assertNotIn('8.8.8.8',str(v))
            l.revoke(ledger,REF,'Scope withdrawn');self.assertEqual(run()['pilot_outside_catalogue']['all_matched']['matched_domains'],0)
            a.write_atomic(bundle,b'{}',replace=True);self.assertEqual(run()['quality']['excluded_integrity_or_scope'],1)

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask':raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado')
class DependencyWebTest(unittest.TestCase):
    def test_isolation(self):
        for mode,expected in [('public',404),('demo',403),('research',302)]:
            with tempfile.TemporaryDirectory() as x,patch.dict(os.environ,{'QMONITOR_MODE':mode,'QMONITOR_INSTANCE':x,'QMONITOR_PUBLIC_FILE':str(Path(x)/'catalogue.json')}):
                app=create_app();app.testing=True;client=app.test_client();self.assertEqual(client.get('/dependency-science').status_code,expected)
                if mode=='research':
                    with client.session_transaction() as session:session['admin']=True
                    f=DependencyTest();f.setUp()
                    with patch('qmonitor.dependency_science.load',return_value=f.calc()):
                        r=client.get('/dependency-science');self.assertEqual(r.status_code,200);self.assertIn(b'dependency intelligence',r.data);self.assertIn(b'N/D',r.data)
                    with patch('qmonitor.dependency_science.load',side_effect=ValueError('invalid')):self.assertIn(b'inv',client.get('/dependency-science').data)
                    with client.session_transaction() as session:token=session['csrf']
                    self.assertEqual(client.post('/dependency-science',data={'csrf':token}).status_code,405)
