import os,tempfile,unittest
from pathlib import Path
from datetime import timedelta
from unittest.mock import patch
from qmonitor import temporal_science as t, campaign as c, core, native_ledger as l
from qmonitor.demo import csv_bytes

class TemporalTest(unittest.TestCase):
    def setUp(self):
        def row(k,country,region,domain):
            return dict(zip(core.REG_FIELDS+['Region'],[k,'Institution '+k,country,'BANKING','PRIVATE',domain,'','true','',region]))
        self.raw=csv_bytes(core.REG_FIELDS+['Region'],[row('A','AR','LATAM','example.org'),row('B','ES','EUROPA','example.org'),row('C','JP','ASIA','other.org')]);self.cat=c.catalogue(self.raw);self.now=l.time_value('2026-12-08T20:00:00+00:00')
    def record(self,age,host='example.org',pqc=False,**kw):
        return {'signature':'VALID','local_key_status':'ACTIVE','local_authorization_revoked':False,'hostname':host,'observed_at':l.iso(self.now-timedelta(days=age)),'verified_handshake':True,'key_exchange':'HYBRID_PQC_OBSERVED' if pqc else 'CLASSICAL_OBSERVED','authentication':'CLASSICAL_OBSERVED',**kw}
    def calc(self,n=(),i=(),days=30):return t.compute(self.cat,n,i,self.now,days)
    def overall(self,n=(),i=(),days=30,source='native',dim='exchange'):return self.calc(n,i,days)['sources'][source]['overall'][dim]
    def test_empty(self):
        v=self.overall();self.assertEqual(v['paired_coverage']['percent'],0);self.assertIsNone(v['net_change_percentage_points']);self.assertIsNone(v['net_change_pp_per_30_days']);self.assertEqual(v['matrix']['MISSING']['MISSING'],2)
    def test_gain_and_shared_domain(self):
        rows=[self.record(40),self.record(5,pqc=True)];v=self.overall(rows);self.assertEqual(v['paired_conclusive'],1);self.assertEqual(v['paired_coverage']['percent'],50);self.assertEqual(v['net_change_percentage_points'],100);self.assertEqual(v['classical_to_pqc'],1);self.assertEqual(v['baseline_pqc_paired']['percent'],0);self.assertEqual(v['recent_pqc_paired']['percent'],100)
        strata=self.calc(rows)['sources']['native']['strata']['country'];self.assertEqual(strata['AR']['exchange']['paired_conclusive'],1);self.assertEqual(strata['ES']['exchange']['paired_conclusive'],1)
    def test_loss_balanced_and_stable(self):
        rows=[self.record(40),self.record(5,pqc=True),self.record(40,'other.org',True),self.record(5,'other.org')];v=self.overall(rows);self.assertEqual((v['classical_to_pqc'],v['pqc_to_classical'],v['net_change_percentage_points']),(1,1,0));self.assertEqual(v['baseline_pqc_paired']['percent'],50);self.assertEqual(v['recent_pqc_paired']['percent'],50)
        auth=self.overall(rows,dim='authentication');self.assertEqual(auth['stable_classical'],2)
    def test_disjoint_samples_not_change(self):
        v=self.overall([self.record(40),self.record(5,'other.org',True)]);self.assertEqual(v['paired_conclusive'],0);self.assertIsNone(v['net_change_percentage_points']);self.assertEqual(v['matrix']['CLASSICAL_OBSERVED']['MISSING'],1)
    def test_boundary_and_latest(self):
        rows=[self.record(60),self.record(30,pqc=True),self.record(61),self.record(-1)];v=self.overall(rows);self.assertEqual(v['classical_to_pqc'],1)
        v=self.overall([self.record(30,pqc=True)]);self.assertEqual(v['paired_conclusive'],0);self.assertEqual(v['matrix']['MISSING']['PQC_OBSERVED'],1)
        rows += [self.record(2,verified_handshake=False)];v=self.overall(rows);self.assertEqual(v['paired_conclusive'],0);self.assertEqual(v['matrix']['CLASSICAL_OBSERVED']['INDETERMINATE'],1)
    def test_conflict_determinism(self):
        rows=[self.record(40),self.record(5),self.record(5,pqc=True)];self.assertEqual(self.calc(rows),self.calc(rows[::-1]));self.assertEqual(self.overall(rows)['paired_conclusive'],0)
    def test_invalid_and_revoked(self):
        rows=[self.record(40),self.record(5,pqc=True,local_key_status='REVOKED'),self.record(5,pqc=True,local_authorization_revoked=True),self.record(5,pqc=True,signature='UNVERIFIED'),self.record(5,observed_at='bad')];v=self.calc(rows)['sources']['native'];self.assertEqual(v['recent_quality']['excluded_integrity_or_scope'],3);self.assertEqual(v['time_quality']['invalid_or_missing_time'],1);self.assertEqual(v['overall']['exchange']['paired_conclusive'],0)
    def test_sources_never_pooled(self):
        imp={'catalogue_sha256':self.cat['source_sha256'],'native_capture_verified':False};owner={**imp,'source_kind':'OWNER_SUPPLIED'};op={**imp,'source_kind':'AUTHORIZED_OPERATOR_SUPPLIED'}
        rows=[self.record(40,**owner),self.record(5,pqc=True,**op),self.record(5,**imp)];v=self.calc([self.record(5,pqc=True)],rows);self.assertEqual(v['excluded_imported_unknown_provenance'],1)
        for source in v['sources'].values():self.assertEqual(source['overall']['exchange']['paired_conclusive'],0)
        rows.append(self.record(5,pqc=True,**owner));self.assertEqual(self.overall(i=rows,source='imported_owner')['classical_to_pqc'],1)
    def test_normalization_and_bounds(self):
        self.assertEqual(self.overall([self.record(100),self.record(5,pqc=True)],days=60)['net_change_pp_per_30_days'],50)
        for days in (0,181,True):
            with self.assertRaises(ValueError):self.calc(days=days)
    def test_matrix_conservation(self):
        for v in self.calc([self.record(40),self.record(5,pqc=True)])['sources'].values():
            for dim in v['overall'].values():self.assertEqual(sum(sum(r.values()) for r in dim['matrix'].values()),2)
    def test_offline_read_only(self):
        with tempfile.TemporaryDirectory() as x:
            root=Path(x);csv=root/'csv';csv.write_bytes(self.raw)
            with patch('socket.socket',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('dns')):
                v=t.load(root,csv,self.now);self.assertFalse(v['network_execution_enabled']);self.assertFalse(v['publication_enabled']);self.assertEqual(v['llm_calls'],0);self.assertEqual(list(root.iterdir()),[csv])

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask':raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado')
class TemporalWebTest(unittest.TestCase):
    def test_isolation(self):
        for mode,expected in [('public',404),('demo',403),('research',302)]:
            with tempfile.TemporaryDirectory() as x,patch.dict(os.environ,{'QMONITOR_MODE':mode,'QMONITOR_INSTANCE':x,'QMONITOR_PUBLIC_FILE':str(Path(x)/'catalogue.json')}):
                app=create_app();app.testing=True;client=app.test_client();self.assertEqual(client.get('/temporal-science').status_code,expected)
                if mode=='research':
                    with client.session_transaction() as session:session['admin']=True
                    fixture=TemporalTest();fixture.setUp()
                    with patch('qmonitor.temporal_science.load',return_value=fixture.calc()):
                        r=client.get('/temporal-science');self.assertEqual(r.status_code,200);self.assertIn(b'Temporal',r.data);self.assertIn(b'N/D',r.data)
                    with patch('qmonitor.temporal_science.load',side_effect=ValueError('invalid')):
                        r=client.get('/temporal-science');self.assertEqual(r.status_code,200);self.assertIn(b'Cat',r.data)
                    with client.session_transaction() as session:token=session['csrf']
                    self.assertEqual(client.post('/temporal-science',data={'csrf':token}).status_code,405)
