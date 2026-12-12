"""Offline regression of observed mixed batches and protected stop conditions."""
import unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import fintech_global as g, sustainable_policy as sp, attestation as a, public_tls_pilot as p
from test_campaign_reliability_v09135 import failure
import test_fintech_global as fixtures
from test_sector_certificates import state

V3='DIAGNOSTIC_AWARE_V3'
V2='DIAGNOSTIC_AWARE_V2'

def good(h='good.example.com'):
    return {'hostname':h,'state':'CLASSIFIED'}

def dns(h):
    return failure(h,'DNS_RESOLUTION_FAILED',rc=None,stage='DNS')

class UniversalReliabilityTests(unittest.TestCase):
    def test_reproduce_banking_final_batch_and_fintech(self):
        french=[good('a'),failure('b'),failure('c',hints=['ALERT_HANDSHAKE_FAILURE']),dns('d'),good('e')]
        fintech=[failure('a','TLS_CIPHER_MISSING_OR_AMBIGUOUS',rc=0),failure('b',hints=['ALERT_PROTOCOL_VERSION']),failure('c'),failure('d',hints=['ALERT_PROTOCOL_VERSION']),good('e')]
        self.assertEqual(g.batch_decision(french,0,V2)[1],'PAUSED_CONSECUTIVE_INDETERMINATE')
        e=g.batch_evaluation(french,0,V3)
        self.assertEqual(e['peak_unknown'],3);self.assertTrue(e['threshold_seen']);self.assertEqual(e['trailing_unknown'],0);self.assertIsNone(e['decision'])
        self.assertEqual(g.batch_decision(fintech,0,V3),(0,None,None))
        self.assertEqual(e['categories'],{'VERIFIED_HANDSHAKE':2,'UNKNOWN':3})

    def test_reproduce_banking_cross_batch(self):
        before=[dns('a'),failure('b','PROCESS_TIMEOUT',rc=None,stage='TLS_PROCESS'),good('c'),failure('d',hints=['ALERT_HANDSHAKE_FAILURE']),failure('e',hints=['ALERT_HANDSHAKE_FAILURE'])]
        after=[failure('f',hints=['ALERT_HANDSHAKE_FAILURE']),failure('g',hints=['ALERT_PROTOCOL_VERSION']),failure('h','PROCESS_TIMEOUT',rc=None,stage='TLS_PROCESS'),good('i'),good('j')]
        self.assertEqual(g.batch_decision(before,0,V3),(2,None,None))
        self.assertEqual(g.batch_decision(after,2,V2)[1],'PAUSED_CONSECUTIVE_INDETERMINATE')
        self.assertEqual(g.batch_decision(after,2,V3),(0,None,None))

    def test_protected_stops_and_unknowns(self):
        u=failure('x');known=failure('y',hints=['ALERT_PROTOCOL_VERSION'])
        self.assertEqual(g.batch_decision([good(),u,u,u],0,V3)[1],'PAUSED_CONSECUTIVE_INDETERMINATE')
        self.assertEqual(g.batch_decision([known,u],2,V3)[1],'PAUSED_CONSECUTIVE_INDETERMINATE')
        for hard in (failure('hard',hints=['ALERT_ACCESS_DENIED']),failure('hard','DNS_ADDRESS_NOT_ADMISSIBLE',rc=None,stage='DNS'),failure('hard','LOCAL_OS_ERROR',stage='LOCAL_SETUP',rc=None)):
            self.assertEqual(g.batch_decision([u,u,hard,good()],0,V3)[1:],('PAUSED_DIAGNOSTIC_REVIEW',hard))
        self.assertEqual(g.failure_disposition(failure('x',hints=['ALERT_HANDSHAKE_FAILURE']),True),'UNKNOWN')
        self.assertEqual(g.failure_disposition(dns('x'),True),'UNKNOWN')

    def test_decision_stress_3673_synthetic_records(self):
        # Pure decision stress, not a network or end-to-end campaign test.
        count=0;streak=0;peaks=0
        with patch.object(p,'capture',side_effect=AssertionError('network')):
            while count<3673:
                length=min(5,3673-count)
                seq=[failure(f'h{count+i}') if i<length-1 else good(f'h{count+i}') for i in range(length)]
                e=g.batch_evaluation(seq,streak,V3);streak=e['trailing_unknown'];peaks+=int(e['threshold_seen'])
                self.assertIsNone(e['decision']);count+=length
        self.assertEqual(count,3673);self.assertGreater(peaks,0)

    def test_v3_review_recovery_preserves_stop_and_cap(self):
        fx=fixtures.FintechGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        nh,_=fx.native();fh=fx.frequency(nh);root=a.private_dir(fx.root/'fintech-global');runs=a.private_dir(root/'runs');marker=root/'STOP'
        item=failure('h0.example.com');row={**item,'catalogue_sha256':fx.cat['source_sha256'],'finished_at':fx.t.isoformat()}
        st=state(rows=[row],reserved={'h0.example.com'},recent=['h0.example.com'])
        path=a.private_dir(runs/'test')/'summary.json';stop={'reason':'PAUSED_CONSECUTIVE_INDETERMINATE','at':fx.t.isoformat(),'run':str(path)};raw=a.canonical(stop);a.write_atomic(marker,raw)
        a.write_atomic(path,a.canonical({'state':stop['reason'],'report':str(path),'catalogue_sha256':fx.cat['source_sha256'],'native_policy_sha256':nh,'frequency_policy_sha256':fh,'started_at':fx.t.isoformat(),'batches':[{'results':[item]}]}))
        ctl=fx.root/'control.json';a.write_atomic(ctl,a.canonical({'control_ok':True,'control_host':'i-314.com','checked_at':fx.t.isoformat(),'catalogue_sha256':fx.cat['source_sha256'],'native_policy_sha256':nh,'frequency_policy_sha256':fh}))
        args=(fx.root,fx.cat,nh,fh,ctl,a.sha(raw),'operator','v3-review','actual reviewed conditions')
        with patch.object(g.sc,'snapshot',return_value=st),patch.object(p,'capture',side_effect=AssertionError('network')):
            with self.assertRaises(ValueError):g.recover(*args,False,at=fx.t,rule_v3=True)
            self.assertEqual(marker.read_bytes(),raw)
            r=g.recover(*args,True,at=fx.t,rule_v3=True)
        self.assertEqual((Path(r['audit'])/'STOP').read_bytes(),raw);self.assertFalse(marker.exists());self.assertEqual(r['max_domains_24h'],25)
        new=r['frequency_policy_sha256'];self.assertEqual(sp.authorize(fx.root,fx.cat,new,nh,fx.t),25);self.assertEqual(sp.authorize(fx.root,fx.cat,fh,nh,fx.t),25)
        obj=a.parse(a.private_read(fx.root/'sustainable-policy'/'policies'/(new+'.json'),2000000));self.assertEqual(obj['proposal']['indeterminate_rule'],V3)

    def test_mocked_banking_and_health_campaigns_with_mixed_results(self):
        from test_sector_global import SectorGlobalTests
        from test_sector_certificates import obs
        fx=SectorGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        st=state();contacts=[]
        def batch(instance,cat,plan,*args,**kwargs):
            hosts=[i['hostname'] for i in plan['items']]
            self.assertTrue(set(hosts).isdisjoint(st['reserved']))
            contacts.extend(hosts);st['reserved'].update(hosts);st['recent'].extend(hosts)
            results=[]
            for i,host in enumerate(hosts):
                if len(hosts)>=4 and i<len(hosts)-1:
                    item=dns(host) if i%2==0 else failure(host,hints=['ALERT_HANDSHAKE_FAILURE'])
                    st['rows'].append({**item,'catalogue_sha256':cat['source_sha256'],'finished_at':fx.t.isoformat()})
                else:
                    item=good(host)
                    st['rows'].append({**obs(cat,host),'finished_at':fx.t.isoformat()})
                results.append(item)
            return {'reserved':len(hosts),'recorded':len(results),'results':results}
        with patch.object(g.sc,'snapshot',side_effect=lambda *args:st),patch.object(p,'run',side_effect=batch),patch.object(g.time,'sleep'),patch.object(p,'capture',side_effect=AssertionError('network')):
            for sector in ('BANKING','HEALTH'):
                nh,_,_,cap=fx.register(sector)
                prop=sp.proposal(fx.root,fx.cat,nh,cap,fx.t,V3)
                fh=sp.register(fx.root,fx.cat,prop,a.sha(a.canonical(prop)),'operator','v3-'+sector,'actual review '+sector,True,fx.t)['frequency_policy_sha256']
                result=g.run(fx.root,fx.cat,nh,fh,True,emit=lambda *args,**kw:None)
                self.assertEqual(result['state'],'REVIEWED_FIRST_PASS_COMPLETE')
                self.assertFalse(result['final']['stopped']);self.assertEqual(result['final']['states'].get('PENDING_APPROVED',0),0)
                report=a.parse(a.private_read(Path(result['report']),2000000))
                self.assertTrue(any(b['batch_evaluation']['threshold_seen'] for b in report['batches']))
        self.assertEqual(len(contacts),12);self.assertEqual(len(set(contacts)),12)
