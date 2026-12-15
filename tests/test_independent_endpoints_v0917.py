"""Observed diagnostic patterns, independent health check and reviewed migration. No network."""
import unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import fintech_global as g, sustainable_policy as sp, public_tls_pilot as p, attestation as a
from test_campaign_reliability_v09135 import failure
from test_universal_campaign_reliability import good, dns
import test_fintech_global as fixtures
import test_sector_global as sectors
from test_sector_certificates import state
V5=g.RULE_V5

# The exact 41 diagnostic tuples from the BANKING recovery-review log,
# with hostnames replaced by fixture IDs (no real connections).
OBSERVED=[
    {'hostname': 'h0.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'PROCESS_TIMEOUT', 'process_returncode': None, 'schema': 1, 'stage': 'TLS_PROCESS'}},
    {'hostname': 'h1.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h2.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h3.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
    {'hostname': 'h4.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
    {'hostname': 'h5.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
    {'hostname': 'h6.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_PROTOCOL_VERSION'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h7.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'PROCESS_TIMEOUT', 'process_returncode': None, 'schema': 1, 'stage': 'TLS_PROCESS'}},
    {'hostname': 'h8.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_PROTOCOL_VERSION'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h9.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h10.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
    {'hostname': 'h11.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_PROTOCOL_VERSION'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h12.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h13.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
    {'hostname': 'h14.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h15.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h16.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h17.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
    {'hostname': 'h18.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'PROCESS_TIMEOUT', 'process_returncode': None, 'schema': 1, 'stage': 'TLS_PROCESS'}},
    {'hostname': 'h19.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h20.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h21.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h22.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['CERTIFICATE_VERIFY_FAILED'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h23.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
    {'hostname': 'h24.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h25.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h26.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h27.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'PROCESS_TIMEOUT', 'process_returncode': None, 'schema': 1, 'stage': 'TLS_PROCESS'}},
    {'hostname': 'h28.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h29.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_PROTOCOL_VERSION'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h30.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'PROCESS_TIMEOUT', 'process_returncode': None, 'schema': 1, 'stage': 'TLS_PROCESS'}},
    {'hostname': 'h31.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
    {'hostname': 'h32.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'TLS_GROUP_FORMAT_UNRECOGNIZED', 'process_returncode': 0, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h33.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h34.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
    {'hostname': 'h35.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
    {'hostname': 'h36.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
    {'hostname': 'h37.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
    {'hostname': 'h38.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h39.example.com', 'state': 'TLS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': ['ALERT_HANDSHAKE_FAILURE'], 'code': 'TLS_PROCESS_FAILED', 'process_returncode': 1, 'schema': 1, 'stage': 'TLS_DECODE'}},
    {'hostname': 'h40.example.com', 'state': 'DNS_INDETERMINATE', 'certificate_sha256': None, 'failure_diagnostic': {'client_hints': [], 'code': 'DNS_RESOLUTION_FAILED', 'process_returncode': None, 'schema': 1, 'stage': 'DNS'}},
]

class IndependentEndpointTests(unittest.TestCase):
    def test_all_41_historical_diagnostics(self):
        self.assertEqual(len(OBSERVED),41)
        for x in OBSERVED:
            with self.subTest(x=x):
                e=g.batch_evaluation([x],0,V5)
                self.assertIsNone(e['decision']);self.assertTrue(e['own_health_control_required'])
                self.assertTrue(g.endpoint_disposition(x).startswith('NOT_ANALYZED_'))
        self.assertEqual(sum(x['state']=='DNS_INDETERMINATE' for x in OBSERVED),13)

    def test_exact_qatar_batch_replay_requires_own_control(self):
        qatar=[failure('a',hints=['ALERT_HANDSHAKE_FAILURE']),failure('b',hints=['CERTIFICATE_VERIFY_FAILED']),dns('c'),failure('d',hints=['ALERT_HANDSHAKE_FAILURE']),failure('e')]
        r=g.replay_report({'batches':[{'results':qatar}]})['rules']
        self.assertEqual(r[g.RULE_V4]['first_pause_batch'],1)
        self.assertIsNone(r[V5]['first_pause_batch'])
        self.assertEqual(r[V5]['evaluations'][0]['control_result'],'NOT_EXECUTED_OFFLINE')
        self.assertEqual(r[V5]['evaluations'][0]['categories'],{'NOT_ANALYZED_TLS':4,'NOT_ANALYZED_DNS':1})

    def test_protected_stops_and_unclassified(self):
        for hard in (failure('a',hints=['ALERT_ACCESS_DENIED']),failure('b','DNS_ADDRESS_NOT_ADMISSIBLE',rc=None,stage='DNS'),failure('c','LOCAL_OS_ERROR',rc=None,stage='LOCAL_SETUP'),failure('d',hints=['NETWORK_UNREACHABLE']),failure('e','UNCLASSIFIED_VALUE_ERROR'),failure('f',rc=-9),{'hostname':'g','state':'TLS_INDETERMINATE'}):
            e=g.batch_evaluation([*OBSERVED[:3],hard,good()],0,V5)
            self.assertEqual(e['decision'],'PAUSED_DIAGNOSTIC_REVIEW');self.assertEqual(e['trigger'],hard);self.assertFalse(e['own_health_control_required'])

    def test_old_policy_and_new_policy_validation(self):
        fx=fixtures.FintechGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        nh,_=fx.native();old=fx.frequency(nh);prop=sp.proposal(fx.root,fx.cat,nh,25,fx.t,V5)
        self.assertIsNone(prop['stop_after_consecutive_indeterminate']);self.assertTrue(prop['own_health_control_on_all_indeterminate_batch']);self.assertEqual(prop['own_health_control_host'],'i-314.com')
        self.assertEqual(prop['max_sessions_per_domain_24h'],1);self.assertEqual(prop['concurrency'],1);self.assertTrue(prop['no_retry'])
        with self.assertRaises(ValueError):sp.register(fx.root,fx.cat,prop,a.sha(a.canonical(prop)),'operator','v5-ref','reviewed',False,fx.t)
        new=sp.register(fx.root,fx.cat,prop,a.sha(a.canonical(prop)),'operator','v5-ref','reviewed',True,fx.t)['frequency_policy_sha256']
        self.assertEqual(sp.authorize(fx.root,fx.cat,new,nh,fx.t),25);self.assertEqual(sp.authorize(fx.root,fx.cat,old,nh,fx.t),25)

    def run_mock_campaign(self,health_ok):
        fx=sectors.SectorGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        st=state();contacts=[]
        def batch(instance,cat,plan,*args,**kw):
            hosts=[i['hostname'] for i in plan['items']]
            self.assertTrue(set(hosts).isdisjoint(st['reserved']))
            contacts.extend(hosts);st['reserved'].update(hosts);st['recent'].extend(hosts)
            results=[{**OBSERVED[i%len(OBSERVED)],'hostname':h} for i,h in enumerate(hosts)]
            st['rows'].extend({**r,'catalogue_sha256':cat['source_sha256'],'finished_at':fx.t.isoformat()} for r in results)
            return {'reserved':len(hosts),'recorded':len(results),'results':results}
        with patch.object(g.sc,'snapshot',side_effect=lambda *args:st),patch.object(p,'run',side_effect=batch),patch.object(g.time,'sleep'),patch.object(p,'capture',side_effect=AssertionError('network')),patch.object(g,'control',return_value={'control_ok':health_ok,'control_host':'i-314.com'}) as ctl:
            for sector in (('BANKING','HEALTH') if health_ok else ('BANKING',)):
                nh,_,_,cap=fx.register(sector)
                prop=sp.proposal(fx.root,fx.cat,nh,cap,fx.t,V5)
                fh=sp.register(fx.root,fx.cat,prop,a.sha(a.canonical(prop)),'operator','v5-'+sector,'actual review '+sector,True,fx.t)['frequency_policy_sha256']
                r=g.run(fx.root,fx.cat,nh,fh,True,emit=lambda *args,**kw:None)
                self.assertEqual(r['state'],'REVIEWED_FIRST_PASS_COMPLETE' if health_ok else 'PAUSED_LOCAL_HEALTH')
                self.assertEqual(r['final']['not_analyzed_domains'],6 if health_ok else 5)
                self.assertEqual(r['final']['states'].get('PENDING_APPROVED',0),0 if health_ok else 1)
                self.assertEqual(r['final']['stopped'],not health_ok)
                self.assertEqual((g.n.global_root(fx.root,sector)/'STOP').exists(),not health_ok)
                report=a.parse(a.private_read(Path(r['report']),2000000))
                self.assertEqual(report['batches'][-1]['batch_evaluation']['own_health_control']['control_ok'],health_ok)
            self.assertEqual(ctl.call_count,4 if health_ok else 1)
        self.assertEqual(len(contacts),12 if health_ok else 5);self.assertEqual(len(contacts),len(set(contacts)))
    def test_all_failed_batches_complete_if_independent_health_ok(self): self.run_mock_campaign(True)
    def test_failed_own_control_stops_and_preserves_records(self): self.run_mock_campaign(False)
    def test_the_pilot_network_guard_pauses_for_connectivity_not_for_review(self):
        # Added on 2026-12-15: a batch the pilot ended because the workstation lost its network leaves a releasable pause.
        fx=sectors.SectorGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        st=state()
        def batch(instance,cat,plan,*args,**kw):
            hosts=[i['hostname'] for i in plan['items']]
            st['reserved'].update(hosts);st['recent'].extend(hosts)
            return {'reserved':len(hosts),'recorded':0,'results':[],'interrupted':'LOCAL_NETWORK'}
        with patch.object(g.sc,'snapshot',side_effect=lambda *args:st),patch.object(p,'run',side_effect=batch),patch.object(g.time,'sleep'),patch.object(p,'capture',side_effect=AssertionError('network')):
            nh,_,_,cap=fx.register('BANKING')
            prop=sp.proposal(fx.root,fx.cat,nh,cap,fx.t,V5)
            fh=sp.register(fx.root,fx.cat,prop,a.sha(a.canonical(prop)),'operator','v5-guard','actual review',True,fx.t)['frequency_policy_sha256']
            r=g.run(fx.root,fx.cat,nh,fh,True,emit=lambda *args,**kw:None)
        self.assertEqual(r['state'],'PAUSED_LOCAL_HEALTH')
        stop=a.parse(a.private_read(g.n.global_root(fx.root,'BANKING')/'STOP',20000))
        self.assertEqual(stop['reason'],'PAUSED_LOCAL_HEALTH');self.assertTrue(stop['trigger']['local_network_guard'])
        from qmonitor import pause_release
        self.assertEqual([m['sector'] for m in pause_release.markers(fx.root)],['BANKING'])
    def test_mixed_batch_no_extra_control(self):
        e=g.batch_evaluation([*OBSERVED[:4],good()],0,V5)
        self.assertIsNone(e['decision']);self.assertFalse(e['own_health_control_required'])

    def test_recovery_requires_actual_review_and_preserves_stop(self):
        fx=fixtures.FintechGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        nh,_=fx.native();fh=fx.frequency(nh);root=a.private_dir(fx.root/'fintech-global');runs=a.private_dir(root/'runs');marker=root/'STOP'
        items=[{**x,'hostname':f'h{i}.example.com'} for i,x in enumerate(OBSERVED[:5])]
        st=state(rows=[{**x,'catalogue_sha256':fx.cat['source_sha256'],'finished_at':fx.t.isoformat()} for x in items],reserved={x['hostname'] for x in items},recent=[x['hostname'] for x in items])
        path=a.private_dir(runs/'test')/'summary.json';stop={'reason':'PAUSED_CONSECUTIVE_INDETERMINATE','at':fx.t.isoformat(),'run':str(path)};raw=a.canonical(stop);a.write_atomic(marker,raw)
        a.write_atomic(path,a.canonical({'state':stop['reason'],'report':str(path),'catalogue_sha256':fx.cat['source_sha256'],'native_policy_sha256':nh,'frequency_policy_sha256':fh,'started_at':fx.t.isoformat(),'batches':[{'results':items}]}))
        ctl=fx.root/'control.json';a.write_atomic(ctl,a.canonical({'control_ok':True,'control_host':'i-314.com','checked_at':fx.t.isoformat(),'catalogue_sha256':fx.cat['source_sha256'],'native_policy_sha256':nh,'frequency_policy_sha256':fh}))
        args=(fx.root,fx.cat,nh,fh,ctl,a.sha(raw),'operator','v5-review','actual reviewed conditions')
        with patch.object(g.sc,'snapshot',return_value=st),patch.object(p,'capture',side_effect=AssertionError('network')):
            with self.assertRaises(ValueError):g.recover(*args,False,at=fx.t,rule_v5=True)
            self.assertEqual(marker.read_bytes(),raw)
            r=g.recover(*args,True,at=fx.t,rule_v5=True)
        self.assertEqual((Path(r['audit'])/'STOP').read_bytes(),raw);self.assertFalse(marker.exists());self.assertEqual(r['max_domains_24h'],25)
        self.assertEqual(sp.authorize(fx.root,fx.cat,r['frequency_policy_sha256'],nh,fx.t),25)
