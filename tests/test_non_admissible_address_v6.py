"""Rule V6 (2026-12-26): a public name that resolves to a non-admissible address ends as that site's own result. No network."""
import subprocess
import unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import attestation as a, field_observation as f, fintech_global as g, pause_release, public_tls_pilot as p, sustainable_policy as sp
from test_campaign_reliability_v09135 import failure
from test_independent_endpoints_v0917 import OBSERVED
from test_universal_campaign_reliability import good, dns
import test_fintech_global as fixtures
import test_sector_global as sectors
from test_sector_certificates import state
V5=g.RULE_V5; V6=g.RULE_V6
ROOT=Path(__file__).resolve().parents[1]
PAUSE='PAUSED_DIAGNOSTIC_REVIEW'


def refused(host='refused.example.com'):
    return failure(host,'DNS_ADDRESS_NOT_ADMISSIBLE',rc=None,stage='DNS')


class NonAdmissibleAddressTests(unittest.TestCase):
    def test_it_is_an_individual_result_that_always_asks_for_the_own_control(self):
        for batch in ([refused()],[good(),refused(),good()],[*OBSERVED[:4],refused()]):
            e=g.batch_evaluation(batch,0,V6)
            self.assertEqual(e['rule'],V6);self.assertIsNone(e['decision']);self.assertIsNone(e['trigger'])
            self.assertEqual(e['categories']['NOT_ANALYZED_ADDRESS'],1);self.assertTrue(e['own_health_control_required'])

    def test_without_that_diagnostic_v6_decides_exactly_as_v5(self):
        for batch in ([good()],[*OBSERVED[:4],good()],OBSERVED[:5],[dns('a')],[]):
            five=g.batch_evaluation(batch,0,V5);six=g.batch_evaluation(batch,0,V6)
            self.assertEqual({**five,'rule':V6},six)

    def test_earlier_rules_still_stop(self):
        for rule in ('DIAGNOSTIC_AWARE_V1','DIAGNOSTIC_AWARE_V2','DIAGNOSTIC_AWARE_V3',g.RULE_V4,V5):
            with self.subTest(rule=rule): self.assertEqual(g.batch_decision([good(),refused()],0,rule)[1],PAUSE)
        self.assertEqual(g.endpoint_disposition(refused()),'STOP');self.assertEqual(g.failure_disposition(refused(),True),'STOP')

    def test_every_other_protected_stop_keeps_priority_next_to_it(self):
        for hard in (failure('a',hints=['ALERT_ACCESS_DENIED']),failure('b',hints=['NETWORK_UNREACHABLE']),failure('c','LOCAL_OS_ERROR',rc=None,stage='LOCAL_SETUP'),
                     failure('d','INVALID_HOSTNAME',rc=None,stage='DNS'),failure('e','DNS_OUTPUT_LIMIT',rc=None,stage='DNS'),failure('f','TLS_OUTPUT_LIMIT',rc=0),
                     failure('g','OUTPUT_ENCODING_ERROR',rc=0),failure('h','UNCLASSIFIED_VALUE_ERROR'),{'hostname':'i','state':'DNS_INDETERMINATE'}):
            with self.subTest(hard=hard):
                e=g.batch_evaluation([refused(),hard,good()],0,V6)
                self.assertEqual(e['decision'],PAUSE);self.assertEqual(e['trigger'],hard);self.assertFalse(e['own_health_control_required'])

    def test_an_inexact_diagnostic_still_stops(self):
        base=refused();d=base['failure_diagnostic']
        for item in ({**base,'state':'TLS_INDETERMINATE'},{**base,'certificate_sha256':'0'*64},{**base,'failure_diagnostic':{**d,'stage':'TLS_DECODE'}},
                     {**base,'failure_diagnostic':{**d,'process_returncode':1}},{**base,'failure_diagnostic':{**d,'client_hints':['ALERT_ACCESS_DENIED']}},
                     {**base,'failure_diagnostic':{**d,'schema':2}},{**base,'failure_diagnostic':{**d,'extra':1}},{**base,'failure_diagnostic':None}):
            with self.subTest(item=item): self.assertEqual(g.batch_evaluation([item,good()],0,V6)['decision'],PAUSE)

    def test_replay_shows_what_v6_would_have_done(self):
        r=g.replay_report({'batches':[{'results':[good(),refused()]}]})['rules']
        self.assertEqual(r[V5]['first_pause_batch'],1);self.assertIsNone(r[V6]['first_pause_batch'])
        self.assertEqual(r[V6]['evaluations'][0]['control_result'],'NOT_EXECUTED_OFFLINE')

    def test_policies_v5_policies_stay_valid_and_v6_declares_its_control(self):
        fx=fixtures.FintechGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        nh,_=fx.native();five=sp.proposal(fx.root,fx.cat,nh,25,fx.t,V5);six=sp.proposal(fx.root,fx.cat,nh,25,fx.t,V6)
        self.assertNotIn('own_health_control_on_non_admissible_address',five)
        self.assertEqual({**five,'indeterminate_rule':V6,'own_health_control_on_non_admissible_address':True},six)
        for prop,ref in ((five,'five-ref'),(six,'six-ref')):
            fh=sp.register(fx.root,fx.cat,prop,a.sha(a.canonical(prop)),'operator',ref,'reviewed '+ref,True,fx.t)['frequency_policy_sha256']
            self.assertEqual(sp.authorize(fx.root,fx.cat,fh,nh,fx.t),25)
        altered={**six,'own_health_control_on_non_admissible_address':False}
        with self.assertRaises(ValueError):sp.register(fx.root,fx.cat,altered,a.sha(a.canonical(altered)),'operator','bad-ref','reviewed bad',True,fx.t)

    def test_the_wrapper_proposes_v6(self):
        text=(ROOT/'scripts'/'fintech_global.sh').read_text()
        self.assertIn('RULE=(--rule-v6)',text);self.assertIn('recover --rule-v6 ',text);self.assertNotIn('--rule-v5',text)

    def campaign(self,rule,control):
        """BANKING with 6 sites: the first of the first batch resolves to a refused address, the others complete a handshake."""
        fx=sectors.SectorGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        st=state();contacts=[]
        def batch(instance,cat,plan,*args,**kw):
            hosts=[i['hostname'] for i in plan['items']];self.assertTrue(set(hosts).isdisjoint(st['reserved']))
            results=[refused(h) if not contacts and k==0 else {**dns(h),'state':'TLS_INDETERMINATE','failure_diagnostic':OBSERVED[1]['failure_diagnostic']} if k==1 else dns(h) for k,h in enumerate(hosts)]
            contacts.extend(hosts);st['reserved'].update(hosts);st['recent'].extend(hosts)
            st['rows'].extend({**r,'catalogue_sha256':cat['source_sha256'],'finished_at':fx.t.isoformat()} for r in results)
            return {'reserved':len(hosts),'recorded':len(hosts),'results':results}
        nh,_,_,cap=fx.register('BANKING');prop=sp.proposal(fx.root,fx.cat,nh,cap,fx.t,rule)
        fh=sp.register(fx.root,fx.cat,prop,a.sha(a.canonical(prop)),'operator','rule-ref','actual review',True,fx.t)['frequency_policy_sha256']
        with patch.object(g.sc,'snapshot',side_effect=lambda *args:st),patch.object(p,'run',side_effect=batch),patch.object(g.time,'sleep'),control as ctl:
            r=g.run(fx.root,fx.cat,nh,fh,True,emit=lambda *args,**kw:None)
        self.assertEqual(len(contacts),len(set(contacts)))
        return fx,r,contacts,g.n.global_root(fx.root,'BANKING')/'STOP',ctl

    def test_the_campaign_goes_on_to_the_other_sites_and_never_repeats_the_refused_one(self):
        ok=patch.object(g,'control',return_value={'control_ok':True,'control_host':'i-314.com'})
        _,r,contacts,stop,ctl=self.campaign(V6,ok)
        self.assertEqual(r['state'],'REVIEWED_FIRST_PASS_COMPLETE');self.assertFalse(stop.exists());self.assertEqual(len(contacts),6)
        self.assertNotIn('stop_trigger',r);self.assertGreaterEqual(ctl.call_count,1)
        first=a.parse(a.private_read(Path(r['report']),2000000))['batches'][0]['batch_evaluation']
        self.assertEqual(first['categories']['NOT_ANALYZED_ADDRESS'],1);self.assertTrue(first['own_health_control']['control_ok'])

    def test_the_same_campaign_under_v5_stops_for_review(self):
        _,r,contacts,stop,ctl=self.campaign(V5,patch.object(g,'control',side_effect=AssertionError('no control')))
        self.assertEqual(r['state'],PAUSE);self.assertTrue(stop.exists());self.assertEqual(len(contacts),5);self.assertEqual(ctl.call_count,0)

    def test_a_resolver_that_answers_private_addresses_for_everything_pauses_the_campaign(self):
        # The real control code runs; only getent is replaced. It opens no session and the pause is the releasable one.
        real=p.n.invoke
        def invoke(args,*rest,**kw):
            if 'getent' in str(args[0]): return subprocess.CompletedProcess(args,0,b'10.0.0.1      STREAM i-314.com\n',b'')
            if 's_client' in args: raise AssertionError('network')
            return real(args,*rest,**kw)
        fx,r,contacts,stop,_=self.campaign(V6,patch.object(p.n,'invoke',side_effect=invoke))
        self.assertEqual(r['state'],'PAUSED_LOCAL_HEALTH');self.assertEqual(len(contacts),5)
        control=a.parse(a.private_read(Path(r['report']),2000000))['batches'][0]['batch_evaluation']['own_health_control']
        self.assertIs(control['control_ok'],False);self.assertEqual(control['failure_diagnostic']['code'],'DNS_ADDRESS_NOT_ADMISSIBLE');self.assertEqual(control['session_attempts'],0)
        self.assertEqual([m['sector'] for m in pause_release.markers(fx.root)],['BANKING'])

    def test_a_refused_address_is_never_contacted(self):
        for address in ('10.0.0.1','127.0.0.1','192.168.1.1','169.254.1.1','0.0.0.0','100.64.0.1','::1','fd00::1','::ffff:10.0.0.1'):
            calls=[]
            def invoke(args,*rest,**kw):
                calls.append(str(args[0]));return subprocess.CompletedProcess(args,0,address.encode()+b'  STREAM\n',b'')
            with self.subTest(address=address),patch.object(p.n,'invoke',side_effect=invoke):
                raw,body=p.capture('a.example.com','openssl','test',b'CA')
                self.assertIsNone(raw);self.assertEqual(body['session_attempts'],0);self.assertIsNone(body['selected_address'])
                self.assertTrue(all('getent' in c for c in calls),calls)
                item={k:body.get(k) for k in ('hostname','state','certificate_sha256','failure_diagnostic')}
                self.assertTrue(g.non_admissible_address(item))

    def test_reviewed_recovery_of_a_connectivity_pause_with_a_refused_address(self):
        fx=fixtures.FintechGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        nh,_=fx.native();fh=fx.frequency(nh);root=a.private_dir(fx.root/'fintech-global');runs=a.private_dir(root/'runs');marker=root/'STOP'
        items=[{**x,'hostname':f'h{i}.example.com'} for i,x in enumerate([*OBSERVED[:4],refused()])]
        st=state(rows=[{**x,'catalogue_sha256':fx.cat['source_sha256'],'finished_at':fx.t.isoformat()} for x in items],reserved={x['hostname'] for x in items},recent=[x['hostname'] for x in items])
        path=a.private_dir(runs/'test')/'summary.json';stop={'reason':'PAUSED_LOCAL_HEALTH','at':fx.t.isoformat(),'run':str(path)};raw=a.canonical(stop);a.write_atomic(marker,raw)
        a.write_atomic(path,a.canonical({'state':stop['reason'],'report':str(path),'catalogue_sha256':fx.cat['source_sha256'],'native_policy_sha256':nh,'frequency_policy_sha256':fh,'started_at':fx.t.isoformat(),'batches':[{'results':items}]}))
        ctl=fx.root/'control.json';a.write_atomic(ctl,a.canonical({'control_ok':True,'control_host':'i-314.com','checked_at':fx.t.isoformat(),'catalogue_sha256':fx.cat['source_sha256'],'native_policy_sha256':nh,'frequency_policy_sha256':fh}))
        args=(fx.root,fx.cat,nh,fh,ctl,a.sha(raw),'operator','v6-review','actual reviewed conditions')
        with patch.object(g.sc,'snapshot',return_value=st),patch.object(p,'capture',side_effect=AssertionError('network')):
            for kw in ({'rule_v5':True},{'rule_v5':True,'rule_v6':True}):
                with self.assertRaises(ValueError):g.recover(*args,True,at=fx.t,**kw)
                self.assertEqual(marker.read_bytes(),raw)
            r=g.recover(*args,True,at=fx.t,rule_v6=True)
        self.assertFalse(marker.exists());self.assertEqual((Path(r['audit'])/'STOP').read_bytes(),raw)
        self.assertEqual(a.parse(a.private_read(Path(r['audit'])/'review.json',2000000))['indeterminate_rule'],V6)


if __name__=='__main__':
    unittest.main()
