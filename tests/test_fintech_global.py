import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from qmonitor import fintech_global as g, native_campaign as n, sustainable_policy as sp, public_tls_pilot as p, attestation as a, campaign, core, demo
from test_sector_certificates import state, obs


def catalog():
    fields=core.REG_FIELDS+['Region']
    def row(k,c,host,sector='FINTECH'):
        return dict(zip(fields,[k,'Institution '+k,c,sector,'PRIVATE',host,'','true','','LATAM' if c=='AR' else 'EUROPA']))
    return campaign.catalogue(demo.csv_bytes(fields,[row('A'+str(i),'AR','h'+str(i)+'.example.com') for i in range(25)]+[row('B','ES','h0.example.com'),row('C','ES','other.example.com','BANKING')]))

class FintechGlobalTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.cat=catalog();self.t=datetime.now(timezone.utc)
    def scope(self): return n.make_scope(self.cat,state(),'FINTECH',at=self.t,global_first_pass=True)
    def native(self):
        s=self.scope();p=n.register(self.cat,state(),s,a.sha(a.canonical(s)),'operator','scope-ref','scope reviewed',True,self.t,True)
        raw=a.canonical(p);h=a.sha(raw);a.write_atomic(a.private_dir(a.private_dir(self.root/'native-campaign')/'policies')/(h+'.json'),raw);return h,p
    def frequency(self,nh):
        prop=sp.proposal(self.root,self.cat,nh,25,self.t)
        return sp.register(self.root,self.cat,prop,a.sha(a.canonical(prop)),'operator','rate-ref','frequency reviewed',True,self.t)['frequency_policy_sha256']
    def test_scope_contains_multinational_with_all_associations(self):
        s=self.scope();self.assertEqual(len(s['items']),25);self.assertFalse(s['network_execution_enabled']);m=next(i for i in s['items'] if i['country']=='MULTI');self.assertEqual(m['countries'],['AR','ES']);self.assertEqual(m['institution_ids'],['A0','B'])
        with self.assertRaises(ValueError):n.register(self.cat,state(),s,a.sha(a.canonical(s)),'a','b','c',True,self.t)
        self.assertEqual(len(n.make_scope(self.cat,state(),'FINTECH',at=self.t)['items']),24)
    def test_scope_rejects_prior_and_exclusions(self):
        s=n.make_scope(self.cat,state(reserved={'h0.example.com'},excluded={'h1.example.com'}),'FINTECH',at=self.t,global_first_pass=True)
        self.assertNotIn('h0.example.com',{i['hostname'] for i in s['items']});self.assertEqual(len(s['items']),23)
    def test_new_frequency_scoped_ceiling(self):
        h,_=self.native();f=self.frequency(h);self.assertEqual(sp.authorize(self.root,self.cat,f,h,self.t),25)
        # The ceiling is the whole global catalogue (since 2026-12-12), not the fintech domains alone.
        with self.assertRaises(ValueError):sp.proposal(self.root,self.cat,h,sp.global_catalogue_ceiling(self.cat)+1,self.t)
    def test_multinational_plan_bound_and_requires_frequency(self):
        h,policy=self.native();f=self.frequency(h)
        st=state(reserved={i['hostname'] for i in policy['scope']['items'] if i['country']!='MULTI'})
        plan,reason=n.choose(self.cat,st,policy,5,self.t,25)
        self.assertEqual(reason,'READY');self.assertEqual(plan['country'],'MULTI');p.validate_plan(plan,self.cat,self.t)
        self.assertEqual(sp.authorize(self.root,self.cat,f,h,self.t,plan),25)
        with patch.object(p.n,'require_openssl',side_effect=AssertionError('no network')):
            with self.assertRaisesRegex(ValueError,'MULTI'):p.run(self.root,self.cat,plan,a.sha(a.canonical(plan)),'o','r','b',True)
    def test_progress_preserves_failed_and_reserved_multinational(self):
        _,policy=self.native();v=g.progress(self.cat,state(reserved={'h0.example.com','h1.example.com'}),policy)
        self.assertEqual(v['states'],{'RESERVED_WITHOUT_CURRENT_RECORD':2,'PENDING_APPROVED':23})
    def test_run_confirmation_and_quota(self):
        h,_=self.native();f=self.frequency(h)
        with patch.object(p,'capture',side_effect=AssertionError('no network')):
            with self.assertRaises(ValueError):g.run(self.root,self.cat,h,f,False)
            with patch.object(sc:=g.sc,'snapshot',return_value=state(recent=['x.example.com']*25)):
                result=g.run(self.root,self.cat,h,f,True,emit=lambda *a,**k:None)
        self.assertEqual(result['state'],'PILOT_QUOTA_EXHAUSTED')
        self.assertTrue(Path(result['report']).exists())
    def test_runner_two_batches_no_retry_and_checkpoint(self):
        h,policy=self.native();f=self.frequency(h)
        st=state();calls=[]
        # Simulate signed-history snapshots; no actual network or external certificates.
        def capture_batch(instance,cat,plan,*args,**kw):
            hosts=[i['hostname'] for i in plan['items']]; calls.extend(hosts)
            st['reserved'].update(hosts);st['recent'].extend(hosts)
            for host in hosts:
                st['rows'].append({**obs(cat,host),'finished_at':self.t.isoformat()})
            return {'reserved':len(hosts),'recorded':len(hosts),'results':[{'hostname':host,'state':'CLASSIFIED'} for host in hosts]}
        with patch.object(g.sc,'snapshot',side_effect=lambda *args:st),patch.object(p,'run',side_effect=capture_batch),patch.object(g.time,'sleep'):
            r=g.run(self.root,self.cat,h,f,True,emit=lambda *a,**k:None)
        self.assertEqual(r['state'],'REVIEWED_FIRST_PASS_COMPLETE');self.assertEqual(len(calls),25);self.assertEqual(len(set(calls)),25);self.assertEqual(r['final']['verified_certificate_domains'],25)
        self.assertGreater(r['batches'],1);self.assertTrue(Path(r['report']).exists())
    def test_stop_after_incomplete_batch(self):
        h,_=self.native();f=self.frequency(h)
        st=state()
        def incomplete(instance,cat,plan,*args,**kwargs):
            hosts=[i['hostname'] for i in plan['items']];st['reserved'].update(hosts);st['recent'].extend(hosts)
            return {'reserved':len(hosts),'recorded':0,'results':[]}
        with patch.object(g.sc,'snapshot',return_value=st),patch.object(p,'run',side_effect=incomplete) as call:
            r=g.run(self.root,self.cat,h,f,True,emit=lambda *a,**k:None)
        self.assertEqual(r['state'],'STOPPED_FOR_REVIEW');self.assertEqual(call.call_count,1)
    def test_three_consecutive_failures_pause_and_keep_reservations(self):
        h,policy=self.native();f=self.frequency(h);st=state()
        def failures(instance,cat,plan,*args,**kwargs):
            hosts=[i['hostname'] for i in plan['items']];st['reserved'].update(hosts);st['recent'].extend(hosts)
            for host in hosts:st['rows'].append({'hostname':host,'state':'TLS_INDETERMINATE','finished_at':self.t.isoformat(),'catalogue_sha256':cat['source_sha256']})
            return {'reserved':len(hosts),'recorded':len(hosts),'results':[{'hostname':host,'state':'TLS_INDETERMINATE'} for host in hosts]}
        with patch.object(g.sc,'snapshot',return_value=st),patch.object(p,'run',side_effect=failures) as call:
            r=g.run(self.root,self.cat,h,f,True,emit=lambda *a,**k:None)
            self.assertEqual(r['state'],'PAUSED_CONSECUTIVE_INDETERMINATE');self.assertEqual(call.call_count,1);self.assertTrue(r['final']['stopped']);self.assertTrue(r['final']['campaign_stopped'])
            self.assertTrue((self.root/'fintech-global'/'STOP').exists())
            r2=g.run(self.root,self.cat,h,f,True,emit=lambda *a,**k:None)
            self.assertEqual(r2['state'],'STOPPED_FOR_REVIEW');self.assertEqual(call.call_count,1)
        plan,_=n.choose(self.cat,st,policy,5,self.t,25)
        with self.assertRaises(ValueError):sp.authorize(self.root,self.cat,f,h,self.t,plan)
