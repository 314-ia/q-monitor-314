"""v0.9.21: a catalogue that grows at the end keeps its signed records, and a site may be
observed again only as a reviewed renewal. No network: histories and sessions are simulated."""
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from qmonitor import (attestation as a, campaign, core, demo, fintech_global as g, native_campaign as n,
                      public_pilot_science as science, public_tls_pilot as p, sector_certificates as sc, sustainable_policy as sp)
from test_sector_certificates import state, obs

FIELDS=core.REG_FIELDS+['Region']


def row(k,c,host,sector='FINTECH',enabled='true'):
    return dict(zip(FIELDS,[k,'Institution '+k,c,sector,'PRIVATE',host,'',enabled,'','LATAM' if c in ('AR','BR') else 'EUROPA' if c=='ES' else 'NORTH_AMERICA']))


BASE=[row('A','AR','a.example.com'),row('B','AR','b.example.com'),row('C','ES','b.example.com'),row('D','AR','d.example.com'),row('H','AR','h.example.com','BANKING')]
ADDED=[row('N1','BR','n1.example.com'),row('N2','US','n2.example.com'),row('A2','US','a.example.com'),row('N3','BR','n3.example.com','BANKING')]


def raw(rows): return demo.csv_bytes(FIELDS,rows)


def measured(cat,host,when,state_='CLASSIFIED',digest=None):
    params={'verified_handshake':True,'protocol':'TLSv1.3','group':'X25519MLKEM768','handshake_signature_scheme':'ecdsa_secp256r1_sha256',
            'cipher':'TLS_AES_256_GCM_SHA384','key_exchange':'HYBRID','authentication':'CLASSICAL'}
    return {**obs(cat,host,digest),'finished_at':when.isoformat(),'state':state_,'parameters':params if state_=='CLASSIFIED' else None}


class LineageTests(unittest.TestCase):
    def setUp(self):
        self.old=campaign.catalogue(raw(BASE)); self.new=campaign.catalogue(raw(BASE+ADDED)); self.h=self.old['source_sha256']
    def test_the_earlier_edition_is_a_prefix_of_the_file(self):
        self.assertTrue(raw(BASE+ADDED).startswith(raw(BASE))); self.assertNotEqual(self.h,self.new['source_sha256'])
    def test_record_stays_bound_when_the_catalogue_only_grew(self):
        for host in ('a.example.com','b.example.com','d.example.com','h.example.com'):
            self.assertTrue(campaign.bound(self.new,self.h,host),host)
        # The same file always binds; a site that the earlier edition did not list never does.
        self.assertTrue(campaign.bound(self.new,self.new['source_sha256'],'n1.example.com'))
        self.assertFalse(campaign.bound(self.new,self.h,'n1.example.com')); self.assertFalse(campaign.bound(self.new,self.h,'absent.example.com'))
    def test_a_row_added_for_a_measured_site_does_not_discard_its_record(self):
        self.assertEqual([r['id'] for r in self.new['groups']['a.example.com']],['A','A2']); self.assertTrue(campaign.bound(self.new,self.h,'a.example.com'))
    def test_any_change_to_earlier_rows_leaves_no_lineage(self):
        edited=[dict(BASE[0],enabled='false')]+BASE[1:]; resectored=[dict(BASE[0],sector='BANKING')]+BASE[1:]
        for rows in (edited+ADDED,resectored+ADDED,BASE[1:]+ADDED,[BASE[1],BASE[0]]+BASE[2:]+ADDED,ADDED+BASE):
            self.assertFalse(campaign.bound(campaign.catalogue(raw(rows)),self.h,'d.example.com'))
    def test_unknown_partial_and_malformed_hashes_never_bind(self):
        partial=a.sha(raw(BASE)[:-5]); header=a.sha(raw(BASE).split(b'\n')[0]+b'\n')
        for digest in ('0'*64,partial,header,None,'',12):
            self.assertFalse(campaign.bound(self.new,digest,'a.example.com'),digest)
    def test_older_catalogue_object_is_not_an_edition_of_itself_backwards(self):
        self.assertFalse(campaign.bound(self.old,self.new['source_sha256'],'a.example.com'))
    def test_hand_built_catalogue_without_lineage_keeps_exact_binding(self):
        plain={k:v for k,v in self.new.items() if k!='lineage'}
        self.assertFalse(campaign.bound(plain,self.h,'a.example.com')); self.assertTrue(campaign.bound(plain,plain['source_sha256'],'a.example.com'))
    def test_several_editions_in_a_row(self):
        third=campaign.catalogue(raw(BASE+ADDED+[row('Z','CA','z.example.com')]))
        self.assertTrue(campaign.bound(third,self.h,'a.example.com')); self.assertTrue(campaign.bound(third,self.new['source_sha256'],'n1.example.com'))
        self.assertFalse(campaign.bound(third,self.h,'n1.example.com')); self.assertFalse(campaign.bound(third,self.new['source_sha256'],'z.example.com'))


class GrownCatalogueTests(unittest.TestCase):
    def setUp(self):
        self.old=campaign.catalogue(raw(BASE)); self.new=campaign.catalogue(raw(BASE+ADDED)); self.t=datetime.now(timezone.utc)
        self.rows=[measured(self.old,'a.example.com',self.t-timedelta(days=2)),measured(self.old,'d.example.com',self.t-timedelta(days=2),'TLS_INDETERMINATE')]
        self.st=state(rows=self.rows,reserved={'a.example.com','d.example.com'})
    def test_coverage_keeps_what_was_measured_and_only_new_sites_are_pending(self):
        v=sc.coverage(self.new,self.st)
        self.assertEqual({i['hostname']:i['status'] for i in v['items']},{'a.example.com':'VERIFIED_CERTIFICATE','d.example.com':'PREVIOUS_ATTEMPT_REVIEW_REQUIRED',
            'b.example.com':'CROSS_COUNTRY_REVIEW_REQUIRED','n1.example.com':'PENDING_FIRST_PASS','n2.example.com':'PENDING_FIRST_PASS'})
        self.assertEqual(v['historical_other_catalogue_domains'],0)
    def test_new_campaign_scope_is_only_what_was_never_contacted(self):
        s=n.make_scope(self.new,self.st,'FINTECH',at=self.t,global_first_pass=True)
        self.assertEqual(sorted(i['hostname'] for i in s['items']),['b.example.com','n1.example.com','n2.example.com']); self.assertNotIn('renewals',s)
    def test_figures_count_records_of_the_earlier_edition(self):
        selected,_,quality=science._select(self.new,self.rows,self.t,30)
        self.assertEqual(set(selected),{'a.example.com','d.example.com'}); self.assertEqual(quality['catalogue_mismatch'],0)
        _,_,strict=science._select(campaign.catalogue(raw([dict(BASE[0],enabled='false')]+BASE[1:]+ADDED)),self.rows,self.t,30)
        self.assertEqual(strict['catalogue_mismatch'],2)
    def test_reviewed_policy_stays_bound_to_the_exact_file(self):
        s=n.make_scope(self.old,state(),'FINTECH',at=self.t,global_first_pass=True)
        policy=n.register(self.old,state(),s,a.sha(a.canonical(s)),'operator','ref','basis',True,self.t,True)
        with self.assertRaisesRegex(ValueError,'catálogo distinto'): n.choose(self.new,state(),policy,5,self.t)
    def test_runner_progress_keeps_failures_of_the_earlier_edition(self):
        s=n.make_scope(self.new,self.st,'FINTECH',at=self.t,global_first_pass=True)
        policy=n.register(self.new,self.st,s,a.sha(a.canonical(s)),'operator','ref','basis',True,self.t,True)
        self.assertEqual(g.progress(self.new,self.st,policy)['states'],{'VERIFIED_CERTIFICATE':1,'TLS_INDETERMINATE':1,'PENDING_APPROVED':3})


class RenewalTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup); self.root=Path(self.tmp.name)
        self.cat=campaign.catalogue(raw(BASE+ADDED)); self.t=datetime.now(timezone.utc)
        self.old=(self.t-timedelta(days=25)).isoformat(); self.recent=(self.t-timedelta(days=10)).isoformat()
        rows=[measured(self.cat,'a.example.com',self.t-timedelta(days=25)),measured(self.cat,'d.example.com',self.t-timedelta(days=25),'TLS_INDETERMINATE'),
              measured(self.cat,'b.example.com',self.t-timedelta(days=10))]
        self.st=state(rows=rows,reserved={'a.example.com','d.example.com','b.example.com'},
                      last_attempt={'a.example.com':self.old,'d.example.com':self.old,'b.example.com':self.recent})
    def scope(self,days=21,st=None): return n.make_scope(self.cat,st or self.st,'FINTECH',at=self.t,global_first_pass=True,renewal_after_days=days)
    def policy(self,st=None):
        s=self.scope(st=st); policy=n.register(self.cat,st or self.st,s,a.sha(a.canonical(s)),'operator','scope-ref','scope reviewed',True,self.t,True)
        body=a.canonical(policy); h=a.sha(body); a.write_atomic(a.private_dir(a.private_dir(self.root/'native-campaign')/'policies')/(h+'.json'),body)
        return h,policy
    def test_scope_names_only_sessions_old_enough_with_the_session_they_replace(self):
        s=self.scope()
        self.assertEqual(s['renewals'],{'a.example.com':self.old,'d.example.com':self.old}); self.assertEqual(s['renewal_after_days'],21)
        self.assertEqual(sorted(i['hostname'] for i in s['items']),['a.example.com','d.example.com','n1.example.com','n2.example.com'])
        # a.example.com gained a second country since it was measured: renewed as a multinational item.
        self.assertEqual(next(i for i in s['items'] if i['hostname']=='a.example.com'),{'hostname':'a.example.com','country':'MULTI','countries':['AR','US'],'port':443,'institution_ids':['A','A2']})
        self.assertEqual(sorted(self.scope(7)['renewals']),['a.example.com','b.example.com','d.example.com'])
    def test_without_the_reviewed_option_nothing_already_contacted_is_in_scope(self):
        s=n.make_scope(self.cat,self.st,'FINTECH',at=self.t,global_first_pass=True)
        self.assertEqual(sorted(i['hostname'] for i in s['items']),['n1.example.com','n2.example.com']); self.assertNotIn('renewal_after_days',s)
    def test_renewal_limits_and_exclusions(self):
        for days in (0,6,31,21.0,'21',True):
            with self.assertRaises(ValueError): self.scope(days)
        with self.assertRaises(ValueError): n.make_scope(self.cat,self.st,'FINTECH',at=self.t,renewal_after_days=21)
        excluded={**self.st,'excluded':{'a.example.com'}}; unknown={**self.st,'last_attempt':{'d.example.com':self.old}}
        self.assertEqual(sorted(self.scope(st=excluded)['renewals']),['d.example.com']); self.assertEqual(sorted(self.scope(st=unknown)['renewals']),['d.example.com'])
    def test_register_rejects_an_altered_renewal(self):
        for change in (lambda s:s['renewals'].update({'a.example.com':self.recent}),lambda s:s['renewals'].pop('a.example.com'),
                       lambda s:s.update(renewal_after_days=7),lambda s:s['renewals'].update({'b.example.com':self.recent}),lambda s:s.pop('renewal_after_days')):
            s=self.scope(); change(s)
            with self.assertRaises(ValueError): n.register(self.cat,self.st,s,a.sha(a.canonical(s)),'operator','ref','basis',True,self.t,True)
    def test_plan_includes_the_renewal_once_and_never_after_a_newer_session(self):
        _,policy=self.policy(); seen=set(); st={**self.st,'reserved':set(self.st['reserved']),'last_attempt':dict(self.st['last_attempt'])}
        for _ in range(6):
            plan,reason=n.choose(self.cat,st,policy,5,self.t,25)
            if plan is None: break
            p.validate_plan(plan,self.cat,self.t); hosts=[i['hostname'] for i in plan['items']]
            self.assertFalse(seen&set(hosts)); seen|=set(hosts)
            st['reserved']|=set(hosts); st['last_attempt'].update({h:self.t.isoformat() for h in hosts})
        self.assertEqual(reason,'NO_REVIEWED_FIRST_PASS_PENDING'); self.assertEqual(seen,{'a.example.com','d.example.com','n1.example.com','n2.example.com'})
    def test_plan_skips_a_renewal_excluded_after_the_review(self):
        _,policy=self.policy(); st={**self.st,'excluded':{'a.example.com'},'reserved':self.st['reserved']|{'n1.example.com','n2.example.com'}}
        plan,_=n.choose(self.cat,st,policy,5,self.t,25)
        self.assertEqual([i['hostname'] for i in plan['items']],['d.example.com'])
    def test_reservation_guard_allows_exactly_the_named_session(self):
        batches=a.private_dir(self.root/'batches')
        def reserve(name,when,hosts):
            a.write_atomic(a.private_dir(batches/name)/'reservation.json',a.canonical({'reserved_at':when,'hosts':hosts}))
        reserve('one',self.old,['a.example.com','d.example.com'])
        p.first_attempt_only(['n1.example.com'],batches,{})
        with self.assertRaisesRegex(ValueError,'Primer intento ya reservado'): p.first_attempt_only(['a.example.com'],batches,{})
        with self.assertRaisesRegex(ValueError,'Primer intento ya reservado'): p.first_attempt_only(['a.example.com'],batches,{'a.example.com':self.recent})
        with self.assertRaisesRegex(ValueError,'Primer intento ya reservado'): p.first_attempt_only(['a.example.com','d.example.com'],batches,{'a.example.com':self.old})
        p.first_attempt_only(['a.example.com','n1.example.com'],batches,{'a.example.com':self.old})
        reserve('two',self.t.isoformat(),['a.example.com'])
        with self.assertRaisesRegex(ValueError,'Primer intento ya reservado'): p.first_attempt_only(['a.example.com'],batches,{'a.example.com':self.old})
        p.first_attempt_only(['d.example.com'],batches,{'a.example.com':self.old,'d.example.com':self.old})
    def test_real_run_reaches_the_session_only_for_the_named_renewal(self):
        h,policy=self.policy()
        prop=sp.proposal(self.root,self.cat,h,5,self.t,sp.RULE_V5)
        f=sp.register(self.root,self.cat,prop,a.sha(a.canonical(prop)),'operator','rate-ref','frequency reviewed',True,self.t)['frequency_policy_sha256']
        batches=a.private_dir(a.private_dir(self.root/'public-tls-pilot')/'batches')
        a.write_atomic(a.private_dir(batches/'prior')/'reservation.json',a.canonical({'reserved_at':self.old,'hosts':['a.example.com','d.example.com']}))
        st={**self.st,'reserved':self.st['reserved']|{'n1.example.com','n2.example.com'}}
        plan,_=n.choose(self.cat,st,policy,5,self.t,5); digest=a.sha(a.canonical(plan))
        self.assertEqual([i['hostname'] for i in plan['items']],['d.example.com'])
        def go(): return p.run(self.root,self.cat,plan,digest,'operator','native-policy:'+h,'basis',True,frequency_policy=f)
        # No session is opened in this test: the stand-in for the TLS client marks the point just before it.
        with patch.object(p.n,'require_openssl',side_effect=AssertionError('session would start')):
            with self.assertRaisesRegex(AssertionError,'session would start'): go()
            a.write_atomic(a.private_dir(batches/'renewed')/'reservation.json',a.canonical({'reserved_at':(self.t-timedelta(days=2)).isoformat(),'hosts':['d.example.com']}))
            with self.assertRaisesRegex(ValueError,'Primer intento ya reservado'): go()
    def test_frequency_policy_reads_renewals_only_from_a_valid_reviewed_scope(self):
        h,policy=self.policy(); self.assertEqual(sp.renewals(self.root,self.cat,h,self.t),policy['scope']['renewals'])
        plain=n.make_scope(self.cat,state(),'FINTECH',at=self.t,global_first_pass=True)
        def stored(scope):
            body=a.canonical({**policy,'scope':scope,'scope_sha256':a.sha(a.canonical(scope))}); d=a.sha(body)
            a.write_atomic(self.root/'native-campaign'/'policies'/(d+'.json'),body); return d
        self.assertEqual(sp.renewals(self.root,self.cat,stored(plain),self.t),{})
        good=policy['scope']
        for bad in ({**good,'renewals':{**good['renewals'],'a.example.com':self.recent}},{**good,'renewals':{**good['renewals'],'outside.example.com':self.old}},
                    {**good,'renewal_after_days':3},{k:v for k,v in good.items() if k!='renewal_after_days'},{k:v for k,v in good.items() if k!='global_first_pass'},{**good,'renewals':['a.example.com']}):
            with self.assertRaises(ValueError): sp.renewals(self.root,self.cat,stored(bad),self.t)
    def test_runner_renews_each_named_site_once_and_measures_the_new_ones(self):
        h,policy=self.policy()
        prop=sp.proposal(self.root,self.cat,h,5,self.t,sp.RULE_V5)
        f=sp.register(self.root,self.cat,prop,a.sha(a.canonical(prop)),'operator','rate-ref','frequency reviewed',True,self.t)['frequency_policy_sha256']
        st={**self.st,'rows':list(self.st['rows']),'reserved':set(self.st['reserved']),'recent':[],'last_attempt':dict(self.st['last_attempt'])}; calls=[]
        self.assertEqual(g.progress(self.cat,st,policy)['states'],{'PENDING_RENEWAL_APPROVED':2,'VERIFIED_CERTIFICATE':1,'PENDING_APPROVED':2})
        def capture_batch(instance,cat,plan,*args,**kw):
            hosts=[i['hostname'] for i in plan['items']]; calls.extend(hosts); now=datetime.now(timezone.utc)
            st['reserved'].update(hosts); st['recent'].extend(hosts); st['last_attempt'].update({x:now.isoformat() for x in hosts})
            st['rows'].extend(measured(cat,x,now) for x in hosts)
            return {'reserved':len(hosts),'recorded':len(hosts),'results':[{'hostname':x,'state':'CLASSIFIED'} for x in hosts]}
        with patch.object(g.sc,'snapshot',side_effect=lambda *args:st),patch.object(p,'run',side_effect=capture_batch),patch.object(g.time,'sleep'):
            r=g.run(self.root,self.cat,h,f,True,emit=lambda *a,**k:None)
        self.assertEqual(r['state'],'PILOT_QUOTA_EXHAUSTED' if len(calls)<4 else 'REVIEWED_FIRST_PASS_COMPLETE')
        self.assertEqual(sorted(calls),['a.example.com','d.example.com','n1.example.com','n2.example.com'])
        self.assertEqual(g.progress(self.cat,st,policy)['states'],{'VERIFIED_CERTIFICATE':5})
        # The newest record decides: the site that had failed 25 days ago now counts as measured.
        selected,_,_=science._select(self.cat,st['rows'],datetime.now(timezone.utc),30)
        self.assertEqual(len(selected),5)


if __name__=='__main__': unittest.main()
