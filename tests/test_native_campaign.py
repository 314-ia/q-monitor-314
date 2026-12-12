import unittest
from datetime import datetime,timezone,timedelta
from unittest.mock import patch
from qmonitor import native_campaign as n, attestation as a, public_tls_pilot as p
from test_sector_certificates import cat,state,obs

class NativeCampaignTests(unittest.TestCase):
    def setUp(self):
        self.c=cat();self.t=datetime.now(timezone.utc);self.st=state()
    def policy(self,st=None):
        st=st or self.st
        s=n.make_scope(self.c,st,'FINTECH',at=self.t)
        return n.register(self.c,st,s,a.sha(a.canonical(s)),'operator','actual-ref','actual basis',True,self.t)
    def test_scope_excludes_cross_country_prior_and_policy(self):
        s=n.make_scope(self.c,state(rows=[obs(self.c)],reserved={'d.example.com'},excluded={'f.example.com'}),'FINTECH',at=self.t)
        self.assertEqual([i['hostname'] for i in s['items']],['g.example.com']);self.assertFalse(s['network_execution_enabled'])
    def test_scope_offline_even_full_quota(self):
        with patch.object(p,'capture',side_effect=AssertionError('network')):
            s=n.make_scope(self.c,state(recent=['x.example.com']*5),'FINTECH',at=self.t)
        self.assertGreater(len(s['items']),0)
    def test_register_rejects_missing_review_and_tamper(self):
        s=n.make_scope(self.c,self.st,'FINTECH',at=self.t);h=a.sha(a.canonical(s))
        with self.assertRaises(ValueError):n.register(self.c,self.st,s,h,'a','b','c',False,self.t)
        s['items'][0]['hostname']='outside.example.com'
        with self.assertRaises(ValueError):n.register(self.c,self.st,s,a.sha(a.canonical(s)),'a','b','c',True,self.t)
    def test_quota_shared(self):
        policy=self.policy();plan,reason=n.choose(self.c,state(recent=['x.example.com']*5),policy,5,self.t)
        self.assertIsNone(plan);self.assertEqual(reason,'PILOT_QUOTA_EXHAUSTED')
    def test_plan_original_compatible_and_exact_scope(self):
        s=n.make_scope(self.c,self.st,'FINTECH',exclude=['a.example.com'],at=self.t)
        policy=n.register(self.c,self.st,s,a.sha(a.canonical(s)),'a','b','c',True,self.t)
        plan,reason=n.choose(self.c,state(recent=['x.example.com']*4),policy,5,self.t)
        self.assertEqual(reason,'READY');self.assertEqual(len(plan['items']),1);self.assertNotEqual(plan['items'][0]['hostname'],'a.example.com');p.validate_plan(plan,self.c,self.t)
    def test_policy_expiry_changed_catalogue_stop_and_limit(self):
        policy=self.policy()
        for c,st,lim,t in [(self.c,self.st,5,self.t+timedelta(days=30)),({**self.c,'source_sha256':'0'*64},self.st,5,self.t),(self.c,state(stopped=True),5,self.t),(self.c,self.st,6,self.t),(self.c,state(rejected=1),5,self.t)]:
            with self.assertRaises(ValueError):n.choose(c,st,policy,lim,t)
    def test_no_retries_of_prior_reservations(self):
        policy=self.policy();hosts={i['hostname'] for i in policy['scope']['items']}
        plan,reason=n.choose(self.c,state(reserved=hosts),policy,5,self.t)
        self.assertIsNone(plan);self.assertEqual(reason,'NO_REVIEWED_FIRST_PASS_PENDING')
