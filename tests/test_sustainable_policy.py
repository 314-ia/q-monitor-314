import tempfile
import unittest
from datetime import datetime,timezone,timedelta
from pathlib import Path
from unittest.mock import patch
from qmonitor import sustainable_policy as sp, native_campaign as n, public_tls_pilot as p, attestation as a
from test_sector_certificates import cat,state,obs

class SustainablePolicyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);self.c=cat();self.t=datetime.now(timezone.utc)
        scope=n.make_scope(self.c,state(),'FINTECH',at=self.t)
        self.native=n.register(self.c,state(),scope,a.sha(a.canonical(scope)),'operator','native-ref','native basis',True,self.t)
        raw=a.canonical(self.native);self.nh=a.sha(raw)
        directory=a.private_dir(a.private_dir(self.root/'native-campaign')/'policies')
        a.write_atomic(directory/(self.nh+'.json'),raw)
    def prop(self,cap=18):return sp.proposal(self.root,self.c,self.nh,cap,self.t)
    def register(self,cap=18):
        prop=self.prop(cap)
        return sp.register(self.root,self.c,prop,a.sha(a.canonical(prop)),'operator','frequency-ref','separately reviewed basis',True,self.t)['frequency_policy_sha256']
    def test_assessment_is_offline_and_default_unchanged(self):
        with patch.object(p,'capture',side_effect=AssertionError('network')):
            v=sp.assessment(self.c,state(rows=[obs(self.c)],recent=['x.example.com']*5),'FINTECH',at=self.t)
        self.assertEqual(v['max_domains_24h'],5);self.assertEqual(v['remaining_24h_slots'],0);self.assertFalse(v['publication_enabled'])
    def test_proposal_not_authority_and_bounds(self):
        self.assertFalse(self.prop()['network_execution_enabled'])
        for cap in (0,4,21,True):
            with self.assertRaises(ValueError):self.prop(cap)
        with self.assertRaises((ValueError,OSError)):sp.authorize(self.root,self.c,a.sha(a.canonical(self.prop())),self.nh,self.t)
    def test_explicit_new_review_and_hash_required(self):
        prop=self.prop();h=a.sha(a.canonical(prop))
        for digest,reference,basis,confirmed in [('0'*64,'new','new',True),(h,'new','new',False),(h,'native-ref','new',True),(h,'new','native basis',True)]:
            with self.assertRaises(ValueError):sp.register(self.root,self.c,prop,digest,'operator',reference,basis,confirmed,self.t)
    def test_tampered_proposal(self):
        prop=self.prop();prop['concurrency']=2
        with self.assertRaises(ValueError):sp.register(self.root,self.c,prop,a.sha(a.canonical(prop)),'operator','new','new',True,self.t)
    def test_quota_shared_and_batch_unchanged(self):
        h=self.register();cap=sp.authorize(self.root,self.c,h,self.nh,self.t)
        self.assertEqual(cap,18)
        st=state(recent=['x.example.com']*17)
        plan,reason=n.choose(self.c,st,self.native,5,self.t,cap)
        self.assertEqual(reason,'READY');self.assertEqual(len(plan['items']),1)
        self.assertEqual(sp.authorize(self.root,self.c,h,self.nh,self.t,plan),18)
        self.assertEqual(n.choose(self.c,state(recent=['x.example.com']*18),self.native,5,self.t,cap)[1],'PILOT_QUOTA_EXHAUSTED')
        self.assertEqual(n.choose(self.c,state(recent=['x.example.com']*5),self.native,5,self.t)[1],'PILOT_QUOTA_EXHAUSTED')
    def test_scope_and_expiration_fail_closed(self):
        h=self.register();plan,_=n.choose(self.c,state(),self.native,5,self.t)
        plan['items'][0]['hostname']='outside.example.com'
        with self.assertRaises(ValueError):sp.authorize(self.root,self.c,h,self.nh,self.t,plan)
        with self.assertRaises(ValueError):sp.authorize(self.root,self.c,h,self.nh,self.t+timedelta(days=30))
        with self.assertRaises(ValueError):sp.authorize(self.root,{**self.c,'source_sha256':'0'*64},h,self.nh,self.t)
    def test_revocation_and_stop(self):
        h=self.register();root=self.root/'sustainable-policy'; revoked=a.private_dir(root/'revoked')
        a.write_atomic(revoked/h,b'')
        with self.assertRaises(ValueError):sp.authorize(self.root,self.c,h,self.nh,self.t)
        (revoked/h).unlink();a.write_atomic(root/'STOP',b'')
        with self.assertRaises(ValueError):sp.authorize(self.root,self.c,h,self.nh,self.t)
    def test_pilot_rechecks_shared_quota_before_network(self):
        h=self.register(6);root=a.private_dir(self.root/'public-tls-pilot');batches=a.private_dir(root/'batches')
        b=a.private_dir(batches/'test');a.write_atomic(b/'reservation.json',a.canonical({'reserved_at':self.t.isoformat(),'hosts':['x1.example.com','x2.example.com','x3.example.com','x4.example.com','x5.example.com']}))
        plan,_=n.choose(self.c,state(),self.native,5,self.t)
        with patch.object(p.n,'require_openssl',side_effect=AssertionError('must stop before capture')):
            with self.assertRaises(ValueError):p.run(self.root,self.c,plan,a.sha(a.canonical(plan)),'operator','native-policy:'+self.nh,'basis',True,frequency_policy=h)
            with self.assertRaises(ValueError):p.run(self.root,self.c,plan,a.sha(a.canonical(plan)),'operator','native-policy:'+self.nh,'basis',True)
    def test_pilot_accepts_only_valid_frequency_review_before_capture(self):
        h=self.register(6);root=a.private_dir(self.root/'public-tls-pilot');batches=a.private_dir(root/'batches')
        b=a.private_dir(batches/'test');a.write_atomic(b/'reservation.json',a.canonical({'reserved_at':self.t.isoformat(),'hosts':['x1.example.com','x2.example.com','x3.example.com','x4.example.com','x5.example.com']}))
        plan,_=n.choose(self.c,state(recent=['x.example.com']*5),self.native,5,self.t,6)
        # No network: sentinel reached only after the locked quota/scope validation.
        with patch.object(p.n,'require_openssl',side_effect=RuntimeError('sentinel')):
            with self.assertRaisesRegex(RuntimeError,'sentinel'):p.run(self.root,self.c,plan,a.sha(a.canonical(plan)),'operator','native-policy:'+self.nh,'basis',True,frequency_policy=h)
            with self.assertRaises(ValueError):p.run(self.root,self.c,plan,a.sha(a.canonical(plan)),'operator','native-policy:'+self.nh,'basis',True)
