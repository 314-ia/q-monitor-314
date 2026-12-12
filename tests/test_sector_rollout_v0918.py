"""Offline rollout regressions for public HTTPS scopes; no remote connections."""
import unittest
from unittest.mock import patch
from qmonitor import native_campaign as n, public_tls_pilot as p, sustainable_policy as sp, fintech_global as g, attestation as a, campaign, core, demo
from test_sector_certificates import state, obs
import test_sector_global as fixtures
from test_independent_endpoints_v0917 import OBSERVED

class RolloutTests(unittest.TestCase):
    def setUp(self):
        self.fx=fixtures.SectorGlobalTests(); self.fx.setUp(); self.addCleanup(self.fx.doCleanups)
        self.root=self.fx.root; self.t=self.fx.t
        # A reviewed multinational oil domain exercises the previously disabled MULTI branch.
        fields=core.REG_FIELDS+['Region']; rows=[]
        for s in n.GLOBAL_SECTORS:
            for i in range(6):
                rows.append(dict(zip(fields,[s+str(i),s+' '+str(i),'AR',s,'PRIVATE',s.lower().replace('_','-')+str(i)+'.example.com','','true','','LATAM'])))
        rows.append(dict(zip(fields,['O-ES','Oil ES','ES','OIL_GAS','PRIVATE','oil-gas0.example.com','','true','','EUROPA'])))
        self.cat=self.fx.cat=campaign.catalogue(demo.csv_bytes(fields,rows))
    def register_v5(self,sector):
        nh,_,policy,cap=self.fx.register(sector)
        prop=sp.proposal(self.root,self.cat,nh,cap,self.t,sp.RULE_V5)
        fh=sp.register(self.root,self.cat,prop,a.sha(a.canonical(prop)),'operator','v5-'+sector,'frequency review '+sector,True,self.t)['frequency_policy_sha256']
        return nh,fh,policy,cap
    def test_allowlist_and_legacy_ceilings(self):
        self.assertEqual(n.GLOBAL_SECTORS,p.GLOBAL_CAMPAIGN_SECTORS)
        self.assertEqual(n.GLOBAL_SECTORS[:5],('FINTECH','BANKING','HEALTH','OIL_GAS','GOV'))
        # Since 2026-12-12 every sector shares one ceiling: the whole global catalogue.
        for s in n.GLOBAL_SECTORS[:5]:
            self.assertEqual(sp.global_catalogue_ceiling(self.cat,s),len({d for d,rows in self.cat['groups'].items() if any(r['sector'] in n.GLOBAL_SECTORS and r['enabled']==1 for r in rows)}))
        for s in ('INVALID','MULTI'):
            with self.assertRaises(ValueError): n.global_root(self.root,s)
    def test_multinational_requires_review(self):
        scope=n.make_scope(self.cat,state(),'OIL_GAS',at=self.t,global_first_pass=True)
        self.assertEqual(len(scope['items']),6)
        multi=next(i for i in scope['items'] if i['country']=='MULTI')
        self.assertEqual(multi['countries'],['AR','ES'])
        with self.assertRaises(ValueError): n.register(self.cat,state(),scope,a.sha(a.canonical(scope)),'operator','ref','review',True,self.t,False)
        plan=p.prepare(self.cat,'MULTI','OIL_GAS',1,now=self.t)
        p.validate_plan(plan,self.cat,self.t)
        self.assertEqual(plan['items'][0]['hostname'],multi['hostname'])
    def test_shared_quota_and_cross_sector_stop(self):
        nh,fh,policy,cap=self.register_v5('GOV')
        plan,_=n.choose(self.cat,state(recent=['fintech0.example.com']*(cap-1)),policy,5,self.t,cap)
        self.assertEqual(len(plan['items']),1)
        self.assertEqual(sp.authorize(self.root,self.cat,fh,nh,self.t,plan),cap)
        a.write_atomic(a.private_dir(n.global_root(self.root,'OIL_GAS'))/'STOP',b'{}')
        with self.assertRaises(ValueError): sp.authorize(self.root,self.cat,fh,nh,self.t,plan)
        self.assertTrue(g.campaign_progress(self.root,self.cat,state(),policy)['stopped'])
    def test_sequential_v5_campaigns(self):
        previous={h for h,rows in self.cat['groups'].items() if any(r['sector'] in ('FINTECH','BANKING','HEALTH') for r in rows)}
        st=state(recent=list(previous),reserved=set(previous));contacts=[]
        def batch(instance,cat,plan,*args,**kwargs):
            hosts=[i['hostname'] for i in plan['items']]
            self.assertTrue(set(hosts).isdisjoint(st['reserved']));contacts.extend(hosts);st['reserved'].update(hosts);st['recent'].extend(hosts)
            results=[]
            for i,h in enumerate(hosts):
                r=({**OBSERVED[1],'hostname':h} if i%2 else {'hostname':h,'state':'CLASSIFIED'})
                results.append(r)
                record=({**obs(cat,h),'finished_at':self.t.isoformat()} if r['state']=='CLASSIFIED' else {**r,'catalogue_sha256':cat['source_sha256'],'finished_at':self.t.isoformat()})
                st['rows'].append(record)
            return {'reserved':len(hosts),'recorded':len(hosts),'results':results}
        with patch.object(g.sc,'snapshot',side_effect=lambda *args:st),patch.object(p,'run',side_effect=batch),patch.object(g.time,'sleep'),patch.object(p,'capture',side_effect=AssertionError('network')),patch.object(g,'control',return_value={'control_ok':True,'control_host':'i-314.com'}):
            for sector in ('OIL_GAS','GOV'):
                nh,fh,_,cap=self.register_v5(sector)
                r=g.run(self.root,self.cat,nh,fh,True,emit=lambda *args,**kwargs:None)
                self.assertEqual(r['state'],'REVIEWED_FIRST_PASS_COMPLETE'); self.assertEqual(r['sector'],sector)
                self.assertEqual(r['final']['states'].get('PENDING_APPROVED',0),0)
                self.assertEqual(r['final']['verified_certificate_domains']+r['final']['not_analyzed_domains'],6)
                self.assertEqual(len(st['recent']),{'OIL_GAS':24,'GOV':30}[sector]); self.assertLessEqual(len(st['recent']),cap)
        self.assertEqual(len(set(contacts)),12);self.assertEqual(len(contacts),12)
