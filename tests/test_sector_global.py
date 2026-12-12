"""Offline sector rollout regressions; no institutional connections."""
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from qmonitor import attestation as a, campaign, core, demo, native_campaign as n, sustainable_policy as sp, fintech_global as g, public_tls_pilot as p
from test_sector_certificates import state, obs

class SectorGlobalTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.t=datetime.now(timezone.utc)
        fields=core.REG_FIELDS+['Region']
        rows=[]
        for s in n.GLOBAL_SECTORS:
            for i in range(6):
                rows.append(dict(zip(fields,[s+str(i),s+' '+str(i),'AR',s,'PRIVATE',s.lower().replace('_','-')+str(i)+'.example.com','','true','','LATAM'])))
        rows.append(dict(zip(fields,['B-ES','Bank ES','ES','BANKING','PRIVATE','banking0.example.com','','true','','EUROPA'])))
        self.cat=campaign.catalogue(demo.csv_bytes(fields,rows))
    def register(self,sector):
        s=n.make_scope(self.cat,state(),sector,at=self.t,global_first_pass=True)
        p=n.register(self.cat,state(),s,a.sha(a.canonical(s)),'operator','scope-'+sector,'scope reviewed '+sector,True,self.t,True)
        raw=a.canonical(p); h=a.sha(raw); a.write_atomic(a.private_dir(a.private_dir(self.root/'native-campaign')/'policies')/(h+'.json'),raw)
        cap=sp.global_catalogue_ceiling(self.cat,sector)
        prop=sp.proposal(self.root,self.cat,h,cap,self.t,'DIAGNOSTIC_AWARE_V2')
        f=sp.register(self.root,self.cat,prop,a.sha(a.canonical(prop)),'operator','rate-'+sector,'rate reviewed '+sector,True,self.t)['frequency_policy_sha256']
        return h,f,p,cap
    def test_sector_limits_and_associations(self):
        # One shared ceiling for every sector: the whole global catalogue (since 2026-12-12).
        whole=sp.global_catalogue_ceiling(self.cat,'FINTECH')
        h,f,policy,cap=self.register('BANKING'); self.assertEqual(cap,whole)
        self.assertEqual(sp.global_catalogue_ceiling(self.cat,'HEALTH'),whole)
        self.assertEqual(len(policy['scope']['items']),6)
        self.assertEqual(next(i for i in policy['scope']['items'] if i['country']=='MULTI')['countries'],['AR','ES'])
        with self.assertRaises(ValueError): sp.proposal(self.root,self.cat,h,whole+1,self.t)
        self.assertEqual(sp.authorize(self.root,self.cat,f,h,self.t),whole)
    def test_shared_quota_and_stop(self):
        h,f,policy,cap=self.register('BANKING')
        st=state(recent=['fintech0.example.com']*(cap-1))
        plan,_=n.choose(self.cat,st,policy,5,self.t,cap)
        self.assertEqual(len(plan['items']),1)
        self.assertEqual(sp.authorize(self.root,self.cat,f,h,self.t,plan),cap)
        a.write_atomic(a.private_dir(n.global_root(self.root,'FINTECH'))/'STOP',b'{}')
        with self.assertRaises(ValueError): sp.authorize(self.root,self.cat,f,h,self.t,plan)
        self.assertTrue(g.campaign_progress(self.root,self.cat,st,policy)['stopped'])
    def test_run_both_sectors_mocked_no_duplicate(self):
        st=state(recent=['fintech'+str(i)+'.example.com' for i in range(6)],reserved={'fintech'+str(i)+'.example.com' for i in range(6)})
        contacts=[]
        def batch(instance,cat,plan,*args,**kwargs):
            hosts=[i['hostname'] for i in plan['items']]
            self.assertTrue(set(hosts).isdisjoint(st['reserved']))
            contacts.extend(hosts); st['reserved'].update(hosts); st['recent'].extend(hosts)
            st['rows'].extend({**obs(cat,host),'finished_at':self.t.isoformat()} for host in hosts)
            return {'reserved':len(hosts),'recorded':len(hosts),'results':[{'hostname':host,'state':'CLASSIFIED'} for host in hosts]}
        with patch.object(g.sc,'snapshot',side_effect=lambda *args:st),patch.object(p,'run',side_effect=batch),patch.object(g.time,'sleep'):
            for sector in ('BANKING','HEALTH'):
                h,f,_,cap=self.register(sector)
                result=g.run(self.root,self.cat,h,f,True,emit=lambda *args,**kwargs:None)
                self.assertEqual(result['state'],'REVIEWED_FIRST_PASS_COMPLETE'); self.assertEqual(result['sector'],sector)
                self.assertEqual(result['final']['verified_certificate_domains'],6)
                self.assertIn(sector.lower()+'-global',result['report'])
                self.assertEqual(len(st['recent']),{'BANKING':12,'HEALTH':18}[sector]); self.assertLessEqual(len(st['recent']),cap)
        self.assertEqual(len(set(contacts)),12)
