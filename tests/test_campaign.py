import os,tempfile,unittest
from pathlib import Path
from datetime import timedelta
from unittest.mock import patch
from qmonitor import campaign as c, core, native_ledger as l, attestation as a
from qmonitor.demo import csv_bytes

class CampaignTest(unittest.TestCase):
    def setUp(self):
        def row(k, country,region,domain,enabled='true'):
            return dict(zip(core.REG_FIELDS+['Region'],[k,'Institution '+k,country,'BANKING','PRIVATE',domain,'',enabled,'',region]))
        self.raw=csv_bytes(core.REG_FIELDS+['Region'],[row('A','AR','LATAM','example.org'),row('B','ES','EUROPA','example.org'),row('C','JP','ASIA','other.org'),row('D','GB','EUROPA','example.org','false')]);self.cat=c.catalogue(self.raw);self.now=l.now()
        self.review={'schema':c.SCHEMA,'catalogue_sha256':a.sha(self.raw),'reviewer':'Review operator','items':[{'domain':'example.org','institution_ids':['A','B','D'],'reference':'DOC-REVIEW-001','basis':'Documentary scope reviewed','hosting_review':'Hosting conditions reviewed','jurisdiction_review':{'AR':'Review Argentina','ES':'Review Spain','GB':'Review UK'},'valid_from':l.iso(self.now-timedelta(hours=1)),'valid_until':l.iso(self.now+timedelta(hours=1))}]}
    def test_counts(self):
        r=c.summarize(self.cat);self.assertEqual((r['records'],r['enabled'],r['unique_domains'],r['shared_domains'],r['domain_repetitions']),(4,3,2,1,1));self.assertEqual(r['domains_without_signed_history'],2)
    def test_history_dedup_and_outside(self):
        r={'signature':'VALID','local_key_status':'ACTIVE','local_authorization_revoked':False,'verified_handshake':True,'hostname':'example.org'}
        s=c.summarize(self.cat,[r,r,{**r,'hostname':'i-314.com'},{**r,'hostname':'other.org','signature':'UNVERIFIED'},{**r,'hostname':'other.org','local_authorization_revoked':True}]);self.assertEqual((s['domains_with_signed_history'],s['outside_catalogue_signed_hosts'],s['excluded_history_records']),(1,1,2));self.assertEqual(s['strata']['region']['EUROPA']['domains_with_signed_history'],1);self.assertEqual(s['strata']['region']['LATAM']['domains_with_signed_history'],1)
    def test_offline_no_network(self):
        with patch('socket.socket',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('dns')):
            r=c.prepare(self.cat,self.review,self.now);self.assertFalse(r['network_execution_enabled']);self.assertFalse(r['publication_enabled']);self.assertEqual(r['llm_calls'],0)
    def test_all_associations(self):
        self.review['items'][0]['institution_ids'].remove('D')
        with self.assertRaises(ValueError):c.prepare(self.cat,self.review,self.now)
    def test_jurisdiction(self):
        del self.review['items'][0]['jurisdiction_review']['GB']
        with self.assertRaises(ValueError):c.prepare(self.cat,self.review,self.now)
    def test_hash(self):
        self.review['catalogue_sha256']='0'*64
        with self.assertRaises(ValueError):c.prepare(self.cat,self.review,self.now)
    def test_expired(self):
        with self.assertRaises(ValueError):c.prepare(self.cat,self.review,self.now+timedelta(hours=2))
    def test_duplicate(self):
        self.review['items']*=2
        with self.assertRaises(ValueError):c.prepare(self.cat,self.review,self.now)
    def test_cap(self):
        self.review['items']*=11
        with self.assertRaises(ValueError):c.prepare(self.cat,self.review,self.now)
    def test_save_private(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)
            with self.assertRaises(ValueError):c.save(root,self.cat,self.review,self.now)
            self.assertEqual(list(root.iterdir()),[])
            r=c.save(root,self.cat,self.review,self.now,True);p=root/'campaign-review'/(r['review_sha256']+'.json');self.assertEqual(a.sha(p.read_bytes()),r['review_sha256']);self.assertEqual(p.stat().st_mode&0o777,0o600)
            with self.assertRaises(FileExistsError):c.save(root,self.cat,self.review,self.now,True)
            self.assertFalse((root/'public').exists())
    def test_disabled_only(self):
        self.cat['groups']['example.org']=[{**r,'enabled':0} for r in self.cat['groups']['example.org']]
        with self.assertRaises(ValueError):c.prepare(self.cat,self.review,self.now)

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask':raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado')
class CampaignWebTest(unittest.TestCase):
    def test_isolation(self):
        for mode,expected in [('public',404),('demo',403),('research',302)]:
            with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_MODE':mode,'QMONITOR_INSTANCE':t,'QMONITOR_PUBLIC_FILE':str(Path(t)/'catalogue.json')}):
                app=create_app();app.testing=True;client=app.test_client();self.assertEqual(client.get('/campaign-readiness').status_code,expected)
                if mode=='research':
                    with client.session_transaction() as s:s['admin']=True
                    r=client.get('/campaign-readiness');self.assertEqual(r.status_code,200);self.assertIn(b'Campaign',r.data)
                    with client.session_transaction() as s:token=s['csrf']
                    self.assertEqual(client.post('/campaign-readiness',data={'csrf':token}).status_code,405)
                self.assertFalse((Path(t)/'campaign-review').exists())
