import json, tempfile, unittest, socket
from datetime import date,timedelta
from pathlib import Path
from unittest.mock import patch
from qmonitor import core,feed_acquisition as feed
from qmonitor.demo import csv_bytes

class FeedTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        with core.managed_connect(self.root/'research.sqlite3') as db:
            core.init(db)
            core.import_registry(db,csv_bytes(core.REG_FIELDS,[dict(zip(core.REG_FIELDS,[id,'Fixture',country,'BANKING','PRIVATE',domain,'','true',''])) for id,country,domain in [('A','AR','bank.example.com'),('B','AR','shared.example.com'),('C','ES','shared.example.com'),('D','ES','other.example.com')]]))
        self.policy={'schema':1,'sources':{'tls_dataset':{'kind':'TLS_FILE','enabled':True,'countries':['AR'],'legal_ref':'FIXTURE ONLY','license_ref':'FIXTURE ONLY','approved_by':'test','valid_until':(core.utc_day()+timedelta(days=1)).isoformat(),'collection_allowed':True,'aggregate_publication_allowed':True,'allowed_source_hosts':['feed.example.net']}}}
        self.f={'enabled':True,'url':'https://feed.example.net/observations.json','countries':['AR'],'network_allowed':False,'approval_ref':'FIXTURE ONLY'}
        self.save();self.file=self.root/'input.json';self.obs={'hostname':'bank.example.com','record_id':'r1','source_ref':'https://feed.example.net/record/1','observed_on':core.utc_day().isoformat(),'protocol':'TLS1.3','selected_group':'X25519MLKEM768','handshake_completed':True};self.write([self.obs])
    def tearDown(self):self.tmp.cleanup()
    def save(self):
        (self.root/'sources.json').write_text(json.dumps(self.policy));(self.root/'feeds.json').write_text(json.dumps({'schema':1,'feeds':{'test':self.f}}))
    def write(self,rows):self.file.write_text(json.dumps({'schema':1,'observations':rows}))
    def runlocal(self):return feed.run(self.root,'test',self.file)
    def report(self,r):return json.loads((self.root/'feed_acquisition'/r['fingerprint']/'report.json').read_text())
    def test_offline_no_writes_and_dedup(self):
        before=(self.root/'research.sqlite3').read_bytes()
        with patch.object(feed,'download',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('DNS')):
            r=self.runlocal();self.assertEqual(r['status'],'ACQUIRED_PRIVATE_DRAFT');self.assertEqual(self.runlocal()['status'],'UNCHANGED')
        self.assertEqual(before,(self.root/'research.sqlite3').read_bytes());p=self.report(r);self.assertEqual(p['llm_calls'],0);self.assertEqual(p['results'][0]['candidates'][0]['claim'],'NEGOTIATED');self.assertEqual(p['results'][0]['candidates'][0]['attribution'],'UNKNOWN');h=p.pop('report_sha256');self.assertEqual(h,core.digest(p));self.assertEqual((self.root/'feed_acquisition'/r['fingerprint']/'report.json').stat().st_mode&0o777,0o600)
    def test_no_network_default(self):
        with patch.object(feed,'download') as d:
            with self.assertRaises(ValueError):feed.run(self.root,'test',allow_network=True)
            self.f['network_allowed']=True;self.save()
            with self.assertRaises(ValueError):feed.run(self.root,'test')
            d.assert_not_called()
    def test_approved_fetch(self):
        self.f['network_allowed']=True;self.save()
        with patch.object(feed,'download',return_value=self.file.read_bytes()) as d:
            r=feed.run(self.root,'test',allow_network=True);d.assert_called_once_with(self.f['url']);self.assertEqual(self.report(r)['acquisition_method'],'APPROVED_HTTPS_FEED')
    def test_policy_before_network(self):
        self.f['network_allowed']=True;self.policy['sources']['tls_dataset']['valid_until']='2000-01-01';self.save()
        with patch.object(feed,'download') as d:
            with self.assertRaises(ValueError):feed.run(self.root,'test',allow_network=True)
            d.assert_not_called()
    def test_target_domain_blocked(self):
        self.f['url']='https://bank.example.com/feed.json';self.policy['sources']['tls_dataset']['allowed_source_hosts']=['bank.example.com'];self.save()
        with self.assertRaisesRegex(ValueError,'contacto directo'):feed.plan(self.root,'test')
    def test_shared_outside_jurisdiction(self):
        self.write([self.obs,dict(self.obs,hostname='shared.example.com'),dict(self.obs,hostname='other.example.com'),dict(self.obs,hostname='outside.example.com')]);r=self.runlocal();self.assertEqual(r['counts'],{'CANDIDATES_PENDING_REVIEW':1,'SHARED_DOMAIN_REVIEW':1,'JURISDICTION_BLOCKED':1,'OUTSIDE_CATALOGUE':1});self.assertNotIn('candidates',self.report(r)['results'][1])
    def test_duplicate_records_quarantine(self):
        self.write([self.obs,dict(self.obs,selected_group='X25519')]);r=self.runlocal();self.assertEqual(r['counts'],{'REPEATED_RECORD_REVIEW':2});self.assertTrue(all('candidates' not in x for x in self.report(r)['results']))
    def test_policy_changes_after_download(self):
        self.f['network_allowed']=True;self.save()
        def download(url):self.f['enabled']=False;self.save();return self.file.read_bytes()
        with patch.object(feed,'download',side_effect=download):
            with self.assertRaises(ValueError):feed.run(self.root,'test',allow_network=True)
        self.assertEqual(feed.status(self.root)['stored_bundles'],0)
    def test_nonpublic_dns(self):
        with patch('socket.getaddrinfo',return_value=[(socket.AF_INET,socket.SOCK_STREAM,6,'',('127.0.0.1',443))]):
            with self.assertRaises(ValueError):feed.public_addresses('feed.example.net')
    def test_source_mismatch(self):
        self.write([dict(self.obs,source_ref='https://outside.example.com/1')]);self.assertEqual(self.runlocal()['counts'],{'REJECTED':1})
    def test_tampered_saved_artifact(self):
        r=self.runlocal();(self.root/'feed_acquisition'/r['fingerprint']/'source.json').write_text('{}')
        with self.assertRaisesRegex(ValueError,'alterado'):self.runlocal()
    def test_default_empty(self):
        (self.root/'feeds.json').unlink();self.assertEqual(feed.status(self.root)['enabled_feeds'],0)
        with self.assertRaises(ValueError):feed.plan(self.root,'test')
    def test_no_positive_incomplete_handshake(self):
        self.write([dict(self.obs,handshake_completed=False)]);self.assertEqual(self.runlocal()['counts'],{'NO_RECOGNIZED_EVIDENCE':1})

if __name__=='__main__':unittest.main()
