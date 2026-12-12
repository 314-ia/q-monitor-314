import tempfile,unittest,json
from datetime import date,timedelta
from pathlib import Path
from unittest.mock import patch
from qmonitor import core,collect,monitor,science
from qmonitor.demo import csv_bytes

class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name);self.db=core.connect(':memory:');core.init(self.db);science.init(self.db);monitor.init(self.db)
        self.row=dict(zip(core.REG_FIELDS,['A','Fixture','AR','FINTECH','PRIVATE','example.com','','true','']))
        core.import_registry(self.db,csv_bytes(core.REG_FIELDS,[self.row]))
        self.policy={'schema':1,'sources':{'tls_dataset':{'enabled':True,'kind':'TLS_FILE','countries':['AR'],'legal_ref':'fixture','license_ref':'fixture','approved_by':'fixture','valid_until':(core.utc_day()+timedelta(days=1)).isoformat(),'collection_allowed':True,'aggregate_publication_allowed':True,'allowed_source_hosts':['data.example.com']}}}
        self.obs={'hostname':'example.com','record_id':'fixture','source_ref':'https://data.example.com/a','observed_on':core.utc_day().isoformat(),'protocol':'TLS1.3','accepted_groups':['MLKEM768'],'selected_group':'X25519MLKEM768','handshake_completed':True}
    def tearDown(self):self.db.close();self.tmp.cleanup()
    def save(self): (self.root/'sources.json').write_text(json.dumps(self.policy))
    def raw(self):return json.dumps({'schema':1,'observations':[self.obs]}).encode()
    def enqueue(self):return monitor.enqueue(self.db,self.root,'tls_dataset','A',self.raw())
    def test_default_block(self):
        with self.assertRaises(ValueError):self.enqueue()
    def test_no_network_source(self):
        with patch.object(collect,'ct_get') as net:
            with self.assertRaises(ValueError):monitor.enqueue(self.db,self.root,'ct_crtsh','A',self.raw())
            net.assert_not_called()
    def test_dedup_and_review(self):
        self.save();a=self.enqueue();b=self.enqueue();self.assertEqual(a['id'],b['id']);self.assertTrue(b['duplicate'])
        with patch.object(collect,'ct_get') as net:
            r=monitor.process_one(self.db,self.root);net.assert_not_called()
        self.assertEqual(r['inserted'],2);self.assertEqual(r['status'],'PENDING_REVIEW');self.assertIsNone(monitor.process_one(self.db,self.root));self.assertEqual(core.metrics(self.db)['summary']['positive'],0)
        e=self.db.execute("SELECT id FROM evidence WHERE claim='NEGOTIATED'").fetchone();core.review(self.db,e['id'],'APPROVED','test','fixture');self.assertEqual(core.metrics(self.db)['summary']['positive'],1)
    def test_policy_change(self):
        self.save();self.enqueue();self.policy['sources']['tls_dataset']['legal_ref']='new';self.save();self.assertEqual(monitor.process_one(self.db,self.root)['status'],'FAILED');self.assertEqual(self.db.execute('SELECT count(*) FROM evidence').fetchone()[0],0)
    def test_policy_expired(self):
        self.save();self.enqueue();self.policy['sources']['tls_dataset']['valid_until']='2000-01-01';self.save();self.assertEqual(monitor.process_one(self.db,self.root)['status'],'FAILED')
    def test_domain_change(self):
        self.save();self.enqueue();self.row['domain']='new.example.com';core.import_registry(self.db,csv_bytes(core.REG_FIELDS,[self.row]));self.assertEqual(monitor.process_one(self.db,self.root)['status'],'FAILED')
    def test_hash_change(self):
        self.save();self.enqueue();self.db.execute("UPDATE monitor_jobs SET payload=?",(b'{}',));self.db.commit();self.assertEqual(monitor.process_one(self.db,self.root)['status'],'FAILED')
    def test_snapshot_cohort(self):
        a=monitor.capture(self.db);self.assertEqual(a,monitor.capture(self.db));self.save();self.enqueue();monitor.process_one(self.db,self.root);e=self.db.execute("SELECT id FROM evidence WHERE claim='NEGOTIATED'").fetchone();core.review(self.db,e['id'],'APPROVED','test','fixture');monitor.capture(self.db)
        h=monitor.history(self.db);self.assertEqual(len(h),2);self.assertEqual(h[-1]['delta'],100);self.assertTrue(h[-1]['valid']);self.row['institution_id']='B';self.row['domain']='example.org';core.import_registry(self.db,csv_bytes(core.REG_FIELDS,[self.row]));monitor.capture(self.db);self.assertIsNone(monitor.history(self.db)[-1]['delta'])
    def test_registry_preview(self):
        self.row['institution_id']='B';raw=csv_bytes(core.REG_FIELDS,[self.row]);p=monitor.registry_preview(self.db,raw);self.assertEqual(p['duplicate_domains'][0]['n'],2);self.assertEqual(self.db.execute('SELECT count(*) FROM institutions').fetchone()[0],1)
        with self.assertRaises(ValueError):monitor.import_registry(self.db,raw)
        self.assertEqual(monitor.import_registry(self.db,raw,True),1)
    def test_draft_suppression(self):
        monitor.capture(self.db);d=monitor.draft_export(self.db);self.assertEqual(len(d['rows']),len(core.SECTORS));self.assertTrue(all(r['n'] is None for r in d['rows']));self.assertNotIn('example.com',json.dumps(d))
    def test_demo_rejected(self):
        self.row['institution_id']='DEMO-A';core.import_registry(self.db,csv_bytes(core.REG_FIELDS,[self.row]));self.save()
        with self.assertRaises(ValueError):self.enqueue()
        with self.assertRaises(ValueError):monitor.capture(self.db)
    def test_empty_snapshot(self):
        self.db.execute('UPDATE institutions SET enabled=0');self.db.commit()
        with self.assertRaises(ValueError):monitor.capture(self.db)
