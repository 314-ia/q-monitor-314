import json, os, tempfile, unittest
from pathlib import Path
from datetime import date, timedelta
from unittest.mock import patch
from qmonitor import core,collect,monitor,science,continuous_monitor as cm
from qmonitor.demo import csv_bytes

class ContinuousTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name);self.path=self.root/'research.sqlite3'
        with core.managed_connect(self.path) as db:
            core.init(db);collect.init(db);science.init(db);monitor.init(db)
            core.import_registry(db,csv_bytes(core.REG_FIELDS,[dict(zip(core.REG_FIELDS,['A','Fixture','AR','FINTECH','PRIVATE','example.com','','true','']))]))
        policy={'schema':1,'sources':{'tls_dataset':{'enabled':True,'kind':'TLS_FILE','countries':['AR'],'legal_ref':'fixture','license_ref':'fixture','approved_by':'fixture','valid_until':(core.utc_day()+timedelta(days=1)).isoformat(),'collection_allowed':True,'aggregate_publication_allowed':True,'allowed_source_hosts':['data.example.com']}}}
        (self.root/'sources.json').write_text(json.dumps(policy))
    def enqueue(self,rec='fixture'):
        obs={'hostname':'example.com','record_id':rec,'source_ref':'https://data.example.com/a','observed_on':core.utc_day().isoformat(),'protocol':'TLS1.3','accepted_groups':['MLKEM768'],'selected_group':'X25519MLKEM768','handshake_completed':True}
        with core.managed_connect(self.path) as db:return monitor.enqueue(db,self.root,'tls_dataset','A',json.dumps({'schema':1,'observations':[obs]}).encode())
    def tick(self,**kw):return cm.tick(self.root,enabled=True,**kw)
    def test_default_block_and_read_only_status(self):
        before=self.path.read_bytes();self.assertEqual(cm.status(self.root)['runs'],{});self.assertEqual(before,self.path.read_bytes())
        with self.assertRaises(ValueError):cm.tick(self.root)
        self.assertEqual(before,self.path.read_bytes())
    def test_empty_instance(self):
        with tempfile.TemporaryDirectory() as t:
            self.assertFalse(cm.status(t)['research_db_present']);self.assertEqual(list(Path(t).iterdir()),[])
            with self.assertRaises(ValueError):cm.tick(t,enabled=True)
    def test_cycle_real_queue(self):
        self.enqueue()
        with patch('socket.create_connection',side_effect=AssertionError('network forbidden')),patch.object(collect,'ct_get',side_effect=AssertionError('network forbidden')):
            r=self.tick()
        self.assertEqual(r['processed'],1);self.assertEqual(r['state'],'COMPLETED');self.assertTrue(r['snapshot']);self.assertEqual(cm.status(self.root)['queue'],{'PENDING_REVIEW':1})
        with core.managed_connect(self.path) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM evidence').fetchone()[0],2);self.assertEqual(db.execute('SELECT count(*) FROM reviews').fetchone()[0],0)
    def test_hourly_gate(self):
        self.tick();self.assertEqual(self.tick()['state'],'NOT_DUE')
        with patch.object(cm,'now',return_value=cm.now()+timedelta(hours=1,seconds=1)):self.assertEqual(self.tick()['state'],'COMPLETED')
        self.assertEqual(cm.status(self.root)['runs'],{'COMPLETED':2})
    def test_interrupted_without_replay(self):
        self.enqueue();self.tick(limit=1);self.enqueue('other')
        with core.managed_connect(self.path) as db:
            db.execute("UPDATE monitor_jobs SET status='RUNNING' WHERE status='QUEUED'");db.execute("UPDATE continuous_runs SET state='RUNNING'")
        r=self.tick();self.assertEqual(r['state'],'NOT_DUE');self.assertEqual(r['recovered'],{'runs':1,'jobs':1})
        self.assertEqual(cm.status(self.root)['queue'],{'INTERRUPTED':1,'PENDING_REVIEW':1});self.assertEqual(cm.status(self.root)['runs'],{'INTERRUPTED':1})
    def test_failure_reserved(self):
        with patch.object(monitor,'capture',side_effect=RuntimeError('fixture')):
            with self.assertRaises(RuntimeError):self.tick()
        self.assertEqual(cm.status(self.root)['runs'],{'FAILED':1});self.assertEqual(self.tick()['state'],'NOT_DUE')
    def test_bounded(self):
        for limit in (0,21,True):
            with self.assertRaises(ValueError):self.tick(limit=limit)
    def test_demo_rejected(self):
        with core.managed_connect(self.path) as db:
            db.execute("UPDATE institutions SET id='DEMO-A'")
        with self.assertRaises(ValueError):self.tick()
    def test_shared_lock(self):
        with patch.object(monitor,'worker_lock',wraps=monitor.worker_lock) as lock:
            self.tick();lock.assert_called_once_with(self.root)
        with core.managed_connect(self.path) as db,patch.object(monitor,'worker_lock',wraps=monitor.worker_lock) as lock:
            monitor.process_one(db,self.root);lock.assert_called_once_with(self.root)
    def test_worker_lock_excludes_other_process(self):
        import fcntl
        with monitor.worker_lock(self.root):
            fd=os.open(self.root/'offline-worker'/'lock',os.O_RDWR)
            try:
                with self.assertRaises(BlockingIOError):fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            finally:os.close(fd)

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as e:
    if e.name!='flask':raise
    create_app=None
@unittest.skipIf(create_app is None,'Flask no instalado en entorno de validación')
class ContinuousWebTests(unittest.TestCase):
    def test_modes(self):
        for mode,expected in [('public',404),('demo',403),('research',302)]:
            with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_INSTANCE':t,'QMONITOR_MODE':mode}):
                c=create_app().test_client();self.assertEqual(c.get('/continuous-monitor').status_code,expected)
                if mode=='research':
                    with c.session_transaction() as s:s['admin']=True
                    self.assertEqual(c.get('/continuous-monitor').status_code,200)
