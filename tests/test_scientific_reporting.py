import csv, io, os, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import scientific_reporting as r, attestation as a, core, monitor, native_ledger as l
import test_advanced_science as fixture

class ReportingTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name);f=fixture.AdvancedTest();f.setUp();self.f=f
        self.csv=self.root/'csv';self.csv.write_bytes(f.raw)
    def create(self):return r.create(self.root,self.csv)
    def test_empty_offline(self):
        with patch('socket.socket',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('dns')):
            ident=self.create();obj,raw=r.read(self.root,ident)
        self.assertEqual(a.sha(raw),ident);self.assertEqual(obj['adoption']['unique_domains'],2)
        self.assertEqual(obj['adoption']['sources']['native']['overall']['MCI_exchange']['percent'],0)
        self.assertIsNone(obj['adoption']['sources']['native']['overall']['PQAI_exchange_observed']['percent']);self.assertFalse(obj['publication_enabled'])
    def test_exports(self):
        ident=self.create();raw=r.export(self.root,ident,'json');self.assertEqual(a.sha(raw),ident)
        rows=list(csv.DictReader(io.StringIO(r.export(self.root,ident,'csv').decode())))
        p=next(v for v in rows if v['source']=='native' and v['dimension']=='overall' and v['metric']=='PQAI_exchange_observed');self.assertEqual(p['percent'],'');self.assertEqual(p['denominator'],'0')
        html=r.export(self.root,ident,'html');self.assertIn(b'N/D',html);self.assertIn(ident.encode(),html);self.assertIn(b'PRIVADO',html)
    def test_saved_not_recomputed(self):
        ident=self.create();before=r.export(self.root,ident,'csv');self.csv.write_text('bad')
        with patch.object(r,'build',side_effect=AssertionError('recompute')):self.assertEqual(r.export(self.root,ident,'csv'),before)
    def test_tamper(self):
        ident=self.create();p=self.root/'scientific-reports'/(ident+'.json');p.write_bytes(p.read_bytes()+b' ')
        for fmt in ('json','csv','html'):
            with self.assertRaises(ValueError):r.export(self.root,ident,fmt)
    def test_bounds_and_paths(self):
        for v in (0,181,True):
            with self.assertRaises(ValueError):r.create(self.root,self.csv,v)
        for ident in ('../x','a'*63,'A'*64):
            with self.assertRaises(ValueError):r.read(self.root,ident)
    def test_sources_and_zero(self):
        i={**self.f.r,'catalogue_sha256':self.f.cat['source_sha256'],'native_capture_verified':False,'source_kind':'OWNER_SUPPLIED','key_exchange':'CLASSICAL_OBSERVED'}
        with patch.object(r.l,'history',return_value=[self.f.r]),patch.object(r.e,'history',return_value=[i]):ident=self.create()
        o,_=r.read(self.root,ident);self.assertEqual(o['adoption']['sources']['native']['overall']['PQAI_exchange_observed']['percent'],100);self.assertEqual(o['adoption']['sources']['imported']['overall']['PQAI_exchange_observed']['percent'],0)
    def test_snapshot(self):
        with core.managed_connect(self.root/'research.sqlite3') as db:
            core.init(db);monitor.init(db);core.import_registry(db,self.f.raw);digest=monitor.capture(db)
        z=r.snapshot_series(self.root,l.now());self.assertEqual(z['rows'][0]['snapshot_sha256'],digest);self.assertEqual(z['rows'][0]['unique_domains'],2)
        with core.managed_connect(self.root/'research.sqlite3') as db:
            with db:db.execute("UPDATE monitor_snapshots SET payload='{}'")
        z=r.snapshot_series(self.root,l.now());self.assertEqual(z['invalid'],1);self.assertEqual(z['rows'],[])
    def test_permissions(self):
        ident=self.create();p=self.root/'scientific-reports'/(ident+'.json');self.assertEqual(p.stat().st_mode&0o777,0o600);self.assertEqual(p.parent.stat().st_mode&0o777,0o700)
        p.chmod(0o644)
        with self.assertRaises(ValueError):r.read(self.root,ident)
    def test_escape(self):
        ident=self.create();o,_=r.read(self.root,ident);o['as_of_utc']='<script>alert(1)</script>';html=r.html_bytes(o,ident)
        self.assertNotIn(b'<script>',html);self.assertIn(b'&lt;script&gt;',html)

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask':raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado')
class ReportingWebTest(unittest.TestCase):
    def test_isolation_and_export(self):
        for mode,expected in [('public',404),('demo',403),('research',302)]:
            with tempfile.TemporaryDirectory() as tmp,patch.dict(os.environ,{'QMONITOR_MODE':mode,'QMONITOR_INSTANCE':tmp,'QMONITOR_PUBLIC_FILE':str(Path(tmp)/'catalogue.json')}):
                app=create_app();app.testing=True;client=app.test_client();self.assertEqual(client.get('/scientific-reporting').status_code,expected);self.assertEqual(client.get('/scientific-reporting/'+'a'*64+'/json').status_code,expected)
                if mode!='research':continue
                with client.session_transaction() as session:session['admin']=True
                self.assertEqual(client.get('/scientific-reporting').status_code,200)
                self.assertEqual(client.post('/scientific-reporting',data={'days':'30'}).status_code,400)
                with client.session_transaction() as session:token=session['csrf']
                f=fixture.AdvancedTest();f.setUp();p=Path(tmp)/'csv';p.write_bytes(f.raw)
                ident=r.create(Path(tmp),p)
                with patch.object(r,'create',return_value=ident):resp=client.post('/scientific-reporting',data={'csrf':token,'days':'30'},follow_redirects=True)
                self.assertEqual(resp.status_code,200);self.assertIn(ident.encode(),resp.data)
                self.assertEqual(client.get('/scientific-reporting/'+ident+'/json').data,r.export(Path(tmp),ident,'json'))
                self.assertEqual(client.get('/scientific-reporting/'+ident+'/csv').status_code,200)
                self.assertEqual(client.get('/scientific-reporting/'+ident+'/html').status_code,200)
