import os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import open_data as od, attestation as a, publication as p, core
from test_publication import PublicTest as Fixture
fixture_raw=Fixture().raw
del Fixture

class OpenDataTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.source=self.root/'public'/'catalogue.json';raw=fixture_raw();self.cat=p.publish(raw,self.source,a.sha(raw),True)
        self.pin=a.generate(self.root/'attestation');self.dest=od.path(self.root)
    def publish(self,approved=True,digest=None,pin=None,previous=None):
        return od.publish(self.root,self.source,digest or self.cat['digest'],pin or self.pin,'Secret reviewer','Secret approval reason',approved,previous)
    def test_preview_no_side_effect(self):
        v=od.preview(self.source);self.assertEqual(v['institutions'],3);self.assertEqual(v['unique_domains'],2);self.assertFalse(self.dest.exists());self.assertIsNone(v['pqc_measurement_statistics'])
    def test_real_signature_and_csv(self):
        before=self.source.read_bytes();r=self.publish();e=od.load(self.dest,self.pin);d=e['dataset'];self.assertEqual(r['version_id'],a.sha(a.canonical(d)));self.assertEqual(d['csv_sha256'],a.sha(od.csv_bytes(d['catalogue'])));self.assertEqual(len(a.unb64(e['signature_b64'])),3309);self.assertEqual(before,self.source.read_bytes());self.assertEqual(od.csv_bytes(d['catalogue']).splitlines()[0],b'country,region,sector,institution_count');self.assertTrue((self.root/'open-data'/'versions'/(r['version_id']+'.json')).exists())
        for hidden in (b'Secret',b'shared.org',b'different.org',b'REAL-',b'private.pem',b'transcript'):
            self.assertNotIn(hidden,self.dest.read_bytes())
    def test_no_approval_wrong_digest_pin(self):
        for kw in ({'approved':False},{'digest':'0'*64},{'pin':'0'*64}):
            with self.assertRaises(ValueError):self.publish(**kw)
        self.assertFalse(self.dest.exists())
    def test_tampered_signature_version_and_fields(self):
        self.publish();raw=self.dest.read_bytes()
        e=a.parse(raw);e['version_id']='0'*64
        with self.assertRaises(ValueError):od.verify(a.canonical(e),self.pin)
        e=a.parse(raw);e['dataset']['private']='hidden'
        with self.assertRaises(ValueError):od.verify(a.canonical(e),self.pin)
        e=a.parse(raw);sig=bytearray(a.unb64(e['signature_b64']));sig[0]^=1;e['signature_b64']=a.b64(sig)
        with self.assertRaises(ValueError):od.verify(a.canonical(e),self.pin)
        e=a.parse(raw);e['dataset']['released_at']='2030-01-01T00:00:00+00:00';e['version_id']=a.sha(a.canonical(e['dataset']))
        with self.assertRaises(ValueError):od.verify(a.canonical(e),self.pin)
    def test_wrong_pin_and_revoked_signing(self):
        self.publish()
        for pin in ('','0'*64):
            with self.assertRaises(ValueError):od.load(self.dest,pin)
        a.revoke(self.root/'attestation',self.pin,'Test revocation')
        with self.assertRaises(ValueError):self.publish(previous=od.load(self.dest,self.pin)['version_id'])
    def test_replace_requires_exact_version_and_archives(self):
        first=self.publish()['version_id'];before=self.dest.read_bytes()
        for kw in ({},{'previous':'0'*64}):
            with self.assertRaises(ValueError):self.publish(**kw)
        self.assertEqual(before,self.dest.read_bytes());second=self.publish(previous=first)['version_id'];self.assertNotEqual(first,second);self.assertEqual((self.root/'open-data'/'versions'/(first+'.json')).read_bytes(),before);self.assertEqual(od.load(self.dest,self.pin)['version_id'],second)
    def test_withdraw(self):
        v=self.publish()['version_id']
        with self.assertRaises(ValueError):od.withdraw(self.root,self.pin,v)
        with self.assertRaises(ValueError):od.withdraw(self.root,self.pin,'0'*64,True)
        od.withdraw(self.root,self.pin,v,True);self.assertFalse(self.dest.exists());self.assertTrue((self.root/'open-data'/'versions'/(v+'.json')).exists())
    def test_filtered_counts_and_unknowns(self):
        self.publish();e=od.load(self.dest,self.pin);r=od.indicators(e);self.assertEqual(r['global_unique_domains'],2);self.assertEqual(r['catalogued_institutions'],3)
        r=od.indicators(e,region='LATAM',s='BANKING');self.assertEqual(r['catalogued_institutions'],1);self.assertIsNone(r['global_unique_domains']);self.assertIsNone(r['pqc_key_exchange_pct']);self.assertIsNone(r['measurement_coverage_pct']);self.assertFalse(r['response_signed']);self.assertEqual(od.indicators(e,c='JP',region='LATAM')['catalogued_institutions'],0)
    def test_symlink_and_source_tamper(self):
        self.publish();copy=self.dest.with_name('copy.json');self.dest.rename(copy);self.dest.symlink_to(copy)
        with self.assertRaises(OSError):od.load(self.dest,self.pin)
        self.source.write_bytes(b'{"private":"secret"}')
        with self.assertRaises(ValueError):od.preview(self.source)
    def test_csv_hash_and_duplicate_fields(self):
        self.publish();e=od.load(self.dest,self.pin);d=e['dataset'];d['csv_sha256']='0'*64
        with self.assertRaises(ValueError):od.validate(d)
        with self.assertRaises(ValueError):od.verify(b'{"dataset":1,"dataset":2}',self.pin)

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask':raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado en entorno de validación')
class OpenDataWebTest(unittest.TestCase):
    def test_routes_fail_closed_and_private_isolation(self):
        f=OpenDataTest();f.setUp();self.addCleanup(f.doCleanups)
        with patch.dict(os.environ,{'QMONITOR_MODE':'public','QMONITOR_INSTANCE':str(f.root),'QMONITOR_PUBLIC_FILE':str(f.source),od.PIN_ENV:f.pin}):
            c=create_app().test_client();self.assertEqual(c.get('/api/v1/dataset.json').status_code,503);f.publish()
            with patch.object(a,'private_read',side_effect=AssertionError('No private read')),patch.object(core,'managed_connect',side_effect=AssertionError('No DB')):
                for route in ('/open-data','/api/v1','/api/v1/dataset.json','/api/v1/dataset.csv','/api/v1/key.pem','/api/v1/indicators?region=LATAM&industry=BANKING'):
                    r=c.get(route);self.assertEqual(r.status_code,200,route);self.assertNotIn(b'Secret',r.data);self.assertNotIn('Set-Cookie',r.headers)
                r=c.get('/api/v1/dataset.json');e=od.verify(r.data,f.pin);csv=c.get('/api/v1/dataset.csv');self.assertEqual(csv.headers['X-Dataset-Version'],e['version_id']);self.assertEqual(a.sha(csv.data),e['dataset']['csv_sha256'])
                for route in ('/api/v1/indicators?region=BAD','/api/v1/indicators?region=ASIA&region=LATAM','/api/v1/indicators?sector=BANKING&industry=BANKING','/api/v1/indicators?private=1'):
                    self.assertEqual(c.get(route).status_code,400)
                self.assertEqual(c.post('/api/v1/indicators').status_code,405);self.assertEqual(c.get('/advanced-science').status_code,404)
                f.dest.write_bytes(b'{}');self.assertEqual(c.get('/api/v1/dataset.csv').status_code,503)
