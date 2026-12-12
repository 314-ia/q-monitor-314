import hashlib,json,os,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import core,publication
from qmonitor.demo import csv_bytes

class PublicTest(unittest.TestCase):
    def raw(self, demo=False):
        return csv_bytes(core.REG_FIELDS+['Region'],[dict(zip(core.REG_FIELDS+['Region'],[('DEMO-' if demo else 'REAL-')+c,'Fixture secret '+c,c,'BANKING','PRIVATE','shared.org' if c!='JP' else 'different.org','','true','',r])) for c,r in [('AR','LATAM'),('ES','EUROPA'),('JP','ASIA')]])
    def test_counts_filters_no_identifiers(self):
        obj=publication.build(self.raw()); m=publication.coverage(obj)
        self.assertEqual((m['n'],len(m['countries']),len(m['regions']),obj['unique_domains']),(3,3,3,2));self.assertEqual(publication.coverage(obj,region='ASIA')['n'],1);self.assertEqual(publication.coverage(obj,c='AR',region='ASIA')['n'],0)
        text=json.dumps(obj);self.assertNotIn('shared.org',text);self.assertNotIn('Fixture secret',text);self.assertNotIn('REAL-',text);self.assertNotIn('positive',text)
    def test_requires_approval_and_hash(self):
        raw=self.raw();h=hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'catalogue.json'
            with self.assertRaises(ValueError):publication.publish(raw,p,h)
            with self.assertRaises(ValueError):publication.publish(raw,p,'0'*64,True)
            self.assertFalse(p.exists());o=publication.publish(raw,p,h,True);self.assertEqual(publication.load(p),o)
    def test_demo_rejected(self):
        with self.assertRaises(ValueError):publication.build(self.raw(True))
    def test_tamper_and_extra_fields(self):
        obj=publication.build(self.raw());obj['cells'][0]['n']+=1
        with self.assertRaises(ValueError):publication.validate(obj)
        obj['digest']=core.digest({k:v for k,v in obj.items() if k!='digest'})
        with self.assertRaises(ValueError):publication.validate(obj)
        obj=publication.build(self.raw());obj['cells'][0]['domain']='secret.org';obj['digest']=core.digest({k:v for k,v in obj.items() if k!='digest'})
        with self.assertRaises(ValueError):publication.validate(obj)
    def test_atomic_and_no_arbitrary_overwrite(self):
        raw=self.raw();h=hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'research.sqlite3';p.write_bytes(b'private')
            with self.assertRaises(ValueError):publication.publish(raw,p,h,True)
            self.assertEqual(p.read_bytes(),b'private')
            dest=Path(t)/'catalogue.json';publication.publish(raw,dest,h,True);before=dest.read_bytes()
            with self.assertRaises(ValueError):publication.publish(raw,dest,'wrong',True)
            self.assertEqual(dest.read_bytes(),before)
    def test_duplicate_json(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t)/'catalogue.json';p.write_text('{"schema":1,"schema":2}')
            with self.assertRaises(ValueError):publication.load(p)

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask':raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado en entorno de validación')
class PublicWebTest(unittest.TestCase):
    def test_public_routes_and_isolation(self):
        raw=PublicTest().raw();h=hashlib.sha256(raw).hexdigest()
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_MODE':'public','QMONITOR_INSTANCE':t,'QMONITOR_PUBLIC_FILE':str(Path(t)/'catalogue.json')}):
            publication.publish(raw,Path(t)/'catalogue.json',h,True)
            with patch('qmonitor.core.managed_connect',side_effect=AssertionError('public must not access DB')):
                app=create_app();app.testing=True;c=app.test_client()
                for url in ['/','/?region=ASIA','/?country=JP','/geography','/intelligence','/methodology','/attestation','/data.json','/static/style.css']:
                    r=c.get(url);self.assertEqual(r.status_code,200,url);self.assertNotIn(b'Fixture secret',r.data);self.assertNotIn('Set-Cookie',r.headers);r.close()
                self.assertIn(b'world-map',c.get('/').data);self.assertIn(b'ASIA',c.get('/').data);self.assertIn(b'N/D',c.get('/').data)
                for url in ['/login','/registry','/evidence','/institution/REAL-AR','/attribution','/acquisition','/monitoring','/export','/monitoring/export','/static/world_paths.json','/static/../instance/admin.hash']:
                    self.assertEqual(c.get(url).status_code,404,url)
                for url in ['/','/snapshot','/import/registry','/login','/monitoring/enqueue']:
                    self.assertEqual(c.post(url).status_code,405,url)
                self.assertEqual(c.get('/?country=ZZ').status_code,400)
            self.assertFalse((Path(t)/'session.key').exists());self.assertFalse((Path(t)/'research.sqlite3').exists())
    def test_unpublished_and_corrupt_fail_closed(self):
        with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_MODE':'public','QMONITOR_INSTANCE':t,'QMONITOR_PUBLIC_FILE':str(Path(t)/'catalogue.json')}):
            c=create_app().test_client();self.assertEqual(c.get('/data.json').status_code,503);self.assertIn(b'Publicaci',c.get('/').data)
            (Path(t)/'catalogue.json').write_text('{"private":"secret"}');self.assertEqual(c.get('/data.json').status_code,503);self.assertNotIn(b'secret',c.get('/').data)
