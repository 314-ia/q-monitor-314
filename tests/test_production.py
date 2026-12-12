import tempfile, unittest, os, json
from pathlib import Path
from qmonitor import production as p
from qmonitor.hardened_wsgi import Guard
from qmonitor import core

class TestProduction(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        (self.root/'instance').mkdir();(self.root/'config').mkdir();(self.root/'examples').mkdir();(self.root/'VERSION').write_text('0.8.7\n')
        (self.root/'instance'/'private.key').write_text('synthetic fixture');(self.root/'examples'/'institutions.csv').write_text('fixture')
    def test_backup_restore(self):
        dst=self.root/'backup';p.backup(self.root,dst,True);self.assertEqual(p.verify_backup(dst)['integrity'],'SHA256_VALID')
        out=self.root/'restored';self.assertEqual(p.restore_staging(dst,out)['state'],'STAGED_ONLY');self.assertEqual((out/'instance/private.key').read_text(),'synthetic fixture');self.assertEqual((out/'instance/private.key').stat().st_mode&0o777,0o600)
        self.assertRaises(FileExistsError,p.restore_staging,dst,out)
    def test_backup_refuses_unconfirmed(self):
        self.assertRaises(ValueError,p.backup,self.root,self.root/'backup');self.assertFalse((self.root/'backup').exists())
    def test_backup_tamper_and_extra(self):
        dst=self.root/'backup';p.backup(self.root,dst,True);(dst/'data/extra').write_text('unexpected');self.assertRaises(ValueError,p.verify_backup,dst)
        (dst/'data/extra').unlink();(dst/'data/instance/private.key').write_text('changed');self.assertRaises(ValueError,p.verify_backup,dst)
    def test_backup_symlink(self):
        (self.root/'instance/link').symlink_to(self.root/'VERSION');dst=self.root/'backup';self.assertRaises(ValueError,p.backup,self.root,dst,True);self.assertFalse(dst.exists())
    def test_stage_allowlist(self):
        folder=self.root/'instance/public';folder.mkdir();cat={'schema':p.p.SCHEMA,'published_at':'2026-12-08T00:00:00+00:00','source_sha256':'a'*64,'records':1,'enabled':1,'unique_domains':1,'cells':[{'country':'AR','region':'LATAM','sector':'BANKING','n':1}]};cat['digest']=core.digest(cat)
        (folder/'catalogue.json').write_text(json.dumps(cat));(folder/'unexpected.key').write_text('not public');out=self.root/'stage';p.stage_public(self.root/'instance',out,'b'*64,'b'*64);p.check_public(out);self.assertEqual([x.name for x in (out/'public').iterdir()],['catalogue.json']);(out/'private').touch();self.assertRaises(ValueError,p.check_public,out)
    def test_stage_rejects_invalid_signed_artifact(self):
        folder=self.root/'instance/public';folder.mkdir();cat={'schema':p.p.SCHEMA,'published_at':'2026-12-08T00:00:00+00:00','source_sha256':'a'*64,'records':1,'enabled':1,'unique_domains':1,'cells':[{'country':'AR','region':'LATAM','sector':'BANKING','n':1}]};cat['digest']=core.digest(cat);(folder/'catalogue.json').write_text(json.dumps(cat));(folder/'open-data.json').write_text('{}');out=self.root/'stage';self.assertRaises(ValueError,p.stage_public,self.root/'instance',out,'b'*64,'b'*64);self.assertFalse(out.exists())
    def test_stage_real_signature(self):
        from qmonitor import attestation as a, open_data as od
        from test_publication import PublicTest
        raw=PublicTest().raw();source=self.root/'instance/public/catalogue.json'
        cat=p.p.publish(raw,source,a.sha(raw),True);pin=a.generate(self.root/'instance/attestation')
        od.publish(self.root/'instance',source,cat['digest'],pin,'fixture','fixture',True)
        dest=self.root/'stage';p.stage_public(self.root/'instance',dest,pin,pin)
        self.assertEqual(od.load(dest/'public/open-data.json',pin),od.load(od.path(self.root/'instance'),pin))
        self.assertFalse((dest/'attestation').exists())
        self.assertRaises(ValueError,p.stage_public,self.root/'instance',self.root/'wrong','0'*64,pin)
    def test_preflight(self):
        (self.root/'instance/session.key').write_text('fixture');os.chmod(self.root/'instance/session.key',0o644);self.assertIn('instance/session.key',p.preflight(self.root)['permission_review'])

class TestGuard(unittest.TestCase):
    def setUp(self):
        self.now=0;self.calls=0
    def app(self,e,s):
        self.calls+=1;s('200 OK',[]);return [b'app']
    def request(self,g,path='/',method='GET',host=None,query=''):
        response={}
        def start(status,headers,exc=None): response.update(status=status,headers=dict(headers))
        body=b''.join(g({'HTTP_HOST':host or f'127.0.0.1:{g.port}','PATH_INFO':path,'REQUEST_METHOD':method,'QUERY_STRING':query},start));return response,body
    def test_health_host_headers(self):
        g=Guard(self.app,'research',55555);r,b=self.request(g,'/healthz');self.assertEqual(b,b'OK');self.assertEqual(r['headers']['X-Frame-Options'],'DENY');self.assertEqual(self.calls,0);self.assertTrue(self.request(g,host='evil.test')[0]['status'].startswith('400'))
    def test_rate(self):
        g=Guard(self.app,'public',55554,lambda:self.now)
        for _ in range(120):self.assertTrue(self.request(g)[0]['status'].startswith('200'))
        self.assertTrue(self.request(g)[0]['status'].startswith('429'));self.now=60;self.assertTrue(self.request(g)[0]['status'].startswith('200'))
    def test_login_and_methods(self):
        g=Guard(self.app,'research',55555,lambda:self.now)
        for _ in range(8):self.assertTrue(self.request(g,'/login','POST')[0]['status'].startswith('200'))
        self.assertTrue(self.request(g,'/login','POST')[0]['status'].startswith('429'));self.assertTrue(self.request(g,'/login','GET')[0]['status'].startswith('200'))
        public=Guard(self.app,'public',55554);self.assertTrue(self.request(public,'/','POST')[0]['status'].startswith('405'));self.assertTrue(self.request(public,query='x'*4097)[0]['status'].startswith('414'))


class TestHardenedLauncher(unittest.TestCase):
    def test_all_profiles_disable_control_socket(self):
        import shutil, subprocess
        source=Path(__file__).resolve().parents[1]/'scripts/start_hardened.sh'
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            (root/'scripts').mkdir(); (root/'.venv/bin').mkdir(parents=True)
            shutil.copy2(source,root/'scripts/start_hardened.sh')
            fake=root/'.venv/bin/gunicorn'
            fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            fake.chmod(0o700)
            for mode,port in [('public',55554),('research',55555),('demo',55556)]:
                with self.subTest(mode=mode):
                    env=dict(os.environ,QMONITOR_PUBLIC_STAGE=str(root/'public-stage'),GUNICORN_CMD_ARGS='--control-socket /tmp/override')
                    args=subprocess.check_output(['bash',str(root/'scripts/start_hardened.sh'),mode],env=env,text=True).splitlines()
                    self.assertEqual(args.count('--no-control-socket'),1)
                    self.assertIn(f'127.0.0.1:{port}',args)
                    self.assertNotIn('--control-socket',args)
