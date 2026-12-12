import os,tempfile,unittest
from unittest.mock import patch
try:
    from qmonitor.web import create_app
except ModuleNotFoundError as e:
    if e.name!='flask':raise
    create_app=None
@unittest.skipIf(create_app is None,'Flask no instalado en entorno de validación')
class TestWeb(unittest.TestCase):
    def test_demo(self):
        with tempfile.TemporaryDirectory() as root,patch.dict(os.environ,{'QMONITOR_INSTANCE':root,'QMONITOR_MODE':'demo'}):
            app=create_app();app.testing=True;c=app.test_client()
            for url in ['/','/?region=LATAM','/?region=ASIA','/?country=AR&sector=FINTECH','/registry','/evidence','/methodology','/acquisition','/intelligence','/intelligence?country=AR&sector=FINTECH','/attribution','/monitoring','/attestation','/geography','/geography?sector=FINTECH','/geography?region=EUROPA','/intelligence?region=LATAM','/registry?region=EUROPA','/institution/DEMO-AR-BANKING-01']:
                self.assertEqual(c.get(url).status_code,200,url)
            self.assertEqual(c.get('/export').status_code,403); self.assertEqual(c.get('/monitoring/export').status_code,403)
            self.assertEqual(c.get('/institution/UNKNOWN').status_code,404)
            self.assertEqual(c.get('/intelligence?country=ZZ').status_code,400)
            self.assertEqual(c.get('/?region=INVALID').status_code,400)
            self.assertIn(b'Global cryptographic intelligence',c.get('/').data)
            self.assertIn(b'world-map',c.get('/').data)
            with c.session_transaction() as session: token=session['csrf']
            self.assertEqual(c.post('/attribution/1/review',data={'csrf':token,'decision':'APPROVED','reason':'fixture'}).status_code,403)
            self.assertEqual(c.post('/snapshot').status_code,400); self.assertEqual(c.post('/monitoring/enqueue').status_code,400)
    def test_research_auth(self):
        with tempfile.TemporaryDirectory() as root,patch.dict(os.environ,{'QMONITOR_INSTANCE':root,'QMONITOR_MODE':'research'}):
            app=create_app();app.testing=True;c=app.test_client();self.assertEqual(c.get('/').status_code,302);self.assertEqual(c.get('/login').status_code,200);self.assertEqual(c.get('/intelligence').status_code,302);self.assertEqual(c.get('/attribution').status_code,302);self.assertEqual(c.get('/attestation').status_code,302)
            self.assertEqual(c.post('/snapshot').status_code,400); self.assertEqual(c.post('/monitoring/enqueue').status_code,400)
