import os, tempfile, unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch
from qmonitor import public_pilot_science as s
from test_public_tls_pilot import catalog

class PilotDashboardTest(unittest.TestCase):
    def test_filtered_intersection(self):
        cat=catalog(); cut=datetime.now(timezone.utc)
        row={'hostname':'a.example.com','catalogue_sha256':cat['source_sha256'],'finished_at':cut.isoformat(),'state':'CLASSIFIED','parameters':{'verified_handshake':True,'protocol':'TLSv1.3','group':'X25519MLKEM768','key_exchange':'HYBRID_PQC_OBSERVED','authentication':'CLASSICAL_OBSERVED'}}
        cell=s.dashboard_cell(cat,[row],cut,'AR','FINTECH','LATAM')
        self.assertEqual(cell['domains'],3); self.assertEqual(cell['domains_with_recent_record'],1); self.assertEqual(cell['PQAI_exchange_observed']['percent'],100)
        empty=s.dashboard_cell(cat,[row],cut,'AR','FINTECH','EUROPA')
        self.assertEqual(empty['domains'],0); self.assertIsNone(empty['PQAI_exchange_observed']['percent'])
        wrong=s.dashboard_cell(cat,[{**row,'catalogue_sha256':'0'*64}],cut,'AR')
        self.assertEqual(wrong['domains_with_recent_record'],0); self.assertIsNone(wrong['PQAI_exchange_observed']['percent'])

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask': raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado')
class PilotDashboardWebTest(unittest.TestCase):
    def test_private_only(self):
        for mode in ('research','demo','public'):
            with tempfile.TemporaryDirectory() as d, patch.dict(os.environ,{'QMONITOR_MODE':mode,'QMONITOR_INSTANCE':d,'QMONITOR_PUBLIC_FILE':str(Path(d)/'catalogue.json')}):
                app=create_app(); app.testing=True; client=app.test_client()
                with patch.object(s,'dashboard',return_value={'cell':s.dashboard_cell(catalog(),[],datetime.now(timezone.utc)),'as_of_utc':'UTC','window_days':30,'rejected_records_or_batches':0}) as load:
                    if mode=='research':
                        self.assertEqual(client.get('/').status_code,302); load.assert_not_called()
                        with client.session_transaction() as session: session['admin']=True
                        response=client.get('/?country=AR&sector=FINTECH&region=LATAM')
                        self.assertEqual(response.status_code,200); self.assertIn(b'verified-tls-pilot',response.data); self.assertIn(b'N/D',response.data); self.assertEqual(load.call_args.args[-3:],('AR','FINTECH','LATAM'))
                    else:
                        response=client.get('/'); self.assertEqual(response.status_code,200); self.assertNotIn(b'verified-tls-pilot',response.data); load.assert_not_called()
