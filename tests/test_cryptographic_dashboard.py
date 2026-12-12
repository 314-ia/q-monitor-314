import csv
import io
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from qmonitor import cryptographic_dashboard as d, public_pilot_science as science, campaign, demo, core
from test_public_tls_pilot import catalog


def observation(cat, host, cut, mode='hybrid', digest='a'*64):
    return {'hostname':host,'catalogue_sha256':cat['source_sha256'],'finished_at':cut.isoformat(),'state':'CLASSIFIED',
            'parameters':{'verified_handshake':True,'protocol':'TLSv1.3','group':'X25519MLKEM768' if mode=='hybrid' else 'X25519',
                'key_exchange':'HYBRID_PQC_OBSERVED' if mode=='hybrid' else 'CLASSICAL_OBSERVED','authentication':'CLASSICAL_OBSERVED',
                'handshake_signature_scheme':'ecdsa_secp256r1_sha256','cipher':'TLS_AES_128_GCM_SHA256'},
            'certificate_sha256':digest,'inspection':{'subject_public_key':{'algorithm':'EC'},'issuer_signature_algorithm':{'algorithm':'ECDSA-SHA256'},'not_after_utc':'2027-01-01T00:00:00+00:00'}}

class DashboardMetrics(unittest.TestCase):
    def setUp(self): self.cat=catalog();self.cut=datetime.now(timezone.utc);self.a=observation(self.cat,'a.example.com',self.cut)
    def test_denominators_and_associations(self):
        v=d.build(self.cat,[self.a,observation(self.cat,'b.example.com',self.cut,'classic')],self.cut)
        self.assertEqual(v['cell']['hybrid_catalogue']['percent'],33.3333)
        self.assertEqual(v['cell']['PQAI_exchange_observed']['percent'],50)
        self.assertEqual(v['cell']['unknown_exchange'],1)
        self.assertEqual(v['linked_pqc_associations']['numerator'],2)
        self.assertEqual(v['linked_pqc_associations']['denominator'],4)
        self.assertEqual(v['unique_certificates'],1)
        self.assertEqual(v['certificate_algorithms']['subject_key'],{'EC':2})
        self.assertEqual(v['cell']['MCI_exchange'],science.compute(self.cat,[self.a,observation(self.cat,'b.example.com',self.cut,'classic')],self.cut)['overall']['MCI_exchange'])
    def test_scope_and_newer_failure(self):
        f={**self.a,'state':'TLS_INDETERMINATE','parameters':None,'inspection':None,'certificate_sha256':None}
        old={**self.a,'finished_at':(self.cut-timedelta(seconds=2)).isoformat()}
        v=d.build(self.cat,[old,f],self.cut,'AR','FINTECH','LATAM')
        self.assertIsNone(v['cell']['PQAI_exchange_observed']['percent']);self.assertEqual(v['unique_certificates'],0)
        self.assertEqual(v['entries'][0]['state'],'TLS_INDETERMINATE')
        self.assertEqual(d.build(self.cat,[old],self.cut,'AR','BANKING')['cell']['domains'],0)
    def test_conflict_stale_wrong_hash(self):
        other=observation(self.cat,'a.example.com',self.cut,'classic')
        v=d.build(self.cat,[self.a,other,{**self.a,'hostname':'b.example.com','catalogue_sha256':'wrong'},{**self.a,'hostname':'d.example.com','finished_at':(self.cut-timedelta(days=31)).isoformat()}],self.cut)
        self.assertIsNone(v['cell']['PQAI_exchange_observed']['percent']);self.assertEqual(v['unique_certificates'],0)
        self.assertEqual(v['entries'][0]['state'],'AMBIGUOUS')
        self.assertEqual(v['cell']['domains_with_recent_record'],1)
    def test_any_pqc_union_and_csv(self):
        b=observation(self.cat,'b.example.com',self.cut,'classic','b'*64)
        b['parameters'].update(authentication='ML_DSA_OBSERVED',handshake_signature_scheme='mldsa65')
        v=d.build(self.cat,[self.a,b],self.cut,names={'A':'=FORMULA()','E':'Example Name'})
        self.assertEqual(v['cell']['any_pqc_count'],2);self.assertEqual(v['linked_pqc_associations']['numerator'],3)
        self.assertEqual(len(d.matching(v['entries'],'example name')),1)
        rows=list(csv.DictReader(io.StringIO(d.export_csv(v))))
        self.assertEqual(len(rows),3);self.assertTrue(rows[0]['names'].startswith("'=FORMULA"));self.assertEqual(rows[0]['publication_eligible'],'False')
    def test_map_template_without_flask(self):
        from jinja2 import Environment, FileSystemLoader, StrictUndefined
        from types import SimpleNamespace
        v=d.build(self.cat,[self.a],self.cut)
        env=Environment(loader=FileSystemLoader(str(Path(__file__).resolve().parents[1]/'qmonitor'/'templates')),autoescape=True,undefined=StrictUndefined)
        env.globals.update(url_for=lambda name,**kwargs:'/local',request=SimpleNamespace(args={},path='/'),get_flashed_messages=lambda **kwargs:[],session={})
        args=dict(demo=False,countries=core.ISO_COUNTRIES,country_options={'AR':'Argentina'},regions=core.REGIONS,sectors=core.SECTORS,csrf='fixture',c='',s='FINTECH',region='',paths=[{'code':'AR','name':'Argentina','d':'M0 0','x':1,'y':1}],pilot=v,pilot_error=False,query='',entries=v['entries'],matches=3,page=1,pages=1)
        html=env.get_template('cryptographic_dashboard.html').render(**args)
        self.assertIn('33.33%',html);self.assertIn('100.00%',html);self.assertIn('a.example.com',html);self.assertIn('Registro histórico (legacy)',html)
        self.assertNotIn('PQC NEGOCIADO / POAR',html)
        html=env.get_template('cryptographic_dashboard.html').render(**{**args,'pilot':None,'pilot_error':True})
        self.assertIn('No se pueden calcular indicadores',html)

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask': raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado en entorno de validación')
class PrivateDashboardRoutes(unittest.TestCase):
    def test_export_and_dashboard_private(self):
        v=d.build(catalog(),[],datetime.now(timezone.utc))
        for mode in ('research','demo','public'):
            with tempfile.TemporaryDirectory() as root, patch.dict(os.environ,{'QMONITOR_MODE':mode,'QMONITOR_INSTANCE':root,'QMONITOR_PUBLIC_FILE':str(Path(root)/'catalogue.json')}),patch.object(science,'dashboard',return_value=v):
                app=create_app();app.testing=True;c=app.test_client()
                if mode=='research':
                    self.assertEqual(c.get('/verified-tls/export.csv').status_code,302)
                    with c.session_transaction() as sess:sess['admin']=True
                    self.assertEqual(c.get('/?sector=FINTECH').status_code,200)
                    self.assertIn(b'Explorador de dominios',c.get('/').data)
                    self.assertIn(b'Registro anterior de evidencias',c.get('/?view=legacy').data)
                    r=c.get('/verified-tls/export.csv?sector=FINTECH');self.assertEqual(r.status_code,200);self.assertIn(b'publication_eligible',r.data);self.assertEqual(r.headers['Cache-Control'],'no-store')
                    self.assertEqual(c.get('/verified-tls/export.csv?country=ZZ').status_code,400)
                else:self.assertIn(c.get('/verified-tls/export.csv').status_code,(403,404))
