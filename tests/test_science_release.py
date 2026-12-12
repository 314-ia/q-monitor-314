import os,tempfile,unittest
from pathlib import Path
from datetime import timedelta
from unittest.mock import patch
from qmonitor import science_release as sr, open_data as od, attestation as a, campaign as c, publication as p, native_ledger as l, core
from qmonitor.demo import csv_bytes

class ScienceReleaseTest(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        rows=[dict(zip(core.REG_FIELDS+['Region'],[f'R-{i}',f'Private {i}','AR','BANKING','PRIVATE',f'example{i}.org','','true','','LATAM'])) for i in range(12)]
        rows.append(dict(zip(core.REG_FIELDS+['Region'],['R-X','Private X','ES','BANKING','PRIVATE','example0.org','','true','','EUROPA'])))
        raw=csv_bytes(core.REG_FIELDS+['Region'],rows);self.csv=self.root/'catalogue.csv';self.csv.write_bytes(raw);self.cat=c.catalogue(raw)
        self.public=self.root/'public'/'catalogue.json';self.pc=p.publish(raw,self.public,a.sha(raw),True);self.pin=a.generate(self.root/'attestation')
        od.publish(self.root,self.public,self.pc['digest'],self.pin,'Private reviewer','Private reason',True);self.base=od.load(od.path(self.root),self.pin);self.cut=l.now()
        self.obs=[{'signature':'VALID','local_key_status':'ACTIVE','local_authorization_revoked':False,'hostname':f'example{i}.org','observed_at':l.iso(self.cut-timedelta(hours=1)),'verified_handshake':True,'key_exchange':'HYBRID_PQC_OBSERVED','authentication':'CLASSICAL_OBSERVED'} for i in range(6)]
    def build(self,n=(),i=()):return sr.validate_content(sr.build(self.cat,self.base,n,i,self.cut,30))
    def publish(self,approved=True,digest=None,previous=None):
        d=sr.candidate(self.root,self.csv,self.pin,self.cut,30)
        return sr.publish(self.root,self.csv,self.pin,self.cut,30,digest or a.sha(a.canonical(d)),'Private reviewer','Private reason',approved,previous)
    def test_empty_and_small(self):
        d=self.build();out=sr.indicators({'dataset':{'content':d},'version_id':'x'})
        self.assertEqual(out['sources']['native']['metrics']['MCI_exchange']['percent'],0);self.assertIsNone(out['sources']['native']['metrics']['PQAI_exchange_observed']['percent'])
        self.assertEqual(sr.indicators({'dataset':{'content':d},'version_id':'x'},c='ES')['sources']['native']['status'],'SUPPRESSED')
    def test_positive_dedup_and_separation(self):
        imp=[{**x,'catalogue_sha256':self.cat['source_sha256'],'native_capture_verified':False,'source_kind':'OWNER_SUPPLIED','key_exchange':'CLASSICAL_OBSERVED','authentication':'ML_DSA_OBSERVED'} for x in self.obs]
        d=self.build(self.obs+self.obs,imp);out=sr.indicators({'dataset':{'content':d},'version_id':'x'},s='BANKING',region='LATAM')['sources'];self.assertEqual(out['native']['metrics']['MCI_exchange']['percent'],50);self.assertEqual(out['native']['metrics']['PQAG_hybrid_with_classical_auth']['percent'],100);self.assertEqual(out['imported']['metrics']['PQAI_exchange_observed']['percent'],0);self.assertEqual(out['imported']['metrics']['PQAI_authentication_observed']['percent'],100)
    def test_revoked_and_small_nonzero(self):
        d=self.build(self.obs[:1]);self.assertEqual(d['cells'][0]['sources']['native']['status'],'SUPPRESSED')
        d=self.build([{**x,'local_evidence_revoked':True} for x in self.obs]);self.assertEqual(d['cells'][0]['sources']['native']['status'],'NO_CONCLUSIVE_EVIDENCE')
    def test_signature_and_no_private(self):
        base=od.path(self.root).read_bytes();out=self.publish();raw=sr.path(self.root).read_bytes();e=sr.verify(raw,self.pin);self.assertEqual(out['version_id'],e['version_id']);self.assertEqual(a.sha(sr.csv_bytes(e['dataset']['content'])),out['csv_sha256']);self.assertEqual(base,od.path(self.root).read_bytes());self.assertTrue(sr.matches(e,self.base))
        for secret in (b'example0.org',b'Private',b'R-X',b'transcript'):self.assertNotIn(secret,raw)
        e['dataset']['content']['cells'][0]['sources']['native']['counts']['domains']=11
        with self.assertRaises(ValueError):sr.verify(a.canonical(e),self.pin)
    def test_approval_and_replacement(self):
        for kw in ({'approved':False},{'digest':'0'*64}):
            with self.assertRaises(ValueError):self.publish(**kw)
        self.assertFalse(sr.path(self.root).exists());first=self.publish()['version_id'];raw=sr.path(self.root).read_bytes()
        with self.assertRaises(ValueError):self.publish()
        second=self.publish(previous=first)['version_id'];self.assertNotEqual(first,second);self.assertEqual((self.root/'science-release'/'versions'/(first+'.json')).read_bytes(),raw)
        sr.withdraw(self.root,self.pin,second,True);self.assertFalse(sr.path(self.root).exists())
    def test_changed_catalogue_and_pin(self):
        self.csv.write_bytes(self.csv.read_bytes()+b'\n')
        with self.assertRaises(ValueError):sr.candidate(self.root,self.csv,self.pin,self.cut,30)
        with self.assertRaises(ValueError):sr.candidate(self.root,self.csv,'0'*64,self.cut,30)
    def test_preview_change_blocks_publish(self):
        d=sr.candidate(self.root,self.csv,self.pin,self.cut,30)
        with patch.object(l,'history',return_value=self.obs):
            with self.assertRaises(ValueError):self.publish(digest=a.sha(a.canonical(d)))
        self.assertFalse(sr.path(self.root).exists())
    def test_invalid_counts(self):
        d=self.build(self.obs);d['cells'][0]['sources']['native']['counts']['exchange_hybrid']=12
        with self.assertRaises(ValueError):sr.validate_content(d)
    def test_catalogue_version_binding(self):
        self.publish();e=sr.load(sr.path(self.root),self.pin)
        od.publish(self.root,self.public,self.pc['digest'],self.pin,'Reviewer','Reason',True,self.base['version_id']);self.assertFalse(sr.matches(e,od.load(od.path(self.root),self.pin)))

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask':raise
    create_app=None
@unittest.skipIf(create_app is None,'Flask no instalado')
class ScienceReleaseWebTest(unittest.TestCase):
    def test_public_routes(self):
        f=ScienceReleaseTest();f.setUp();self.addCleanup(f.doCleanups)
        with patch.dict(os.environ,{'QMONITOR_MODE':'public','QMONITOR_INSTANCE':str(f.root),'QMONITOR_PUBLIC_FILE':str(f.public),od.PIN_ENV:f.pin}):
            client=create_app().test_client();self.assertEqual(client.get('/api/v1/science.json').status_code,503);f.publish()
            with patch.object(a,'private_read',side_effect=AssertionError('private read')),patch.object(core,'managed_connect',side_effect=AssertionError('DB')):
                e=sr.verify(client.get('/api/v1/science.json').data,f.pin);self.assertEqual(a.sha(client.get('/api/v1/science.csv').data),e['dataset']['csv_sha256']);self.assertEqual(client.get('/open-data').status_code,200)
                out=client.get('/api/v1/indicators?region=LATAM&industry=BANKING').json;self.assertIn('scientific_statistics',out);self.assertIsNone(out['pqc_key_exchange_pct']);self.assertEqual(client.post('/api/v1/science.json').status_code,405)
                sr.path(f.root).write_bytes(b'{}');self.assertEqual(client.get('/api/v1/science.json').status_code,503);self.assertNotIn('scientific_statistics',client.get('/api/v1/indicators').json)
