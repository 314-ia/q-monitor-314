import json,tempfile,unittest
from pathlib import Path
from datetime import date,timedelta,datetime,timezone
from unittest.mock import patch
from qmonitor import core,collect
from qmonitor.demo import csv_bytes

class AcquisitionTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.root=Path(self.tmp.name); self.db=core.connect(':memory:'); core.init(self.db)
        core.import_registry(self.db,csv_bytes(core.REG_FIELDS,[dict(zip(core.REG_FIELDS,['A','Fixture','AR','FINTECH','PRIVATE','example.com','','true','']))]))
        self.policy={'schema':1,'sources':{k:{'enabled':True,'kind':v,'countries':['AR'],'legal_ref':'TEST ONLY','license_ref':'TEST ONLY','approved_by':'fixture','valid_until':(core.utc_day()+timedelta(days=1)).isoformat(),'collection_allowed':True,'aggregate_publication_allowed':True,'allowed_source_hosts':['crt.sh'] if k=='ct_crtsh' else ['data.example.com']} for k,v in collect.KINDS.items()}}
        self.inst=collect.get_inst(self.db,'A'); self.p=self.policy['sources']['tls_dataset']; self.obs={'hostname':'example.com','record_id':'fixture','source_ref':'https://data.example.com/fixture','observed_on':core.utc_day().isoformat(),'protocol':'TLS1.3','accepted_groups':['MLKEM768'],'selected_group':'X25519MLKEM768','handshake_completed':True}
    def tearDown(self): self.db.close(); self.tmp.cleanup()
    def save(self): (self.root/'sources.json').write_text(json.dumps(self.policy))
    def input(self):
        p=self.root/'data.json'; p.write_text(json.dumps({'schema':1,'observations':[self.obs]})); return p
    def test_default_block(self):
        with patch.object(collect,'ct_get') as net:
            with self.assertRaises(ValueError): collect.collect(self.db,self.root,'ct_crtsh','A')
            net.assert_not_called()
    def test_rights_block(self):
        self.p['aggregate_publication_allowed']=False; self.save()
        with self.assertRaises(ValueError): collect.collect(self.db,self.root,'tls_dataset','A',self.input())
    def test_wrong_jurisdiction(self):
        self.p['countries']=['ES']; self.save()
        with self.assertRaises(ValueError): collect.collect(self.db,self.root,'tls_dataset','A',self.input())
    def test_expired(self):
        self.p['valid_until']='2020-01-01'; self.save()
        with self.assertRaises(ValueError): collect.collect(self.db,self.root,'tls_dataset','A',self.input())
    def test_pending_then_review(self):
        self.save(); r=collect.collect(self.db,self.root,'tls_dataset','A',self.input()); self.assertEqual(r['inserted'],2); self.assertEqual(core.metrics(self.db)['summary']['positive'],0)
        eid=self.db.execute("SELECT id FROM evidence WHERE claim='NEGOTIATED'").fetchone()[0]; core.review(self.db,eid,'APPROVED','tester','fixture'); self.assertEqual(core.metrics(self.db)['summary']['buckets']['unattributed'],1)
        self.assertEqual(collect.collect(self.db,self.root,'tls_dataset','A',self.input())['duplicates'],2)
    def test_support_not_negotiation(self):
        self.obs['handshake_completed']=False; self.save(); collect.collect(self.db,self.root,'tls_dataset','A',self.input()); self.assertEqual(self.db.execute('SELECT claim FROM evidence').fetchone()[0],'SUPPORTED')
    def test_hostname_mismatch(self):
        self.obs['hostname']='other.example.com'; self.save()
        with self.assertRaises(ValueError): collect.collect(self.db,self.root,'tls_dataset','A',self.input())
        self.assertEqual(self.db.execute('SELECT status FROM collection_runs').fetchone()[0],'FAILED')
    def test_source_mismatch(self):
        self.obs['source_ref']='https://other.example.com/fixture'; self.save()
        with self.assertRaises(ValueError): collect.collect(self.db,self.root,'tls_dataset','A',self.input())
    def test_ct_certificate(self):
        from cryptography import x509
        from cryptography.x509.oid import NameOID
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        key=ec.generate_private_key(ec.SECP256R1()); name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'example.com')]); now=datetime.now(timezone.utc)
        cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName('example.com')]),critical=False).sign(key,hashes.SHA256())
        path=self.root/'cert.pem'; path.write_bytes(cert.public_bytes(serialization.Encoding.PEM)); self.save(); r=collect.collect(self.db,self.root,'ct_file','A',path,'https://data.example.com/cert',core.utc_day().isoformat()); self.assertEqual(r['inserted'],1)
        e=self.db.execute('SELECT * FROM evidence').fetchone(); self.assertEqual(e['claim'],'CERT_ISSUED'); self.assertEqual(e['algorithm'],'ECDSA'); core.review(self.db,e['id'],'APPROVED','test','fixture'); self.assertEqual(core.metrics(self.db)['summary']['positive'],0)
    def test_online_empty_mock_no_negatives(self):
        self.save()
        with patch.object(collect,'ct_get',return_value=b'[]') as net:
            r=collect.collect(self.db,self.root,'ct_crtsh','A'); self.assertEqual(r['status'],'NO_RECOGNIZED_EVIDENCE'); net.assert_called_once_with({'q':'example.com','output':'json'})
            with self.assertRaises(ValueError): collect.collect(self.db,self.root,'ct_crtsh','A')
        self.assertEqual(self.db.execute('SELECT count(*) FROM evidence').fetchone()[0],0)
