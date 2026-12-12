import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from datetime import datetime, timezone, timedelta
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from qmonitor import autonomous_evidence as m, attestation as a, sector_certificates as sc
from test_sector_certificates import cat,state,obs

class AutonomousEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.folder=a.private_dir(self.root/'input'); self.c=cat()
        self.p=m.policy(self.c,'FINTECH','https://source.example.com','Reviewer','real-review-fixture','fixture only',True)
        self.pid=m.store(self.root,'policies',self.p)
        now=datetime.now(timezone.utc); k=ec.generate_private_key(ec.SECP256R1()); name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'fixture')])
        self.cert=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(1).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName('a.example.com'),x509.DNSName('d.example.com')]),False).sign(k,hashes.SHA256())
    def item(self,host='a.example.com',filename='a.der',encoding=serialization.Encoding.DER,write=True):
        raw=self.cert.public_bytes(encoding)
        if write: a.write_atomic(self.folder/filename,raw)
        return {'hostname':host,'file':filename,'source_ref':'https://source.example.com/cert','sha256':a.sha(raw)}
    def run_batch(self,items):
        with patch('socket.socket',side_effect=AssertionError('network')):
            return m.process(self.root,self.c,self.pid,items,self.folder)
    def view(self): return sc.coverage(self.c,state(rows=[obs(self.c)]))
    def test_import_dedup_and_separate_tls(self):
        items=[self.item(),self.item('d.example.com','b.pem',serialization.Encoding.PEM)]
        self.assertEqual(self.run_batch(items)['completed'],2)
        v=m.status(self.root,self.c,self.view()); self.assertEqual((v['signed_tls_domains'],v['offline_artifact_domains'],v['offline_unique_der'],v['domains_with_either_evidence']),(1,2,1,2))
        self.assertEqual(self.run_batch(items)['counts'],{'already_completed':2})
    def test_resume_missing_file(self):
        items=[self.item(),self.item('d.example.com','b.der',write=False)]
        self.assertEqual(self.run_batch(items)['completed'],1)
        self.assertEqual(m.status(self.root,self.c,self.view())['pending_batch_items'],1)
        self.item('d.example.com','b.der'); self.assertEqual(self.run_batch(items)['counts'],{'already_completed':1,'imported':1})
    def test_wrong_hash(self):
        item=self.item(); item['sha256']='0'*64
        self.assertEqual(self.run_batch([item])['counts'],{'pending_error':1})
    def test_scope_rejection(self):
        item=self.item()
        for bad in ({**item,'hostname':'h.example.com'},{**item,'source_ref':'https://other.example.com/a'},{**item,'file':'../a.der'}):
            with self.assertRaises(ValueError): self.run_batch([bad])
    def test_policy_confirmation_and_catalogue(self):
        with self.assertRaises(ValueError): m.policy(self.c,'FINTECH','https://source.example.com','r','ref','basis',False)
        with self.assertRaises(ValueError): m.check_policy(self.p,{**self.c,'source_sha256':'0'*64},'FINTECH')
    def test_stop_and_revocation(self):
        item=self.item(); a.write_atomic(self.root/'STOP',b'')
        with self.assertRaises(ValueError): self.run_batch([item])
        (self.root/'STOP').unlink(); self.run_batch([item]); a.write_atomic(a.private_dir(self.root/'revoked')/self.pid,b'{}')
        with self.assertRaises(ValueError): self.run_batch([item])
        self.assertEqual(m.status(self.root,self.c,self.view())['offline_artifact_domains'],0)
    def test_corrupt_blob_rejected(self):
        item=self.item(); self.run_batch([item]); (self.root/'der'/item['sha256']).write_bytes(b'bad')
        v=m.status(self.root,self.c,self.view()); self.assertEqual(v['offline_artifact_domains'],0); self.assertEqual(v['rejected_records_or_batches'],1)
    def test_san_mismatch(self):
        self.assertEqual(self.run_batch([self.item('f.example.com')])['counts'],{'pending_error':1})
