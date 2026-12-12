import copy, tempfile, unittest
from pathlib import Path
from datetime import timedelta
from unittest.mock import patch
from qmonitor import campaign as c, campaign_evidence as e, native_ledger as l, attestation as a, core
from qmonitor.demo import csv_bytes

class ImportedEvidenceTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
        row=dict(zip(core.REG_FIELDS+['Region'],['A','Fixture institution','AR','BANKING','PRIVATE','example.org','','true','','LATAM']))
        self.cat=c.catalogue(csv_bytes(core.REG_FIELDS+['Region'],[row]));now=l.now()-timedelta(minutes=2)
        review={'schema':c.SCHEMA,'catalogue_sha256':self.cat['source_sha256'],'reviewer':'Fixture reviewer','items':[{'domain':'example.org','institution_ids':['A'],'reference':'LAB-REVIEW-001','basis':'Fixture scope only','hosting_review':'Fixture hosting only','jurisdiction_review':{'AR':'Fixture review only'},'valid_from':l.iso(now-timedelta(minutes=1)),'valid_until':l.iso(now+timedelta(hours=1))}]}
        self.ref=c.save(self.root,self.cat,review,now,True)['review_sha256'];self.plan=e.load_review(self.root,self.cat,self.ref)
        raw=b'CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nSignature type: ecdsa_secp256r1_sha256\nVerification: OK\nVerified peername: example.org\nNegotiated TLS1.3 group: X25519MLKEM768\nDONE\n'
        self.obs={'schema':e.SCHEMA,'hostname':'example.org','authorization_ref':'LAB-REVIEW-001','source_reference':'Synthetic test fixture, not a real measurement','source_kind':'OWNER_SUPPLIED','started_at':l.iso(now+timedelta(seconds=1)),'finished_at':l.iso(now+timedelta(seconds=2)),'client_profile':'TLS1.3 X25519MLKEM768:X25519','returncode':0,'transcript_b64':a.b64(raw)}
    def artifact(self):return {'schema':1,'review_sha256':self.ref,'review':self.plan,'observation':self.obs,'accepted_at':l.iso(l.now()),'reviewer':'Fixture reviewer','reason':'Test only','limitation':'IMPORTED_OPERATOR_ASSERTION_NOT_NATIVE_CAPTURE_NOT_PUBLICATION'}
    def accept(self):return e.accept(self.root,self.cat,self.ref,self.obs,'Fixture reviewer','Test only',True)
    def test_empty(self):self.assertEqual(e.status(self.root,self.cat)['records'],0)
    def test_no_approval(self):
        with self.assertRaises(ValueError):e.accept(self.root,self.cat,self.ref,self.obs,'Fixture reviewer','Test only')
        self.assertFalse((self.root/'campaign-evidence').exists())
    def test_classification(self):
        with patch('socket.socket',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('network')):
            r=e.validate(self.cat,self.artifact())
        self.assertEqual(r['key_exchange'],'HYBRID_PQC_OBSERVED');self.assertEqual(r['authentication'],'CLASSICAL_OBSERVED');self.assertFalse(r['native_capture_verified']);self.assertFalse(r['publication_eligible'])
    def test_out_of_scope(self):
        self.obs['hostname']='outside.example.org'
        with self.assertRaises(ValueError):e.validate(self.cat,self.artifact())
    def test_before_review(self):
        self.obs['started_at']=l.iso(l.time_value(self.plan['created_at'])-timedelta(seconds=1))
        with self.assertRaises(ValueError):e.validate(self.cat,self.artifact())
    def test_wrong_reference(self):
        self.obs['authorization_ref']='OTHER-REFERENCE'
        with self.assertRaises(ValueError):e.validate(self.cat,self.artifact())
    def test_changed_catalogue(self):
        with self.assertRaises(ValueError):e.validate({**self.cat,'source_sha256':'0'*64},self.artifact())
    def test_failed_session_indeterminate(self):
        self.obs['returncode']=1;r=e.validate(self.cat,self.artifact());self.assertFalse(r['verified_handshake']);self.assertEqual(r['key_exchange'],'INDETERMINATE')
    def test_group_outside_profile(self):
        self.obs['transcript_b64']=a.b64(a.unb64(self.obs['transcript_b64']).replace(b'X25519MLKEM768',b'SecP256r1MLKEM768'))
        with self.assertRaises(ValueError):e.validate(self.cat,self.artifact())
    def test_signature_history_tamper_revocation(self):
        try:k=a.generate(self.root/'attestation')
        except ValueError as exc:self.skipTest(str(exc))
        with patch('socket.socket',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('network')):r=self.accept()
        self.assertEqual(r['signature'],'VALID');self.assertEqual(r['key_id'],k);self.assertEqual(e.status(self.root,self.cat)['domains_with_conclusive_imported_history'],1)
        with self.assertRaises(FileExistsError):self.accept()
        p=self.root/'campaign-evidence'/'records'/(r['record_id']+'.json');raw=p.read_bytes();obj=a.parse(raw);sig=a.unb64(obj['signature_b64']);obj['signature_b64']=a.b64(bytes([sig[0]^1])+sig[1:]);p.write_bytes(a.canonical(obj));self.assertEqual(e.history(self.root,self.cat)[0]['signature'],'UNVERIFIED');p.write_bytes(raw)
        a.revoke(self.root/'attestation',k,'Fixture revoke');self.assertEqual(e.status(self.root,self.cat)['domains_with_conclusive_imported_history'],0)
        self.assertFalse((self.root/'public').exists())
    def test_review_hash_tamper(self):
        p=self.root/'campaign-review'/(self.ref+'.json');p.write_bytes(p.read_bytes()+b' ')
        with self.assertRaises(ValueError):e.load_review(self.root,self.cat,self.ref)
