import unittest,tempfile
from unittest.mock import patch
from pathlib import Path
from datetime import timedelta
from qmonitor import algorithm_intelligence as ai, scientific_integration as si, native_ledger as l, attestation as a, native_observation as n
import test_advanced_science as fx
import test_native_ledger as native_fixture

class AlgorithmTest(unittest.TestCase):
    def setUp(self):
        f=fx.AdvancedTest();f.setUp();self.cat=f.cat;self.now=f.now
        self.domains={'example.org','other.org'}
        self.row={**f.r,'protocol':'TLSv1.3','group':'X25519MLKEM768','handshake_signature_scheme':'rsa_pss_rsae_sha256','cipher':'TLS_AES_256_GCM_SHA384'}
    def compute(self,rows,source='native'):
        return ai.compute(rows,self.domains,self.now,30,source,self.cat['source_sha256'])
    def test_exact_and_empty(self):
        r=self.compute([self.row,self.row])['overall']; self.assertEqual(r['group']['distribution'],[{'parameter':'X25519MLKEM768','numerator':1,'denominator':1,'percent':100.0}]);self.assertEqual(r['group']['coverage']['percent'],50);self.assertEqual(r['cipher']['known_domains'],1)
        r=self.compute([])['overall'];self.assertEqual(r['group']['distribution'],[]);self.assertEqual(r['group']['known_domains'],0)
    def test_latest_failure_no_backfill(self):
        r=self.compute([self.row,{**self.row,'observed_at':l.iso(self.now),'verified_handshake':False}])['overall'];self.assertEqual(r['group']['known_domains'],0);self.assertEqual(r['group']['indeterminate_recent'],1);self.assertEqual(r['cipher']['known_domains'],0)
    def test_exact_conflict_same_family(self):
        rows=[self.row,{**self.row,'handshake_signature_scheme':'ecdsa_secp256r1_sha256'}];r=self.compute(rows);self.assertEqual(r['quality']['conflicting_latest_parameter_domains'],1);self.assertEqual(r['overall']['group']['known_domains'],0);self.assertEqual(r,self.compute(rows[::-1]))
    def test_aliases(self):
        row={**self.row,'group':'secp256r1','key_exchange':'CLASSICAL_OBSERVED','handshake_signature_scheme':'mldsa65','authentication':'ML_DSA_OBSERVED'};r=self.compute([row,{**row,'group':'P-256','handshake_signature_scheme':'ml-dsa-65'}])['overall'];self.assertEqual(r['group']['distribution'][0]['parameter'],'P-256');self.assertEqual(r['handshake_signature_scheme']['distribution'][0]['parameter'],'ML-DSA-65')
    def test_reject_unknown_or_inconsistent(self):
        r=self.compute([{**self.row,'group':'X25519','handshake_signature_scheme':'rsa_pss_unknown','cipher':'unknown'}])['overall'];self.assertTrue(all(r[k]['known_domains']==0 for k in ai.FIELDS))
    def test_exclusions(self):
        for change in ({'local_evidence_revoked':True},{'local_authorization_revoked':True},{'local_key_status':'REVOKED'},{'observed_at':l.iso(self.now-timedelta(days=31))},{'observed_at':l.iso(self.now+timedelta(seconds=1))},{'signature':'UNVERIFIED'},{'hostname':'outside.org'}):
            with self.subTest(change=change):self.assertEqual(self.compute([{**self.row,**change}])['overall']['domains_with_recent_record'],0)
    def test_source_separation(self):
        row={**self.row,'catalogue_sha256':self.cat['source_sha256'],'source_kind':'OWNER_SUPPLIED','native_capture_verified':False};r=si.inventory(self.cat,[],[row],self.now);self.assertEqual(r['sources']['native']['algorithm_intelligence']['overall']['group']['known_domains'],0);self.assertEqual(r['sources']['imported']['algorithm_intelligence']['overall']['group']['known_domains'],1)
        self.assertEqual(self.compute([{**row,'catalogue_sha256':'0'*64}],'imported')['overall']['domains_with_recent_record'],0)
    def test_real_signed_native_control(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(si,"CONTROL_HOSTS",frozenset({native_fixture.HOST})):
            root=Path(tmp); store=root/'native-ledger';keys=root/'attestation';a.generate(keys)
            l.register(store,native_fixture.HOST,native_fixture.REF,'operator','Internal approval record',24)
            report=native_fixture.fixture();path=root/'report.json';a.write_atomic(path,n.canonical(report)+b'\n');bundle=l.sign(store,keys,path,'reviewer','Private pilot reviewed');before=bundle.read_bytes()
            old=l.history(store,keys)[0];new=l.history(store,keys,include_algorithms=True)[0]
            self.assertNotIn('group',old);self.assertEqual(new['group'],report['group']);self.assertEqual(new['signature'],'VALID');self.assertEqual(new['handshake_signature_scheme'],report['handshake_signature_scheme'])
            cut=l.now();r=si.inventory(self.cat,[new],[],cut);self.assertEqual(r['control_cohort']['algorithm_intelligence']['overall']['group']['known_domains'],1);self.assertEqual(r['sources']['native']['algorithm_intelligence']['overall']['group']['known_domains'],0);self.assertEqual(bundle.read_bytes(),before)
            si.exclude(root,self.cat,'native',report['report_sha256'],'reviewer','Exclude experiment',True);new=l.history(store,keys,include_algorithms=True)[0];r=si.inventory(self.cat,[new],[],l.now());self.assertEqual(r['control_cohort']['algorithm_intelligence']['overall']['group']['known_domains'],0)
