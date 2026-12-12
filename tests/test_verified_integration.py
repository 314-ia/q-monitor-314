import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from qmonitor import scientific_integration as si, native_ledger as l
import test_advanced_science as fixture


class VerifiedIntegrationTest(unittest.TestCase):
    def setUp(self):
        f=fixture.AdvancedTest();f.setUp();self.cat=f.cat;self.now=f.now;self.row=f.r
        self.control={**self.row,'hostname':'i-314.com'}

    def calc(self,n=(),i=(),cat=None):
        return si.inventory(self.cat if cat is None else cat,n,i,self.now)

    def test_control_independent(self):
        result=self.calc([self.control]);cc=result['control_cohort'];m=cc['metrics']
        self.assertEqual((m['domains'],m['MCI_exchange']['percent'],m['PQAI_exchange_observed']['percent'],m['PQAI_authentication_observed']['percent']),(1,100,100,0))
        self.assertFalse(cc['publication_eligible']);self.assertIsNone(result['sources']['native']['overall']['PQAI_exchange_observed']['percent'])

    def test_control_imported_never_used(self):
        row={**self.control,'catalogue_sha256':self.cat['source_sha256'],'native_capture_verified':False,'source_kind':'OWNER_SUPPLIED'}
        self.assertEqual(self.calc([], [row])['control_cohort']['metrics']['domains_with_recent_record'],0)

    def test_control_revocations_and_stale(self):
        for change in ({'local_evidence_revoked':True},{'local_authorization_revoked':True},{'local_key_status':'REVOKED'},{'signature':'UNVERIFIED'},{'observed_at':l.iso(self.now-timedelta(days=31))},{'observed_at':l.iso(self.now+timedelta(seconds=1))}):
            with self.subTest(change=change):
                m=self.calc([{**self.control,**change}])['control_cohort']['metrics'];self.assertEqual(m['MCI_exchange']['percent'],0);self.assertIsNone(m['PQAI_exchange_observed']['percent'])

    def test_control_latest_failure(self):
        m=self.calc([self.control,{**self.control,'observed_at':l.iso(self.now),'verified_handshake':False}])['control_cohort']['metrics']
        self.assertEqual(m['exchange']['indeterminate_recent'],1);self.assertIsNone(m['PQAI_exchange_observed']['percent'])

    def test_catalogue_overlap_not_counted_twice(self):
        cat={**self.cat,'enabled':[{**self.cat['enabled'][0],'domain':'i-314.com'}]}
        result=self.calc([self.control],cat=cat)
        self.assertEqual(result['control_cohort']['excluded_catalogue_overlap'],['i-314.com']);self.assertEqual(result['control_cohort']['metrics']['domains'],0)
        self.assertEqual(result['sources']['native']['overall']['domains_with_recent_record'],1)

    def test_strata_shared_domains_and_separate_sources(self):
        row={**self.row,'catalogue_sha256':self.cat['source_sha256'],'native_capture_verified':False,'source_kind':'OWNER_SUPPLIED','key_exchange':'CLASSICAL_OBSERVED'}
        result=self.calc([self.row,self.row],[row]);native=result['sources']['native'];imp=result['sources']['imported']
        self.assertEqual(native['overall']['domains_with_recent_record'],1)
        for country in ('AR','ES'):
            cell=next(x for x in native['country_sector'] if x['country']==country)
            self.assertEqual((cell['domains'],cell['MCI_exchange']['percent'],cell['PQAI_exchange_observed']['percent']),(1,100,100))
            self.assertEqual(imp['strata']['country'][country]['PQAI_exchange_observed']['percent'],0)
        self.assertIsNone(native['strata']['country']['JP']['PQAI_exchange_observed']['percent'])
        self.assertIn('SHARED_DOMAINS_NON_ADDITIVE',native['limitations'])

    def test_offline_control_and_matrix(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);p=root/'registry.csv'
            f=fixture.AdvancedTest();f.setUp();p.write_bytes(f.raw)
            with patch('socket.socket',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('DNS')),patch('qmonitor.native_ledger.history',return_value=[self.control]):
                result=si.load(root,p,self.now)
            self.assertEqual(result['control_cohort']['metrics']['domains_with_recent_record'],1);self.assertEqual(list(root.iterdir()),[p]);self.assertEqual(result['llm_calls'],0)

    def test_signed_control_and_revocation(self):
        # Real ML-DSA signing/verification of a fixture transcript; no network.
        from types import SimpleNamespace
        from qmonitor import attestation as a, native_observation as n, field_observation as f
        from test_field_observation import S, REF
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp); keys=root/'attestation'; store=root/'native-ledger'
            a.generate(keys);l.register(store,'i-314.com',REF,'operator','Internal approval record',24)
            ca=root/'ca';ca.write_bytes(b'test CA')
            transcript=S.replace(b'*.i-314.com',b'i-314.com')
            with patch.object(f,'CA_BUNDLE',ca),patch.object(n,'require_openssl',return_value=('/usr/bin/openssl','OpenSSL 3.5.5')),patch.object(f,'resolve',return_value=['8.8.8.8']),patch.object(n,'invoke',return_value=SimpleNamespace(returncode=0,stderr=transcript)):
                report=f.observe('i-314.com',True,REF)
            path=root/'report.json';a.write_atomic(path,n.canonical(report)+b'\n')
            l.sign(store,keys,path,'reviewer','Private pilot reviewed')
            rows=l.history(store,keys);self.assertEqual(rows[0]['signature'],'VALID')
            self.assertEqual(si.inventory(self.cat,rows,[],l.now())['control_cohort']['metrics']['MCI_exchange']['percent'],100)
            l.revoke(store,REF,'Scope withdrawn')
            rows=l.history(store,keys)
            self.assertIsNone(si.inventory(self.cat,rows,[],l.now())['control_cohort']['metrics']['PQAI_exchange_observed']['percent'])
