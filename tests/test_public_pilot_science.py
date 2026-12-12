from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from qmonitor import public_pilot_science as s, public_tls_pilot as p, native_observation as n
from test_public_tls_pilot import catalog


class PilotScienceTest(unittest.TestCase):
    def setUp(self):
        self.cat=catalog(); self.cut=datetime.now(timezone.utc)
        self.r={'hostname':'a.example.com','catalogue_sha256':self.cat['source_sha256'],
                'finished_at':(self.cut-timedelta(hours=1)).isoformat(),'state':'CLASSIFIED',
                'parameters':{'verified_handshake':True,'protocol':'TLSv1.3','group':'X25519MLKEM768',
                'handshake_signature_scheme':'ecdsa_secp256r1_sha256','cipher':'TLS_AES_256_GCM_SHA384',
                'key_exchange':'HYBRID_PQC_OBSERVED','authentication':'CLASSICAL_OBSERVED'}}
    def compute(self, rows):return s.compute(self.cat,rows,self.cut)
    def test_coverage_and_shared_domain(self):
        v=self.compute([self.r,self.r]);m=v['overall'];self.assertEqual(m['domains'],3);self.assertEqual(m['MCI_exchange']['numerator'],1);self.assertEqual(m['PQAI_exchange_observed']['percent'],100);self.assertEqual(m['PQAI_authentication_observed']['percent'],0);self.assertEqual(v['strata']['country']['AR']['domains_with_recent_record'],1);self.assertEqual(v['algorithm_intelligence']['group']['distribution'][0]['numerator'],1);self.assertFalse(v['publication_eligible'])
    def test_empty_is_unknown_adoption(self):
        m=self.compute([])['overall'];self.assertIsNone(m['PQAI_exchange_observed']['percent']);self.assertEqual(m['MCI_exchange']['percent'],0)
    def test_new_failure_no_backfill(self):
        v=self.compute([self.r,{**self.r,'finished_at':self.cut.isoformat(),'state':'TLS_INDETERMINATE','parameters':None}]);self.assertEqual(v['overall']['exchange']['indeterminate_recent'],1);self.assertIsNone(v['overall']['PQAI_exchange_observed']['percent']);self.assertEqual(v['algorithm_intelligence']['group']['known_domains'],0)
    def test_conflicting_latest(self):
        v=self.compute([self.r,{**self.r,'parameters':{**self.r['parameters'],'cipher':'TLS_AES_128_GCM_SHA256'}}]);self.assertEqual(v['quality']['conflicting_latest_domains'],1);self.assertIsNone(v['overall']['PQAI_exchange_observed']['percent'])
    def test_scope_window(self):
        v=self.compute([{**self.r,'catalogue_sha256':'0'*64},{**self.r,'hostname':'outside.example.com'},{**self.r,'finished_at':(self.cut-timedelta(days=31)).isoformat()},{**self.r,'finished_at':(self.cut+timedelta(seconds=1)).isoformat()}]);self.assertEqual(v['overall']['domains_with_recent_record'],0);self.assertEqual([v['quality'][k] for k in ('catalogue_mismatch','outside_catalogue','stale','future')],[1,1,1,1])
    def test_offline_empty_history(self):
        with TemporaryDirectory() as d, patch.object(n,'invoke',side_effect=AssertionError('network')):
            v=s.load(Path(d),self.cat,self.cut);self.assertEqual(v['valid_signed_records'],0);self.assertEqual(v['network_calls'],0);self.assertEqual(list(Path(d).iterdir()),[])
