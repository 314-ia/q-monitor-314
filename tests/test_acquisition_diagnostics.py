import subprocess
import tempfile
import unittest
from datetime import datetime, timezone, timedelta
from pathlib import Path
from unittest.mock import patch
from qmonitor import public_tls_pilot as p, fintech_global as g, sustainable_policy as sp, attestation as a
from test_fintech_global import catalog
from test_sector_certificates import state

class AcquisitionDiagnosticsTests(unittest.TestCase):
    def test_tls_error_fixed_hints_no_transcript(self):
        result=subprocess.CompletedProcess([],1,b'Master-Key: SECRET123',b'certificate verify failed; alert access denied; OTHERSECRET')
        with patch.object(p,'resolve',return_value='93.184.216.34'),patch.object(p.n,'invoke',return_value=result) as call:
            raw,b=p.capture('example.com','openssl','test',b'CA')
        self.assertIsNone(raw);self.assertEqual(call.call_count,1)
        self.assertEqual(b['failure'],'ValueError')
        self.assertEqual(b['failure_diagnostic'],{'schema':1,'stage':'TLS_DECODE','code':'TLS_PROCESS_FAILED','process_returncode':1,'client_hints':['ALERT_ACCESS_DENIED','CERTIFICATE_VERIFY_FAILED']})
        self.assertNotIn('SECRET',str(b))

    def test_dns_timeout_no_session(self):
        with patch.object(p,'resolve',side_effect=subprocess.TimeoutExpired(['getent'],8)),patch.object(p.n,'invoke',side_effect=AssertionError('network')):
            _,b=p.capture('example.com','openssl','test',b'CA')
        self.assertEqual(b['session_attempts'],0);self.assertEqual(b['failure_diagnostic']['stage'],'DNS');self.assertEqual(b['failure_diagnostic']['code'],'PROCESS_TIMEOUT')

    def test_dns_nonpublic_no_session(self):
        with patch.object(p,'resolve',side_effect=ValueError('El resolver devolvió una dirección no admitida para este piloto.')),patch.object(p.n,'invoke',side_effect=AssertionError('network')):
            _,b=p.capture('example.com','openssl','test',b'CA')
        self.assertEqual(b['failure_diagnostic']['code'],'DNS_ADDRESS_NOT_ADMISSIBLE');self.assertEqual(b['session_attempts'],0)

    def test_parser_and_untrusted_unknown_message(self):
        for message,code in [('Resumen TLS ambiguo o ausente','TLS_SUMMARY_MISSING_OR_AMBIGUOUS'),('unknown SECRET','UNCLASSIFIED_VALUE_ERROR')]:
            with patch.object(p,'resolve',return_value='93.184.216.34'),patch.object(p.n,'invoke',return_value=subprocess.CompletedProcess([],0,b'SECRET',b'')),patch.object(p,'decode_session',side_effect=ValueError(message)):
                _,b=p.capture('example.com','openssl','test',b'CA')
            self.assertEqual(b['failure_diagnostic']['code'],code);self.assertNotIn('SECRET',str(b));self.assertIsNone(b['certificate_sha256'])

    def test_dynamic_ceiling_not_fixed_533(self):
        cat={'enabled':[{'sector':'FINTECH','domain':f'h{i}.example.com'} for i in range(600)]+[{'sector':'FINTECH','domain':'h1.example.com'},{'sector':'BANKING','domain':'b.example.com'}]}
        # Since 2026-12-12 the ceiling is the whole global catalogue (600 fintech domains, one repeated, and one bank).
        self.assertEqual(sp.global_catalogue_ceiling(cat),601)
        at=datetime.now(timezone.utc)
        native={'scope':{'global_first_pass':True,'sector':'FINTECH'},'scope_sha256':'a'*64,'expires_at':(at+timedelta(days=30)).isoformat()}
        cat['source_sha256']='b'*64
        with patch.object(sp,'load_native',return_value=native):
            self.assertEqual(sp.proposal(Path('/unused'),cat,'c'*64,601,at)['max_domains_24h'],601)
            with self.assertRaises(ValueError):sp.proposal(Path('/unused'),cat,'c'*64,602,at)

    def test_campaign_stop_display_and_legacy_diagnostics(self):
        cat=catalog();policy={'scope':{'sector':'FINTECH','items':[{'hostname':'h0.example.com'}]}}
        st=state(rows=[{'hostname':'h0.example.com','state':'TLS_INDETERMINATE','catalogue_sha256':cat['source_sha256'],'finished_at':datetime.now(timezone.utc).isoformat(),'failure':'ValueError'}])
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);marker=a.private_dir(root/'fintech-global')/'STOP'
            a.write_atomic(marker,a.canonical({'reason':'PAUSED_CONSECUTIVE_INDETERMINATE'}))
            with patch.object(p,'capture',side_effect=AssertionError('network')):
                v=g.diagnostics(root,cat,st,policy)
            self.assertTrue(v['stopped']);self.assertTrue(v['campaign_stopped']);self.assertFalse(v['pilot_stopped'])
            self.assertEqual(v['campaign_stop_reason'],'PAUSED_CONSECUTIVE_INDETERMINATE')
            self.assertIsNone(v['failures'][0]['failure_diagnostic']);self.assertTrue(marker.exists());self.assertNotIn('items',v)

    def test_recovery_review_preserves_stop_and_history(self):
        cat=catalog(); policy={'scope':{'sector':'FINTECH','items':[{'hostname':'h0.example.com'}]}}
        st=state(rows=[{'hostname':'h0.example.com','state':'TLS_INDETERMINATE','catalogue_sha256':cat['source_sha256'],'finished_at':datetime.now(timezone.utc).isoformat(),'failure':'ValueError'}])
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); marker=a.private_dir(root/'fintech-global')/'STOP'
            raw=a.canonical({'reason':'PAUSED_CONSECUTIVE_INDETERMINATE'}); a.write_atomic(marker,raw)
            with patch.object(p,'capture',side_effect=AssertionError('network')):
                v=g.recovery_review(root,cat,st,policy)
            self.assertEqual(v['review_state'],'REVIEW_REQUIRED')
            self.assertEqual(v['stop_marker_sha256'],a.sha(raw))
            self.assertEqual(v['legacy_failures_without_diagnostic'],1)
            self.assertFalse(v['recovery_authorized']); self.assertFalse(v['stop_modified'])
            self.assertEqual(marker.read_bytes(),raw)

    def test_recovery_review_no_marker_is_read_only(self):
        cat=catalog(); policy={'scope':{'sector':'FINTECH','items':[]}}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            v=g.recovery_review(root,cat,state(),policy)
            self.assertEqual(v['review_state'],'NO_ACTIVE_STOP')
            self.assertFalse(v['recovery_authorized']); self.assertFalse((root/'fintech-global').exists())
