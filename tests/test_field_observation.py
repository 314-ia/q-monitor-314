import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace
import subprocess
from qmonitor import field_observation as f, native_observation as n

S=b'CONNECTION ESTABLISHED\nProtocol version: TLSv1.3\nCiphersuite: TLS_AES_256_GCM_SHA384\nSignature type: rsa_pss_rsae_sha256\nVerification: OK\nVerified peername: *.i-314.com\nNegotiated TLS1.3 group: X25519MLKEM768\n'
HOST='qlab.i-314.com'; REF='I314-PILOT-001'
class FieldTest(unittest.TestCase):
    def test_scope_and_confirmation_before_network(self):
        with patch.object(f,'resolve') as resolver, patch.object(n,'require_openssl') as openssl:
            for host,confirm,ref in [('example.com',True,REF),(HOST,False,REF),(HOST,True,''),(HOST,True,'a b')]:
                with self.assertRaises(ValueError): f.observe(host,confirm,ref)
            resolver.assert_not_called(); openssl.assert_not_called()
    def test_wildcard_exact_depth(self):
        self.assertTrue(n.parse_summary(S,0,HOST)['verified_handshake'])
        self.assertFalse(n.parse_summary(S,0,'i-314.com')['verified_handshake'])
        self.assertFalse(n.parse_summary(S,0,'deep.qlab.i-314.com')['verified_handshake'])
        self.assertFalse(n.parse_summary(S,0,'qlab.other.com')['verified_handshake'])
    def test_nonpublic_and_multicast_blocked(self):
        for ip in ('127.0.0.1','10.0.0.1','169.254.1.1','100.64.0.1','224.0.0.1','::1','::ffff:8.8.8.8','ff02::1','192.0.2.1'):
            with self.assertRaises(ValueError): f.command('/usr/bin/openssl',HOST,ip,'/tmp/ca')
    def test_pin_ip_and_verify_hostname(self):
        args=f.command('/usr/bin/openssl',HOST,'8.8.8.8','/tmp/ca')
        for flag,value in [('-connect','8.8.8.8:443'),('-servername',HOST),('-verify_hostname',HOST),('-groups',n.PROFILE)]: self.assertEqual(args[args.index(flag)+1],value)
        self.assertIn('-verify_return_error',args);self.assertIn('-tls1_3',args)
        self.assertIn('[2606:4700::1]:443',f.command('/usr/bin/openssl',HOST,'2606:4700::1','/tmp/ca'))
    def test_resolver_rejects_mixed_addresses(self):
        with patch.object(n,'invoke',return_value=SimpleNamespace(returncode=0,stdout=b'8.8.8.8 STREAM host\n127.0.0.1 STREAM host\n')):
            with self.assertRaises(ValueError): f.resolve(HOST)
    def test_resolver_dedup(self):
        with patch.object(n,'invoke',return_value=SimpleNamespace(returncode=0,stdout=b'8.8.8.8 STREAM host\n8.8.8.8 DGRAM host\n2606:4700::1 STREAM host\n')):
            self.assertEqual(f.resolve(HOST),['8.8.8.8','2606:4700::1'])
    def make_report(self, result=None, timeout=False):
        with tempfile.TemporaryDirectory() as d:
            ca=Path(d)/'ca';ca.write_bytes(b'test ca')
            with patch.object(f,'CA_BUNDLE',ca),patch.object(n,'require_openssl',return_value=('/usr/bin/openssl','OpenSSL 3.5.5')),patch.object(f,'resolve',return_value=['8.8.8.8','8.8.4.4']),patch.object(n,'invoke') as call:
                if timeout:call.side_effect=subprocess.TimeoutExpired('fixture',15,stderr=S)
                else:call.return_value=result or SimpleNamespace(returncode=0,stderr=S)
                report=f.observe(HOST,True,REF)
                call.assert_called_once();self.assertIn('8.8.8.8:443',call.call_args.args[0]);return report
    def test_valid_observation_and_no_attribution(self):
        r=self.make_report();self.assertTrue(r['verified_handshake']);self.assertEqual(r['key_exchange'],'HYBRID_PQC_OBSERVED');self.assertEqual(r['authentication'],'CLASSICAL_OBSERVED');self.assertEqual(r['attribution'],'UNDETERMINED');self.assertFalse(r['publication_eligible']);self.assertTrue(f.verify_report(r))
    def test_timeout_not_positive(self):
        r=self.make_report(timeout=True);self.assertFalse(r['verified_handshake']);self.assertEqual(r['key_exchange'],'INDETERMINATE');self.assertEqual(r['failure'],'TIMEOUT');self.assertTrue(f.verify_report(r))
    def test_failed_cert_not_positive(self):
        r=self.make_report(SimpleNamespace(returncode=1,stderr=S));self.assertFalse(r['verified_handshake']);self.assertEqual(r['key_exchange'],'INDETERMINATE')
    def test_tamper_and_reclassification(self):
        r=self.make_report();r['authentication']='ML_DSA_OBSERVED';self.assertFalse(f.verify_report(r));r.pop('report_sha256');r['report_sha256']=n.sha(n.canonical(r));self.assertFalse(f.verify_report(r))
    def test_existing_output_blocks_measurement(self):
        with tempfile.TemporaryDirectory() as d,patch.object(f,'observe') as run:
            p=Path(d)/'report';p.write_text('original')
            with self.assertRaises(FileExistsError):f.save_observation(p,HOST,True,REF)
            self.assertEqual(p.read_text(),'original');run.assert_not_called()
    def test_new_output_private(self):
        with tempfile.TemporaryDirectory() as d,patch.object(f,'observe',return_value={'fixture':True}):
            p=Path(d)/'report';f.save_observation(p,HOST,True,REF);self.assertEqual(p.stat().st_mode&0o777,0o600)
