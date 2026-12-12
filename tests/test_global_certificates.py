import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from datetime import datetime, timezone
from qmonitor import global_certificates as g, autonomous_evidence as ae, attestation as a, sector_certificates as sc
from test_sector_certificates import cat,state,obs

class GlobalCertificatesTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root=a.private_dir(Path(tmp.name)/'ct'); self.offline=a.private_dir(Path(tmp.name)/'offline'); self.c=cat()
        self.view=sc.coverage(self.c,state(rows=[obs(self.c)],excluded={'g.example.com'})); self.summary=ae.status(self.offline,self.c,self.view)
        self.pid=g.register(self.root,self.offline,self.c,'FINTECH','Reviewer','fixture','fixture only',True)['policy_sha256']
    def test_exact_name_only(self):
        rows=[{'name_value':'a.example.com\nother.example.com','id':2,'not_before':'2026-01-01'},{'name_value':'*.example.com','id':3,'not_before':'2026-02-01'},{'name_value':'a.example.com','id':1,'not_before':'2025-01-01'}]
        self.assertEqual(g.candidates(json.dumps(rows).encode(),'a.example.com'),[2,1])
    def test_policy_required_and_revoked(self):
        with self.assertRaises(ValueError): g.register(self.root,self.offline,self.c,'FINTECH','r','ref','basis',False)
        with self.assertRaises((ValueError,OSError)): g.check_policy(self.root,self.offline,self.c,'FINTECH','0'*64)
        a.write_atomic(a.private_dir(self.offline/'revoked')/self.pid,b'{}')
        with self.assertRaises(ValueError): g.check_policy(self.root,self.offline,self.c,'FINTECH',self.pid)
    def test_global_queue(self):
        self.assertEqual(g.eligible(self.view,self.summary),['b.example.com','d.example.com','f.example.com'])
    def test_stop_before_network(self):
        a.write_atomic(self.root/'STOP',b'')
        with patch.object(g,'fetch',side_effect=AssertionError('network')):
            with self.assertRaises(ValueError): g.run(self.root,self.offline,self.c,self.view,self.summary,self.pid,1)
    def test_empty_response_checkpoint(self):
        with patch.object(g,'fetch',return_value=(b'[]',g.SOURCE+'/?q=x')),patch.object(g,'reserve'):
            r=g.run(self.root,self.offline,self.c,self.view,self.summary,self.pid,1)
            self.assertEqual(r['states'],{'NO_MATCH':1}); self.assertEqual(r['network_calls'],1)
            r=g.run(self.root,self.offline,self.c,self.view,self.summary,self.pid,1)
            self.assertEqual(r['results'][0]['hostname'],'d.example.com')
    def test_source_error_pauses(self):
        with patch.object(g,'fetch',side_effect=OSError('HTTP 429')),patch.object(g,'reserve'):
            r=g.run(self.root,self.offline,self.c,self.view,self.summary,self.pid,3)
            self.assertEqual(r['network_calls'],1); self.assertEqual(r['states'],{'PAUSED':1})
    def test_request_quota_persists(self):
        with patch.object(g,'MAX_REQUESTS_24H',1):
            g.reserve(self.root,datetime.now(timezone.utc))
            with self.assertRaises(ValueError): g.reserve(self.root,datetime.now(timezone.utc))
    def test_import_real_fixture_der(self):
        # Generate a local fixture through the existing test helper, not live networking.
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from datetime import timedelta
        now=datetime.now(timezone.utc); k=ec.generate_private_key(ec.SECP256R1()); n=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'fixture')]); host='b.example.com'
        cert=x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key()).serial_number(1).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]),False).sign(k,hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        search=json.dumps([{'name_value':host,'id':123,'not_before':'2026-01-01'}]).encode()
        with patch.object(g,'fetch',side_effect=[(search,g.SOURCE+'/?q=x'),(cert,g.SOURCE+'/?d=123')]),patch.object(g,'reserve'):
            r=g.run(self.root,self.offline,self.c,self.view,self.summary,self.pid,1)
        self.assertEqual(r['states'],{'IMPORTED':1}); self.assertEqual(ae.status(self.offline,self.c,self.view)['domains_with_either_evidence'],2)
    def test_rejected_candidate_diagnostics(self):
        host='b.example.com'; search=json.dumps([{'name_value':host,'id':123,'not_before':'2026-01-01'}]).encode()
        cert=b'not a certificate'
        with patch.object(g,'fetch',side_effect=[(search,g.SOURCE+'/?q=x'),(cert,g.SOURCE+'/?d=123')]),patch.object(g,'reserve'):
            r=g.run(self.root,self.offline,self.c,self.view,self.summary,self.pid,1)
        row=r['results'][0]; self.assertEqual(row['state'],'NO_ELIGIBLE_CERTIFICATE')
        d=row['candidate_diagnostics'][0]; self.assertEqual(d['state'],'REJECTED'); self.assertTrue(d['reason'])
        self.assertEqual((self.root/'responses'/d['response_sha256']).read_bytes(),cert)
        self.assertEqual([x['state'] for x in g.diagnostics(self.root,self.c,'FINTECH')['attempts'][0]['response_integrity']],['VERIFIED','VERIFIED'])
    def test_404_preserved_and_pauses(self):
        exc=g.SourceHTTPError(404,g.SOURCE+'/?q=x',b'not found',False)
        with patch.object(g,'fetch',side_effect=exc),patch.object(g,'reserve'):
            r=g.run(self.root,self.offline,self.c,self.view,self.summary,self.pid,3)
        self.assertEqual(r['attempts'],1); self.assertEqual(r['network_calls'],1)
        row=r['results'][0]; self.assertEqual(row['http_status'],404); self.assertEqual(row['state'],'PAUSED')
        self.assertEqual((self.root/'responses'/row['http_body_sha256']).read_bytes(),b'not found')
        self.assertFalse(g.terminal_attempts(self.root,self.c,'FINTECH'))
    def test_legacy_attempt_review_offline(self):
        row={'engine':g.ENGINE,'hostname':'b.example.com','sector':'FINTECH','catalogue_sha256':self.c['source_sha256'],'started_at':ae.now(),'state':'NO_MATCH','search_sha256':'1'*64}
        ae.store(self.root,'attempts',row)
        with patch.object(g,'fetch',side_effect=AssertionError('network')):
            d=g.diagnostics(self.root,self.c,'FINTECH')
        self.assertEqual(d['attempts'][0]['response_integrity'][0]['state'],'NOT_RETAINED')
        self.assertTrue(d['attempts'][0]['review_required']); self.assertEqual(g.terminal_attempts(self.root,self.c,'FINTECH'),{'b.example.com'})
    def test_response_integrity(self):
        raw=b'[]'; h=g.retain_response(self.root,raw,100)
        self.assertEqual(g.retain_response(self.root,raw,100),h)
        (self.root/'responses'/h).write_bytes(b'corrupt')
        with self.assertRaises(ValueError): g.retain_response(self.root,raw,100)
    def test_http_fetch_diagnostic_bounded(self):
        import io
        from urllib.error import HTTPError
        from unittest.mock import Mock
        url=g.SOURCE+'/?q=x'; opener=Mock()
        opener.open.side_effect=HTTPError(url,404,'Not Found',{},io.BytesIO(b'x'*(g.MAX_ERROR_BODY+50)))
        with patch.object(g,'build_opener',return_value=opener):
            with self.assertRaises(g.SourceHTTPError) as cm: g.fetch({'q':'x'},g.MAX_SEARCH)
        self.assertEqual(cm.exception.status,404); self.assertTrue(cm.exception.truncated)
        self.assertEqual(len(cm.exception.body),g.MAX_ERROR_BODY)
    def test_precertificate_explicit_rejection(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.x509.oid import NameOID
        from datetime import timedelta
        now=datetime.now(timezone.utc); key=ec.generate_private_key(ec.SECP256R1()); name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,'fixture')]); host='b.example.com'
        raw=x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1).not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]),False).add_extension(x509.PrecertPoison(),True).sign(key,hashes.SHA256()).public_bytes(serialization.Encoding.DER)
        with self.assertRaisesRegex(ValueError,'Precertificado CT'):
            g.validate_cert(raw,host,g.SOURCE+'/?d=123')
