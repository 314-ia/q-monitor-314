import os
import socket
import ssl
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from qmonitor import certificate_acquisition as c, core, demo, native_observation as n

HOST='i-314.com'
class AcquisitionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        cls.der,cls.pem=cls.cert(1)
    @classmethod
    def cert(cls,serial,names=(HOST,)):
        now=datetime.now(timezone.utc); name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,HOST)])
        cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(cls.key.public_key()).serial_number(serial)
              .not_valid_before(now-timedelta(days=1)).not_valid_after(now+timedelta(days=1))
              .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
              .add_extension(x509.SubjectAlternativeName([x509.DNSName(x) for x in names]),critical=False).sign(cls.key,hashes.SHA256()))
        return cert.public_bytes(serialization.Encoding.DER),cert.public_bytes(serialization.Encoding.PEM)
    def capture(self,raw=None):
        if raw is None:raw=self.der
        with patch.object(c.field,'resolve',return_value=['93.184.216.34']),patch.object(c,'_handshake',return_value=(raw,'TLSv1.3','TLS_AES_256_GCM_SHA384')):
            return c.acquire(HOST,True,'SCI-015-OWN')
    def test_plan_dedup_and_no_network(self):
        def row(k,country,region,domain,enabled='true'):
            return dict(zip(core.REG_FIELDS+['Region'],[k,'Institution '+k,country,'BANKING','PRIVATE',domain,'',enabled,'',region]))
        raw=demo.csv_bytes(core.REG_FIELDS+['Region'],[row('A','AR','LATAM','example.org'),row('B','ES','EUROPA','example.org'),row('C','JP','ASIA','other.org','false'),row('D','GB','EUROPA','example.org','false')])
        with patch('socket.socket',side_effect=AssertionError('network')),patch('socket.getaddrinfo',side_effect=AssertionError('dns')):
            p=c.plan(raw)
        self.assertEqual((p['institutions'],p['unique_domains'],p['shared_domains']),(2,1,1))
        self.assertEqual(p['items'][0]['all_institution_ids'],['A','B','D']);self.assertEqual(p['items'][0]['enabled_institution_ids'],['A','B']);self.assertEqual(p['items'][0]['state'],'BLOCKED_EXTERNAL_SCOPE');self.assertFalse(p['network_execution_enabled'])
    def test_scope_before_network(self):
        with patch.object(c.field,'resolve',side_effect=AssertionError('dns')),patch.object(c,'_handshake',side_effect=AssertionError('network')):
            for host,confirm in [('example.org',True),(HOST,False)]:
                with self.assertRaises(ValueError):c.acquire(host,confirm,'SCI-015-OWN')
    def test_capture_and_replay(self):
        raw,r=self.capture();self.assertTrue(c.verify_record(r,raw));self.assertEqual(r['state'],'CLASSIFIED');self.assertEqual(r['inspection']['subject_public_key']['algorithm'],'RSA');self.assertFalse(r['publication_eligible']);self.assertFalse(r['inspection']['tls_handshake_observed'])
        with self.assertRaises(ValueError):c.verify_record(r,raw+b'changed')
        r['publication_eligible']=True
        with self.assertRaises(ValueError):c.verify_record(r,raw)
    def test_dns_failure_no_tls(self):
        with patch.object(c.field,'resolve',side_effect=ValueError('DNS')),patch.object(c,'_handshake',side_effect=AssertionError('network')):
            raw,r=c.acquire(HOST,True,'SCI-015-OWN')
        self.assertIsNone(raw);self.assertEqual(r['state'],'DNS_FAILED');self.assertEqual(r['session_attempts'],0);self.assertTrue(c.verify_record(r,raw))
    def test_tls_failure_no_positive(self):
        with patch.object(c.field,'resolve',return_value=['93.184.216.34']),patch.object(c,'_handshake',side_effect=ssl.SSLCertVerificationError('certificate')) as call:
            raw,r=c.acquire(HOST,True,'SCI-015-OWN')
        self.assertEqual(call.call_count,1);self.assertIsNone(raw);self.assertEqual(r['state'],'TLS_FAILED');self.assertFalse(r['verified_tls_session']);self.assertTrue(c.verify_record(r,raw))
    def test_wildcard_retained_not_classified(self):
        raw,r=self.capture(self.cert(2,('*.com',))[0]);self.assertEqual(r['state'],'CAPTURED_UNCLASSIFIED');self.assertIsNone(r['inspection']);self.assertTrue(c.verify_record(r,raw))
    def test_archive_history_and_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)/'store';raw,r=self.capture()
            with patch.object(c,'acquire',return_value=(raw,r)):
                saved=c.archive(root,HOST,True,'SCI-015-OWN')
            dest=Path(saved['directory']);self.assertEqual((dest/'certificate.der').stat().st_mode&0o777,0o600);self.assertEqual(c.history(root)['verified_record_count'],1)
            (dest/'certificate.der').write_bytes(b'altered');self.assertEqual(c.history(root)['rejected_or_incomplete'],1)
            (root/'run-incomplete').mkdir(mode=0o700);self.assertEqual(c.history(root)['rejected_or_incomplete'],2)
    def test_history_change(self):
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)/'store';raw,r=self.capture();raw2,r2=self.capture(self.cert(2)[0]);r2['started_at']=(datetime.fromisoformat(r['started_at'])-timedelta(days=1)).isoformat();r2['finished_at']=r2['started_at'];r2.pop('report_sha256');r2['report_sha256']=n.sha(n.canonical(r2))
            with patch.object(c,'acquire',side_effect=[(raw,r),(raw2,r2)]):
                c.archive(root,HOST,True,'SCI-015-OWN');c.archive(root,HOST,True,'SCI-015-OWN')
            h=c.history(root);self.assertEqual(h['verified_record_count'],2);self.assertEqual(len(h['observed_certificate_changes']),1);self.assertTrue(h['integrity_only_not_attestation'])
    def test_real_loopback(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);(p/'leaf.pem').write_bytes(self.pem);(p/'leaf.key').write_bytes(self.key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
            server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);server.load_cert_chain(p/'leaf.pem',p/'leaf.key')
            with socket.socket() as listener:
                listener.bind(('127.0.0.1',0));listener.listen(1);listener.settimeout(5);port=listener.getsockname()[1];errors=[]
                def worker():
                    try:
                        with listener.accept()[0] as s:
                            s.settimeout(5)
                            with server.wrap_socket(s,server_side=True):pass
                    except Exception as e:errors.append(e)
                th=threading.Thread(target=worker,daemon=True);th.start()
                raw,protocol,cipher=c._handshake(c.context(self.pem),HOST,'127.0.0.1',port)
                th.join(6);self.assertFalse(th.is_alive());self.assertEqual(errors,[]);self.assertEqual(raw,self.der);self.assertIn(protocol,('TLSv1.2','TLSv1.3'));self.assertTrue(cipher)
    def test_research_mode(self):
        with patch.dict(os.environ,{'QMONITOR_MODE':'public'}),patch('sys.argv',['x','status']),self.assertRaises(SystemExit) as e:c.main()
        self.assertEqual(e.exception.code,1)

    def test_wildcard_capture_and_replay(self):
        raw=self.cert(3,('*.i-314.com',))[0]
        with patch.object(c.field,'resolve',return_value=['93.184.216.34']),patch.object(c,'_handshake',return_value=(raw,'TLSv1.3','TLS_AES_256_GCM_SHA384')):
            raw,r=c.acquire('qlab.i-314.com',True,'SCI-015-OWN')
        self.assertEqual(r['state'],'CLASSIFIED');self.assertEqual(r['inspection']['dns_san_match'],'WILDCARD');self.assertTrue(c.verify_record(r,raw))
    def test_legacy_history_reclassifies_without_writes(self):
        from qmonitor import certificate_intelligence as ci
        with tempfile.TemporaryDirectory() as t:
            root=Path(t)/'store';raw=self.cert(4,('*.i-314.com',))[0]
            with patch.object(c.field,'resolve',return_value=['93.184.216.34']),patch.object(c,'_handshake',return_value=(raw,'TLSv1.3','TLS_AES_256_GCM_SHA384')):
                raw,r=c.acquire('qlab.i-314.com',True,'SCI-015-OWN')
            r.pop('inspection_error');r.update(engine=c.LEGACY_ENGINE,state='CAPTURED_UNCLASSIFIED',inspection=None,failure='OFFLINE_INSPECTION_REJECTED');r.pop('report_sha256');r['report_sha256']=n.sha(n.canonical(r))
            self.assertTrue(c.verify_record(r,raw))
            with patch.object(c,'acquire',return_value=(raw,r)):
                saved=c.archive(root,'qlab.i-314.com',True,'SCI-015-OWN')
            p=Path(saved['directory'])/'report.json';before=p.read_bytes()
            with patch('socket.getaddrinfo',side_effect=AssertionError('dns')),patch('socket.socket',side_effect=AssertionError('network')):
                h=c.history(root)
            self.assertEqual(h['verified_record_count'],1);self.assertEqual(h['rejected_or_incomplete'],0)
            self.assertEqual(h['states'],{'CAPTURED_UNCLASSIFIED':1});self.assertEqual(len(h['offline_reclassifications']),1)
            derived=h['offline_reclassifications'][0];self.assertEqual(derived['original_report_sha256'],r['report_sha256']);self.assertEqual(derived['inspection']['dns_san_match'],'WILDCARD');self.assertEqual(p.read_bytes(),before)
            (p.parent/'certificate.der').write_bytes(b'tampered');self.assertEqual(c.history(root)['offline_reclassifications'],[])
    def test_legacy_classified_report_compatible(self):
        from qmonitor import certificate_intelligence as ci
        raw,r=self.capture();r.pop('inspection_error');r['engine']=c.LEGACY_ENGINE;r['inspection']=ci.inspect(raw,HOST,'https://'+HOST+'/',engine=ci.LEGACY_ENGINE);r.pop('report_sha256');r['report_sha256']=n.sha(n.canonical(r));self.assertTrue(c.verify_record(r,raw))
