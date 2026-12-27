"""Verification cache of the signed pilot history (2026-12-26): never accepts what the full verification rejects."""
import json
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import public_tls_pilot as p, attestation as a, native_observation as n, sector_certificates as sc
from test_public_tls_pilot import catalog


def session():
    exe,version=n.require_openssl()
    d=tempfile.TemporaryDirectory(); root=Path(d.name); cert=root/'cert.pem'; key=root/'key.pem'
    r=n.invoke([exe,'req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=a.example.com','-addext','subjectAltName=DNS:a.example.com,DNS:b.example.com,DNS:d.example.com','-addext','basicConstraints=critical,CA:FALSE','-days','1','-keyout',str(key),'-out',str(cert)])
    assert r.returncode==0
    with socket.socket() as sock: sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    srv=subprocess.Popen([exe,'s_server','-accept',f'127.0.0.1:{port}','-cert',str(cert),'-key',str(key)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=n.ENV)
    out={}
    try:
        n.wait_accept(srv)
        for host in ('a.example.com','b.example.com','d.example.com'):
            args=p.command(exe,host,'93.184.216.34',cert); args[args.index('-connect')+1]=f'127.0.0.1:{port}'
            r=n.invoke(args,timeout=10); out[host]=p.decode_session(r.stdout,r.returncode,host)
    finally:
        srv.terminate(); srv.communicate(timeout=5); d.cleanup()
    return version,out


class VerificationCacheTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.version,cls.sessions=session()

    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name); self.kid=a.generate(self.root/'attestation'); cat=catalog()
        def fake(host,exe,version,ca):
            der,summary,params,insp=self.sessions[host]
            return der,{'hostname':host,'port':443,'started_at':n.now(),'finished_at':n.now(),'client_openssl':version,'client_profile':p.PROFILE,'ca_bundle_sha256':a.sha(ca),'http_requests':0,'llm_calls':0,'publication_eligible':False,'origin_protection':'UNKNOWN','attribution':'UNDETERMINED','state':'CLASSIFIED','certificate_sha256':a.sha(der),'summary':summary,'parameters':params,'inspection':insp,'failure':None,'selected_address':'93.184.216.34','session_attempts':1}
        with patch.object(p,'capture',side_effect=fake):
            for exclude in ([],['a.example.com']):
                plan=p.prepare(cat,'AR','FINTECH',1,exclude); p.run(self.root,cat,plan,a.sha(a.canonical(plan)),'operator','ref','basis',True)
        self.store=self.root/'public-tls-pilot'; self.batches=sorted((self.store/'batches').iterdir())
        self.assertEqual(len(self.batches),2)

    def full(self): return p.verified_history(self.root)
    def cached(self): return p.verified_history(self.root,cache=True)
    def entries(self): return json.loads((self.store/p.CACHE_FILE).read_bytes())['batches']

    def test_same_result_and_no_signature_check_on_hit(self):
        full=self.full(); self.assertEqual(full[1:],(0,2)); self.assertEqual(len(full[0]),2)
        self.assertFalse((self.store/p.CACHE_FILE).exists())  # the full verification writes nothing
        self.assertEqual(self.cached(),full)                   # first pass verifies fully and fills the cache
        self.assertEqual(set(self.entries()),{b.name for b in self.batches})
        with patch.object(a,'verify_bytes',side_effect=AssertionError('signature checked again')),patch.object(p,'verify_record',side_effect=AssertionError('replayed again')):
            self.assertEqual(self.cached(),full)
        self.assertEqual(sc.snapshot(self.root,p.utc(n.now()))['rows'],full[0])

    def test_changed_record_is_verified_again(self):
        self.cached(); target=self.batches[0]/'0.json'; env=json.loads(target.read_bytes())
        env['body']['parameters']['group']='forged-'+env['body']['parameters']['group']; target.write_bytes(a.canonical(env))
        self.assertEqual(self.full()[1],1); self.assertEqual(self.cached(),self.full())
        self.assertEqual(len(self.entries()),1)  # a batch with a rejected record is never cached
        self.assertEqual(self.cached(),self.full())

    def test_removed_or_added_record_changes_fingerprint(self):
        self.cached(); target=self.batches[1]/'0.json'; raw=target.read_bytes(); target.unlink()
        self.assertEqual(self.cached(),self.full()); self.assertEqual(len(self.cached()[0]),1)
        a.write_atomic(target,raw); self.assertEqual(self.cached(),self.full()); self.assertEqual(len(self.cached()[0]),2)

    def test_altered_certificate_rejected_on_hit(self):
        self.cached(); der=next((self.store/'objects').glob('*.der')); der.write_bytes(b'altered')
        with patch.object(a,'verify_bytes',side_effect=AssertionError('not needed')):
            self.assertEqual(self.cached()[1],2)  # both records share the one certificate object
        self.assertEqual(self.cached()[1],self.full()[1])

    def test_revoked_key_voids_cache(self):
        self.cached(); a.revoke(self.root/'attestation',self.kid,'test')
        self.assertEqual(self.full()[0],[]); self.assertEqual(self.cached(),self.full())

    def test_code_or_openssl_change_voids_cache(self):
        self.cached(); real=a.run
        def other(*args,data=None): return b'OpenSSL 9.9.9' if args[:1]==('version',) else real(*args,data=data)
        with patch.object(a,'run',side_effect=other),patch.object(a,'verify_bytes',wraps=a.verify_bytes) as verify:
            self.assertEqual(self.cached(),self.full()); self.assertTrue(verify.called)

    def test_unreadable_or_forged_cache_ignored(self):
        self.cached(); full=self.full()
        for raw in (b'{not json',a.canonical({'schema':p.CACHE_SCHEMA,'context':'0'*64,'batches':{b.name:'0'*64 for b in self.batches}})):
            (self.store/p.CACHE_FILE).write_bytes(raw)
            with patch.object(p,'verify_record',wraps=p.verify_record) as verify:
                self.assertEqual(self.cached(),full); self.assertEqual(verify.call_count,2)

    def test_key_digest_computed_once(self):
        p._KEY_IDS.clear()
        with patch.object(a,'key_id',wraps=a.key_id) as key_id:
            self.full(); self.full()
        self.assertEqual(key_id.call_count,1)


if __name__=='__main__':
    unittest.main()
