import os
import socket
import subprocess
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch
from qmonitor import public_tls_pilot as p, core, demo, campaign, attestation as a, native_observation as n


def catalog():
    fields=core.REG_FIELDS+['Region']
    def row(k,c,reg,host,enabled='true'):
        return dict(zip(fields,[k,'Institution '+k,c,'FINTECH','PRIVATE',host,'',enabled,'',reg]))
    return campaign.catalogue(demo.csv_bytes(fields,[row('A','AR','LATAM','a.example.com'),row('B','AR','LATAM','b.example.com'),row('C','ES','EUROPA','b.example.com','false'),row('D','AR','LATAM','d.example.com'),row('E','AR','LATAM','a.example.com')]))

class PublicPilotTest(unittest.TestCase):
    def test_plan_offline_dedup_shared_country(self):
        with patch('socket.socket',side_effect=AssertionError('network')),patch.object(n,'invoke',side_effect=AssertionError('network')):
            v=p.prepare(catalog(),'AR','FINTECH',5)
        self.assertEqual([i['hostname'] for i in v['items']],['a.example.com','d.example.com']);self.assertEqual(v['items'][0]['institution_ids'],['A','E']);self.assertFalse(v['network_execution_enabled'])
    def test_plan_limit_exclude_and_tamper(self):
        cat=catalog();now=datetime.now(timezone.utc)
        with self.assertRaises(ValueError):p.prepare(cat,'AR','FINTECH',6)
        v=p.prepare(cat,'AR','FINTECH',5,['a.example.com'],now);self.assertEqual(len(v['items']),1)
        p.validate_plan(v,cat,now);v['items'][0]['hostname']='outside.example.com'
        with self.assertRaises(ValueError):p.validate_plan(v,cat,now)
    def test_expiry_and_confirmation_before_network(self):
        cat=catalog();v=p.prepare(cat,'AR','FINTECH',1,now=datetime.now(timezone.utc)-timedelta(days=2))
        with tempfile.TemporaryDirectory() as d, patch.object(p,'capture',side_effect=AssertionError('network')):
            with self.assertRaises(ValueError):p.run(Path(d),cat,v,a.sha(a.canonical(v)),'operator','ref','basis',True)
            v=p.prepare(cat,'AR','FINTECH',1)
            with self.assertRaises(ValueError):p.run(Path(d),cat,v,a.sha(a.canonical(v)),'operator','ref','basis',False)
            with self.assertRaises(ValueError):p.run(Path(d),cat,v,'0'*64,'operator','ref','basis',True)
    def test_dns_mixed_rejected(self):
        r=subprocess.CompletedProcess([],0,b'93.184.216.34 STREAM example.com\n127.0.0.1 STREAM example.com\n',b'')
        with patch.object(n,'invoke',return_value=r):
            with self.assertRaises(ValueError):p.resolve('example.com')
        with self.assertRaises(ValueError):p.command('/usr/bin/openssl','example.com','127.0.0.1','ca.pem')
    def test_failed_handshake_indeterminate(self):
        with patch.object(p,'resolve',return_value='93.184.216.34'),patch.object(n,'invoke',return_value=subprocess.CompletedProcess([],1,b'garbage',b'')) as call:
            raw,b=p.capture('example.com','openssl','test',b'CA')
        self.assertIsNone(raw);self.assertEqual(b['state'],'TLS_INDETERMINATE');self.assertEqual(b['session_attempts'],1);self.assertIsNone(b['parameters']);self.assertEqual(call.call_count,1)
    def test_real_local_session_and_signed_history(self):
        exe,version=n.require_openssl()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); cert=root/'cert.pem';key=root/'key.pem'
            r=n.invoke([exe,'req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=a.example.com','-addext','subjectAltName=DNS:a.example.com','-addext','basicConstraints=critical,CA:FALSE','-days','1','-keyout',str(key),'-out',str(cert)])
            self.assertEqual(r.returncode,0)
            with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
            srv=subprocess.Popen([exe,'s_server','-accept',f'127.0.0.1:{port}','-cert',str(cert),'-key',str(key)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=n.ENV)
            try:
                n.wait_accept(srv)
                # Lab only: loopback cannot be supplied to production command().
                args=p.command(exe,'a.example.com','93.184.216.34',cert);args[args.index('-connect')+1]=f'127.0.0.1:{port}'
                r=n.invoke(args,timeout=10); der,summary,params,insp=p.decode_session(r.stdout,r.returncode,'a.example.com')
                self.assertTrue(params['verified_handshake']);self.assertEqual(insp['subject_public_key']['algorithm'],'RSA')
                with self.assertRaises(ValueError):p.decode_session(r.stdout,1,'a.example.com')
                with self.assertRaises(ValueError):p.decode_session(r.stdout+b'\nVerification: OK\n',0,'a.example.com')
            finally:
                srv.terminate();srv.communicate(timeout=5)
            kid=a.generate(root/'attestation'); cat=catalog();plan=p.prepare(cat,'AR','FINTECH',1);digest=a.sha(a.canonical(plan))
            def fake(host,exe,version,ca):
                return der,{'hostname':host,'port':443,'started_at':n.now(),'finished_at':n.now(),'client_openssl':version,'client_profile':p.PROFILE,'ca_bundle_sha256':a.sha(ca),'http_requests':0,'llm_calls':0,'publication_eligible':False,'origin_protection':'UNKNOWN','attribution':'UNDETERMINED','state':'CLASSIFIED','certificate_sha256':a.sha(der),'summary':summary,'parameters':params,'inspection':insp,'failure':None,'selected_address':'93.184.216.34','session_attempts':1}
            with patch.object(p,'capture',side_effect=fake) as capture:
                res=p.run(root,cat,plan,digest,'operator','ref','basis',True);self.assertEqual(res['recorded'],1)
                with self.assertRaises(ValueError):p.run(root,cat,plan,digest,'operator','ref','basis',True)
                self.assertEqual(capture.call_count,1)
            store=root/'public-tls-pilot'; objects=store/'objects'; self.assertEqual(len(list(objects.glob('*.der'))),1)
            self.assertEqual(p.put_object(objects,der),a.sha(der));self.assertEqual(len(list(objects.glob('*.der'))),1)
            with patch.object(n,'invoke',side_effect=AssertionError('network')):h=p.history(root)
            self.assertEqual(h['valid_signed_records'],1);self.assertEqual(h['latest_classified_domains'],1);self.assertEqual(h['group_distribution'],{params['group']:1})
            from qmonitor import public_pilot_science as science
            self.assertEqual(science.load(root,cat,datetime.now(timezone.utc))['overall']['domains_with_recent_record'],1)
            target=objects/(a.sha(der)+'.der');target.write_bytes(b'altered');self.assertEqual(p.history(root)['rejected_records_or_batches'],1)
            self.assertEqual(science.load(root,cat,datetime.now(timezone.utc))['overall']['domains_with_recent_record'],0)
            target.write_bytes(der);a.revoke(root/'attestation',kid,'test');self.assertEqual(p.history(root)['valid_signed_records'],0)
    def test_stop_and_exclusion(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);store=a.private_dir(root/'public-tls-pilot');(store/'STOP').touch();cat=catalog();v=p.prepare(cat,'AR','FINTECH',1)
            with patch.object(n,'require_openssl',side_effect=AssertionError('should not execute')):
                with self.assertRaises(ValueError):p.run(root,cat,v,a.sha(a.canonical(v)),'operator','ref','basis',True)
                (store/'STOP').unlink();a.write_atomic(store/'exclusions.json',a.canonical(['a.example.com']))
                with self.assertRaises(ValueError):p.run(root,cat,v,a.sha(a.canonical(v)),'operator','ref','basis',True)
    def test_private_mode(self):
        with patch.dict(os.environ,{'QMONITOR_MODE':'public'}),patch('sys.argv',['x','history']),self.assertRaises(SystemExit) as e:p.main()
        self.assertEqual(e.exception.code,1)
    def test_actual_mldsa_and_wrong_hostname(self):
        exe,_=n.require_openssl()
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); cert=root/'cert.pem'; key=root/'key.pem'
            r=n.invoke([exe,'req','-x509','-newkey','ML-DSA-65','-nodes','-subj','/CN=a.example.com','-addext','subjectAltName=DNS:a.example.com','-addext','basicConstraints=critical,CA:FALSE','-days','1','-keyout',str(key),'-out',str(cert)])
            self.assertEqual(r.returncode,0)
            with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
            srv=subprocess.Popen([exe,'s_server','-accept',f'127.0.0.1:{port}','-cert',str(cert),'-key',str(key),'-groups','X25519'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=n.ENV)
            try:
                n.wait_accept(srv)
                for host in ('a.example.com','wrong.example.com'):
                    args=p.command(exe,host,'93.184.216.34',cert);args[args.index('-connect')+1]=f'127.0.0.1:{port}'
                    r=n.invoke(args,timeout=10)
                    if host=='a.example.com':
                        der,summary,params,insp=p.decode_session(r.stdout,r.returncode,host)
                        self.assertEqual(params['key_exchange'],'CLASSICAL_OBSERVED');self.assertEqual(params['authentication'],'ML_DSA_OBSERVED');self.assertEqual(insp['subject_public_key']['algorithm'],'ML-DSA-65')
                    else:
                        self.assertNotEqual(r.returncode,0)
                        with self.assertRaises(ValueError):p.decode_session(r.stdout,r.returncode,host)
            finally:
                srv.terminate();srv.communicate(timeout=5)
    def test_daily_cap_reservation_even_without_capture(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);store=a.private_dir(root/'public-tls-pilot');batches=a.private_dir(store/'batches');batch=a.private_dir(batches/'prior')
            a.write_atomic(batch/'reservation.json',a.canonical({'reserved_at':n.now(),'hosts':['h'+str(i)+'.example.com' for i in range(5)]}))
            cat=catalog();v=p.prepare(cat,'AR','FINTECH',1)
            with patch.object(n,'require_openssl',side_effect=AssertionError('network setup')):
                with self.assertRaisesRegex(ValueError,'Límite'):p.run(root,cat,v,a.sha(a.canonical(v)),'operator','ref','basis',True)
