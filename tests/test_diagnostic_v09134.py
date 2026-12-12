import subprocess
import unittest
from unittest.mock import patch
from pathlib import Path
from qmonitor import fintech_global as g, public_tls_pilot as p, attestation as a, sustainable_policy as sp
import test_fintech_global as fixtures
from test_sector_certificates import state

class DiagnosticV09134Tests(unittest.TestCase):
    def test_parser_format_and_fail_closed(self):
        # Local fixture: use parser stage only; certificate inspection mocked, no network.
        raw=b'''Certificate chain\n 0 s:CN=example.com\n-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n---\nServer certificate\n---\nVerification :  OK\nVerify return code: 0 (ok)\nNew, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384\nProtocol : TLSv1.3\nVerified peername: example.com\nPeer signature type : rsa_pss_rsae_sha256\nNegotiated TLS1.3 group : X25519MLKEM768\n    Protocol: TLSv1.3\n    Verify return code: 0 (ok)\n'''
        with patch.object(p.ci,'inspect',return_value={'test':True}):
            der,summary,params,_=p.decode_session(raw,0,'example.com')
            self.assertEqual(der,b'abc');self.assertTrue(params['verified_handshake']);self.assertEqual(params['group'],'X25519MLKEM768')
            for data,rc in ((raw+b'\nVerification: FAILED\n',0),(raw+b'\nProtocol: TLSv1.2\n',0),(raw.replace(b'example.com',b'wrong.example.com'),0),(raw,1)):
                with self.assertRaises(ValueError):p.decode_session(data,rc,'example.com')
            with self.assertRaisesRegex(ValueError,'Firma TLS ambigua'):
                p.decode_session(raw.replace(b'Peer signature type : rsa_pss_rsae_sha256\n',b''),0,'example.com')
        self.assertEqual(p.failure_diagnostic(ValueError('Firma TLS ambigua o ausente'),'TLS_DECODE',subprocess.CompletedProcess([],0,b'',b''))['code'],'TLS_SIGNATURE_MISSING_OR_AMBIGUOUS')

    def test_diagnostic_recovery_only_verified_nonadmissible_and_exclusion(self):
        fx=fixtures.FintechGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        h,policy=fx.native(); f=fx.frequency(h); root=a.private_dir(fx.root/'fintech-global');runs=a.private_dir(root/'runs');folder=a.private_dir(runs/'test'); path=folder/'summary.json';marker=root/'STOP'
        diag={'schema':1,'stage':'DNS','code':'DNS_ADDRESS_NOT_ADMISSIBLE','process_returncode':None,'client_hints':[]}
        host='h0.example.com'; result={'hostname':host,'state':'DNS_INDETERMINATE','failure_diagnostic':diag}
        stop={'reason':'PAUSED_DIAGNOSTIC_REVIEW','at':fx.t.isoformat(),'run':str(path)}; raw=a.canonical(stop);a.write_atomic(marker,raw)
        report={'state':stop['reason'],'report':str(path),'catalogue_sha256':fx.cat['source_sha256'],'native_policy_sha256':h,'frequency_policy_sha256':f,'started_at':fx.t.isoformat(),'batches':[{'results':[result]}]};a.write_atomic(path,a.canonical(report))
        signed={**result,'catalogue_sha256':fx.cat['source_sha256'],'session_attempts':0,'finished_at':fx.t.isoformat()}
        st=state(reserved={host},recent=[host],excluded={'h1.example.com'},rows=[signed]);
        cpath=fx.root/'control.json';a.write_atomic(cpath,a.canonical({'control_ok':True,'control_host':'i-314.com','checked_at':fx.t.isoformat(),'catalogue_sha256':fx.cat['source_sha256'],'native_policy_sha256':h,'frequency_policy_sha256':f}))
        args=(fx.root,fx.cat,h,f,cpath,a.sha(raw));tail=('operator','review-reference','reviewed DNS and exclusions',True)
        with patch.object(g.sc,'snapshot',return_value=st),patch.object(p,'capture',side_effect=AssertionError('network')):
            self.assertEqual(g.recovery_review(fx.root,fx.cat,st,policy)['verified_stop_trigger']['hostname'],host)
            with self.assertRaises(ValueError):g.recover_diagnostic(*args,'h2.example.com',*tail,at=fx.t)
            self.assertEqual(marker.read_bytes(),raw)
            with self.assertRaises(ValueError):g.recover_diagnostic(*args,host,*tail[:-1],False,at=fx.t)
            self.assertEqual(marker.read_bytes(),raw)
            st['rows']=[]
            with self.assertRaises(ValueError):g.recover_diagnostic(*args,host,*tail,at=fx.t)
            self.assertEqual(marker.read_bytes(),raw);st['rows']=[signed]
            res=g.recover_diagnostic(*args,host,*tail,at=fx.t)
        self.assertEqual(res['frequency_policy_sha256'],f);self.assertEqual(res['max_domains_24h'],25)
        self.assertFalse(marker.exists());self.assertEqual((Path(res['audit'])/'STOP').read_bytes(),raw)
        self.assertEqual(p.exclusions(fx.root/'public-tls-pilot'),{host,'h1.example.com'})
        self.assertEqual(sp.authorize(fx.root,fx.cat,f,h,fx.t),25);self.assertFalse(res['retry_enabled'])

    def test_hard_stop_remains_for_nonadmissible_and_access_denied(self):
        for d in ({'code':'DNS_ADDRESS_NOT_ADMISSIBLE','stage':'DNS','client_hints':[]},{'code':'TLS_PROCESS_FAILED','stage':'TLS_DECODE','client_hints':['ALERT_ACCESS_DENIED']}):
            self.assertEqual(g.failure_disposition({'failure_diagnostic':d}),'STOP')
