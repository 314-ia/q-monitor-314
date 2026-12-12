import unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import fintech_global as g, sustainable_policy as sp, public_tls_pilot as p, attestation as a
import test_fintech_global as fixtures
from test_sector_certificates import state, obs

RULE='DIAGNOSTIC_AWARE_V2'
def failure(host,code='TLS_PROCESS_FAILED',hints=(),rc=1,stage='TLS_DECODE'):
    return {'hostname':host,'state':'TLS_INDETERMINATE' if stage!='DNS' else 'DNS_INDETERMINATE','certificate_sha256':None,'failure_diagnostic':{'schema':1,'stage':stage,'code':code,'client_hints':list(hints),'process_returncode':rc}}

class CampaignReliability(unittest.TestCase):
    def test_reported_mixed_batch(self):
        items=[failure('a','TLS_CIPHER_MISSING_OR_AMBIGUOUS',rc=0),failure('b',hints=['ALERT_PROTOCOL_VERSION']),failure('c'),failure('d',hints=['ALERT_PROTOCOL_VERSION']),{'hostname':'e','state':'CLASSIFIED'}]
        self.assertEqual(g.batch_decision(items,0,RULE),(0,None,None))
        self.assertEqual(g.batch_decision(items,0,'DIAGNOSTIC_AWARE_V1')[1],'PAUSED_CONSECUTIVE_INDETERMINATE')
    def test_unknown_streak_and_hard_priority(self):
        bad=failure('x'); known=failure('y',hints=['ALERT_PROTOCOL_VERSION']); hard=failure('z','DNS_ADDRESS_NOT_ADMISSIBLE',rc=None,stage='DNS')
        self.assertEqual(g.batch_decision([bad,known,bad,bad],0,RULE)[1],'PAUSED_CONSECUTIVE_INDETERMINATE')
        self.assertEqual(g.batch_decision([bad,bad,bad,hard,{'state':'CLASSIFIED'}],0,RULE)[1:],('PAUSED_DIAGNOSTIC_REVIEW',hard))
        self.assertEqual(g.failure_disposition(failure('w',hints=['ALERT_PROTOCOL_VERSION','ALERT_ACCESS_DENIED']),True),'STOP')
    def test_stopped_no_started_emission(self):
        fx=fixtures.FintechGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        h,_=fx.native();f=fx.frequency(h);a.write_atomic(a.private_dir(fx.root/'fintech-global')/'STOP',a.canonical({'reason':'test'}))
        emitted=[]
        with patch.object(g.sc,'snapshot',return_value=state()),patch.object(p,'run',side_effect=AssertionError('network')) as call:
            result=g.run(fx.root,fx.cat,h,f,True,emit=lambda msg,**kw:emitted.append(msg))
        self.assertEqual(result['state'],'STOPPED_FOR_REVIEW');self.assertEqual(call.call_count,0);self.assertNotIn('STARTED',emitted[0])
    def test_repeated_recovery_with_signed_batch(self):
        fx=fixtures.FintechGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        h,_=fx.native();f=fx.frequency(h);root=a.private_dir(fx.root/'fintech-global');runs=a.private_dir(root/'runs');marker=root/'STOP'
        host='h0.example.com';item=failure(host,hints=['ALERT_PROTOCOL_VERSION']);row={**item,'catalogue_sha256':fx.cat['source_sha256'],'finished_at':fx.t.isoformat()};st=state(rows=[row],reserved={host},recent=[host]);
        for i in range(2):
            path=a.private_dir(runs/str(i))/'summary.json';stop={'reason':'PAUSED_CONSECUTIVE_INDETERMINATE','at':fx.t.isoformat(),'run':str(path)};raw=a.canonical(stop);a.write_atomic(marker,raw)
            a.write_atomic(path,a.canonical({'state':stop['reason'],'report':str(path),'catalogue_sha256':fx.cat['source_sha256'],'native_policy_sha256':h,'frequency_policy_sha256':f,'started_at':fx.t.isoformat(),'batches':[{'results':[item]}]}))
            ctl=fx.root/('control'+str(i)+'.json');a.write_atomic(ctl,a.canonical({'control_ok':True,'control_host':'i-314.com','checked_at':fx.t.isoformat(),'catalogue_sha256':fx.cat['source_sha256'],'native_policy_sha256':h,'frequency_policy_sha256':f}))
            args=(fx.root,fx.cat,h,f,ctl,a.sha(raw),'operator','recovery-'+str(i),'reviewed actual conditions',True)
            with patch.object(g.sc,'snapshot',return_value=state(reserved={host})),patch.object(p,'capture',side_effect=AssertionError('network')):
                with self.assertRaisesRegex(ValueError,'corroborado'):g.recover(*args,at=fx.t,rule_v2=True)
            self.assertEqual(marker.read_bytes(),raw)
            with patch.object(g.sc,'snapshot',return_value=st),patch.object(p,'capture',side_effect=AssertionError('network')):
                r=g.recover(*args,at=fx.t,rule_v2=True)
            self.assertFalse(marker.exists());self.assertEqual((Path(r['audit'])/'STOP').read_bytes(),raw);self.assertEqual(r['max_domains_24h'],25)
            f=r['frequency_policy_sha256'];self.assertEqual(sp.authorize(fx.root,fx.cat,f,h,fx.t),25)
