import unittest
from pathlib import Path
from unittest.mock import patch
from qmonitor import fintech_global as g, sustainable_policy as sp, public_tls_pilot as p, attestation as a
import test_fintech_global as fixtures
from test_sector_certificates import state

class RecoveryTests(unittest.TestCase):
    def test_disposition(self):
        d={'stage':'TLS_DECODE','code':'TLS_PROCESS_FAILED','client_hints':['CERTIFICATE_EXPIRED']}
        self.assertEqual(g.failure_disposition({'failure_diagnostic':d}),'INDIVIDUAL_CERTIFICATE_ERROR')
        self.assertEqual(g.failure_disposition({'failure_diagnostic':{**d,'client_hints':['CERTIFICATE_EXPIRED','ALERT_ACCESS_DENIED']}}),'STOP')
        self.assertEqual(g.failure_disposition({'failure_diagnostic':{**d,'client_hints':['CONNECTION_RESET']}}),'UNKNOWN')
        self.assertEqual(g.failure_disposition({'failure':'ValueError'}),'UNKNOWN')

    def test_reviewed_recovery(self):
        fx=fixtures.FintechGlobalTests();fx.setUp(); self.addCleanup(fx.doCleanups)
        h,_=fx.native();f=fx.frequency(h);root=a.private_dir(fx.root/'fintech-global');marker=root/'STOP'
        raw=a.canonical({'reason':'PAUSED_CONSECUTIVE_INDETERMINATE','at':fx.t.isoformat(),'run':'test'});a.write_atomic(marker,raw)
        cpath=fx.root/'control.json';ctl={'control_ok':True,'control_host':'i-314.com','checked_at':fx.t.isoformat(),'catalogue_sha256':fx.cat['source_sha256'],'native_policy_sha256':h,'frequency_policy_sha256':f};a.write_atomic(cpath,a.canonical(ctl))
        args=(fx.root,fx.cat,h,f,cpath,a.sha(raw),'operator','recovery-reference','reviewed actual restrictions')
        with patch.object(g.sc,'snapshot',return_value=state(reserved={'h0.example.com'},recent=['h0.example.com'])),patch.object(p,'capture',side_effect=AssertionError('network')):
            with self.assertRaises(ValueError):g.recover(*args,False,at=fx.t)
            self.assertEqual(marker.read_bytes(),raw)
            a.write_atomic(cpath,a.canonical({**ctl,'control_ok':False}),replace=True)
            with self.assertRaises(ValueError):g.recover(*args,True,at=fx.t)
            self.assertEqual(marker.read_bytes(),raw)
            a.write_atomic(cpath,a.canonical(ctl),replace=True)
            rec=g.recover(*args,True,at=fx.t)
        self.assertFalse(marker.exists());self.assertEqual((Path(rec['audit'])/'STOP').read_bytes(),raw)
        self.assertEqual(rec['max_domains_24h'],25);self.assertFalse(rec['retry_enabled'])
        self.assertEqual(sp.authorize(fx.root,fx.cat,rec['frequency_policy_sha256'],h,fx.t),25)
        self.assertEqual(sp.authorize(fx.root,fx.cat,f,h,fx.t),25)

    def test_reviewed_rule_only(self):
        fx=fixtures.FintechGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        h,_=fx.native();old=fx.frequency(h)
        prop=sp.proposal(fx.root,fx.cat,h,25,fx.t,True)
        new=sp.register(fx.root,fx.cat,prop,a.sha(a.canonical(prop)),'operator','new-freq','revised criteria',True,fx.t)['frequency_policy_sha256']
        self.assertNotEqual(old,new);st=state()
        def failures(instance,cat,plan,*args,**kwargs):
            hosts=[i['hostname'] for i in plan['items']];st['reserved'].update(hosts);st['recent'].extend(hosts)
            diag={'stage':'TLS_DECODE','code':'TLS_PROCESS_FAILED','client_hints':['CERTIFICATE_EXPIRED']}
            for host in hosts:st['rows'].append({'hostname':host,'state':'TLS_INDETERMINATE','finished_at':fx.t.isoformat(),'catalogue_sha256':cat['source_sha256']})
            return {'reserved':len(hosts),'recorded':len(hosts),'results':[{'hostname':host,'state':'TLS_INDETERMINATE','failure_diagnostic':diag} for host in hosts]}
        with patch.object(g.sc,'snapshot',return_value=st),patch.object(p,'run',side_effect=failures),patch.object(g.time,'sleep'):
            r=g.run(fx.root,fx.cat,h,new,True,emit=lambda *a,**k:None)
        self.assertEqual(r['state'],'REVIEWED_FIRST_PASS_COMPLETE');self.assertEqual(len(st['reserved']),25)
        self.assertFalse((fx.root/'fintech-global'/'STOP').exists())
