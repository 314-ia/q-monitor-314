import os, tempfile, unittest
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch
from qmonitor import daily_monitor as d, native_ledger as l, attestation as a, field_observation as f
from test_field_observation import FieldTest, HOST, REF
fixture=FieldTest().make_report
del FieldTest

class DailyTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.base=Path(self.tmp.name)
    def plan(self,ref=REF):return d.periodic(self.base,HOST,ref,'operator','Own endpoint periodic permission',168)
    def test_disabled_empty(self):
        with patch.object(l,'observe_registered') as run:
            with self.assertRaises(ValueError):d.tick(self.base)
            self.assertEqual(d.tick(self.base,True),[]);run.assert_not_called()
        self.assertFalse((self.base/'daily-monitor').exists())
    def test_scope(self):
        with self.assertRaises(ValueError):d.periodic(self.base,'example.org',REF,'operator','permission',168)
        self.assertFalse((self.base/'daily-monitor').exists())
    def test_manual_not_reused(self):
        l.register(self.base/'native-ledger',HOST,REF,'operator','Manual scope',24)
        with self.assertRaises(FileExistsError):self.plan()
        self.assertEqual(d.tick(self.base,True),[])
    def test_duplicate_active(self):
        self.plan()
        with self.assertRaises(ValueError):self.plan('I314-SECOND-002')
    def test_reserve_and_no_repeat(self):
        self.plan();r=fixture()
        def run(root,ref,out):
            self.assertEqual(d.status(self.base)['interrupted'],1);a.write_atomic(out,a.canonical(r));return r
        with patch.object(l,'observe_registered',side_effect=run) as call:
            self.assertEqual(d.tick(self.base,True)[0]['state'],'PENDING_REVIEW')
            self.assertEqual(d.tick(self.base,True)[0]['state'],'NOT_DUE');self.assertEqual(call.call_count,1)
        self.assertEqual(d.status(self.base)['pending_review'],1)
        self.assertEqual(l.overview(self.base/'native-ledger')['records'],0)
    def test_failed_no_retry(self):
        self.plan()
        with patch.object(l,'observe_registered',side_effect=OSError('failure')) as call:
            self.assertEqual(d.tick(self.base,True)[0]['state'],'INDETERMINATE');d.tick(self.base,True);call.assert_called_once()
    def test_interruption_no_retry(self):
        self.plan()
        with patch.object(l,'observe_registered',side_effect=KeyboardInterrupt) as call:
            with self.assertRaises(KeyboardInterrupt):d.tick(self.base,True)
            self.assertEqual(d.tick(self.base,True)[0]['state'],'NOT_DUE');call.assert_called_once()
        self.assertEqual(d.status(self.base)['interrupted'],1)
    def test_revocation_and_new_reference_limit(self):
        self.plan()
        with patch.object(l,'observe_registered',return_value=fixture()) as run:
            d.tick(self.base,True);l.revoke(self.base/'native-ledger',REF,'Scope withdrawn');self.assertEqual(d.tick(self.base,True),[])
            self.plan('I314-SECOND-002');self.assertEqual(d.tick(self.base,True)[0]['state'],'NOT_DUE');run.assert_called_once()
    def test_expiry_and_later_slot(self):
        self.plan();now=l.now()
        with patch.object(l,'observe_registered',return_value=fixture()) as run:
            d.tick(self.base,True)
            with patch.object(l,'now',return_value=now+timedelta(hours=25)):d.tick(self.base,True)
            with patch.object(l,'now',return_value=now+timedelta(days=8)):self.assertEqual(d.tick(self.base,True),[])
            self.assertEqual(run.call_count,2)
    def test_tampered_authorization(self):
        self.plan();p=self.base/'native-ledger'/'authorizations'/l.ref_file(REF);auth=l.read_json(p);auth['operator']='Changed operator';a.write_atomic(p,a.canonical(auth),replace=True)
        with patch.object(l,'observe_registered') as run:
            with self.assertRaises(ValueError):d.tick(self.base,True)
            run.assert_not_called()
    def test_change_detection(self):
        r={'hostname':HOST,'signature':'VALID','local_key_status':'ACTIVE','local_authorization_revoked':False,'verified_handshake':True,'key_exchange':'HYBRID_PQC_OBSERVED','authentication':'CLASSICAL_OBSERVED','observed_at':'2026-12-01','report_sha256':'a'}
        bad={**r,'observed_at':'2026-12-02','report_sha256':'b','verified_handshake':False,'key_exchange':'INDETERMINATE'}
        new={**r,'observed_at':'2026-12-03','report_sha256':'c','authentication':'ML_DSA_OBSERVED'}
        self.assertEqual(len(d.changes([new,bad,r])),1);self.assertEqual(d.changes([new,bad,r])[0]['previous_report'],'a')
        self.assertEqual(d.changes([r,{**new,'local_key_status':'REVOKED'}]),[])
    def test_provider_hint(self):
        self.plan();k=a.generate(self.base/'attestation');pub=(self.base/'attestation'/'keys'/k/'public.pem').read_bytes();r=fixture();p=self.base/'r.json';a.write_atomic(p,a.canonical(r));b=l.sign(self.base/'native-ledger',self.base/'attestation',p,'reviewer','Reviewed private evidence').read_bytes()
        now=l.now();reg={'schema':1,'reviewer':'Test reviewer','license_ref':'Test licence','source_url':'https://example.org/ranges','valid_from':l.iso(now-timedelta(hours=1)),'valid_until':l.iso(now+timedelta(hours=1)),'ranges':[{'provider':'Fixture provider','cidr':'8.8.8.0/24'}]};raw=a.canonical(reg)
        v=d.provider_hint(b,pub,k,raw,a.sha(raw));self.assertEqual(v['state'],'NETWORK_RANGE_MATCH');self.assertEqual(v['attribution'],'UNDETERMINED')
        reg['ranges'].append({'provider':'Other provider','cidr':'8.8.8.8/32'});raw=a.canonical(reg);self.assertEqual(d.provider_hint(b,pub,k,raw,a.sha(raw))['state'],'CONFLICT')
        with self.assertRaises(ValueError):d.provider_hint(b,pub,k,raw,'0'*64)
        reg['valid_until']=l.iso(now-timedelta(minutes=1));raw=a.canonical(reg)
        with self.assertRaises(ValueError):d.provider_hint(b,pub,k,raw,a.sha(raw))

try:
    from qmonitor.web import create_app
except ModuleNotFoundError as exc:
    if exc.name!='flask':raise
    create_app=None

@unittest.skipIf(create_app is None,'Flask no instalado')
class DailyWebTest(unittest.TestCase):
    def test_isolation(self):
        for mode,expected in [('public',404),('demo',403),('research',302)]:
            with tempfile.TemporaryDirectory() as t,patch.dict(os.environ,{'QMONITOR_MODE':mode,'QMONITOR_INSTANCE':t,'QMONITOR_PUBLIC_FILE':str(Path(t)/'catalogue.json')}):
                app=create_app();app.testing=True;c=app.test_client();self.assertEqual(c.get('/daily-monitor').status_code,expected)
                if mode=='research':
                    with c.session_transaction() as s:s['admin']=True
                    r=c.get('/daily-monitor');self.assertEqual(r.status_code,200);self.assertIn(b'Daily TLS',r.data)
                    with c.session_transaction() as s:token=s['csrf']
                    self.assertEqual(c.post('/daily-monitor',data={'csrf':token}).status_code,405)
                self.assertFalse((Path(t)/'daily-monitor').exists())
