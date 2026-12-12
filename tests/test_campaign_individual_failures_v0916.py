"""Offline regression of actual reported diagnostic patterns and policy safety."""
import unittest
from unittest.mock import patch
from qmonitor import fintech_global as g, sustainable_policy as sp, public_tls_pilot as p, attestation as a
from test_campaign_reliability_v09135 import failure
from test_universal_campaign_reliability import good, dns
import test_fintech_global as fixtures
from test_sector_certificates import state
V3='DIAGNOSTIC_AWARE_V3'
V4=g.RULE_V4

class IndividualFailureTests(unittest.TestCase):
    def korean(self):
        return [dns('a'),failure('b',hints=['ALERT_PROTOCOL_VERSION']),
                failure('c','PROCESS_TIMEOUT',rc=None,stage='TLS_PROCESS'),
                failure('d',hints=['ALERT_PROTOCOL_VERSION']),
                failure('e',hints=['ALERT_HANDSHAKE_FAILURE'])]
    def test_exact_korea_pattern(self):
        batch=self.korean()
        v3=g.batch_evaluation(batch,0,V3);v4=g.batch_evaluation(batch,0,V4)
        self.assertEqual(v3['decision'],'PAUSED_CONSECUTIVE_INDETERMINATE')
        self.assertEqual(v4['categories'],v3['categories'])
        self.assertEqual(v4['peak_unknown'],1);self.assertEqual(v4['trailing_unknown'],1)
        self.assertIsNone(v4['decision']);self.assertTrue(all(i['state'].endswith('INDETERMINATE') for i in batch))
    def test_prior_incidents(self):
        french=[good('a'),failure('b'),failure('c',hints=['ALERT_HANDSHAKE_FAILURE']),dns('d'),good('e')]
        chinese=[dns('a'),failure('b','PROCESS_TIMEOUT',rc=None,stage='TLS_PROCESS'),good('c'),failure('d',hints=['ALERT_HANDSHAKE_FAILURE']),failure('e',hints=['ALERT_HANDSHAKE_FAILURE'])]
        colombia=[failure('f',hints=['ALERT_HANDSHAKE_FAILURE']),failure('g',hints=['ALERT_PROTOCOL_VERSION']),failure('h','PROCESS_TIMEOUT',rc=None,stage='TLS_PROCESS'),good('i'),good('j')]
        self.assertIsNone(g.batch_decision(french,0,V4)[1]);self.assertEqual(g.batch_decision(chinese,0,V4)[0],2)
        self.assertIsNone(g.batch_decision(colombia,2,V4)[1])
    def test_unknowns_not_reclassified_or_retried(self):
        seq=[dns('a'),failure('b','PROCESS_TIMEOUT',rc=None,stage='TLS_PROCESS'),failure('c',hints=['ALERT_HANDSHAKE_FAILURE'])]
        e=g.batch_evaluation(seq,0,V4);self.assertEqual(e['categories'],{'UNKNOWN':3});self.assertEqual(e['decision'],'PAUSED_CONSECUTIVE_INDETERMINATE')
        self.assertEqual(g.batch_decision(seq[1:],1,V4)[1],'PAUSED_CONSECUTIVE_INDETERMINATE')
    def test_hard_stop_never_cleared(self):
        for hard in (failure('a',hints=['ALERT_ACCESS_DENIED','ALERT_PROTOCOL_VERSION']),failure('b','DNS_ADDRESS_NOT_ADMISSIBLE',rc=None,stage='DNS'),failure('c','LOCAL_OS_ERROR',rc=None,stage='LOCAL_SETUP'),failure('d',hints=['NETWORK_UNREACHABLE'])):
            self.assertEqual(g.batch_decision([hard,*self.korean(),good()],0,V4)[1:],('PAUSED_DIAGNOSTIC_REVIEW',hard))
    def test_all_known_errors_terminal_indeterminate(self):
        known=failure('k',hints=['ALERT_PROTOCOL_VERSION']);cert=failure('c',hints=['CERTIFICATE_EXPIRED','CERTIFICATE_VERIFY_FAILED'])
        self.assertEqual(g.batch_decision([known,cert,known,cert,known],2,V4),(0,None,None))
    def test_replay_read_only_and_first_pause(self):
        report={'batches':[{'results':[good()]},{'results':self.korean()},{'results':[dns('x'),failure('y'),failure('z')]}]}
        with patch.object(p,'capture',side_effect=AssertionError('network')):
            r=g.replay_report(report)
        self.assertEqual(r['rules'][V3]['first_pause_batch'],2);self.assertEqual(r['rules'][V4]['first_pause_batch'],3);self.assertEqual(r['network_calls'],0)
    def test_new_review_required_old_policy_unchanged(self):
        fx=fixtures.FintechGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        nh,_=fx.native();fh=fx.frequency(nh);prop=sp.proposal(fx.root,fx.cat,nh,25,fx.t,V4)
        self.assertEqual(prop['indeterminate_rule'],V4)
        self.assertEqual(prop['max_sessions_per_domain_24h'],1);self.assertEqual(prop['concurrency'],1);self.assertTrue(prop['no_retry'])
        with self.assertRaises(ValueError):sp.register(fx.root,fx.cat,prop,a.sha(a.canonical(prop)),'operator','v4-frequency','reviewed',False,fx.t)
        new=sp.register(fx.root,fx.cat,prop,a.sha(a.canonical(prop)),'operator','v4-frequency','reviewed',True,fx.t)['frequency_policy_sha256']
        self.assertEqual(sp.authorize(fx.root,fx.cat,new,nh,fx.t),25);self.assertEqual(sp.authorize(fx.root,fx.cat,fh,nh,fx.t),25)
    def test_recovery_preview_corroborates_latest_and_preserves_stop(self):
        from pathlib import Path
        fx=fixtures.FintechGlobalTests();fx.setUp();self.addCleanup(fx.doCleanups)
        nh,policy=fx.native();fh=fx.frequency(nh)
        root=a.private_dir(fx.root/'fintech-global');runs=a.private_dir(root/'runs');path=a.private_dir(runs/'test')/'summary.json'
        items=self.korean()
        for index,item in enumerate(items):item['hostname']=f'h{index}.example.com'
        st=state(rows=[{**i,'catalogue_sha256':fx.cat['source_sha256'],'finished_at':fx.t.isoformat()} for i in items],reserved={i['hostname'] for i in items},recent=[i['hostname'] for i in items])
        stop={'reason':'PAUSED_CONSECUTIVE_INDETERMINATE','at':fx.t.isoformat(),'run':str(path)};raw=a.canonical(stop);marker=root/'STOP';a.write_atomic(marker,raw)
        a.write_atomic(path,a.canonical({'state':stop['reason'],'report':str(path),'catalogue_sha256':fx.cat['source_sha256'],'native_policy_sha256':nh,'frequency_policy_sha256':fh,'started_at':fx.t.isoformat(),'batches':[{'results':items}]}))
        r=g.recovery_review(fx.root,fx.cat,st,policy,nh,fh)
        self.assertTrue(r['proposed_rule_replay']['last_batch_corroborated']);self.assertIsNone(r['proposed_rule_replay']['rules'][V4]['first_pause_batch']);self.assertFalse(r['recovery_authorized']);self.assertEqual(marker.read_bytes(),raw)
        bad=g.recovery_review(fx.root,fx.cat,state(),policy,nh,fh)
        self.assertFalse(bad['proposed_rule_replay']['available']);self.assertEqual(marker.read_bytes(),raw)
