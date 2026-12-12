import unittest
from datetime import datetime, timezone
from unittest.mock import patch
from qmonitor import sector_certificates as s, campaign, core, demo, public_tls_pilot as p


def cat():
    fields=core.REG_FIELDS+['Region']
    def r(k,c,region,host,enabled='true',sector='FINTECH'):
        return dict(zip(fields,[k,'Institution '+k,c,sector,'PRIVATE',host,'',enabled,'',region]))
    return campaign.catalogue(demo.csv_bytes(fields,[r('A','AR','LATAM','a.example.com'),r('B','AR','LATAM','b.example.com'),r('C','ES','EUROPA','b.example.com','false'),r('D','AR','LATAM','d.example.com'),r('E','AR','LATAM','a.example.com'),r('F','AR','LATAM','f.example.com'),r('G','AR','LATAM','g.example.com'),r('H','AR','LATAM','h.example.com',sector='BANKING')]))


def state(**kwargs):
    return {'rows':[],'rejected':0,'reserved':set(),'recent':[],'excluded':set(),'stopped':False,**kwargs}


def obs(c,host='a.example.com',digest=None):
    return {'hostname':host,'catalogue_sha256':digest or c['source_sha256'],'state':'CLASSIFIED','finished_at':'2026-12-09T00:00:00+00:00','certificate_sha256':'1'*64,'inspection':{'subject_public_key':{'algorithm':'EC'},'issuer_signature_algorithm':{'algorithm':'RSA-SHA256'}}}

class SectorCertTests(unittest.TestCase):
    def test_coverage_dedup_and_exclusion(self):
        c=cat(); v=s.coverage(c,state(rows=[obs(c)],reserved={'d.example.com'},excluded={'f.example.com'}))
        self.assertEqual(v['enabled_institutions'],6); self.assertEqual(v['unique_domains'],5)
        self.assertEqual(v['verified_certificate_domains'],1); self.assertEqual(v['coverage_percent'],20)
        self.assertEqual(v['states'],{'VERIFIED_CERTIFICATE':1,'CROSS_COUNTRY_REVIEW_REQUIRED':1,'PREVIOUS_ATTEMPT_REVIEW_REQUIRED':1,'POLICY_EXCLUDED':1,'PENDING_FIRST_PASS':1})
        self.assertEqual(v['subject_key_algorithms'],{'EC':1}); self.assertFalse(v['publication_enabled'])
    def test_next_plan_compatible_offline(self):
        c=cat(); now=datetime.now(timezone.utc)
        with patch('socket.socket',side_effect=AssertionError('network')):
            v=s.next_plan(c,state(rows=[obs(c)],recent=['a.example.com']*4,reserved={'a.example.com','d.example.com'}),'AR','FINTECH',5,now)
        self.assertEqual(v['limit'],1);self.assertEqual([i['hostname'] for i in v['items']],['f.example.com']);p.validate_plan(v,c,now)
    def test_older_catalogue_not_current_and_no_retry(self):
        c=cat(); st=state(rows=[obs(c,digest='0'*64)])
        v=s.coverage(c,st); self.assertEqual(v['verified_certificate_domains'],0);self.assertEqual(v['historical_other_catalogue_domains'],1)
        self.assertEqual(v['items'][0]['status'],'PREVIOUS_ATTEMPT_REVIEW_REQUIRED')
    def test_latest_failure_not_positive(self):
        c=cat(); r=obs(c); failed={**r,'state':'TLS_INDETERMINATE','finished_at':'2026-12-09T01:00:00+00:00'}
        self.assertEqual(s.coverage(c,state(rows=[r,failed]))['verified_certificate_domains'],0)
    def test_fail_closed(self):
        c=cat();now=datetime.now(timezone.utc)
        for st,lim in [(state(stopped=True),3),(state(rejected=1),3),(state(recent=['a.example.com']*5),3),(state(),6)]:
            with self.assertRaises(ValueError):s.next_plan(c,st,'AR','FINTECH',lim,now)
    def test_shared_der_counts_once(self):
        c=cat();v=s.coverage(c,state(rows=[obs(c),obs(c,'d.example.com')]))
        self.assertEqual(v['verified_certificate_domains'],2);self.assertEqual(v['unique_verified_certificates'],1)
