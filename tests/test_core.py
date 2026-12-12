import unittest,sqlite3
from datetime import date,timedelta
from qmonitor import core
from qmonitor.demo import csv_bytes,seed
class TestCore(unittest.TestCase):
    def setUp(self):
        self.db=core.connect(':memory:'); core.init(self.db)
        self.reg=dict(zip(core.REG_FIELDS,['A','Sample','AR','FINTECH','PRIVATE','sample.example','','true','PAYMENTS']))
        core.import_registry(self.db,csv_bytes(core.REG_FIELDS,[self.reg]))
    def tearDown(self): self.db.close()
    def add(self,alg='X25519MLKEM768',claim='NEGOTIATED',attr='THIRD_PARTY',days=0,src='ACADEMIC_DATASET',function='KEY_ESTABLISHMENT',approve=True):
        e=dict(zip(core.EV_FIELDS,['A','WEB',function,alg,claim,attr,(core.utc_day()-timedelta(days=days)).isoformat(),src,'record','sample excerpt','license reference','public endpoint only']))
        result=core.import_evidence(self.db,csv_bytes(core.EV_FIELDS,[e])); eid=self.db.execute('SELECT max(id) FROM evidence').fetchone()[0]
        if approve: core.review(self.db,eid,'APPROVED','test','verified fixture')
        return result,eid
    def summary(self):return core.metrics(self.db)['summary']
    def test_unknown(self): self.assertEqual(self.summary()['buckets']['unknown'],1)
    def test_pending(self): self.add(approve=False); self.assertEqual(self.summary()['positive'],0)
    def test_negotiated(self): self.add(); self.assertEqual(self.summary()['rate'],100); self.assertEqual(self.summary()['buckets']['third_party'],1)
    def test_supported_not_positive(self):self.add(claim='SUPPORTED'); self.assertEqual(self.summary()['positive'],0); self.assertEqual(self.summary()['supported'],1)
    def test_report_not_positive(self):self.add(claim='DEPLOYMENT_REPORTED',src='OFFICIAL_DOCUMENT');self.assertEqual(self.summary()['reported'],1);self.assertEqual(self.summary()['positive'],0)
    def test_classical_not_pqc(self): self.add(alg='X25519');self.assertEqual(self.summary()['positive'],0)
    def test_unknown_attribution(self):self.add(attr='UNKNOWN');self.assertEqual(self.summary()['buckets']['unattributed'],1)
    def test_conflict(self):self.add();self.add(alg='NONE',claim='NOT_OBSERVED');self.assertEqual(self.summary()['conflict'],1);self.assertEqual(self.summary()['positive'],0)
    def test_expired(self): self.add(days=91);self.assertEqual(self.summary()['positive'],0)
    def test_superseded(self): self.add(days=1);self.add(alg='NONE',claim='NOT_OBSERVED');self.assertEqual(self.summary()['buckets']['not_observed'],1)
    def test_revocation(self): _,eid=self.add();core.review(self.db,eid,'REJECTED','test','withdrawn');self.assertEqual(self.summary()['positive'],0)
    def test_duplicate(self): self.add();r,_=self.add();self.assertEqual(r,(0,1))
    def test_bad_source(self):
        with self.assertRaises(ValueError): self.add(src='OFFICIAL_DOCUMENT')
    def test_filter(self):self.add();self.assertIsNone(core.metrics(self.db,'ES')['summary']['rate'])
    def test_export_suppresses(self):self.add();self.assertIn('AR,FINTECH,'+core.utc_day().isoformat()+',0.1.0,SUPPRESSED,,,',core.export_aggregate(self.db))
    def test_snapshot(self):self.add(); h=core.snapshot(self.db);self.assertEqual(len(h),64)
    def test_atomic_bad_registry(self):
        valid={**self.reg,'institution_id':'B'}; invalid={**self.reg,'institution_id':'C','country':'ZZ'}
        with self.assertRaises(ValueError):core.import_registry(self.db,csv_bytes(core.REG_FIELDS,[valid,invalid]))
        self.assertEqual(self.db.execute('SELECT count(*) FROM institutions').fetchone()[0],1)
    def test_demo(self):
        db=core.connect(':memory:');core.init(db);seed(db);self.assertEqual(core.metrics(db)['summary']['n'],672);db.close()
if __name__=='__main__': unittest.main()
