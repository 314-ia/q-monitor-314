import json
import unittest
from datetime import timedelta
from qmonitor import core, monitor, campaign, native_ledger as l, scientific_integration as si
from qmonitor.demo import csv_bytes
import test_document_acquisition as fixture

class DocumentaryMetricsTest(unittest.TestCase):
    def setUp(self):
        self.f=fixture.DocumentAcquisitionTest(); self.f.setUp(); self.addCleanup(self.f.tearDown)
        self.root=self.f.root
        with core.managed_connect(self.root/'research.sqlite3') as db:
            rows=[dict(zip(core.REG_FIELDS,[r['id'],r['name'],r['country'],r['sector'],r['ownership'],r['domain'],r['official_source'],'true',r['subsector']])) for r in db.execute('SELECT * FROM institutions')]
        self.cat=campaign.catalogue(csv_bytes(core.REG_FIELDS,rows))
    def calc(self):
        return si.documentary(self.root,self.cat,l.now()+timedelta(seconds=2))
    def import_doc(self, generic=False, claim='PILOT', approved=True, suffix='first'):
        self.f.text.write_text('PQC pilot described in this document.' if generic else 'Pilot of ML-KEM-768 only. No production deployment.')
        ident=self.f.ingest()['id']; out=self.root/suffix
        kw={'out':out,'claim':claim}
        if generic:kw.update(algorithm='PQC_UNSPECIFIED',function='UNSPECIFIED',end=34)
        self.f.prepare(ident,**kw)
        with core.managed_connect(self.root/'research.sqlite3') as db:
            monitor.enqueue(db,self.root,'document_file','A',(out/'claims.json').read_bytes());job=monitor.process_one(db,self.root)
            self.assertEqual(job['status'],'PENDING_REVIEW')
            eid=db.execute('SELECT max(id) FROM evidence').fetchone()[0]
            if approved:core.review(db,eid,'APPROVED','reviewer','reason')
        return eid,ident
    def test_no_evidence_is_coverage_zero_not_adoption(self):
        o=self.calc()['metrics']['overall']; self.assertEqual(o['documentary_coverage'],{'numerator':0,'denominator':2,'percent':0.0}); self.assertNotIn('adoption',o)
    def test_generic_approved_and_shared_domain_not_propagated(self):
        self.import_doc(generic=True); m=self.calc()['metrics'];o=m['overall'];self.assertEqual(o['with_eligible_documentary_evidence'],1);self.assertEqual(o['claims']['PILOT'],1);self.assertEqual(o['with_named_pqc_algorithm'],0);self.assertEqual(m['strata']['country']['ES']['with_eligible_documentary_evidence'],0)
        with core.managed_connect(self.root/'research.sqlite3') as db:self.assertEqual(core.metrics(db)['summary']['positive'],0)
    def test_pending_then_review_then_revoke(self):
        eid,_=self.import_doc(approved=False);self.assertEqual(self.calc()['metrics']['overall']['with_eligible_documentary_evidence'],0)
        with core.managed_connect(self.root/'research.sqlite3') as db:core.review(db,eid,'APPROVED','reviewer','reason')
        self.assertEqual(self.calc()['metrics']['overall']['with_named_pqc_algorithm'],1)
        with core.managed_connect(self.root/'research.sqlite3') as db:core.review(db,eid,'REJECTED','reviewer','withdrawn')
        self.assertEqual(self.calc()['metrics']['overall']['with_eligible_documentary_evidence'],0)
    def test_policy_changes_fail_closed_for_new_metric(self):
        self.import_doc();self.f.policy['sources']['document_file']['enabled']=False;self.f.save(); r=self.calc();self.assertEqual(r['states']['approved_archive_linked'],1);self.assertEqual(r['states']['metric_policy_unconfirmed'],1);self.assertEqual(r['metrics']['overall']['with_eligible_documentary_evidence'],0)
    def test_overlap_counts_institution_once(self):
        self.import_doc();self.import_doc(generic=True,claim='PLANNED',suffix='second');o=self.calc()['metrics']['overall'];self.assertEqual(o['with_eligible_documentary_evidence'],1);self.assertEqual(o['claims']['PILOT'],1);self.assertEqual(o['claims']['PLANNED'],1)
    def test_generic_forbidden_in_technical_evidence(self):
        ident=self.f.ingest()['id']
        with self.assertRaises(ValueError):self.f.prepare(ident,algorithm='PQC_UNSPECIFIED',function='KEY_ESTABLISHMENT')
        row=dict(zip(core.EV_FIELDS,['A','TLS','KEY_ESTABLISHMENT','PQC_UNSPECIFIED','NEGOTIATED','UNKNOWN',self.f.obs,'LICENSED_DATASET',self.f.ref,'test','test','test']))
        with core.managed_connect(self.root/'research.sqlite3') as db:
            with self.assertRaises(ValueError):core.import_evidence(db,csv_bytes(core.EV_FIELDS,[row]))
    def test_tampered_archive_excluded(self):
        _,ident=self.import_doc();(self.root/'document-acquisition'/ident/'original.txt').write_text('tampered');self.assertEqual(self.calc()['metrics']['overall']['with_eligible_documentary_evidence'],0)
