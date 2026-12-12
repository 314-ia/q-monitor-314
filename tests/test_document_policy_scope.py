import json
import unittest
from qmonitor import core, document_acquisition as doc
import test_documentary_metrics as fixture

class DocumentaryPolicyScopeTest(unittest.TestCase):
    def setUp(self):
        self.f=fixture.DocumentaryMetricsTest();self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.root=self.f.root
        _,self.ident=self.f.import_doc()
        self.store=self.root/'document-acquisition'
        self.ph=doc.show(self.root,self.ident)['policy_sha256']
        self.snapshot=self.store/'policies'/(self.ph+'.json')
        self.p=self.f.f.policy['sources']['document_file']
    def count(self): return self.f.calc()['metrics']['overall']['with_eligible_documentary_evidence']
    def save(self):self.f.f.save()
    def test_scope_widening(self):
        self.p['countries'].append('ES');self.p['allowed_source_hosts'].append('other.example.com');self.save();self.assertEqual(self.count(),1)
    def test_unrelated_source_change(self):
        self.f.f.policy['sources']['ct_file']={'enabled':False};self.save();self.assertEqual(self.count(),1)
    def test_removal(self):
        self.p['countries']=['ES'];self.save();self.assertEqual(self.count(),0)
        self.p['countries']=['AR'];self.p['allowed_source_hosts']=['other.example.com'];self.save();self.assertEqual(self.count(),0)
    def test_changed_terms(self):
        for k in ('license_ref','legal_ref','approved_by','valid_until'):
            old=self.p[k];self.p[k]='2020-01-01' if k=='valid_until' else 'different';self.save();self.assertEqual(self.count(),0);self.p[k]=old
    def test_tampered_snapshot(self):
        self.snapshot.write_text('{}');self.p['countries'].append('ES');self.save();self.assertEqual(self.count(),0)
    def test_legacy_preservation(self):
        self.snapshot.unlink();self.assertEqual(self.count(),1)
        with self.assertRaises(ValueError):doc.snapshot_current(self.root,self.ident)
        self.assertEqual(doc.snapshot_current(self.root,self.ident,True)['policy_sha256'],self.ph)
        self.p['countries'].append('ES');self.save();self.assertEqual(self.count(),1)
    def test_legacy_without_original_policy(self):
        self.snapshot.unlink();self.p['countries'].append('ES');self.save();self.assertEqual(self.count(),0)
        with self.assertRaises(ValueError):doc.snapshot_current(self.root,self.ident,True)
    def test_review_revocation_still_blocks(self):
        self.p['countries'].append('ES');self.save()
        with core.managed_connect(self.root/'research.sqlite3') as db:
            eid=db.execute('SELECT id FROM evidence').fetchone()[0];core.review(db,eid,'REJECTED','reviewer','withdrawn')
        self.assertEqual(self.count(),0)
    def test_snapshot_symlink(self):
        self.snapshot.unlink();target=self.root/'copy.json';target.write_text(json.dumps(self.f.f.policy));self.snapshot.symlink_to(target)
        self.p['countries'].append('ES');self.save();self.assertEqual(self.count(),0)
