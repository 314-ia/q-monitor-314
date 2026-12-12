import csv, io, json, sqlite3, unittest
from pathlib import Path
from qmonitor import core, monitor, science, collect
from qmonitor.demo import seed, csv_bytes

class GlobalTest(unittest.TestCase):
    def setUp(self):
        self.db=core.connect(':memory:'); core.init(self.db); monitor.init(self.db); science.init(self.db)
    def tearDown(self): self.db.close()
    def row(self, k='A', country='AR', region='LATAM', domain='sample.org'):
        return dict(zip(core.REG_FIELDS+['Region'],[k,'Fixture '+k,country,'FINTECH','PRIVATE',domain,'','true','',region]))
    def load(self,rows): return core.import_registry(self.db,csv_bytes(core.REG_FIELDS+['Region'],rows))
    def test_regions_and_shared_domains(self):
        self.load([self.row(),self.row('B','ES','EUROPA'),self.row('C','JP','ASIA','other.org')])
        m=core.metrics(self.db); self.assertEqual(m['summary']['n'],3); self.assertEqual(m['unique_domains'],2); self.assertEqual(m['domain_repetitions'],1)
        self.assertEqual(m['shared_domains'],1); self.assertEqual(len(m['matrix']),3); self.assertEqual(len(m['region_matrix']),3)
        self.assertEqual(core.metrics(self.db,region='ASIA')['summary']['n'],1)
        self.assertEqual(science.analyze(self.db,region='EUROPA')['base']['summary']['n'],1)
        self.assertEqual(core.metrics(self.db,country='JP',region='LATAM')['summary']['n'],0)
        self.assertEqual(m['summary']['buckets']['unknown'],3)
    def test_new_country_and_legacy_header(self):
        self.load([self.row('JP-A','JP','ASIA')]); r=self.row('JP-B','JP','ASIA');r.pop('Region')
        core.import_registry(self.db,csv_bytes(core.REG_FIELDS,[r])); self.assertEqual(core.metrics(self.db,region='ASIA')['summary']['n'],2)
    def test_lowercase_header(self):
        r=self.row();r['region']=r.pop('Region');self.assertEqual(core.import_registry(self.db,csv_bytes(core.REG_FIELDS+['region'],[r])),1)
    def test_reject_mismatch_atomic(self):
        with self.assertRaises(ValueError):self.load([self.row(),self.row('B','ES','ASIA')])
        self.assertEqual(core.metrics(self.db)['summary']['n'],0)
    def test_reject_duplicate_region_header(self):
        r=self.row();r['region']='LATAM'
        with self.assertRaises(ValueError):core.import_registry(self.db,csv_bytes(core.REG_FIELDS+['Region','region'],[r]))
    def test_unknown_country(self):
        with self.assertRaises(ValueError):self.load([self.row('B','ZZ','ASIA')])
    def test_shared_domain_not_positive_propagation(self):
        self.load([self.row(),self.row('B','ES','EUROPA')]);from datetime import date
        e=dict(zip(core.EV_FIELDS,['A','WEB','KEY_ESTABLISHMENT','X25519MLKEM768','NEGOTIATED','THIRD_PARTY',core.utc_day().isoformat(),'ACADEMIC_DATASET','fixture','test','license','public web']))
        core.import_evidence(self.db,csv_bytes(core.EV_FIELDS,[e]));core.review(self.db,1,'APPROVED','test','fixture')
        self.assertEqual(core.metrics(self.db)['summary']['positive'],1); self.assertEqual(core.metrics(self.db,region='EUROPA')['summary']['buckets']['unknown'],1)
    def test_migrate_legacy_snapshot(self):
        db=core.connect(':memory:')
        try:
            db.executescript("CREATE TABLE institutions(id TEXT PRIMARY KEY,name TEXT NOT NULL,country TEXT NOT NULL,sector TEXT NOT NULL,ownership TEXT NOT NULL,domain TEXT NOT NULL,official_source TEXT NOT NULL,enabled INTEGER NOT NULL,subsector TEXT NOT NULL); INSERT INTO institutions VALUES('A','Fixture','AR','FINTECH','PRIVATE','sample.org','',1,'');")
            monitor.init(db);cohort=[{'id':'A','domain':'sample.org','country':'AR','sector':'FINTECH','ownership':'PRIVATE'}]; ch=core.digest(cohort); o={'as_of':'2026-01-01','method':'0.1.0/S-0.3.0/0.4.0','cohort_digest':ch,'cohort':cohort,'summary':{'n':1,'positive':0,'rate':0,'buckets':{'unknown':1}},'matrix':{},'outcomes':[]}; h=core.digest(o)
            db.execute('INSERT INTO monitor_snapshots VALUES(NULL,?,?,?,?,?,?)',('2026-01-01',o['as_of'],o['method'],ch,json.dumps(o),h)); db.commit()
            original=tuple(db.execute('SELECT * FROM monitor_snapshots').fetchone());core.init(db);core.init(db)
            self.assertEqual(db.execute('SELECT region FROM institutions').fetchone()[0],'LATAM');self.assertEqual(tuple(db.execute('SELECT * FROM monitor_snapshots').fetchone()),original)
            self.assertTrue(monitor.history(db)[0]['valid']);monitor.capture(db);self.assertIsNone(monitor.history(db)[-1]['delta'])
        finally: db.close()
    def test_catalogue_2683_synthetic(self):
        counts={'ES':206,'MX':193,'AR':178,'IN':172,'CO':161,'PE':128,'GB':125,'CL':123,'DE':122,'CN':116,'FR':112,'UY':106,'MY':104,'IT':102,'AE':99,'RU':94,'SE':88,'KR':87,'DK':86,'PT':82,'AT':82,'FI':61,'QA':56}
        rows=[]; i=0
        for c,n in counts.items():
            for _ in range(n):
                domain=f'site{i%2572}.invalid';rows.append(self.row(str(i),c,core.REGION_DEFAULTS[c],domain));i+=1
        raw=csv_bytes(core.REG_FIELDS+['Region'],rows);p=monitor.registry_preview(self.db,raw)
        self.assertEqual(p['records'],2683);self.assertEqual(p['unique_domains'],2572);self.assertEqual(p['regions'],{'EUROPA':1160,'LATAM':889,'ASIA':634});self.assertEqual(core.metrics(self.db)['summary']['n'],0)
        with self.assertRaises(ValueError):monitor.import_registry(self.db,raw)
        self.assertEqual(monitor.import_registry(self.db,raw,True),2683)
        m=core.metrics(self.db);self.assertEqual(m['summary']['buckets']['unknown'],2683);self.assertEqual(len(m['countries']),23);self.assertEqual(m['domain_repetitions'],111)
    def test_map_geometry_all_current(self):
        paths=json.loads((Path(core.__file__).parent/'static/world_paths.json').read_text()); codes={p['code'] for p in paths}
        self.assertTrue(set(core.REGION_DEFAULTS)<=codes)
    def test_demo_preserved(self):
        seed(self.db); m=core.metrics(self.db);self.assertEqual(m['summary']['n'],672);self.assertEqual(m['summary']['positive'],376);self.assertEqual(len(m['countries']),8)
