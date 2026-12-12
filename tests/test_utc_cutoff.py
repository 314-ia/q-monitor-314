"""Regression: UTC date boundaries must not drop approved evidence."""
import unittest
from datetime import datetime, timezone, date
from unittest.mock import patch
from qmonitor import core, science, collect
from qmonitor.demo import csv_bytes

class UTCBoundaryTest(unittest.TestCase):
    def test_utc_cutoff_and_historical_review(self):
        instant = datetime(2026, 12, 9, 0, 7, tzinfo=timezone.utc)
        with patch.object(core, 'datetime', wraps=datetime) as clock:
            clock.now.return_value = instant
            with core.managed_connect(':memory:') as db:
                core.init(db); science.init(db)
                r = dict(zip(core.REG_FIELDS,['A','Fixture','AR','BANKING','PRIVATE','example.com','','true','']))
                core.import_registry(db,csv_bytes(core.REG_FIELDS,[r]))
                e = dict(zip(core.EV_FIELDS,['A','TLS','KEY_ESTABLISHMENT','X25519MLKEM768','NEGOTIATED','UNKNOWN','2026-12-09','ACADEMIC_DATASET','fixture','fixture','fixture','fixture']))
                core.import_evidence(db,csv_bytes(core.EV_FIELDS,[e]))
                eid = db.execute('SELECT id FROM evidence').fetchone()[0]
                core.review(db,eid,'APPROVED','fixture','fixture')
                self.assertEqual(core.utc_day(),date(2026,12,9))
                self.assertEqual(core.metrics(db)['summary']['positive'],1)
                self.assertEqual(science.analyze(db)['algorithms'][0]['negotiated'],1)
                self.assertEqual(core.metrics(db,as_of='2026-12-08')['summary']['positive'],0)
                e['observed_on']='2026-12-10'
                with self.assertRaises(ValueError):core.import_evidence(db,csv_bytes(core.EV_FIELDS,[e]))
    def test_utc_day_rollover(self):
        with patch.object(core,'datetime',wraps=datetime) as clock:
            clock.now.return_value=datetime(2026,12,8,23,59,59,tzinfo=timezone.utc)
            self.assertEqual(core.utc_day().isoformat(),'2026-12-08')
            clock.now.return_value=datetime(2026,12,9,0,0,0,tzinfo=timezone.utc)
            self.assertEqual(core.utc_day().isoformat(),'2026-12-09')
            clock.now.assert_called_with(timezone.utc)
