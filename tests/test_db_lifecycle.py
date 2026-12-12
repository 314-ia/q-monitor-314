import sqlite3
import tempfile
import unittest
from pathlib import Path
from qmonitor import core


class DatabaseLifecycleTest(unittest.TestCase):
    def test_commit_and_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'test.sqlite3'
            with core.managed_connect(path) as db:
                db.execute('CREATE TABLE sample (value INTEGER)')
                db.execute('INSERT INTO sample VALUES (1)')
            with self.assertRaises(sqlite3.ProgrammingError):
                db.execute('SELECT 1')
            with core.managed_connect(path) as check:
                self.assertEqual(check.execute('SELECT value FROM sample').fetchone()[0], 1)

    def test_rollback_and_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'test.sqlite3'
            with core.managed_connect(path) as setup:
                setup.execute('CREATE TABLE sample (value INTEGER)')
            with self.assertRaisesRegex(RuntimeError, 'rollback'):
                with core.managed_connect(path) as db:
                    db.execute('INSERT INTO sample VALUES (1)')
                    raise RuntimeError('rollback')
            with self.assertRaises(sqlite3.ProgrammingError):
                db.execute('SELECT 1')
            with core.managed_connect(path) as check:
                self.assertEqual(check.execute('SELECT count(*) FROM sample').fetchone()[0], 0)
