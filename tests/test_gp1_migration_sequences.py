import sqlite3
import unittest
from contextlib import closing

import test_m610_migration_validation as baseline
from scripts import m610_migration_validation as validation


class MigrationSequenceTests(unittest.TestCase):
    def setUp(self):
        fixture = baseline.MigrationValidationTests("test_preservation_and_idempotency")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        self.before = fixture.before
        self.after = fixture.after
        for path in (self.before, self.after):
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TABLE history (id INTEGER PRIMARY KEY AUTOINCREMENT, data TEXT)")
                db.execute("INSERT INTO history VALUES (10,'preserved')")
                db.execute("INSERT INTO history VALUES (100,'deleted')")
                db.execute("DELETE FROM history WHERE id=100")

    def change(self, sql):
        with closing(sqlite3.connect(self.after)) as db, db:
            db.execute(sql)

    def test_preserved_high_water_mark(self):
        self.assertEqual(validation.compare(self.before, self.after, repeat=True)["status"], "PASS")

    def test_regression_despite_identical_rows(self):
        self.change("UPDATE sqlite_sequence SET seq=10 WHERE name='history'")
        report = validation.compare(self.before, self.after)
        self.assertIn("sqlite_sequence:regressed", report["errors"])
        self.assertEqual(report["status"], "REVIEW_REQUIRED")

    def test_missing_counter(self):
        self.change("DELETE FROM sqlite_sequence WHERE name='history'")
        self.assertIn("sqlite_sequence:regressed", validation.compare(self.before, self.after)["errors"])

    def test_advance_allowed_only_for_initial_migration(self):
        self.change("UPDATE sqlite_sequence SET seq=101 WHERE name='history'")
        self.assertEqual(validation.compare(self.before, self.after)["status"], "PASS")
        self.assertIn("sqlite_sequence:repeat_changed",
                      validation.compare(self.before, self.after, repeat=True)["errors"])

    def test_invalid_counter(self):
        self.change("UPDATE sqlite_sequence SET seq=-1 WHERE name='history'")
        self.assertEqual(validation.compare(self.before, self.after)["status"], "REVIEW_REQUIRED")
