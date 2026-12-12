import os
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from scripts import m610_migration_validation as validation


class CompleteMigrationInventoryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.before = Path(tmp.name) / "before.db"
        self.after = Path(tmp.name) / "after.db"
        with closing(sqlite3.connect(self.before)) as db, db:
            for table in validation.REQUIRED:
                db.execute("CREATE TABLE " + table + " (id INTEGER PRIMARY KEY, data TEXT)")
                db.execute("INSERT INTO " + table + " VALUES (1, 'fixture')")
            db.execute("CREATE TABLE future_integration_memory (id INTEGER PRIMARY KEY, evidence BLOB)")
            db.execute("INSERT INTO future_integration_memory VALUES (1, ?)", (b"private-fixture",))
        os.chmod(self.before, 0o600)
        shutil.copy2(self.before, self.after)

    def change(self, path, sql):
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(sql)

    def test_unlisted_table_preserved(self):
        result = validation.compare(self.before, self.after)
        self.assertEqual(result["status"], "PASS")
        self.assertEqual(result["tables"]["future_integration_memory"]["before"], 1)
        self.assertFalse(result["release_authorized"])

    def test_unlisted_table_removed(self):
        self.change(self.after, "DROP TABLE future_integration_memory")
        result = validation.compare(self.before, self.after)
        self.assertEqual(result["status"], "REVIEW_REQUIRED")
        self.assertIn("future_integration_memory:removed", result["errors"])

    def test_unlisted_data_changed(self):
        self.change(self.after, "UPDATE future_integration_memory SET evidence=x'00'")
        result = validation.compare(self.before, self.after)
        self.assertEqual(result["status"], "REVIEW_REQUIRED")
        self.assertIn("future_integration_memory:data_changed", result["errors"])
        self.assertNotIn("private-fixture", str(result))

    def test_incomplete_original_baseline(self):
        self.change(self.before, "DROP TABLE resolver_memory")
        result = validation.compare(self.before, self.after)
        self.assertEqual(result["status"], "REVIEW_REQUIRED")
        self.assertIn("resolver_memory:missing_required_before", result["errors"])
        self.assertFalse(result["rollback_authorized"])
