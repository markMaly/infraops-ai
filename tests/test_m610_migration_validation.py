import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from scripts import m610_migration_validation as validation


class MigrationValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.before=Path(self.temp.name)/"before.db"
        self.after=Path(self.temp.name)/"after.db"
        with closing(sqlite3.connect(self.before)) as db:
            for table in validation.REQUIRED:
                db.execute("CREATE TABLE "+table+"(id INTEGER PRIMARY KEY, data TEXT)")
                db.execute("INSERT INTO "+table+" VALUES (1,'original')")
            db.commit()
        os.chmod(self.before,0o600)
        shutil.copy2(self.before,self.after)

    def change(self,sql):
        with closing(sqlite3.connect(self.after)) as db:
            db.execute(sql)
            db.commit()

    def test_preservation_and_idempotency(self):
        result=validation.compare(self.before,self.after,repeat=True)
        self.assertEqual(result["status"],"PASS")
        self.assertFalse(result["release_authorized"])
        self.assertFalse(result["rollback_authorized"])

    def test_additive_schema_and_rows(self):
        self.change("ALTER TABLE resolver_memory ADD COLUMN extra TEXT")
        self.change("INSERT INTO resolver_memory VALUES (2,'new',NULL)")
        self.assertEqual(validation.compare(self.before,self.after)["status"],"PASS")
        self.assertEqual(validation.compare(self.before,self.after,repeat=True)["status"],"REVIEW_REQUIRED")

    def test_same_count_changed_content(self):
        self.change("UPDATE resolver_memory SET data='changed'")
        result=validation.compare(self.before,self.after)
        self.assertEqual(result["status"],"REVIEW_REQUIRED")
        self.assertEqual(result["tables"]["resolver_memory"]["missing_or_changed"],1)

    def test_deleted_data_and_table(self):
        self.change("DELETE FROM incidents")
        self.change("DROP TABLE resolver_memory")
        result=validation.compare(self.before,self.after)
        self.assertIn("incidents:data_changed",result["errors"])
        self.assertIn("resolver_memory:removed",result["errors"])

    def test_sidecar_and_same_file_rejected(self):
        self.assertEqual(validation.compare(self.before,self.before)["status"],"REVIEW_REQUIRED")
        Path(str(self.after)+"-wal").touch()
        self.assertEqual(validation.compare(self.before,self.after)["status"],"REVIEW_REQUIRED")

    def test_types_and_duplicates(self):
        self.assertNotEqual(validation.row_digest((None,)),validation.row_digest(("",)))
        self.assertNotEqual(validation.row_digest((b"1",)),validation.row_digest(("1",)))
        self.assertNotEqual(validation.row_digest((1,)),validation.row_digest(("1",)))
