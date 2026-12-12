import sqlite3
import tempfile
import unittest
from pathlib import Path

from staging.backup_restore import create_verified_backup, restore_backup, validate_backup


class StagingBackupRestoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.db = self.root / "agent.sqlite"
        with sqlite3.connect(self.db) as db:
            for table in (
                "recovery_reservations(target TEXT)",
                "platform_fences(token INTEGER)",
                "resolver_cases(id TEXT)",
                "recovery_execution_claims(dispatch TEXT)",
                "recovery_execution_journal(seq INTEGER)",
                "lab_multi_step_plans(dispatch TEXT PRIMARY KEY, plan_id TEXT, status TEXT, created REAL)",
                "lab_multi_step_markers(dispatch TEXT, step_id TEXT, status TEXT, observed REAL)",
                "jira_outbox(seq INTEGER)",
            ):
                db.execute(f"CREATE TABLE {table}")
            db.execute(
                "INSERT INTO lab_multi_step_plans VALUES (?,?,?,?)",
                ("a" * 64, "lab-dns-then-app-v1", "completed", 1.0),
            )

    def test_backup_restore_preserves_history_without_later_rows(self):
        backup = create_verified_backup(self.db, self.root / "backups")
        self.assertTrue(validate_backup(backup)["ok"])
        with sqlite3.connect(self.db) as db:
            db.execute(
                "INSERT INTO lab_multi_step_plans VALUES (?,?,?,?)",
                ("b" * 64, "lab-dns-then-app-v1", "completed", 2.0),
            )
        dest = self.root / "restored.sqlite"
        result = restore_backup(backup=backup, destination=dest)
        self.assertEqual(result["status"], "ok")
        with sqlite3.connect(dest) as db:
            rows = {
                r[0]
                for r in db.execute("SELECT dispatch FROM lab_multi_step_plans").fetchall()
            }
        self.assertEqual(rows, {"a" * 64})

    def test_corrupt_backup_rejected(self):
        bad = self.root / "bad.sqlite"
        bad.write_bytes(b"not-a-database")
        self.assertFalse(validate_backup(bad)["ok"])
        result = restore_backup(backup=bad, destination=self.root / "out.sqlite")
        self.assertEqual(result["status"], "rejected")

    def test_missing_safety_table_rejected(self):
        incomplete = self.root / "incomplete.sqlite"
        with sqlite3.connect(incomplete) as db:
            db.execute("CREATE TABLE recovery_reservations(target TEXT)")
        check = validate_backup(incomplete)
        self.assertFalse(check["ok"])
        self.assertEqual(check.get("reason"), "missing_tables")
        self.assertIn("jira_outbox", check.get("missing") or [])

    def test_restore_refuses_overwrite_without_flag(self):
        backup = create_verified_backup(self.db, self.root / "backups")
        dest = self.root / "exists.sqlite"
        dest.write_text("keep", encoding="utf-8")
        result = restore_backup(backup=backup, destination=dest)
        self.assertEqual(result["status"], "rejected")
        self.assertEqual(result.get("reason"), "destination_exists")
        self.assertEqual(dest.read_text(encoding="utf-8"), "keep")


if __name__ == "__main__":
    unittest.main()
