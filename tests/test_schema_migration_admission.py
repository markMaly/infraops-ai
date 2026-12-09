"""PR11-AUD-001: version-aware schema admission."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from scripts import schema_migration_admission as admit


class SchemaMigrationAdmissionTests(unittest.TestCase):
    def _db(self, folder, *, with_ledgers=False, stop=True):
        path = Path(folder) / "history.db"
        with sqlite3.connect(path) as db:
            db.execute("CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)")
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": stop, "auto_mode": "safe"}),),
            )
            if with_ledgers:
                db.execute(
                    "CREATE TABLE recovery_execution_claims(dispatch TEXT PRIMARY KEY, incident TEXT, generation INTEGER, target TEXT, fence_token INTEGER, executor_id TEXT, operation TEXT, before_state TEXT, policy_version TEXT, state TEXT, observed REAL)"
                )
                db.execute(
                    "CREATE TABLE recovery_execution_journal(seq INTEGER PRIMARY KEY, dispatch TEXT, state TEXT, observed REAL, detail TEXT)"
                )
        return path

    def test_pre_v237_missing_ledgers_admits_verified_migration(self):
        with tempfile.TemporaryDirectory() as folder:
            db = self._db(folder, with_ledgers=False, stop=True)
            result = admit.admit_upgrade_schema(
                installed_version="2.35",
                candidate_version="2.37",
                database_paths=[db],
            )
        self.assertEqual(result["decision"], "GO")
        self.assertTrue(result["authorized_migration"])
        self.assertEqual(result["databases"][0]["status"], "migration_verified")
        self.assertTrue(result["databases"][0]["migration"]["history_preserved"])

    def test_already_v237_missing_ledgers_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            db = self._db(folder, with_ledgers=False)
            with self.assertRaises(ValueError) as ctx:
                admit.admit_upgrade_schema(
                    installed_version="2.37",
                    candidate_version="2.37",
                    database_paths=[db],
                )
        self.assertIn("missing_v237_safety_ledger", str(ctx.exception))

    def test_partial_ledger_is_corrupt(self):
        with tempfile.TemporaryDirectory() as folder:
            db = self._db(folder, with_ledgers=False)
            with sqlite3.connect(db) as conn:
                conn.execute(
                    "CREATE TABLE recovery_execution_claims(dispatch TEXT PRIMARY KEY, incident TEXT, generation INTEGER, target TEXT, fence_token INTEGER, executor_id TEXT, operation TEXT, before_state TEXT, policy_version TEXT, state TEXT, observed REAL)"
                )
            with self.assertRaises(RuntimeError) as ctx:
                admit.admit_upgrade_schema(
                    installed_version="2.35",
                    candidate_version="2.37",
                    database_paths=[db],
                )
        self.assertIn("partial_v237_ledger_corrupt", str(ctx.exception))

    def test_migration_copy_preserves_engaged_stop(self):
        with tempfile.TemporaryDirectory() as folder:
            db = self._db(folder, with_ledgers=False, stop=True)
            result = admit.admit_upgrade_schema(
                installed_version="2.36",
                candidate_version="2.37",
                database_paths=[db],
            )
            self.assertEqual(result["decision"], "GO")
            # Live DB unchanged (ledgers still missing on live file).
            with sqlite3.connect(db) as conn:
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            self.assertNotIn("recovery_execution_claims", tables)
            self.assertTrue(result["databases"][0]["migration"]["history_preserved"])

    def test_downgrade_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            db = self._db(folder, with_ledgers=True)
            with self.assertRaises(ValueError) as ctx:
                admit.admit_upgrade_schema(
                    installed_version="2.37",
                    candidate_version="2.36",
                    database_paths=[db],
                )
        self.assertIn("downgrade_not_supported", str(ctx.exception))

    def test_pre_v237_candidate_does_not_require_ledgers(self):
        with tempfile.TemporaryDirectory() as folder:
            db = self._db(folder, with_ledgers=False)
            result = admit.admit_upgrade_schema(
                installed_version="2.35",
                candidate_version="2.36",
                database_paths=[db],
            )
        self.assertEqual(result["decision"], "GO")
        self.assertEqual(result["databases"][0]["status"], "pre_v237_schema_ok")
        self.assertFalse(result["authorized_migration"])

    def test_missing_baseline_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "empty.db"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE unrelated(id INTEGER)")
            with self.assertRaises(ValueError) as ctx:
                admit.admit_upgrade_schema(
                    installed_version="2.35",
                    candidate_version="2.37",
                    database_paths=[path],
                )
        self.assertIn("missing_baseline_schema", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
