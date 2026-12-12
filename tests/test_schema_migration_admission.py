"""PR11-AUD-001: version-aware schema admission."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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

    def test_invalid_version_and_empty_databases(self):
        with self.assertRaisesRegex(ValueError, "invalid_application_version"):
            admit.parse_version("2")
        with self.assertRaisesRegex(ValueError, "no_databases"):
            admit.admit_upgrade_schema(
                installed_version="2.35",
                candidate_version="2.37",
                database_paths=[],
            )

    def test_migration_required_without_copy_verification(self):
        with tempfile.TemporaryDirectory() as folder:
            db = self._db(folder, with_ledgers=False)
            result = admit.admit_upgrade_schema(
                installed_version="2.35",
                candidate_version="2.37",
                database_paths=[db],
                verify_migration_copy=False,
            )
        self.assertEqual(result["decision"], "GO")
        self.assertTrue(result["authorized_migration"])
        self.assertEqual(result["databases"][0]["status"], "migration_required")

    def test_ledgers_already_present_on_pre_v237_install(self):
        with tempfile.TemporaryDirectory() as folder:
            db = self._db(folder, with_ledgers=True)
            result = admit.admit_upgrade_schema(
                installed_version="2.36",
                candidate_version="2.37",
                database_paths=[db],
            )
        self.assertEqual(result["decision"], "GO")
        self.assertTrue(result["authorized_migration"])
        self.assertEqual(result["databases"][0]["status"], "ledgers_already_present")

    def test_current_schema_ok_when_already_on_v237(self):
        with tempfile.TemporaryDirectory() as folder:
            db = self._db(folder, with_ledgers=True)
            result = admit.admit_upgrade_schema(
                installed_version="2.37",
                candidate_version="2.37",
                database_paths=[db],
            )
        self.assertEqual(result["databases"][0]["status"], "current_schema_ok")
        self.assertFalse(result["authorized_migration"])

    def test_invalid_settings_and_missing_database(self):
        with tempfile.TemporaryDirectory() as folder:
            missing = Path(folder) / "missing.db"
            with self.assertRaisesRegex(ValueError, "database_missing"):
                admit.inspect_database(missing)
            db = self._db(folder, with_ledgers=False)
            with sqlite3.connect(db) as conn:
                conn.execute("UPDATE resolver_settings SET data='not-json' WHERE id=1")
            with self.assertRaisesRegex(ValueError, "resolver_settings_invalid_json"):
                admit.inspect_database(db)

    def test_verify_history_preserved_guards(self):
        before = {
            "tables": ["resolver_settings", "evidence"],
            "settings_ok": True,
            "emergency_stop": True,
        }
        with self.assertRaisesRegex(RuntimeError, "migration_lost_tables"):
            admit.verify_history_preserved(before, {"tables": ["resolver_settings"], "settings_ok": True, "emergency_stop": True})
        with self.assertRaisesRegex(RuntimeError, "migration_lost_resolver_settings"):
            admit.verify_history_preserved(before, {"tables": before["tables"], "settings_ok": False, "emergency_stop": True})
        with self.assertRaisesRegex(RuntimeError, "migration_cleared_emergency_stop"):
            admit.verify_history_preserved(before, {"tables": before["tables"], "settings_ok": True, "emergency_stop": False})

    def test_enroll_idempotent_and_partial_corrupt(self):
        with tempfile.TemporaryDirectory() as folder:
            db = self._db(folder, with_ledgers=False)
            first = admit.enroll_v237_ledgers_on_copy(db)
            self.assertTrue(first["created"])
            second = admit.enroll_v237_ledgers_on_copy(db)
            self.assertEqual(second["created"], [])
            with sqlite3.connect(db) as conn:
                conn.execute("DROP TABLE recovery_execution_journal")
            with self.assertRaisesRegex(RuntimeError, "partial_v237_ledger_corrupt"):
                admit.enroll_v237_ledgers_on_copy(db)

    def test_enroll_rolls_back_both_ledgers_if_second_create_fails(self):
        """Live enrollment must not leave claims without journal (Codex P2)."""
        with tempfile.TemporaryDirectory() as folder:
            db = self._db(folder, with_ledgers=False)
            real_connect = sqlite3.connect

            class _FailJournalConn:
                """Proxy: sqlite3.Connection.execute is read-only on 3.12+."""

                def __init__(self, conn):
                    self._conn = conn

                def execute(self, sql, parameters=(), /):
                    if isinstance(sql, str) and "CREATE TABLE recovery_execution_journal" in sql:
                        raise sqlite3.OperationalError("simulated journal create failure")
                    if parameters == ():
                        return self._conn.execute(sql)
                    return self._conn.execute(sql, parameters)

                def __enter__(self):
                    self._conn.__enter__()
                    return self

                def __exit__(self, *exc):
                    return self._conn.__exit__(*exc)

                def close(self):
                    return self._conn.close()

            def connect_fail_journal(*args, **kwargs):
                return _FailJournalConn(real_connect(*args, **kwargs))

            with mock.patch.object(admit.sqlite3, "connect", connect_fail_journal):
                with self.assertRaisesRegex(sqlite3.OperationalError, "simulated journal create failure"):
                    admit.enroll_v237_ledgers(db)
            snap = admit.inspect_database(db)
            self.assertEqual(snap["present_v237_ledgers"], [])
            self.assertEqual(
                snap["missing_v237_ledgers"],
                ["recovery_execution_claims", "recovery_execution_journal"],
            )
            # Retry succeeds after the transient failure.
            created = admit.enroll_v237_ledgers(db)
            self.assertEqual(
                set(created["created"]),
                {"recovery_execution_claims", "recovery_execution_journal"},
            )

    def test_empty_legacy_resolver_settings_admits_v233_to_v237(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "history.db"
            with sqlite3.connect(path) as db:
                db.execute(
                    "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
                )
                db.execute("CREATE TABLE evidence(id INTEGER PRIMARY KEY)")
            snap = admit.inspect_database(path)
            self.assertTrue(snap["settings_empty"])
            self.assertFalse(snap["settings_ok"])
            self.assertEqual(snap["settings_row_count"], 0)
            result = admit.admit_upgrade_schema(
                installed_version="2.33",
                candidate_version="2.37",
                database_paths=[path],
            )
            self.assertEqual(result["decision"], "GO")
            self.assertTrue(result["authorized_migration"])
            mig = result["databases"][0]["migration"]
            self.assertTrue(mig["settings_initialized"])
            self.assertIs(mig["after_emergency_stop"], False)
            # Live DB unchanged by admission copy verification.
            live = admit.inspect_database(path)
            self.assertTrue(live["settings_empty"])
            applied = admit.apply_authorized_schema_migration(path)
            self.assertEqual(applied["settings"]["action"], "initialized")
            after = admit.inspect_database(path)
            self.assertTrue(after["settings_ok"])
            self.assertFalse(after["settings_empty"])
            self.assertIs(after["emergency_stop"], False)
            self.assertEqual(after["missing_v237_ledgers"], [])

    def test_empty_settings_rejected_when_already_on_v237(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "history.db"
            with sqlite3.connect(path) as db:
                db.execute(
                    "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
                )
            with self.assertRaisesRegex(ValueError, "resolver_settings_empty_on_v237"):
                admit.admit_upgrade_schema(
                    installed_version="2.37",
                    candidate_version="2.37",
                    database_paths=[path],
                )

    def test_initialize_never_clears_engaged_stop(self):
        with tempfile.TemporaryDirectory() as folder:
            db = self._db(folder, with_ledgers=False, stop=True)
            out = admit.initialize_legacy_resolver_settings(db)
            self.assertEqual(out["action"], "unchanged")
            self.assertTrue(out["emergency_stop"])
            with sqlite3.connect(db) as conn:
                raw = conn.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()[0]
            self.assertTrue(json.loads(raw)["emergency_stop"])


if __name__ == "__main__":
    unittest.main()
