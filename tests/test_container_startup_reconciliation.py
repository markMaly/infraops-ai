"""Regression coverage for the disposable package image fixture."""
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from resolver.execution_admission import reconcile_orphaned_claims
from scripts.v2381_prod_container_e2e import FIXTURE_SQL, _create_fixture_database, _startup_reconciled


class StartupReconciliationTests(unittest.TestCase):
    def test_seed_supports_restart(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "history.db"
            _create_fixture_database(path)
            for identity in ("initial", "restart"):
                result = reconcile_orphaned_claims(path, startup_instance_id=identity)
                self.assertEqual(result["status"], "ok")
                with closing(sqlite3.connect(path)) as db:
                    owner = db.execute("SELECT instance_id FROM recovery_startup_lock WHERE id=1").fetchone()
                    self.assertEqual(owner, (identity,))

    def test_partial_ledger_stays_blocked(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root) / "history.db"
            path.touch(mode=0o600)
            with closing(sqlite3.connect(path)) as db:
                db.executescript(FIXTURE_SQL.read_text(encoding="utf-8"))
            with self.assertRaises(FileExistsError):
                _create_fixture_database(path)
            with self.assertRaisesRegex(RuntimeError, "missing_safety_ledger:recovery_execution_journal"):
                reconcile_orphaned_claims(path, startup_instance_id="partial")
            with closing(sqlite3.connect(path)) as db:
                self.assertIsNone(db.execute(
                    "SELECT name FROM sqlite_master WHERE name='recovery_execution_journal'"
                ).fetchone())

    def test_listening_alone_is_insufficient(self):
        healthy = "startup_reconciliation ok\nagent_listening 127.0.0.1:8090"
        self.assertTrue(_startup_reconciled(healthy))
        for output in ("", "agent_listening 127.0.0.1:8090", "startup_reconciliation rejected",
                       "startup_reconciliation_failed RuntimeError\n" + healthy,
                       "startup_reconciliation ok_extra", healthy + "\n" + healthy):
            self.assertFalse(_startup_reconciled(output))
