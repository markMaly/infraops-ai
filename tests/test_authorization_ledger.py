"""Hermetic replay ledger regression tests."""
from __future__ import annotations

import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from authorization_ledger import AuthorizationLedger


class AuthorizationLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "authorization.db"
        AuthorizationLedger.initialize(self.path)

    def consume(self, approval="a" * 64, provenance="b" * 64, acceptance="c" * 64):
        return AuthorizationLedger(self.path).consume(
            approval_id=approval, provenance_sha256=provenance,
            acceptance_sha256=acceptance,
        )

    def test_restart_and_replay(self):
        self.assertEqual(self.consume(), (True, "authorization_consumed"))
        self.assertEqual(self.consume(), (False, "authorization_already_consumed"))
        self.assertFalse(self.consume(approval="d" * 64)[0])
        self.assertFalse(self.consume(provenance="e" * 64)[0])
        with self.assertRaises(FileExistsError):
            AuthorizationLedger.initialize(self.path)

    def test_concurrent_consumption(self):
        barrier = threading.Barrier(8)
        def attempt(_):
            barrier.wait(timeout=10)
            return self.consume()
        with ThreadPoolExecutor(max_workers=8) as pool:
            outcomes = list(pool.map(attempt, range(8)))
        self.assertEqual(outcomes.count((True, "authorization_consumed")), 1)
        self.assertEqual(outcomes.count((False, "authorization_already_consumed")), 7)

    def test_missing_database_does_not_recreate(self):
        ledger = AuthorizationLedger(self.path)
        self.path.unlink()
        self.assertEqual(ledger.consume(
            approval_id="a" * 64, provenance_sha256="b" * 64,
            acceptance_sha256="c" * 64,
        ), (False, "authorization_ledger_unavailable"))
        self.assertFalse(self.path.exists())

    def test_invalid_schema_is_not_available(self):
        import sqlite3
        from contextlib import closing
        self.assertTrue(AuthorizationLedger(self.path).check_available())
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("DROP TABLE authorization_consumption")
            db.execute(
                "CREATE TABLE authorization_consumption ("
                "approval_id TEXT PRIMARY KEY NOT NULL, "
                "evidence_id TEXT NOT NULL, consumed_at INTEGER NOT NULL)"
            )
            db.commit()
        ledger = AuthorizationLedger(self.path)
        self.assertFalse(ledger.check_available())
        self.assertEqual(self.consume(), (False, "authorization_ledger_unavailable"))

    def test_insecure_file_permissions_rejected(self):
        ledger = AuthorizationLedger(self.path)
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            AuthorizationLedger(self.path)
        self.assertFalse(ledger.check_available())
        self.path.chmod(0o600)
        self.assertTrue(self.consume()[0])

    def test_insecure_directory_rejected(self):
        ledger = AuthorizationLedger(self.path)
        self.path.parent.chmod(0o755)
        try:
            self.assertFalse(ledger.check_available())
            with self.assertRaises(ValueError):
                AuthorizationLedger(self.path)
            with self.assertRaises(ValueError):
                AuthorizationLedger.initialize(self.path.parent / "other.db")
        finally:
            self.path.parent.chmod(0o700)

    def test_replaced_database_rejected_by_existing_instance(self):
        ledger = AuthorizationLedger(self.path)
        self.assertTrue(self.consume()[0])
        self.path.rename(self.path.with_suffix(".original"))
        AuthorizationLedger.initialize(self.path)
        self.assertFalse(ledger.check_available())
        self.assertEqual(ledger.consume(
            approval_id="a" * 64, provenance_sha256="b" * 64,
            acceptance_sha256="c" * 64,
        ), (False, "authorization_ledger_unavailable"))

    def test_symlink_and_hardlink_rejected(self):
        alias = self.path.with_suffix(".alias")
        alias.symlink_to(self.path)
        with self.assertRaises(ValueError):
            AuthorizationLedger(alias)
        alias.unlink()
        import os
        os.link(self.path, alias)
        with self.assertRaises(ValueError):
            AuthorizationLedger(self.path)
        alias.unlink()
        self.assertTrue(AuthorizationLedger(self.path).check_available())

    def test_invalid_identity_does_not_consume(self):
        self.assertFalse(self.consume(approval="invalid")[0])
        self.assertTrue(self.consume()[0])

    def test_distinct_approval_and_evidence(self):
        self.assertTrue(self.consume()[0])
        self.assertTrue(self.consume(approval="d" * 64, acceptance="e" * 64)[0])


if __name__ == "__main__":
    unittest.main()
