"""PR5/PR6-AUD-009: restored DB must not authorize replay against live target ledger."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from staging import recovery_target as target
from staging.backup_restore import create_verified_backup, restore_backup


class RestoreReplayProtectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        # Agent-side history DB with required tables.
        self.agent_db = self.root / "agent.sqlite"
        import sqlite3

        with sqlite3.connect(self.agent_db) as db:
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

        self.prev = {
            "DATA": target.DATA,
            "DB_FILE": target.DB_FILE,
            "RESOURCE_ID": target.RESOURCE_ID,
            "STORAGE": dict(target.STORAGE),
        }
        target.DATA = self.root / "target"
        target.DB_FILE = target.DATA / "target.sqlite"
        target.RESOURCE_ID = "recovery-target:restore-test"
        target.STORAGE = {"ok": False, "reason": "uninitialized"}
        target.init_storage()

    def tearDown(self):
        target.DATA = self.prev["DATA"]
        target.DB_FILE = self.prev["DB_FILE"]
        target.RESOURCE_ID = self.prev["RESOURCE_ID"]
        target.STORAGE = self.prev["STORAGE"]

    def test_restore_does_not_roll_back_external_replay_ledger(self):
        dispatch = "d" * 64
        self.assertEqual(target.mutate(action="fail", dispatch=dispatch)["status"], "applied")
        before = target.observe()["mutation_count"]

        backup = create_verified_backup(self.agent_db, self.root / "backups")
        # Advance agent history after backup.
        import sqlite3

        with sqlite3.connect(self.agent_db) as db:
            db.execute(
                "INSERT INTO lab_multi_step_plans VALUES (?,?,?,?)",
                ("e" * 64, "lab-dns-then-app-v1", "completed", 2.0),
            )
        restored = self.root / "restored.sqlite"
        self.assertEqual(restore_backup(backup=backup, destination=restored)["status"], "ok")

        # External target ledger retained; original dispatch still blocked.
        replay = target.mutate(action="heal", dispatch=dispatch)
        self.assertEqual(replay["status"], "replay_blocked")
        self.assertEqual(replay["writes"], 0)
        self.assertEqual(target.observe()["mutation_count"], before)


if __name__ == "__main__":
    unittest.main()
