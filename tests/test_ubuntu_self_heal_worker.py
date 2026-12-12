import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.ubuntu_self_heal_worker import (
    budget_remaining,
    cooldown_ok,
    evaluate_once,
    observe_heartbeat_age,
    record_event,
    unresolved_external_writes,
)


class UbuntuSelfHealWorkerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "agent.sqlite"
        with sqlite3.connect(self.db) as db:
            db.execute(
                "CREATE TABLE resolver_heartbeat(worker TEXT PRIMARY KEY, status TEXT, updated REAL, errors INTEGER)"
            )
            db.execute("INSERT INTO resolver_heartbeat VALUES ('incident','ok',1000,0)")

    def test_observe_heartbeat_age(self):
        self.assertEqual(observe_heartbeat_age(self.db, now=1090), 90)

    def test_evaluate_requires_feature_and_failures(self):
        with patch.dict(os.environ, {"INFRAOPS_UBUNTU_SELF_HEAL": "0"}, clear=False):
            denied = evaluate_once(
                self.db,
                unit="infraops-agent.service",
                dispatch="a" * 64,
                now=1200,
                service_active_state="failed",
            )
        self.assertFalse(denied["authorized"])
        self.assertEqual(denied["reason"], "feature_disabled")

        with patch.dict(os.environ, {"INFRAOPS_UBUNTU_SELF_HEAL": "1"}, clear=False):
            for _ in range(3):
                record_event(self.db, "infraops-agent.service", "failure", now=1190)
            ok = evaluate_once(
                self.db,
                unit="infraops-agent.service",
                dispatch="b" * 64,
                now=1200,
                service_active_state="failed",
            )
        self.assertTrue(ok["authorized"])
        self.assertEqual(budget_remaining(self.db, "infraops-agent.service", now=1200), 1)
        self.assertFalse(cooldown_ok(self.db, "infraops-agent.service", now=1201))

    def test_unresolved_writes_block(self):
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE repair_transactions(dispatch_id TEXT, state TEXT, updated REAL)")
            db.execute("INSERT INTO repair_transactions VALUES ('x','uncertain',1)")
        self.assertTrue(unresolved_external_writes(self.db))
        with patch.dict(os.environ, {"INFRAOPS_UBUNTU_SELF_HEAL": "1"}, clear=False):
            for _ in range(3):
                record_event(self.db, "infraops-agent.service", "failure", now=1190)
            denied = evaluate_once(
                self.db,
                unit="infraops-agent.service",
                dispatch="c" * 64,
                now=1200,
                service_active_state="failed",
            )
        self.assertEqual(denied["reason"], "unresolved_writes")
