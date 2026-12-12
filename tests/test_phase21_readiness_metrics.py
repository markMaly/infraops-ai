"""Phase XXI: readiness snapshot + Prometheus metrics; no false auto-recovery claim."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from resolver.readiness_observability import build_ready_snapshot, render_prometheus_metrics


class Phase21ReadinessMetricsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p21-ready-")
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "agent.sqlite"
        self.db.touch()
        os.chmod(self.db, 0o600)
        with sqlite3.connect(self.db) as db:
            db.executescript(
                """
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL);
                CREATE TABLE recovery_execution_claims(
                    dispatch TEXT PRIMARY KEY, state TEXT, executor_id TEXT, observed REAL);
                CREATE TABLE resolver_heartbeat(
                    worker TEXT PRIMARY KEY, status TEXT, updated REAL, errors INTEGER);
                CREATE TABLE jira_outbox(
                    id INTEGER PRIMARY KEY, incident TEXT, generation INTEGER,
                    action TEXT, payload TEXT, status TEXT, observed REAL);
                """
            )
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"auto_mode": "full", "emergency_stop": False}),),
            )
            db.execute(
                "INSERT INTO resolver_heartbeat VALUES ('resolver','ok',1.0,0)"
            )

    def test_ops_blocked_never_claims_auto_recovery(self):
        snap = build_ready_snapshot(
            database=self.db,
            stop_active=True,
            trusted_database=True,
        )
        self.assertTrue(snap["ops_blocked"])
        self.assertFalse(snap["auto_recovery_available"])
        self.assertFalse(snap["production_writes_authorized"])

        text = render_prometheus_metrics(snap)
        self.assertIn("infraops_auto_recovery_available 0", text)
        self.assertIn("infraops_ops_blocked 1", text)
        self.assertIn("infraops_emergency_stop 1", text)

    def test_verifying_and_jira_backlog_surface(self):
        with sqlite3.connect(self.db) as db:
            db.execute(
                "INSERT INTO recovery_execution_claims VALUES ('a'*64,'verifying','exec',1.0)".replace(
                    "'a'*64", "'" + ("a" * 64) + "'"
                )
            )
            db.execute(
                "INSERT INTO jira_outbox(incident,generation,action,payload,status,observed) VALUES (?,?,?,?,?,?)",
                ("INC-1", 1, "resolve", "{}", "pending", 1.0),
            )
        snap = build_ready_snapshot(
            database=self.db,
            stop_active=False,
            trusted_database=True,
        )
        self.assertEqual(snap["verifying_pending_claims"], 1)
        self.assertEqual(snap["jira_backlog"], 1)
        self.assertTrue(snap["ops_blocked"])
        self.assertFalse(snap["auto_recovery_available"])
        text = render_prometheus_metrics(snap)
        self.assertIn("infraops_verifying_pending_claims 1", text)
        self.assertIn("infraops_jira_backlog 1", text)
        self.assertIn('infraops_worker_healthy{worker="resolver"} 1', text)


if __name__ == "__main__":
    unittest.main()
