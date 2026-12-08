"""Verified closure is acknowledgement-only; unverified never becomes resolved."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class IncidentClosureAckTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        data = Path(self.tmp.name)
        self.env = patch.dict(
            os.environ,
            {
                "INFRAOPS_STAGING": "1",
                "INFRAOPS_STAGING_DATA": str(data),
                "INFRAOPS_AGENT_STOP_DATABASE": str(data / "agent.sqlite"),
                "INFRAOPS_EXECUTOR_STOP_FILE": str(data / "stop"),
                "INFRAOPS_AGENT_DATABASE_UID": "0",
            },
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        import importlib
        import staging.agent_entrypoint as agent

        importlib.reload(agent)
        self.agent = agent
        agent.ensure_layout()
        agent.init_database()
        self.dispatch = "b" * 64
        with agent.closing(agent.sqlite3.connect(agent.DB)) as db, db:
            db.execute(
                """INSERT INTO resolver_cases
                   (id,generation,phase,grafana,attempts,fingerprint,recurrence,jira)
                   VALUES (?,?,?,?,?,?,?,?)""",
                ("INC-CLOSE", 1, "resolved", "resolved", 1, "fp", 0, "OPS-9"),
            )
            db.execute(
                "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
                ("service:staging-app", "INC-CLOSE", 1, self.dispatch, "completed"),
            )
            db.execute(
                """INSERT INTO recovery_verification
                   (resource,dispatch,generation,source,observed,observed_state,expected_state,outcome)
                   VALUES (?,?,?,?,?,?,?,?)""",
                (
                    "service:staging-app",
                    self.dispatch,
                    1,
                    "staging_http_probe",
                    1000.0,
                    "healthy",
                    "healthy",
                    "passed",
                ),
            )

    def test_verified_ack_and_unverified_rejection(self):
        ok = self.agent.close_incident(
            {"incident": "INC-CLOSE", "generation": 1, "dispatch": self.dispatch}
        )
        self.assertEqual(ok["status"], "already_resolved")
        self.assertEqual(ok["classification"], "verified_automatic_repair_ack")
        bad = self.agent.close_incident(
            {"incident": "INC-CLOSE", "generation": 1, "dispatch": "a" * 64}
        )
        self.assertEqual(bad["status"], "rejected")
        self.assertEqual(bad["reason"], "unresolved_reservation")
        with self.agent.closing(self.agent.sqlite3.connect(self.agent.DB)) as db:
            learning = db.execute("SELECT COUNT(*) FROM staging_learning").fetchone()[0]
            phase = db.execute(
                "SELECT phase FROM resolver_cases WHERE id=? AND generation=?",
                ("INC-CLOSE", 1),
            ).fetchone()[0]
        self.assertEqual(learning, 0)
        self.assertEqual(phase, "resolved")

    def test_forged_verification_and_generation_mismatch(self):
        with self.agent.closing(self.agent.sqlite3.connect(self.agent.DB)) as db, db:
            db.execute(
                "UPDATE recovery_verification SET outcome=? WHERE dispatch=?",
                ("failed", self.dispatch),
            )
        forged = self.agent.close_incident(
            {"incident": "INC-CLOSE", "generation": 1, "dispatch": self.dispatch}
        )
        self.assertEqual(forged["status"], "rejected")
        self.assertEqual(forged["reason"], "invalid_verification")
        wrong_gen = self.agent.close_incident(
            {"incident": "INC-CLOSE", "generation": 9, "dispatch": self.dispatch}
        )
        self.assertEqual(wrong_gen["status"], "rejected")
        self.assertEqual(wrong_gen["reason"], "not_verified_resolved")


if __name__ == "__main__":
    unittest.main()
