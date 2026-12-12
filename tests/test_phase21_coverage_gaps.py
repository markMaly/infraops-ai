"""Phase XXI: meaningful coverage for readiness/correlation/mode1/discovery gaps."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver import mode1_runtime_registration as mode1
from resolver import readiness_observability as ready
from resolver.root_cause import first_write_deferred_for_storm, storm_parent_links, upstream_wait_seconds
from resolver.root_cause_discovery import (
    discover_root_causes,
    root_cause_discovery_collect,
    root_cause_discovery_enrollment,
    root_cause_discovery_snapshot,
)


class Phase21CoverageGapTests(unittest.TestCase):
    def test_ready_defaults_and_enrollment_jira_delivery(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "agent.sqlite"
            db.touch()
            os.chmod(db, 0o600)
            with sqlite3.connect(db) as conn:
                conn.executescript(
                    """
                    CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT);
                    CREATE TABLE enrollments(id INTEGER PRIMARY KEY, status TEXT);
                    CREATE TABLE jira_delivery(incident TEXT, generation INTEGER, state TEXT, issue_key TEXT, updated REAL);
                    CREATE TABLE resolver_heartbeat(worker TEXT PRIMARY KEY, status TEXT, updated REAL, errors INTEGER);
                    """
                )
                conn.execute(
                    "INSERT INTO resolver_settings VALUES (1,?)",
                    (json.dumps({"auto_mode": "observe"}),),
                )
                conn.execute("INSERT INTO enrollments VALUES (1,'enrolled')")
                conn.execute(
                    "INSERT INTO jira_delivery VALUES ('INC',1,'uncertain','OPS-1',1.0)"
                )
                conn.execute("INSERT INTO resolver_heartbeat VALUES ('w','error',1.0,2)")
            with patch.dict(os.environ, {"INFRAOPS_DEPLOYED_COMMIT": "a" * 40}, clear=False):
                snap = ready.build_ready_snapshot(
                    database=db, stop_active=False, trusted_database=True
                )
            self.assertEqual(snap["enrollment_active"], 1)
            self.assertEqual(snap["jira_backlog"], 1)
            self.assertEqual(snap["workers_ok"], False)
            self.assertEqual(snap["deployed_release"], "a" * 40)
            self.assertTrue(snap["ops_blocked"])
            self.assertFalse(snap["auto_recovery_available"])
            with self.assertRaises(ValueError):
                ready.render_prometheus_metrics("bad")

    def test_ready_stop_and_trust_defaults(self):
        with patch(
            "resolver.executor_guard.unified_executor_stop_active", return_value=True
        ), patch(
            "resolver.executor_guard.trusted_agent_database", side_effect=RuntimeError("x")
        ):
            snap = ready.build_ready_snapshot(database="/tmp/missing-phase21.sqlite")
            self.assertTrue(snap["unified_stop_active"])
            self.assertFalse(snap["trusted_database"])
            self.assertFalse(snap["auto_recovery_available"])

    def test_first_write_deferred_and_storm_edges(self):
        cases = [
            dict(id="p", device="core", started=1, grafana="firing", phase="resolving", generation=1),
            dict(id="c", device="app", started=2, grafana="firing", phase="diagnosing", generation=1, attempts=0, operation=None),
        ]
        links = storm_parent_links(
            {"c": [dict(incident="p", generation=1, device="core")]},
            cases,
        )
        self.assertIn("c", links)
        self.assertFalse(links["c"]["suppress_child"])
        wait = first_write_deferred_for_storm(
            dict(cases[1], phase="resolving", grafana="firing", started=100),
            links,
            [dict(active_repair=True)],
            now=110,
        )
        self.assertGreater(wait, 0)
        self.assertEqual(
            first_write_deferred_for_storm(dict(cases[1], attempts=1), links, [dict(active_repair=True)], 110),
            0,
        )
        self.assertEqual(upstream_wait_seconds(dict(phase="diagnosing", grafana="firing", started=1, attempts=0, operation=None), [dict(active_repair=True)], 10), 0)

    def test_mode1_unknown_plan_and_missing_device(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            os.chmod(base, 0o700)
            enroll_db = base / "enroll.sqlite"
            enroll_db.touch()
            os.chmod(enroll_db, 0o600)
            rejected = mode1.register_isolated_multi_step_plan(
                enrollment_database=enroll_db,
                acceptance_path=str(base / "missing.json"),
                expected_release_commit_sha="a" * 40,
                expected_artifact_sha256="b" * 64,
                expected_device_id="app1",
                expected_plan_name="not-a-real-plan",
            )
            self.assertEqual(rejected.get("reason"), "unknown_multi_step_plan")
            blocked = mode1.execute_mode1_enrolled_multi_step(
                enrollment_database=enroll_db,
                plan_name="dns-then-app-start-v1",
                steps=[],
                stop_clear=lambda: True,
                ledger_database=str((base / "ledger.sqlite").resolve()),
                plan_id="c" * 64,
                incident="INC",
                generation=1,
            )
            self.assertEqual(blocked.get("reason"), "device_id_required")
            blocked2 = mode1.execute_mode1_enrolled_recovery(
                enrollment_database=enroll_db,
                rollback_on_failure=True,
                transport=None,
            )
            self.assertEqual(blocked2.get("reason"), "transport_required")

    def test_discovery_enrollment_collect_snapshot(self):
        with self.assertRaises(ValueError):
            root_cause_discovery_enrollment([{"incident_id": "x"}])
        with self.assertRaises(ValueError):
            root_cause_discovery_enrollment(
                [{"incident_id": "a", "device": "d", "symptom": "s"}, {"incident_id": "a", "device": "d2", "symptom": "s2"}]
            )
        enrollment = [{"incident_id": "app", "device": "app1", "symptom": "down", "site_id": "bernolakovo"}]
        cases = [
            dict(id="core", device="core", started=100, grafana="firing", phase="diagnosing", generation=1),
            dict(id="app", device="app1", started=110, grafana="firing", phase="diagnosing", generation=1),
        ]
        deps = {"app1": ["core"]}
        evidence = {
            "app": {
                "metrics": {"local_failure": True},
                "topology": {},
                "logs": [],
                "config_changes": [{"change": "x"}],
                "history": [],
                "jira": [],
            }
        }
        with tempfile.TemporaryDirectory() as folder:
            db = str((Path(folder) / "disc.sqlite").resolve())
            Path(db).touch()
            os.chmod(db, 0o600)
            now = time.time()
            collected = root_cause_discovery_collect(db, enrollment, cases, deps, evidence, now=now)
            self.assertIn("discoveries", collected)
            self.assertFalse(collected["restart_all_downstream"])
            snap = root_cause_discovery_snapshot(db, now=now + 1)
            self.assertFalse(snap["restart_all_downstream"])
            self.assertEqual(snap["authority"], "none")
            # Conflicting topology devices → investigation_required
            conflict = discover_root_causes(
                enrollment,
                cases,
                deps,
                {
                    "app": {
                        "topology": {"upstream_failed": True, "upstream_device": "other"},
                        "metrics": {"local_failure": True},
                    }
                },
                now=130,
            )
            self.assertTrue(conflict["discoveries"][0]["conflict"])


if __name__ == "__main__":
    unittest.main()
