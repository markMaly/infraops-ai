"""Recovery authorization fails closed without permitted mutations."""
from __future__ import annotations

from contextlib import closing
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver import mode1_runtime_registration as mode1
from resolver import software_rollback_contracts as contracts
from resolver.root_cause import multi_app_correlation_plan
from resolver.readiness_observability import build_ready_snapshot
from resolver.adapter_priority import adapter_priority_snapshot


class RecoveryAuthorizationBoundaryTests(unittest.TestCase):
    def test_emergency_stop_blocks_multi_step(self):
        mutations = []
        plan = contracts.SOFTWARE_MULTI_STEP_SPECS["dns-then-app-start-v1"]
        steps = [
            (lambda: mutations.append("step") or {"status": "verified", "outcome": "verified"})
            for _ in plan["steps"]
        ]
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            os.chmod(base, 0o700)
            ledger = str((base / "ledger.sqlite").resolve())
            fence = base / "fence.sqlite"
            fence.touch()
            os.chmod(fence, 0o600)
            out = contracts.execute_software_multi_step(
                plan_name="dns-then-app-start-v1",
                steps=steps,
                stop_clear=lambda: False,
                ledger_database=ledger,
                plan_id="a" * 64,
                incident="INC-NEG",
                generation=1,
                fence_database=str(fence.resolve()),
            )
        self.assertEqual(out.get("reason"), "emergency_stop")
        self.assertEqual(mutations, [])

    def test_mode1_without_enrollment_db_blocks(self):
        out = mode1.execute_mode1_enrolled_recovery(enrollment_database=None)
        self.assertEqual(out["reason"], "enrollment_database_required")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def test_correlation_never_authorizes_mutations(self):
        cases = [
            dict(id="p", device="core", started=1, grafana="firing", phase="resolving", generation=1, next_at=1),
            dict(id="c", device="app", started=2, grafana="firing", phase="diagnosing", generation=1, next_at=2),
        ]
        plan = multi_app_correlation_plan(cases, {"app": ["core"]}, now=10)
        self.assertEqual(plan["authorized_mutations"], [])
        self.assertFalse(plan["restart_all_downstream"])

    def test_ready_never_authorizes_writes_when_quarantined(self):
        with tempfile.TemporaryDirectory() as folder:
            db = Path(folder) / "db.sqlite"
            db.touch()
            os.chmod(db, 0o600)
            import sqlite3
            import json

            with closing(sqlite3.connect(db)) as conn, conn:
                conn.execute("CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT)")
                conn.execute(
                    "INSERT INTO resolver_settings VALUES (1,?)",
                    (json.dumps({"auto_mode": "full"}),),
                )
                conn.execute(
                    "CREATE TABLE recovery_execution_claims(dispatch TEXT PRIMARY KEY, state TEXT, executor_id TEXT, observed REAL)"
                )
                conn.execute(
                    "INSERT INTO recovery_execution_claims VALUES (?,?,?,?)",
                    ("b" * 64, "quarantined", "x", 1.0),
                )
            snap = build_ready_snapshot(database=db, stop_active=False, trusted_database=True)
            self.assertTrue(snap["ops_blocked"])
            self.assertFalse(snap["auto_recovery_available"])
            self.assertFalse(snap["production_writes_authorized"])

    def test_adapter_priority_keeps_physical_blocked_and_registries_empty(self):
        snap = adapter_priority_snapshot()
        self.assertFalse(snap["physical_writes_authorized"])
        self.assertTrue(snap["production_rollback_adapters_empty"])
        self.assertTrue(snap["production_multi_step_plans_empty"])
        self.assertFalse(any(a.get("invented_endpoints") for a in snap["adapters"]))
        self.assertEqual(snap["priority"][0], "systemd")
        # INT-004 inserts loki after grafana_prometheus; mikrotik stays after cloudflare_tunnel.
        self.assertEqual(snap["priority"][5], "cloudflare_tunnel")
        self.assertEqual(snap["priority"][6], "mikrotik")
        self.assertIn("ubuntu_nuc", snap["priority"])
        self.assertIn("loki", snap["priority"])
        self.assertLess(snap["priority"].index("ubuntu_nuc"), snap["priority"].index("raspberry_pi"))
        self.assertIn("malachov", snap["priority"])
        self.assertEqual(snap["priority"][-1], "malachov")


if __name__ == "__main__":
    unittest.main()
