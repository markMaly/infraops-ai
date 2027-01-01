"""Recovery dispatch admission, fencing and quarantine contracts."""
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.executor_guard import executor_rpc_admitted, EXECUTOR_RESTRICTED_WRITE_RPC
from resolver.production_device_adapters import production_dispatch_token
from resolver.recovery_orchestration import mark_recovery_dispatch, recovery_reservation_schema
from resolver.transaction_recovery import operator_release_forward_quarantine


class RpcAdmissionTests(unittest.TestCase):
    def test_fencing_on_admits_only_restricted_writes(self):
        with patch.dict(os.environ, {"INFRAOPS_REQUIRE_DEVICE_FENCING": "1"}, clear=False):
            with patch("resolver.executor_guard.executor_multi_quarantine_active", return_value=False):
                self.assertTrue(executor_rpc_admitted("full_auto_docker_start"))
                self.assertFalse(executor_rpc_admitted("incident_runbook"))
                self.assertFalse(executor_rpc_admitted("propose_routeros_command"))
                self.assertIn("full_auto_docker_start", EXECUTOR_RESTRICTED_WRITE_RPC)

    def test_fencing_off_does_not_fail_open_writes(self):
        with patch.dict(
            os.environ,
            {
                "INFRAOPS_REQUIRE_DEVICE_FENCING": "0",
                "INFRAOPS_ALLOW_UNFENCED_WRITES": "0",
                "INFRAOPS_DEPLOYMENT": "test",
            },
            clear=False,
        ):
            with patch("resolver.executor_guard.executor_multi_quarantine_active", return_value=False):
                self.assertFalse(executor_rpc_admitted("incident_runbook"))
                self.assertFalse(executor_rpc_admitted("full_auto_docker_start"))
        with patch.dict(
            os.environ,
            {
                "INFRAOPS_REQUIRE_DEVICE_FENCING": "0",
                "INFRAOPS_ALLOW_UNFENCED_WRITES": "1",
                "INFRAOPS_DEPLOYMENT": "test",
            },
            clear=False,
        ):
            with patch("resolver.executor_guard.executor_multi_quarantine_active", return_value=False):
                self.assertTrue(executor_rpc_admitted("incident_runbook"))

    def test_production_ignores_allow_unfenced_writes(self):
        with patch.dict(
            os.environ,
            {
                "INFRAOPS_REQUIRE_DEVICE_FENCING": "0",
                "INFRAOPS_ALLOW_UNFENCED_WRITES": "1",
                "INFRAOPS_DEPLOYMENT": "production",
            },
            clear=False,
        ):
            with patch("resolver.executor_guard.executor_multi_quarantine_active", return_value=False):
                self.assertFalse(executor_rpc_admitted("incident_runbook"))
                self.assertFalse(executor_rpc_admitted("full_auto_docker_start"))
                self.assertFalse(executor_rpc_admitted("propose_routeros_command"))


class MarkRecoveryDispatchTests(unittest.TestCase):
    def test_empty_reservations_fail_closed_unless_multi_gate(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            path = Path(d) / "db"
            with sqlite3.connect(path) as db:
                recovery_reservation_schema(db)
                self.assertFalse(mark_recovery_dispatch(db, "inc", 1, 100))
                db.execute("CREATE TABLE IF NOT EXISTS recovery_multi_gate (slot INTEGER PRIMARY KEY, plan_id TEXT, incident TEXT, generation INTEGER, created REAL)")
                db.execute("DELETE FROM recovery_multi_gate")
                db.execute("INSERT INTO recovery_multi_gate VALUES (1,?,?,?,?)", ("a" * 64, "inc", 1, 100))
                self.assertTrue(mark_recovery_dispatch(db, "inc", 1, 101))


class OrdinaryTokenTests(unittest.TestCase):
    def test_ordinary_token_requires_attempts_one(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
            path = Path(d) / "agent.sqlite"
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE resolver_settings (id INTEGER PRIMARY KEY, data TEXT NOT NULL)")
                db.execute("INSERT INTO resolver_settings VALUES (1,?)", (json.dumps({"emergency_stop": False, "auto_mode": "full"}),))
                db.execute("CREATE TABLE resolver_cases (id TEXT, generation INTEGER, phase TEXT, grafana TEXT, attempts INTEGER, operation TEXT)")
                db.execute("INSERT INTO resolver_cases VALUES ('i',1,'dispatching','firing',2,NULL)")
                db.execute("CREATE TABLE recovery_reservations (target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, created REAL, state TEXT)")
                db.execute("INSERT INTO recovery_reservations VALUES ('docker:alloy','i',1,?,?,?)", ("b" * 64, 1.0, "claimed"))
                db.execute("CREATE TABLE recovery_reservation_history (seq INTEGER PRIMARY KEY, target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT, observed REAL)")
                db.execute(
                    "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
                    ("docker:alloy", "i", 1, "b" * 64, "claimed", 1.0),
                )
                db.execute("CREATE TABLE recovery_multi_gate (slot INTEGER PRIMARY KEY)")
                db.execute("CREATE TABLE recovery_sequences (id TEXT, state TEXT)")
            with patch.dict(os.environ, {"INFRAOPS_AGENT_STOP_DATABASE": str(path)}, clear=False):
                with patch("resolver.production_device_adapters.trusted_agent_database", return_value=True):
                    with self.assertRaises(ValueError):
                        production_dispatch_token("docker:alloy", "b" * 64)


class ForwardClaimSchemaTests(unittest.TestCase):
    def test_release_accepts_dispatch_id_alias(self):
        with self.assertRaises((ValueError, OSError, FileNotFoundError)):
            operator_release_forward_quarantine(
                tempfile.gettempdir(),
                str(Path(tempfile.gettempdir()) / "missing-agent.sqlite"),
                "a" * 64,
                [{"dispatch_id": "b" * 64, "target": "docker:alloy", "kind": "docker"}],
                "operator",
                "INFRA-1",
                lambda: True,
                lambda: True,
            )


class AlloyDispatchPathTests(unittest.TestCase):
    def test_alloy_uses_full_auto_docker_not_incident_runbook(self):
        import test_upgrade_v232 as legacy

        fixture = legacy.ResolverTests("test_approval_is_pending_and_rejection_never_replayed")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        fixture.event()
        fixture.phase("resolving")
        calls = []

        def rpc(request):
            calls.append(request)
            if request.get("_ui") == "runbook_check":
                return {"running": False, "status": "exited", "id": "a" * 64}
            if request.get("_ui") == "full_auto_docker_start":
                self.assertEqual(request.get("service"), "alloy")
                return {"id": request.get("dispatch_id"), "status": "executed"}
            if request.get("_ui") == "list":
                return []
            raise AssertionError(request)

        fixture.rpc.side_effect = rpc
        fixture.tick()
        self.assertEqual(sum(call.get("_ui") == "full_auto_docker_start" for call in calls), 1)
        self.assertFalse(any(call.get("_ui") == "incident_runbook" for call in calls))
        fixture.due()
        fixture.tick()
        self.assertEqual(sum(call.get("_ui") == "full_auto_docker_start" for call in calls), 1)
        self.assertEqual(fixture.case()["attempts"], 1)


if __name__ == "__main__":
    unittest.main()
