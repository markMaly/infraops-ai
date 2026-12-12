import json
import sqlite3
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

from resolver.recovery_authority import (
    LAB_ROLLBACK_CONTRACTS,
    MANDATORY_GATES,
    WRITE_PATH_INVENTORY,
    assert_write_allowed,
    authorize_transport_write,
    lab_multi_step_plans,
    lab_rollback_contracts,
    require_write_authority,
    write_path_call_graph,
    write_path_inventory,
)
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS


class RecoveryAuthorityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        self.db_path = Path(tmp.name) / "agent.sqlite"
        self.dispatch = "a" * 64
        self.target = "service:nuc"
        with sqlite3.connect(self.db_path) as db:
            db.executescript(
                """
                CREATE TABLE recovery_reservations(
                    target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT
                );
                CREATE TABLE recovery_reservation_history(
                    seq INTEGER PRIMARY KEY, target TEXT, incident TEXT, generation INTEGER,
                    dispatch TEXT, state TEXT, observed REAL
                );
                CREATE TABLE resolver_cases(
                    id TEXT, generation INTEGER, phase TEXT, grafana TEXT, attempts INTEGER
                );
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT);
                INSERT INTO recovery_reservations VALUES ('service:nuc','inc-1',1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','claimed');
                INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed)
                    VALUES ('service:nuc','inc-1',1,'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','claimed',1000);
                INSERT INTO resolver_cases VALUES ('inc-1',1,'dispatching','firing',1);
                INSERT INTO resolver_settings VALUES (1, '{"emergency_stop": false, "auto_mode": "full"}');
                """
            )

    def evidence(self, now=1000):
        return (
            {
                "independent": True,
                "observed": now,
                "source": "local_reader",
                "device": "nuc",
            },
            {
                "ok": True,
                "observed": now,
                "source": "trusted_probe",
                "device": "nuc",
            },
        )

    def base(self, **overrides):
        management, dependency = self.evidence(overrides.get("now", 1000))
        params = dict(
            path_id="systemd.service_start",
            operation_class="automatic",
            dispatch=self.dispatch,
            target=self.target,
            database=str(self.db_path),
            before_state={"ActiveState": "inactive", "InvocationID": "inv-1"},
            operation="start",
            platform_fence_token=1,
            enrolled_operations=("start",),
            management_evidence=management,
            dependency_evidence=dependency,
            now=1000,
        )
        params.update(overrides)
        return params

    def authority_stack(self, *, stop=False, trusted=True):
        stack = ExitStack()
        stack.enter_context(patch("resolver.recovery_authority.unified_executor_stop_active", return_value=stop))
        stack.enter_context(patch("resolver.recovery_authority.trusted_agent_database", return_value=trusted))
        return stack

    def test_inventory_and_call_graph(self):
        channels = {row["channel"] for row in write_path_inventory()}
        self.assertIn("systemd", channels)
        self.assertIn("docker", channels)
        graph = write_path_call_graph()
        self.assertEqual(graph["boundary"], "resolver.recovery_authority.require_write_authority")
        self.assertTrue(graph["final_transports"])
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})
        self.assertTrue(lab_rollback_contracts())
        self.assertTrue(lab_multi_step_plans())
        for contract in LAB_ROLLBACK_CONTRACTS.values():
            self.assertFalse(contract["production_enrolled"])
        self.assertGreaterEqual(len(MANDATORY_GATES), 14)

    def test_allowed_when_ledger_authorizes(self):
        with self.authority_stack():
            decision = require_write_authority(**self.base())
        self.assertTrue(decision["allowed"])
        self.assertEqual(decision["missing"], [])
        self.assertTrue(decision["production_authorized"])

    def test_lab_never_production_authorized_on_production_path(self):
        with self.authority_stack(), patch.dict("os.environ", {"INFRAOPS_STAGING": "1"}, clear=False):
            decision = require_write_authority(**self.base(operation_class="lab"))
        self.assertTrue(decision["allowed"])
        self.assertFalse(decision["production_authorized"])

    def test_stop_and_missing_reservation_fail_closed(self):
        with self.authority_stack(stop=True):
            decision = require_write_authority(**self.base())
        self.assertFalse(decision["allowed"])
        self.assertIn("emergency_stop_clear", decision["missing"])

        with sqlite3.connect(self.db_path) as db:
            db.execute("DELETE FROM recovery_reservations")
        with self.authority_stack():
            decision = require_write_authority(**self.base())
        self.assertFalse(decision["allowed"])
        self.assertIn("reservation_ownership", decision["missing"])

    def test_rejects_caller_booleans_and_invalid_fence_token(self):
        with self.authority_stack():
            decision = require_write_authority(**self.base(platform_fence_token=True))
        self.assertFalse(decision["allowed"])
        self.assertIn("platform_fencing", decision["missing"])
        with self.authority_stack():
            decision = require_write_authority(**self.base(management_evidence={"independent": True}))
        self.assertFalse(decision["allowed"])
        self.assertIn("independent_management_path", decision["missing"])

    def test_rejects_missing_enrollment_and_flag_only_evidence(self):
        with self.authority_stack():
            decision = require_write_authority(**self.base(enrolled_operations=None))
        self.assertFalse(decision["allowed"])
        self.assertIn("approved_operation_contract", decision["missing"])
        with self.authority_stack():
            decision = require_write_authority(
                **self.base(
                    management_evidence={"independent": True, "observed": 1000},
                    dependency_evidence={"ok": True, "observed": 1000},
                )
            )
        self.assertFalse(decision["allowed"])
        self.assertIn("independent_management_path", decision["missing"])

    def test_read_only_never_authorizes_mutation(self):
        with self.authority_stack():
            decision = require_write_authority(**self.base(operation_class="read_only"))
        self.assertFalse(decision["allowed"])
        self.assertEqual(decision["reason"], "read_only_not_writable")

    def test_rejects_wrong_fence_target_binding(self):
        with sqlite3.connect(self.db_path) as db:
            db.execute(
                "UPDATE recovery_reservation_history SET target=? WHERE dispatch=?",
                ("service:other", self.dispatch),
            )
        with self.authority_stack():
            decision = require_write_authority(**self.base())
        self.assertFalse(decision["allowed"])
        self.assertIn("platform_fencing", decision["missing"])

    def test_authorize_transport_write_rechecks_stop(self):
        management, dependency = self.evidence()
        with patch("resolver.recovery_authority.unified_executor_stop_active", return_value=True):
            decision = authorize_transport_write(
                path_id="systemd.service_start",
                operation_class="automatic",
                dispatch=self.dispatch,
                target=self.target,
                before_state={"ActiveState": "inactive"},
                operation="start",
                platform_fence_token=1,
                management_evidence=management,
                dependency_evidence=dependency,
                database=str(self.db_path),
                now=1000,
            )
        self.assertFalse(decision["allowed"])
        self.assertEqual(decision["reason"], "emergency_stop")

    def test_unknown_path_denied(self):
        with self.authority_stack():
            self.assertFalse(require_write_authority(**self.base(path_id="not.a.path"))["allowed"])
            with self.assertRaises(PermissionError):
                assert_write_allowed(**self.base(dispatch="zz"))

    def test_inventory_path_ids_require_authority_matrix(self):
        path_ids = [
            "routeros.access_enable",
            "cloudflare.tunnel_start",
            "qnap.enrolled_maintenance",
            "plex.enrolled_maintenance",
            "smarthome.fibaro_maintenance",
            "technitium.service_start",
            "remote.malachov_agent",
            "dns.service_recovery",
        ]
        inventory = {row["id"] for row in WRITE_PATH_INVENTORY}
        for path_id in path_ids:
            self.assertIn(path_id, inventory)
            with self.authority_stack(stop=True):
                decision = require_write_authority(**self.base(path_id=path_id, operation="apply" if "maintenance" in path_id else "start"))
            self.assertFalse(decision["allowed"])


if __name__ == "__main__":
    unittest.main()

