import unittest
from contextlib import ExitStack
from unittest.mock import patch

from resolver.recovery_authority import (
    LAB_ROLLBACK_CONTRACTS,
    MANDATORY_GATES,
    WRITE_PATH_INVENTORY,
    assert_write_allowed,
    lab_multi_step_plans,
    lab_rollback_contracts,
    require_write_authority,
    write_path_inventory,
)
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS


class RecoveryAuthorityTests(unittest.TestCase):
    def base(self, **overrides):
        params = dict(
            path_id="systemd.service_start",
            dispatch="a" * 64,
            target="service:nuc",
            database="/var/lib/infraops/agent.sqlite",
            before_state={"ActiveState": "inactive", "InvocationID": "inv-1"},
            operation="start",
            platform_fence_ok=True,
            dependency_ok=True,
            management_path_ok=True,
            budget_ok=True,
            cooldown_ok=True,
            contract_ok=True,
            incident="inc-1",
            generation=1,
        )
        params.update(overrides)
        return params

    def test_inventory_covers_required_channels(self):
        channels = {row["channel"] for row in write_path_inventory()}
        for required in (
            "api", "ssh", "routeros", "systemd", "docker", "qnap", "fibaro",
            "remote_agent", "rollback", "forward_recovery", "multi_step", "ui",
            "scheduled", "ai", "operator", "dns",
        ):
            self.assertIn(required, channels)
        self.assertEqual(len(WRITE_PATH_INVENTORY), len({row["id"] for row in WRITE_PATH_INVENTORY}))
        self.assertGreaterEqual(len(MANDATORY_GATES), 12)

    def test_production_registries_remain_empty(self):
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})
        self.assertTrue(lab_rollback_contracts())
        self.assertTrue(lab_multi_step_plans())
        for contract in LAB_ROLLBACK_CONTRACTS.values():
            self.assertFalse(contract["production_enrolled"])

    def authority_stack(self, *, stop=False, trusted=True, distributed=False, forward=False):
        stack = ExitStack()
        stack.enter_context(patch("resolver.recovery_authority.unified_executor_stop_active", return_value=stop))
        stack.enter_context(patch("resolver.recovery_authority.executor_stop_active", return_value=stop))
        stack.enter_context(patch("resolver.recovery_authority.trusted_agent_database", return_value=trusted))
        stack.enter_context(
            patch(
                "resolver.recovery_authority.read_quarantine_gates",
                return_value={
                    "distributed_quarantine_clear": distributed is False,
                    "forward_quarantine_clear": forward is False,
                },
            )
        )
        return stack

    def test_allowed_when_all_gates_pass(self):
        with self.authority_stack():
            decision = require_write_authority(**self.base())
        self.assertTrue(decision["allowed"])
        self.assertEqual(decision["missing"], [])

    def test_each_mandatory_gate_fails_closed(self):
        cases = [
            ("emergency_stop_clear", {"stop": True}),
            ("trusted_database", {"trusted": False}),
            ("distributed_quarantine_clear", {"distributed": True}),
            ("forward_quarantine_clear", {"forward": True}),
            ("resource_identity", {"target": ""}),
            ("incident_generation", {"generation": 0}),
            ("recovery_budget", {"budget_ok": False}),
            ("cooldown", {"cooldown_ok": False}),
            ("approved_operation_contract", {"contract_ok": False}),
            ("dependency_protection", {"dependency_ok": False}),
            ("expected_before_state", {"before_state": {}}),
            ("independent_management_path", {"management_path_ok": False}),
            ("platform_fencing", {"platform_fence_ok": False}),
        ]
        for gate, knobs in cases:
            with self.subTest(gate=gate):
                param_keys = {"target", "generation", "before_state", "budget_ok", "cooldown_ok",
                              "contract_ok", "dependency_ok", "management_path_ok", "platform_fence_ok"}
                params = self.base(**{k: v for k, v in knobs.items() if k in param_keys})
                with self.authority_stack(
                    stop=knobs.get("stop", False),
                    trusted=knobs.get("trusted", True),
                    distributed=knobs.get("distributed", False),
                    forward=knobs.get("forward", False),
                ):
                    decision = require_write_authority(**params)
                    self.assertFalse(decision["allowed"])
                    self.assertIn(gate, decision.get("missing", []))
                    with self.assertRaises(PermissionError):
                        assert_write_allowed(**params)

    def test_unknown_path_and_invalid_dispatch_denied(self):
        with self.authority_stack():
            self.assertFalse(require_write_authority(**self.base(path_id="not.a.path"))["allowed"])
            self.assertFalse(require_write_authority(**self.base(dispatch="zz"))["allowed"])


if __name__ == "__main__":
    unittest.main()
