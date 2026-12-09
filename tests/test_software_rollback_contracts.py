"""PR11-AUD-010: software contracts complete; production registries stay empty."""
from __future__ import annotations

import unittest

from resolver import software_rollback_contracts as contracts
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


class SoftwareRollbackContractTests(unittest.TestCase):
    def test_registries_remain_empty(self):
        status = contracts.enrollment_status()
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})
        self.assertTrue(status["production_rollback_registry_empty"])
        self.assertTrue(status["production_multi_step_registry_empty"])
        self.assertFalse(status["automatic_recovery_authorized"])
        self.assertIn("systemd-enrolled-start:v1", status["software_contracts"])
        self.assertIn("docker-enrolled-start:v1", status["software_contracts"])
        self.assertIn("app-config-property:v1", status["software_contracts"])
        self.assertIn("dns-then-app-start-v1", status["software_multi_step_plans"])

    def test_systemd_apply_and_rollback(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "started_by": None}

        def read():
            return dict(state)

        def start(dispatch):
            state.update({"ActiveState": "active", "InvocationID": "inv-1", "started_by": dispatch})
            return True

        def stop(dispatch):
            if state.get("started_by") != dispatch:
                return False
            state.update({"ActiveState": "inactive", "InvocationID": "inv-stop", "started_by": None})
            return True

        journal = []
        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=read,
            start=start,
            stop_if_ours=stop,
        )
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch="a" * 64,
            stop_clear=lambda: True,
            journal=lambda **kwargs: journal.append(kwargs),
            fence_token="fence-1",
        )
        self.assertEqual(result["status"], "rolled_back")
        self.assertFalse(result["production_enrolled"])
        self.assertEqual(len(journal), 2)
        self.assertEqual(state["ActiveState"], "inactive")

    def test_docker_apply_and_rollback(self):
        state = {"Id": "0" * 64, "State": "exited", "started_by": None}

        def read():
            return dict(state)

        def start(dispatch):
            state.update({"Id": "b" * 64, "State": "running", "started_by": dispatch})
            return True

        def stop(dispatch):
            if state.get("started_by") != dispatch:
                return False
            state.update({"State": "exited", "started_by": None})
            return True

        transport = contracts.DockerStartTransport(
            "infraops-ai-agent",
            read_state=read,
            start=start,
            stop_if_ours=stop,
        )
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch="c" * 64,
            stop_clear=lambda: True,
            journal=lambda **kwargs: None,
            fence_token="fence-docker",
        )
        self.assertEqual(result["status"], "rolled_back")

    def test_config_property_apply_and_rollback(self):
        state = {"property": "feature_flag", "value": "off", "changed_by": None}
        previous = {"value": None}

        def read():
            return dict(state)

        def apply(dispatch, new_value):
            previous["value"] = state["value"]
            state.update({"value": new_value, "changed_by": dispatch})
            return True

        def restore(dispatch, expected_current):
            if state["value"] != expected_current or state["changed_by"] != dispatch:
                return False
            state.update({"value": previous["value"], "changed_by": None})
            return True

        transport = contracts.ConfigPropertyTransport(
            "feature_flag",
            read_state=read,
            apply_value=apply,
            restore_value=restore,
        )
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch="d" * 64,
            stop_clear=lambda: True,
            journal=lambda **kwargs: None,
            fence_token="fence-cfg",
            new_value="on",
        )
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(state["value"], "off")

    def test_emergency_stop_blocks(self):
        transport = contracts.SystemdStartTransport(
            "app.service",
            read_state=lambda: {"ActiveState": "inactive", "InvocationID": "x", "started_by": None},
            start=lambda _d: True,
            stop_if_ours=lambda _d: True,
        )
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch="e" * 64,
            stop_clear=lambda: False,
            journal=lambda **kwargs: None,
            fence_token="fence",
        )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["reason"], "emergency_stop")
        self.assertEqual(result["outcome"], "blocked")

    def test_durable_marker_and_independent_verify(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "started_by": None}
        markers = []

        def read():
            return dict(state)

        def start(dispatch):
            state.update({"ActiveState": "active", "InvocationID": "inv-1", "started_by": dispatch})
            return True

        def stop(dispatch):
            state.update({"ActiveState": "inactive", "InvocationID": "inv-stop", "started_by": None})
            return True

        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=read,
            start=start,
            stop_if_ours=stop,
        )
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch="f" * 64,
            stop_clear=lambda: True,
            journal=lambda **kwargs: None,
            fence_token="fence-durable",
            durable_marker=markers.append,
            independent_verify=lambda after: after.get("ActiveState") == "active",
        )
        self.assertEqual(result["outcome"], "rolled_back")
        self.assertGreaterEqual(len(markers), 2)
        self.assertEqual(markers[0]["phase"], "claimed")

    def test_multi_step_unenrolled_executable(self):
        def observe():
            return {"status": "verified", "outcome": "verified"}

        def mutate():
            return {"status": "rolled_back", "outcome": "rolled_back"}

        result = contracts.execute_software_multi_step(
            plan_name="dns-then-app-start-v1",
            steps=[observe, mutate],
            stop_clear=lambda: True,
        )
        self.assertEqual(result["status"], "verified")
        self.assertFalse(result["production_enrolled"])

    def test_conflict_when_state_unchanged(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "started_by": None}

        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=lambda _d: True,  # claims success but does not mutate
            stop_if_ours=lambda _d: True,
        )
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch="a" * 64,
            stop_clear=lambda: True,
            journal=lambda **kwargs: None,
            fence_token="fence-conflict",
        )
        self.assertEqual(result["outcome"], "conflict")
        self.assertEqual(result["reason"], "state_unchanged")

    def test_uncertain_when_independent_verify_fails(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "started_by": None}

        def start(dispatch):
            state.update({"ActiveState": "active", "InvocationID": "inv-1", "started_by": dispatch})
            return True

        def stop(_dispatch):
            state.update({"ActiveState": "inactive", "InvocationID": "inv-stop", "started_by": None})
            return True

        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=start,
            stop_if_ours=stop,
        )
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch="b" * 64,
            stop_clear=lambda: True,
            journal=lambda **kwargs: None,
            fence_token="fence-uncertain",
            independent_verify=lambda _after: False,
        )
        self.assertEqual(result["outcome"], "uncertain")
        self.assertEqual(result["reason"], "independent_verify")

    def test_multi_step_unknown_plan_not_enrolled(self):
        result = contracts.execute_software_multi_step(
            plan_name="not-a-plan",
            steps=[],
            stop_clear=lambda: True,
        )
        self.assertEqual(result["status"], "not_enrolled")
        self.assertFalse(result["production_enrolled"])

    def test_multi_step_stop_blocks(self):
        result = contracts.execute_software_multi_step(
            plan_name="dns-then-app-start-v1",
            steps=[lambda: {"status": "verified", "outcome": "verified"}, lambda: {"status": "rolled_back", "outcome": "rolled_back"}],
            stop_clear=lambda: False,
        )
        self.assertEqual(result["outcome"], "blocked")


if __name__ == "__main__":
    unittest.main()
