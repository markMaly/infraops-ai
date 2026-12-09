"""Software contracts: typed recovery + empty production registries."""
from __future__ import annotations

import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from resolver import software_rollback_contracts as contracts
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver.software_rollback_contracts import TypedMutationResult


def _fence(folder, token, dispatch, target, incident="INC-1", generation=1, operation="start", version="v1"):
    path = Path(folder) / "fences.db"
    with sqlite3.connect(path) as db:
        db.execute(
            """CREATE TABLE platform_fences (
                token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT, scope TEXT,
                state TEXT, incident TEXT, generation INTEGER, operation TEXT, contract_version TEXT)"""
        )
        db.execute("CREATE TABLE recovery_reservations (target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT)")
        db.execute(
            "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?,?,?)",
            (token, dispatch, target, "exec", "single_target", "active", incident, generation, operation, version),
        )
        db.execute(
            "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
            (target, incident, generation, dispatch, "claimed"),
        )
    os.chmod(path, 0o600)
    return str(path.resolve())


def _evidence(resource, operation, dispatch, incident="INC-1", generation=1):
    return {
        "resource": resource,
        "operation": operation,
        "dispatch": dispatch,
        "incident": incident,
        "generation": generation,
        "source": "local_reader",
        "observed": time.time(),
        "observed_state": {},
        "device": "dev",
    }


class SoftwareRollbackContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.ledger = str((Path(self.tmp.name) / "ledger.db").resolve())

    def test_registries_remain_empty(self):
        status = contracts.enrollment_status()
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})
        self.assertTrue(status["production_rollback_registry_empty"])
        self.assertFalse(status["automatic_recovery_authorized"])

    def test_systemd_recovery_remains_applied(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}

        def start(dispatch):
            state.update({"ActiveState": "active", "InvocationID": "inv-1"})
            return TypedMutationResult("confirmed_applied")

        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=start,
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "a" * 64
        fence = _fence(self.tmp.name, 1, dispatch, transport.resource_id())
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch=dispatch,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=self.ledger,
            fence_database=fence,
            incident="INC-1",
            generation=1,
            independent_evidence=_evidence(transport.resource_id(), "start", dispatch),
            mode="recovery",
        )
        self.assertEqual(result["outcome"], "verified")
        self.assertEqual(state["ActiveState"], "active")
        self.assertFalse(result["production_enrolled"])

    def test_rollback_exercise(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}

        def start(dispatch):
            state.update({"ActiveState": "active", "InvocationID": "inv-1"})
            return TypedMutationResult("confirmed_applied")

        def stop(dispatch):
            state.update({"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"})
            return TypedMutationResult("confirmed_applied")

        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=start,
            stop_if_ours=stop,
        )
        dispatch = "b" * 64
        fence = _fence(self.tmp.name, 1, dispatch, transport.resource_id())
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch=dispatch,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=self.ledger,
            fence_database=fence,
            incident="INC-1",
            generation=1,
            independent_evidence=_evidence(transport.resource_id(), "start", dispatch),
            mode="rollback_exercise",
        )
        self.assertEqual(result["outcome"], "rolled_back")
        self.assertEqual(state["ActiveState"], "inactive")

    def test_emergency_stop_blocks(self):
        transport = contracts.SystemdStartTransport(
            "app.service",
            read_state=lambda: {"ActiveState": "inactive", "InvocationID": "x", "Id": "u"},
            start=lambda _d: TypedMutationResult("confirmed_applied"),
            stop_if_ours=lambda _d: TypedMutationResult("confirmed_applied"),
        )
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch="e" * 64,
            stop_clear=lambda: False,
            journal=lambda **kwargs: None,
            fence_token=1,
            ledger_database=self.ledger,
            fence_database=self.ledger,
            incident="INC-1",
            generation=1,
            independent_evidence=_evidence(transport.resource_id(), "start", "e" * 64),
            mode="recovery",
        )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["reason"], "emergency_stop")

    def test_multi_step_healthy(self):
        plan = contracts.SOFTWARE_MULTI_STEP_SPECS["dns-then-app-start-v1"]
        steps = [lambda: {"status": "verified", "outcome": "verified"} for _ in plan["steps"]]
        result = contracts.execute_software_multi_step(
            plan_name="dns-then-app-start-v1",
            steps=steps,
            stop_clear=lambda: True,
            ledger_database=self.ledger,
            plan_id="c" * 64,
            incident="INC-1",
            generation=1,
        )
        self.assertEqual(result["status"], "verified")
        self.assertTrue(result["healthy"])
        self.assertFalse(result["production_enrolled"])


if __name__ == "__main__":
    unittest.main()
