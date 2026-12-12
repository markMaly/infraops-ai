"""Phase XXI Mode 2 / Mode 3 verification (PRODUCTION_* empty)."""
from __future__ import annotations

import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver.software_rollback_contracts import SystemdStartTransport, TypedMutationResult
from resolver import software_rollback_contracts as contracts


def _fence(folder, token, dispatch, target):
    path = Path(folder) / f"fence-{dispatch[:8]}.db"
    with sqlite3.connect(path) as db:
        db.execute(
            """CREATE TABLE platform_fences (
                token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT, scope TEXT,
                state TEXT, incident TEXT, generation INTEGER, operation TEXT, contract_version TEXT)"""
        )
        db.execute(
            "CREATE TABLE recovery_reservations (target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT)"
        )
        db.execute(
            "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?,?,?)",
            (token, dispatch, target, "exec", "single_target", "active", "INC-M23", 1, "start", "v1"),
        )
        db.execute(
            "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
            (target, "INC-M23", 1, dispatch, "claimed"),
        )
    os.chmod(path, 0o600)
    return str(path.resolve())


def _verifier(read_state):
    def verify(phase):
        return {
            "source": "local_reader",
            "observed": time.time(),
            "observed_state": dict(read_state()),
        }

    return verify


class Phase21Mode2Mode3Tests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p21-m23-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.ledger = str((self.base / "ledger.sqlite").resolve())

    def test_mode2_failed_verify_does_not_rollback(self):
        """Mode 2: auto recovery without auto rollback — confirmed failure stays applied path quarantined."""
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        rollbacks = []

        def start(dispatch):
            state.update({"ActiveState": "failed", "InvocationID": "inv-1", "Id": "unit"})
            return TypedMutationResult("confirmed_applied")

        transport = SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=start,
            stop_if_ours=lambda d: rollbacks.append(d) or TypedMutationResult("confirmed_applied"),
        )
        dispatch = "e" * 64
        fence = _fence(self.tmp.name, 1, dispatch, transport.resource_id())
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch=dispatch,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=self.ledger,
            fence_database=fence,
            incident="INC-M23",
            generation=1,
            independent_verifier=_verifier(lambda: dict(state)),
            mode="recovery",
            rollback_on_failure=False,
        )
        self.assertEqual(result.get("status"), "failed", result)
        self.assertIs(result.get("confirmed_failure"), True)
        self.assertEqual(rollbacks, [])
        # Confirmed-failed apply remains until operator reconcile — no automatic stop.
        self.assertEqual(state["ActiveState"], "failed")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def test_mode3_observe_blocks_mutations(self):
        """Mode 3: monitor/diagnose only — missing verifier / stop blocks writes."""
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        mutations = []
        transport = SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=lambda d: mutations.append(d) or TypedMutationResult("confirmed_applied"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "f" * 64
        fence = _fence(self.tmp.name, 1, dispatch, transport.resource_id())
        blocked = contracts.execute_software_contract(
            transport=transport,
            dispatch=dispatch,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=self.ledger,
            fence_database=fence,
            incident="INC-M23",
            generation=1,
            independent_verifier=None,
            mode="recovery",
        )
        self.assertEqual(blocked.get("reason"), "missing_verifier")
        self.assertEqual(mutations, [])
        stopped = contracts.execute_software_contract(
            transport=transport,
            dispatch=dispatch,
            stop_clear=lambda: False,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=self.ledger,
            fence_database=fence,
            incident="INC-M23",
            generation=1,
            independent_verifier=_verifier(lambda: dict(state)),
            mode="recovery",
        )
        self.assertEqual(stopped.get("reason"), "emergency_stop")
        self.assertEqual(mutations, [])
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
