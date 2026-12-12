"""PR21-AUD-008: Mode 1 rollback via trusted runtime enrollment (PRODUCTION_* empty)."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from resolver import mode1_runtime_registration as mode1
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver.software_rollback_contracts import SystemdStartTransport, TypedMutationResult
from resolver import enrollment_lifecycle as enroll


def _fence(folder, token, dispatch, target, incident="INC-M1", generation=1):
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
            (token, dispatch, target, "exec", "single_target", "active", incident, generation, "start", "v1"),
        )
        db.execute(
            "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
            (target, incident, generation, dispatch, "claimed"),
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


class Phase21Mode1RuntimeRollbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p21-mode1-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.enroll_db = self.base / "enroll.sqlite"
        self.enroll_db.touch()
        os.chmod(self.enroll_db, 0o600)
        # Do not pre-create ledger file — software ledger init owns schema creation.
        self.ledger = str((self.base / "ledger.sqlite").resolve())
        self.release = "a" * 40
        self.artifact = "b" * 64
        self.device = "app1"
        self.unit = "infraops-agent.service"
        self.resource_id = f"systemd:{self.unit}"
        self.target = "systemd-enrolled-start"
        self.version = "v1"
        self.digest = enroll.computed_contract_digest(self.target, self.version)
        self.assertIsInstance(self.digest, str)

    def _write_accept(self, path: Path, operation: str):
        now = time.time()
        path.write_text(
            json.dumps(
                {
                    "accepted": True,
                    "target": self.target,
                    "contract_version": self.version,
                    "release_commit_sha": self.release,
                    "artifact_sha256": self.artifact,
                    "device_id": self.device,
                    "resource_id": self.resource_id,
                    "operation": operation,
                    "operator": "ops@example.com",
                    "accepted_at": now - 5,
                    "expires_at": now + 3600,
                    "test_evidence": {
                        "verified": True,
                        "suite": "phase21-mode1",
                        "observed_at": now - 1,
                        "operator": "ops@example.com",
                    },
                    "contract_sha256": self.digest,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(path, 0o600)

    def test_mode1_requires_rollback_enrollment_and_keeps_registries_empty(self):
        start_accept = self.base / "accept-start.json"
        rb_accept = self.base / "accept-rollback.json"
        self._write_accept(start_accept, "start")
        self._write_accept(rb_accept, "stop_if_started_by_recovery")

        start = mode1.register_isolated_software_operation(
            enrollment_database=self.enroll_db,
            acceptance_path=start_accept,
            expected_release_commit_sha=self.release,
            expected_artifact_sha256=self.artifact,
            expected_device_id=self.device,
            expected_resource_id=self.resource_id,
            expected_operation="start",
            expected_contract_version=self.version,
        )
        self.assertEqual(start.get("status"), "enrolled", start)
        denied = mode1.mode1_automatic_rollback_authorized(
            enrollment_database=self.enroll_db,
            target=self.target,
            version=self.version,
            device_id=self.device,
            resource_id=self.resource_id,
            release_commit_sha=self.release,
            contract_sha256=self.digest,
        )
        self.assertIs(denied.get("allowed"), False)
        self.assertIn("rollback:", denied.get("reason", ""))

        rollback = mode1.register_isolated_software_operation(
            enrollment_database=self.enroll_db,
            acceptance_path=rb_accept,
            expected_release_commit_sha=self.release,
            expected_artifact_sha256=self.artifact,
            expected_device_id=self.device,
            expected_resource_id=self.resource_id,
            expected_operation="stop_if_started_by_recovery",
            expected_contract_version=self.version,
        )
        self.assertEqual(rollback.get("status"), "enrolled", rollback)
        gate = mode1.mode1_automatic_rollback_authorized(
            enrollment_database=self.enroll_db,
            target=self.target,
            version=self.version,
            device_id=self.device,
            resource_id=self.resource_id,
            release_commit_sha=self.release,
            contract_sha256=self.digest,
        )
        self.assertIs(gate.get("allowed"), True, gate)
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def test_automatic_rollback_after_failed_verify_with_enrolled_mode1(self):
        """Confirmed apply + independent verify failure → enrolled automatic rollback."""
        start_accept = self.base / "accept-start.json"
        rb_accept = self.base / "accept-rollback.json"
        self._write_accept(start_accept, "start")
        self._write_accept(rb_accept, "stop_if_started_by_recovery")
        for path, op in ((start_accept, "start"), (rb_accept, "stop_if_started_by_recovery")):
            enrolled = mode1.register_isolated_software_operation(
                enrollment_database=self.enroll_db,
                acceptance_path=path,
                expected_release_commit_sha=self.release,
                expected_artifact_sha256=self.artifact,
                expected_device_id=self.device,
                expected_resource_id=self.resource_id,
                expected_operation=op,
                expected_contract_version=self.version,
            )
            self.assertEqual(enrolled.get("status"), "enrolled", enrolled)

        # Confirmed apply that leaves unit failed → verify_applied fails → eligible rollback.
        # Independent-verify uncertainty must NOT auto-rollback (reconcile only).
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        rollbacks = []

        def start(dispatch):
            state.update({"ActiveState": "failed", "InvocationID": "inv-1", "Id": "unit"})
            return TypedMutationResult("confirmed_applied")

        def stop_if_ours(dispatch):
            rollbacks.append(dispatch)
            state.update({"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"})
            return TypedMutationResult("confirmed_applied")

        transport = SystemdStartTransport(
            self.unit,
            read_state=lambda: dict(state),
            start=start,
            stop_if_ours=stop_if_ours,
        )
        dispatch = "c" * 64
        fence = _fence(self.tmp.name, 1, dispatch, transport.resource_id())

        result = mode1.execute_mode1_enrolled_recovery(
            transport=transport,
            dispatch=dispatch,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=self.ledger,
            fence_database=fence,
            incident="INC-M1",
            generation=1,
            independent_verifier=_verifier(lambda: dict(state)),
            mode="recovery",
            rollback_on_failure=True,
            enrollment_database=str(self.enroll_db),
            device_id=self.device,
            release_commit_sha=self.release,
        )
        self.assertTrue(
            result.get("automatic_rollback") is True or result.get("status") == "rolled_back",
            result,
        )
        self.assertEqual(len(rollbacks), 1)
        self.assertEqual(state["ActiveState"], "inactive")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})
        self.assertIs(result.get("production_registries_empty"), True)

    def test_successful_recovery_stays_applied_when_mode1_enrolled(self):
        start_accept = self.base / "accept-start.json"
        rb_accept = self.base / "accept-rollback.json"
        self._write_accept(start_accept, "start")
        self._write_accept(rb_accept, "stop_if_started_by_recovery")
        for path, op in ((start_accept, "start"), (rb_accept, "stop_if_started_by_recovery")):
            self.assertEqual(
                mode1.register_isolated_software_operation(
                    enrollment_database=self.enroll_db,
                    acceptance_path=path,
                    expected_release_commit_sha=self.release,
                    expected_artifact_sha256=self.artifact,
                    expected_device_id=self.device,
                    expected_resource_id=self.resource_id,
                    expected_operation=op,
                    expected_contract_version=self.version,
                ).get("status"),
                "enrolled",
            )

        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}

        def start(dispatch):
            state.update({"ActiveState": "active", "InvocationID": "inv-1", "Id": "unit"})
            return TypedMutationResult("confirmed_applied")

        transport = SystemdStartTransport(
            self.unit,
            read_state=lambda: dict(state),
            start=start,
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "d" * 64
        fence = _fence(self.tmp.name, 1, dispatch, transport.resource_id())
        result = mode1.execute_mode1_enrolled_recovery(
            transport=transport,
            dispatch=dispatch,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=str(self.ledger),
            fence_database=fence,
            incident="INC-M1",
            generation=1,
            independent_verifier=_verifier(lambda: dict(state)),
            mode="recovery",
            rollback_on_failure=True,
            enrollment_database=str(self.enroll_db),
            device_id=self.device,
            release_commit_sha=self.release,
        )
        self.assertEqual(result.get("outcome"), "verified", result)
        self.assertEqual(state["ActiveState"], "active")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})


if __name__ == "__main__":
    unittest.main()
