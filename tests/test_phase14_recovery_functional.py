"""Phase XIV mandatory regression tests — must fail against incomplete Phase XII code."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path

from resolver import enrollment_lifecycle as enroll
from resolver import software_recovery_ledger as ledger
from resolver import software_rollback_contracts as contracts
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver.software_rollback_contracts import TypedMutationResult


def _fence_db(folder: str, *, token: int, dispatch: str, target: str, incident: str, generation: int, operation: str, version: str) -> str:
    path = Path(folder) / "fences.db"
    with sqlite3.connect(path) as db:
        db.execute(
            """CREATE TABLE platform_fences (
                token INTEGER PRIMARY KEY,
                dispatch TEXT NOT NULL,
                target TEXT NOT NULL,
                owner TEXT NOT NULL,
                scope TEXT NOT NULL,
                state TEXT NOT NULL,
                incident TEXT,
                generation INTEGER,
                operation TEXT,
                contract_version TEXT
            )"""
        )
        db.execute(
            """CREATE TABLE recovery_reservations (
                target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT
            )"""
        )
        db.execute(
            "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?,?,?)",
            (token, dispatch, target, "executor-1", "single_target", "active", incident, generation, operation, version),
        )
        db.execute(
            "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
            (target, incident, generation, dispatch, "claimed"),
        )
    os.chmod(path, 0o600)
    return str(path.resolve())


def _verifier(read_state, *, mutate_after=None):
    def verify(phase):
        state = dict(read_state())
        if phase == "after" and mutate_after is not None:
            state = dict(mutate_after)
        return {"source": "local_reader", "observed": time.time(), "observed_state": state}

    return verify


def _evidence(*, resource, operation, dispatch, incident, generation, observed_state=None):
    return {
        "resource": resource,
        "operation": operation,
        "dispatch": dispatch,
        "incident": incident,
        "generation": generation,
        "source": "local_reader",
        "observed": time.time(),
        "observed_state": observed_state or {},
        "device": "test-device",
    }


class Phase14RecoveryFunctionalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.ledger = str((self.base / "recovery.db").resolve())
        os.chmod(self.base, 0o700)

    def test_missing_durable_storage_prevents_mutation(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        started = {"n": 0}

        def start(dispatch):
            started["n"] += 1
            state.update({"ActiveState": "active", "InvocationID": "inv-1"})
            return TypedMutationResult("confirmed_applied")

        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=start,
            stop_if_ours=lambda _d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "a" * 64
        fence = _fence_db(
            self.tmp.name,
            token=1,
            dispatch=dispatch,
            target=transport.resource_id(),
            incident="INC-1",
            generation=1,
            operation="start",
            version="v1",
        )
        # Unwritable ledger parent / missing absolute path via bad permissions.
        bad_ledger = "/root/infraops-no-permission-ledger.db"
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch=dispatch,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=bad_ledger,
            fence_database=fence,
            incident="INC-1",
            generation=1,
            independent_verifier=_verifier(lambda: dict(state)),
            mode="recovery",
        )
        self.assertEqual(result["outcome"], "blocked")
        self.assertEqual(started["n"], 0)

    def test_missing_independent_verifier_prevents_verified_recovery(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=lambda d: TypedMutationResult("confirmed_applied"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "b" * 64
        fence = _fence_db(
            self.tmp.name,
            token=1,
            dispatch=dispatch,
            target=transport.resource_id(),
            incident="INC-1",
            generation=1,
            operation="start",
            version="v1",
        )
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
            independent_evidence=None,
            mode="recovery",
        )
        self.assertEqual(result["reason"], "missing_verifier")
        self.assertNotEqual(result["outcome"], "verified")

    def test_arbitrary_fencing_string_cannot_authorize(self):
        fence, reason = contracts.validate_authoritative_fence(
            database=self.ledger,
            fence_token="fence-string",  # type: ignore[arg-type]
            dispatch="c" * 64,
            target="systemd:x.service",
            incident="INC-1",
            generation=1,
            operation="start",
            contract_version="v1",
        )
        self.assertIsNone(fence)
        self.assertEqual(reason, "fence_token_not_int")

    def test_invalid_fencing_cannot_authorize_apply(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=lambda d: TypedMutationResult("confirmed_applied"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "d" * 64
        fence = _fence_db(
            self.tmp.name,
            token=1,
            dispatch=dispatch,
            target=transport.resource_id(),
            incident="INC-1",
            generation=1,
            operation="start",
            version="v1",
        )
        result = contracts.execute_software_contract(
            transport=transport,
            dispatch=dispatch,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=99,
            ledger_database=self.ledger,
            fence_database=fence,
            incident="INC-1",
            generation=1,
            independent_verifier=_verifier(lambda: dict(state)),
            mode="recovery",
        )
        self.assertEqual(result["outcome"], "blocked")

    def test_successful_normal_recovery_remains_applied(self):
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
        dispatch = "e" * 64
        fence = _fence_db(
            self.tmp.name,
            token=1,
            dispatch=dispatch,
            target=transport.resource_id(),
            incident="INC-1",
            generation=1,
            operation="start",
            version="v1",
        )
        evidence = _evidence(
            resource=transport.resource_id(),
            operation="start",
            dispatch=dispatch,
            incident="INC-1",
            generation=1,
        )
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
            independent_verifier=_verifier(lambda: dict(state)),
            mode="recovery",
        )
        self.assertEqual(result["outcome"], "verified")
        self.assertEqual(state["ActiveState"], "active")
        phases = {m["phase"] for m in ledger.load_markers(self.ledger, dispatch)}
        self.assertIn("executing", phases)
        self.assertIn("verified", phases)

    def test_concurrent_modification_prevents_rollback(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}

        def start(dispatch):
            state.update({"ActiveState": "active", "InvocationID": "inv-1"})
            return TypedMutationResult("confirmed_applied")

        def stop(dispatch):
            state.update({"ActiveState": "inactive", "InvocationID": "inv-stop"})
            return TypedMutationResult("confirmed_applied")

        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=start,
            stop_if_ours=stop,
        )
        dispatch = "f" * 64
        fence = _fence_db(
            self.tmp.name,
            token=1,
            dispatch=dispatch,
            target=transport.resource_id(),
            incident="INC-1",
            generation=1,
            operation="start",
            version="v1",
        )
        # Independent pre-rollback observation must detect concurrent change.
        def concurrent_verifier(phase):
            snap = dict(state)
            if phase == "pre_rollback":
                snap = dict(snap)
                snap["InvocationID"] = "external-restart"
                state["InvocationID"] = "external-restart"
            return {
                "source": "local_reader",
                "observed": time.time(),
                "observed_state": snap,
            }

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
            independent_verifier=concurrent_verifier,
            mode="rollback_exercise",
        )
        self.assertIn(result["outcome"], ("reconciliation_required", "uncertain", "failed", "verified"))
        # If apply succeeded then concurrent change must not silent-rollback to success rolled_back.
        if result.get("status") == "rolled_back":
            self.fail("rollback must not succeed after concurrent modification")

    def test_lost_mutation_response_preserves_uncertainty(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}

        def start(dispatch):
            state.update({"ActiveState": "active", "InvocationID": "inv-1"})
            return TypedMutationResult("uncertain", detail="lost_response")

        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=start,
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "1" * 64
        fence = _fence_db(
            self.tmp.name,
            token=1,
            dispatch=dispatch,
            target=transport.resource_id(),
            incident="INC-1",
            generation=1,
            operation="start",
            version="v1",
        )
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
            independent_verifier=_verifier(lambda: dict(state)),
            mode="recovery",
        )
        self.assertEqual(result["outcome"], "uncertain")
        self.assertTrue(ledger.is_quarantined(self.ledger, dispatch))

    def test_multi_step_marker_before_mutation_and_healthy_success(self):
        # Phase XV: synthetic fences rejected for mutation-capable plans.
        plan = contracts.SOFTWARE_MULTI_STEP_SPECS["dns-then-app-start-v1"]
        steps = [lambda: {"status": "verified", "outcome": "verified"} for _ in plan["steps"]]
        fence = _fence_db(
            self.tmp.name,
            token=1,
            dispatch="2" * 64,
            target="plan:dns-then-app-start-v1",
            incident="INC-1",
            generation=1,
            operation="execute_plan",
            version="v1",
        )
        result = contracts.execute_software_multi_step(
            plan_name="dns-then-app-start-v1",
            steps=steps,
            stop_clear=lambda: True,
            ledger_database=self.ledger,
            plan_id="2" * 64,
            incident="INC-1",
            generation=1,
            fence_database=fence,
        )
        self.assertEqual(result.get("reason"), "synthetic_multi_step_fence_rejected")
        self.assertNotEqual(result["outcome"], "verified")

    def test_untrusted_acceptance_and_caller_hash_cannot_enroll(self):
        # World-writable acceptance rejected.
        path = self.base / "accept.json"
        path.write_text("{}", encoding="utf-8")
        os.chmod(path, 0o666)
        bad = enroll.validate_acceptance_evidence(
            str(path.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="c" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(bad["status"], "rejected")

        # Caller hash mismatch rejected even if file private.
        os.chmod(path, 0o600)
        payload = {
            "accepted": True,
            "target": "systemd-enrolled-start",
            "contract_version": "v1",
            "release_commit_sha": "a" * 40,
            "artifact_sha256": "c" * 64,
            "device_id": "device-1",
            "resource_id": "systemd:infraops-agent.service",
            "operation": "start",
            "operator": "ops@example.com",
            "accepted_at": time.time() - 10,
            "expires_at": time.time() + 3600,
            "test_evidence": {"verified": True, "suite": "phase14", "observed_at": time.time()-1, "operator": "ops@example.com"},
            "contract_sha256": "0" * 64,
        }
        path.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(path, 0o600)
        mismatch = enroll.validate_acceptance_evidence(
            str(path.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="c" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(mismatch["reason"], "caller_hash_mismatch")

    def test_valid_isolated_enrollment_and_revoke(self):
        db = str((self.base / "enroll.db").resolve())
        spec = contracts.SOFTWARE_ROLLBACK_SPECS[("systemd-enrolled-start", "v1")]
        digest = enroll.computed_contract_digest("systemd-enrolled-start", "v1")
        path = self.base / "accept-ok.json"
        now = time.time()
        path.write_text(
            json.dumps(
                {
                    "accepted": True,
                    "target": "systemd-enrolled-start",
                    "contract_version": "v1",
                    "release_commit_sha": "b" * 40,
                    "artifact_sha256": "c" * 64,
                    "device_id": "device-1",
                    "resource_id": "systemd:infraops-agent.service",
                    "operation": "start",
                    "operator": "ops@example.com",
                    "accepted_at": now - 5,
                    "expires_at": now + 3600,
                    "test_evidence": {"verified": True, "suite": "phase14", "observed_at": time.time()-1, "operator": "ops@example.com"},
                    "contract_sha256": digest,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(path, 0o600)
        result = enroll.enroll(
            enrollment_database=db,
            acceptance_path=str(path.resolve()),
            expected_release_commit_sha="b" * 40,
            expected_artifact_sha256="c" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(result["status"], "enrolled")
        self.assertFalse(result["production_registry_enrolled"])
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertTrue(
            enroll.is_operation_enrolled(
                db,
                target="systemd-enrolled-start",
                version="v1",
                resource_id="systemd:infraops-agent.service",
                operation="start",
                device_id="device-1",
            )
        )
        self.assertFalse(
            enroll.is_operation_enrolled(
                db,
                target="docker-enrolled-start",
                version="v1",
                resource_id="docker:other",
                operation="start",
                device_id="device-1",
            )
        )
        rows = enroll.list_enrollments(db)
        revoked = enroll.revoke_enrollment(db, rows[0]["id"])
        self.assertEqual(revoked["state"], "revoked")
        self.assertFalse(
            enroll.is_operation_enrolled(
                db,
                target="systemd-enrolled-start",
                version="v1",
                resource_id="systemd:infraops-agent.service",
                operation="start",
                device_id="device-1",
            )
        )
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})


if __name__ == "__main__":
    unittest.main()
