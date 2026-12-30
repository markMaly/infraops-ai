"""Software recovery evidence, enrollment and mutation integrity tests."""
from __future__ import annotations

from contextlib import closing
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
from resolver.software_rollback_contracts import TypedMutationResult


def _fence_db(folder, *, token, dispatch, target, incident="INC-1", generation=1, operation="start", version="v1"):
    path = Path(folder) / f"fences-{token}-{dispatch[:8]}.db"
    with closing(sqlite3.connect(path)) as db, db:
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
        return {
            "source": "local_reader",
            "observed": time.time(),
            "observed_state": state,
        }

    return verify


class Phase15RecoveryIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.ledger = str((self.base / "recovery.db").resolve())

    def test_missing_independent_timestamp_rejected(self):
        ok, reason = contracts.validate_independent_evidence(
            {
                "source": "local_reader",
                "resource": "systemd:x.service",
                "operation": "start",
                "dispatch": "a" * 64,
                "incident": "INC-1",
                "generation": 1,
                "observed_state": {"ActiveState": "active"},
            },
            resource="systemd:x.service",
            operation="start",
            dispatch="a" * 64,
            incident="INC-1",
            generation=1,
            expected_state={"ActiveState": "active"},
        )
        self.assertFalse(ok)
        self.assertEqual(reason, "missing_observation_timestamp")

    def test_transport_observation_cannot_substitute_independent_evidence(self):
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
        fence = _fence_db(self.tmp.name, token=1, dispatch=dispatch, target=transport.resource_id())
        # Verifier returns unhealthy while transport after-state is healthy.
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
            independent_verifier=_verifier(
                lambda: dict(state),
                mutate_after={"ActiveState": "failed", "InvocationID": "inv-1", "Id": "unit"},
            ),
            mode="recovery",
        )
        self.assertNotEqual(result.get("outcome"), "verified")
        self.assertFalse(result.get("verified", True) and result.get("outcome") == "verified")

    def test_false_noop_cannot_produce_verified_recovery(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=lambda d: TypedMutationResult("no_op"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "b" * 64
        fence = _fence_db(self.tmp.name, token=1, dispatch=dispatch, target=transport.resource_id())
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
        self.assertNotEqual(result.get("outcome"), "verified")
        self.assertFalse(result.get("automatic_repair"))
        phases = {m["phase"] for m in ledger.load_markers(self.ledger, dispatch, fence_database=fence)}
        self.assertTrue(phases & {"failed", "confirmed_no_op", "already_healthy", "spontaneously_recovered"})

    def test_illegal_ledger_transition_rejected(self):
        fence = _fence_db(
            self.tmp.name,
            token=1,
            dispatch="c" * 64,
            target="systemd:x.service",
        )
        ledger.ensure_initialized(self.ledger, fence_database=fence, deployment_id="t")
        with self.assertRaises(ValueError) as ctx:
            ledger.persist_marker(
                self.ledger,
                dispatch="c" * 64,
                target="systemd:x.service",
                operation="start",
                contract_sha256="d" * 64,
                fence_token=1,
                phase="verified",
                before_state={"x": 1},
                incident="INC-1",
                generation=1,
                fence_database=fence,
            )
        self.assertIn("illegal_transition", str(ctx.exception))

    def test_changed_resource_identity_rejected(self):
        fence = _fence_db(self.tmp.name, token=1, dispatch="d" * 64, target="systemd:a.service")
        ledger.ensure_initialized(self.ledger, fence_database=fence, deployment_id="t")
        ledger.persist_marker(
            self.ledger,
            dispatch="d" * 64,
            target="systemd:a.service",
            operation="start",
            contract_sha256="e" * 64,
            fence_token=1,
            phase="reserved",
            before_state={"x": 1},
            incident="INC-1",
            generation=1,
            fence_database=fence,
        )
        with self.assertRaises(ValueError) as ctx:
            ledger.persist_marker(
                self.ledger,
                dispatch="d" * 64,
                target="systemd:b.service",
                operation="start",
                contract_sha256="e" * 64,
                fence_token=1,
                phase="executing",
                before_state={"x": 1},
                incident="INC-1",
                generation=1,
                fence_database=fence,
            )
        self.assertIn("changed_resource_identity", str(ctx.exception))

    def test_missing_initialized_ledger_cannot_reset_replay_history(self):
        dispatch = "f" * 64
        fence = _fence_db(self.tmp.name, token=1, dispatch=dispatch, target="systemd:x.service")
        ledger.ensure_initialized(self.ledger, fence_database=fence, deployment_id="t")
        ledger.persist_marker(
            self.ledger,
            dispatch=dispatch,
            target="systemd:x.service",
            operation="start",
            contract_sha256="1" * 64,
            fence_token=1,
            phase="reserved",
            before_state={"x": 1},
            incident="INC-1",
            generation=1,
            fence_database=fence,
        )
        os.remove(self.ledger)
        with self.assertRaises(ValueError) as ctx:
            ledger.ensure_initialized(self.ledger, fence_database=fence, deployment_id="t")
        self.assertEqual(str(ctx.exception), "ledger_missing_after_init")

    def test_definitive_rejection_records_terminal_state(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=lambda d: TypedMutationResult("rejected_before_dispatch", detail="policy"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "1" * 64
        fence = _fence_db(self.tmp.name, token=1, dispatch=dispatch, target=transport.resource_id())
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
        self.assertEqual(result["outcome"], "blocked")
        phases = {m["phase"] for m in ledger.load_markers(self.ledger, dispatch, fence_database=fence)}
        self.assertIn("blocked", phases)
        self.assertNotIn("verified", phases)

    def test_uncertain_operation_remains_quarantined(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=lambda d: TypedMutationResult("uncertain", detail="lost"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "2" * 64
        fence = _fence_db(self.tmp.name, token=1, dispatch=dispatch, target=transport.resource_id())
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
        self.assertTrue(ledger.is_quarantined(self.ledger, dispatch, fence_database=fence))

    def test_synthetic_multi_step_fence_rejected(self):
        plan = contracts.SOFTWARE_MULTI_STEP_SPECS["dns-then-app-start-v1"]
        fence = _fence_db(self.tmp.name, token=1, dispatch="3" * 64, target="plan:dns-then-app-start-v1")
        result = contracts.execute_software_multi_step(
            plan_name="dns-then-app-start-v1",
            steps=[lambda: {"outcome": "verified", "status": "verified"} for _ in plan["steps"]],
            stop_clear=lambda: True,
            ledger_database=self.ledger,
            plan_id="3" * 64,
            incident="INC-1",
            generation=1,
            fence_database=fence,
        )
        self.assertEqual(result["reason"], "synthetic_multi_step_fence_rejected")
        self.assertNotEqual(result["outcome"], "verified")

    def test_arbitrary_callback_verified_outcome_rejected(self):
        plan = contracts.SOFTWARE_MULTI_STEP_SPECS["dns-then-app-start-v1"]
        fence_path = Path(self.tmp.name) / "ms-fences.db"
        tokens = []
        with closing(sqlite3.connect(fence_path)) as db, db:
            db.execute(
                """CREATE TABLE platform_fences (
                    token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT, scope TEXT,
                    state TEXT, incident TEXT, generation INTEGER, operation TEXT, contract_version TEXT)"""
            )
            db.execute(
                "CREATE TABLE recovery_reservations (target TEXT, incident TEXT, generation INTEGER, dispatch TEXT, state TEXT)"
            )
            plan_id = "4" * 64
            for index, step in enumerate(plan["steps"]):
                step_dispatch = __import__("hashlib").sha256(f"{plan_id}:{step['step_id']}".encode()).hexdigest()
                token = index + 10
                tokens.append(token)
                target = f"plan:dns-then-app-start-v1:{step['step_id']}" if step.get("reversible") else f"plan:dns-then-app-start-v1"
                # Mutation steps need exact target used by validate.
                if step.get("reversible"):
                    db.execute(
                        "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (
                            token,
                            step_dispatch,
                            f"plan:dns-then-app-start-v1:{step['step_id']}",
                            "exec",
                            "single_target",
                            "active",
                            "INC-1",
                            1,
                            step["operation"],
                            "v1",
                        ),
                    )
                    db.execute(
                        "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
                        (f"plan:dns-then-app-start-v1:{step['step_id']}", "INC-1", 1, step_dispatch, "claimed"),
                    )
        os.chmod(fence_path, 0o600)
        result = contracts.execute_software_multi_step(
            plan_name="dns-then-app-start-v1",
            steps=[lambda: {"outcome": "verified", "status": "verified"} for _ in plan["steps"]],
            stop_clear=lambda: True,
            ledger_database=self.ledger,
            plan_id="4" * 64,
            incident="INC-1",
            generation=1,
            fence_database=str(fence_path.resolve()),
            step_fence_tokens=tokens,
        )
        self.assertEqual(result.get("reason"), "arbitrary_callback_verified_rejected")

    def test_revoked_enrollment_cannot_reactivate_via_replay(self):
        db = str((self.base / "enroll.db").resolve())
        digest = enroll.computed_contract_digest("systemd-enrolled-start", "v1")
        now = time.time()
        payload = {
            "accepted": True,
            "target": "systemd-enrolled-start",
            "contract_version": "v1",
            "release_commit_sha": "a" * 40,
            "artifact_sha256": "b" * 64,
            "device_id": "device-1",
            "resource_id": "systemd:infraops-agent.service",
            "operation": "start",
            "operator": "ops@example.com",
            "accepted_at": now - 5,
            "expires_at": now + 3600,
            "test_evidence": {
                "verified": True,
                "suite": "phase15",
                "observed_at": now - 1,
                "operator": "ops@example.com",
            },
            "contract_sha256": digest,
        }
        path = self.base / "accept.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        os.chmod(path, 0o600)
        enrolled = enroll.enroll(
            enrollment_database=db,
            acceptance_path=str(path.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(enrolled["status"], "enrolled")
        eid = enroll.list_enrollments(db)[0]["id"]
        enroll.revoke_enrollment(db, eid, operator="ops@example.com")
        replay = enroll.enroll(
            enrollment_database=db,
            acceptance_path=str(path.resolve()),
            expected_release_commit_sha="a" * 40,
            expected_artifact_sha256="b" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(replay["reason"], "revoked_replay_forbidden")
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

    def test_modified_multi_step_plan_invalidates_acceptance(self):
        plan = dict(contracts.SOFTWARE_MULTI_STEP_SPECS["dns-then-app-start-v1"])
        digest1 = contracts.contract_sha256(contracts.multi_step_canonical_payload("dns-then-app-start-v1", plan))
        plan2 = dict(plan)
        steps = list(plan2["steps"])
        steps = list(steps)
        altered = dict(steps[4])
        altered["operation"] = "service_restart"
        steps[4] = altered
        plan2["steps"] = tuple(steps)
        digest2 = contracts.contract_sha256(contracts.multi_step_canonical_payload("dns-then-app-start-v1", plan2))
        self.assertNotEqual(digest1, digest2)

    def test_correct_git_sha_accepted_incorrect_artifact_rejected(self):
        digest = enroll.computed_contract_digest("systemd-enrolled-start", "v1")
        now = time.time()
        path = self.base / "accept2.json"
        path.write_text(
            json.dumps(
                {
                    "accepted": True,
                    "target": "systemd-enrolled-start",
                    "contract_version": "v1",
                    "release_commit_sha": "c" * 40,
                    "artifact_sha256": "d" * 64,
                    "device_id": "device-1",
                    "resource_id": "systemd:infraops-agent.service",
                    "operation": "start",
                    "operator": "ops@example.com",
                    "accepted_at": now - 5,
                    "expires_at": now + 3600,
                    "test_evidence": {
                        "verified": True,
                        "suite": "phase15",
                        "observed_at": now - 1,
                        "operator": "ops@example.com",
                    },
                    "contract_sha256": digest,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(path, 0o600)
        ok = enroll.validate_acceptance_evidence(
            str(path.resolve()),
            expected_release_commit_sha="c" * 40,
            expected_artifact_sha256="d" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(ok["status"], "acceptance_valid")
        bad = enroll.validate_acceptance_evidence(
            str(path.resolve()),
            expected_release_commit_sha="c" * 40,
            expected_artifact_sha256="e" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(bad["reason"], "artifact_sha256_mismatch")
        confused = enroll.validate_acceptance_evidence(
            str(path.resolve()),
            expected_release_sha="f" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(confused["reason"], "release_commit_sha_required_not_artifact_digest")

    def test_valid_isolated_enrollment_reaches_runtime_authority(self):
        db = str((self.base / "enroll-rt.db").resolve())
        digest = enroll.computed_contract_digest("systemd-enrolled-start", "v1")
        now = time.time()
        path = self.base / "accept-rt.json"
        path.write_text(
            json.dumps(
                {
                    "accepted": True,
                    "target": "systemd-enrolled-start",
                    "contract_version": "v1",
                    "release_commit_sha": "1" * 40,
                    "artifact_sha256": "2" * 64,
                    "device_id": "device-1",
                    "resource_id": "systemd:infraops-agent.service",
                    "operation": "start",
                    "operator": "ops@example.com",
                    "accepted_at": now - 5,
                    "expires_at": now + 3600,
                    "test_evidence": {
                        "verified": True,
                        "suite": "phase15",
                        "observed_at": now - 1,
                        "operator": "ops@example.com",
                    },
                    "contract_sha256": digest,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(path, 0o600)
        enroll.enroll(
            enrollment_database=db,
            acceptance_path=str(path.resolve()),
            expected_release_commit_sha="1" * 40,
            expected_artifact_sha256="2" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        gate = enroll.require_execution_enrollment(
            db,
            target="systemd-enrolled-start",
            version="v1",
            resource_id="systemd:infraops-agent.service",
            operation="start",
            device_id="device-1",
            release_commit_sha="1" * 40,
            contract_sha256=digest,
        )
        self.assertTrue(gate["allowed"])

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
        dispatch = "5" * 64
        fence = _fence_db(self.tmp.name, token=1, dispatch=dispatch, target=transport.resource_id())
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
            enrollment_database=db,
            device_id="device-1",
            release_commit_sha="1" * 40,
        )
        self.assertEqual(result["outcome"], "verified")
        self.assertTrue(result.get("automatic_repair"))

    def test_revoked_operation_denied_at_execution(self):
        db = str((self.base / "enroll-rev.db").resolve())
        digest = enroll.computed_contract_digest("systemd-enrolled-start", "v1")
        now = time.time()
        path = self.base / "accept-rev.json"
        path.write_text(
            json.dumps(
                {
                    "accepted": True,
                    "target": "systemd-enrolled-start",
                    "contract_version": "v1",
                    "release_commit_sha": "9" * 40,
                    "artifact_sha256": "8" * 64,
                    "device_id": "device-1",
                    "resource_id": "systemd:infraops-agent.service",
                    "operation": "start",
                    "operator": "ops@example.com",
                    "accepted_at": now - 5,
                    "expires_at": now + 3600,
                    "test_evidence": {
                        "verified": True,
                        "suite": "phase15",
                        "observed_at": now - 1,
                        "operator": "ops@example.com",
                    },
                    "contract_sha256": digest,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(path, 0o600)
        enroll.enroll(
            enrollment_database=db,
            acceptance_path=str(path.resolve()),
            expected_release_commit_sha="9" * 40,
            expected_artifact_sha256="8" * 64,
            expected_device_id="device-1",
            expected_resource_id="systemd:infraops-agent.service",
            expected_operation="start",
            expected_contract_version="v1",
        )
        eid = enroll.list_enrollments(db)[0]["id"]
        enroll.revoke_enrollment(db, eid)
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=lambda d: TypedMutationResult("confirmed_applied"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "6" * 64
        fence = _fence_db(self.tmp.name, token=1, dispatch=dispatch, target=transport.resource_id())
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
            enrollment_database=db,
            device_id="device-1",
            release_commit_sha="9" * 40,
        )
        self.assertEqual(result["outcome"], "blocked")
        self.assertEqual(result["reason"], "revoked")

    def test_successful_recovery_remains_applied(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}

        def start(dispatch):
            state.update({"ActiveState": "active", "InvocationID": "inv-1"})
            return TypedMutationResult("confirmed_applied")

        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=start,
            stop_if_ours=lambda d: state.update({"ActiveState": "inactive"}) or TypedMutationResult("confirmed_applied"),
        )
        dispatch = "7" * 64
        fence = _fence_db(self.tmp.name, token=1, dispatch=dispatch, target=transport.resource_id())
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
            rollback_on_failure=True,
        )
        self.assertEqual(result["outcome"], "verified")
        self.assertEqual(state["ActiveState"], "active")

    def test_caller_evidence_dict_alone_cannot_verify(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        transport = contracts.SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=lambda d: TypedMutationResult("confirmed_applied"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "8" * 64
        fence = _fence_db(self.tmp.name, token=1, dispatch=dispatch, target=transport.resource_id())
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
            independent_evidence={
                "resource": transport.resource_id(),
                "operation": "start",
                "dispatch": dispatch,
                "incident": "INC-1",
                "generation": 1,
                "source": "local_reader",
                "observed": time.time(),
                "observed_state": {"ActiveState": "active"},
            },
            mode="recovery",
        )
        self.assertEqual(result["reason"], "caller_evidence_without_verifier")
        self.assertNotEqual(result["outcome"], "verified")


if __name__ == "__main__":
    unittest.main()
