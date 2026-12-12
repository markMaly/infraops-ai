"""Software contracts: typed recovery, fencing, transports; empty production registries."""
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
from resolver.software_rollback_contracts import (
    ConfigPropertyTransport,
    DockerStartTransport,
    SystemdStartTransport,
    TypedMutationResult,
)


def _fence(
    folder,
    token,
    dispatch,
    target,
    incident="INC-1",
    generation=1,
    operation="start",
    version="v1",
    state="active",
    owner="exec",
    reservation="claimed",
    extra_token=None,
):
    path = Path(folder) / ("fences-%s.db" % abs(hash((token, dispatch, target, operation))))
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
            (token, dispatch, target, owner, "single_target", state, incident, generation, operation, version),
        )
        if extra_token is not None:
            db.execute(
                "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    extra_token,
                    "f" * 64,
                    target,
                    owner,
                    "single_target",
                    "active",
                    incident,
                    generation,
                    operation,
                    version,
                ),
            )
        db.execute(
            "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
            (target, incident, generation, dispatch, reservation),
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


def _evidence(resource, operation, dispatch, incident="INC-1", generation=1, **overrides):
    payload = {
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
    payload.update(overrides)
    return payload


class SoftwareRollbackContractTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.ledger = str((Path(self.tmp.name) / "ledger.db").resolve())

    def test_registries_remain_empty(self):
        status = contracts.enrollment_status()
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})
        self.assertTrue(status["production_rollback_registry_empty"])
        self.assertFalse(status["automatic_recovery_authorized"])
        self.assertIn("systemd-enrolled-start:v1", status["software_contracts"])
        self.assertIn("dns-then-app-start-v1", status["software_multi_step_plans"])

    def test_typed_mutation_and_bool_mapping(self):
        with self.assertRaisesRegex(ValueError, "invalid_mutation_outcome"):
            TypedMutationResult("not-a-real-outcome")
        self.assertEqual(contracts._bool_to_typed(True).outcome, "confirmed_applied")
        self.assertEqual(contracts._bool_to_typed(False).outcome, "uncertain")
        self.assertEqual(contracts._bool_to_typed(None).outcome, "uncertain")

    def test_systemd_transport_edges(self):
        with self.assertRaisesRegex(ValueError, "invalid_unit"):
            SystemdStartTransport("bad", read_state=lambda: {}, start=lambda d: True, stop_if_ours=lambda d: True)
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit", "UnitFileState": "enabled"}
        transport = SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state) if state else "bad",
            start=lambda d: True,
            stop_if_ours=lambda d: (_ for _ in ()).throw(RuntimeError("boom")),
        )
        self.assertEqual(transport.resource_id(), "systemd:infraops-agent.service")
        self.assertIn("systemd-enrolled-start", transport.contract_payload()["target"])
        with self.assertRaisesRegex(ValueError, "invalid_dispatch"):
            transport.apply("short")
        self.assertEqual(transport.apply("a" * 64).outcome, "confirmed_applied")
        transport._start = lambda d: "nope"
        self.assertEqual(transport.apply("a" * 64).outcome, "invalid_response")
        transport._start = lambda d: (_ for _ in ()).throw(OSError("x"))
        self.assertEqual(transport.apply("a" * 64).outcome, "uncertain")
        before = {"ActiveState": "inactive", "InvocationID": "inv-0"}
        after = {"ActiveState": "active", "InvocationID": "inv-1", "started_by": "other"}
        self.assertFalse(transport.verify_applied(before, "a" * 64, before))
        self.assertTrue(
            transport.verify_applied(
                {"ActiveState": "active", "InvocationID": "inv-1"}, "a" * 64, before
            )
        )
        self.assertFalse(transport.same_recovery_ownership({"InvocationID": "inv-0"}, before, "a" * 64))
        self.assertFalse(transport.same_recovery_ownership(after, before, "a" * 64))
        self.assertEqual(transport.rollback("a" * 64).outcome, "uncertain")
        transport._stop = lambda d: False
        self.assertEqual(transport.rollback("a" * 64).outcome, "uncertain")
        transport._stop = lambda d: "x"
        self.assertEqual(transport.rollback("a" * 64).outcome, "invalid_response")
        self.assertFalse(transport.verify_restored("x", before))
        self.assertFalse(
            transport.verify_restored({"ActiveState": "active"}, {"ActiveState": "inactive", "Id": "unit"})
        )
        self.assertTrue(
            transport.verify_restored(
                {"ActiveState": "inactive", "Id": "unit"},
                {"ActiveState": "inactive", "Id": "unit"},
            )
        )
        self.assertFalse(
            transport.verify_restored(
                {"ActiveState": "inactive", "Id": "other"},
                {"ActiveState": "inactive", "Id": "unit"},
            )
        )
        self.assertTrue(
            transport.verify_restored(
                {"ActiveState": "active", "InvocationID": "same"},
                {"ActiveState": "active", "InvocationID": "same"},
            )
        )
        bad = {"ok": True}
        transport._read = lambda: bad if False else "nope"
        with self.assertRaisesRegex(ValueError, "invalid_before_state"):
            transport.before_state()

    def test_docker_and_config_transports(self):
        with self.assertRaisesRegex(ValueError, "invalid_name"):
            DockerStartTransport("!!!", read_state=lambda: {}, start=lambda d: True, stop_if_ours=lambda d: True)
        cid = "c" * 64
        dstate = {"Id": cid, "State": "exited", "StartedAt": "old"}
        docker = DockerStartTransport(
            "app-container",
            read_state=lambda: dict(dstate),
            start=lambda d: True,
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        self.assertEqual(docker.resource_id(), "docker:app-container")
        self.assertEqual(docker.contract_payload()["target"], "docker-enrolled-start")
        with self.assertRaisesRegex(ValueError, "invalid_dispatch"):
            docker.apply("x")
        self.assertEqual(docker.apply("a" * 64).outcome, "confirmed_applied")
        docker._start = lambda d: (_ for _ in ()).throw(ValueError("x"))
        self.assertEqual(docker.apply("a" * 64).outcome, "uncertain")
        docker._start = lambda d: 123
        self.assertEqual(docker.apply("a" * 64).outcome, "invalid_response")
        before = {"Id": cid, "State": "exited"}
        running = {"Id": cid, "State": "running"}
        self.assertTrue(docker.verify_applied(running, "a" * 64, before))
        self.assertFalse(docker.verify_applied({"Id": "short", "State": "running"}, "a" * 64, before))
        self.assertFalse(docker.same_recovery_ownership({"Id": "d" * 64}, before, "a" * 64))
        self.assertFalse(
            docker.same_recovery_ownership({**running, "started_by": "other"}, before, "a" * 64)
        )
        self.assertTrue(docker.same_recovery_ownership(running, before, "a" * 64))
        docker._stop = lambda d: None
        self.assertEqual(docker.rollback("a" * 64).outcome, "uncertain")
        docker._stop = lambda d: (_ for _ in ()).throw(OSError("x"))
        self.assertEqual(docker.rollback("a" * 64).outcome, "uncertain")
        docker._stop = lambda d: object()
        self.assertEqual(docker.rollback("a" * 64).outcome, "invalid_response")
        self.assertFalse(docker.verify_restored("x", before))
        self.assertFalse(docker.verify_restored({"Id": "d" * 64, "State": "exited"}, before))
        self.assertTrue(docker.verify_restored({"Id": cid, "State": "exited"}, before))
        docker._read = lambda: "bad"
        with self.assertRaisesRegex(ValueError, "invalid_before_state"):
            docker.before_state()

        with self.assertRaisesRegex(ValueError, "invalid_property"):
            ConfigPropertyTransport("!!!", read_state=lambda: {}, apply=lambda d, v: True, restore=lambda d, v: True)
        cstate = {"property": "feature.flag", "value": "off"}
        cfg = ConfigPropertyTransport(
            "feature.flag",
            read_state=lambda: dict(cstate),
            apply=lambda d, v: True,
            restore=lambda d, v: True,
        )
        self.assertEqual(cfg.resource_id(), "config:feature.flag")
        self.assertEqual(cfg.contract_payload()["target"], "app-config-property")
        with self.assertRaisesRegex(ValueError, "invalid_apply"):
            cfg.apply("short", "on")
        with self.assertRaisesRegex(ValueError, "invalid_apply"):
            cfg.apply("a" * 64, "")
        self.assertEqual(cfg.apply("a" * 64, "on").outcome, "confirmed_applied")
        cfg._apply = lambda d, v: (_ for _ in ()).throw(RuntimeError("x"))
        self.assertEqual(cfg.apply("a" * 64, "on").outcome, "uncertain")
        cfg._apply = lambda d, v: object()
        self.assertEqual(cfg.apply("a" * 64, "on").outcome, "invalid_response")
        self.assertFalse(cfg.verify_applied({"property": "other", "value": "on"}, "a" * 64, cstate, "on"))
        self.assertFalse(cfg.verify_applied({"property": "feature.flag", "value": "x"}, "a" * 64, cstate, "on"))
        self.assertTrue(cfg.verify_applied({"property": "feature.flag", "value": "on"}, "a" * 64, cstate, "on"))
        self.assertFalse(cfg.same_recovery_ownership({"property": "other"}, cstate, "a" * 64))
        self.assertFalse(
            cfg.same_recovery_ownership(
                {"property": "feature.flag", "changed_by": "other"}, cstate, "a" * 64
            )
        )
        cfg._restore = lambda d, v: (_ for _ in ()).throw(OSError("x"))
        self.assertEqual(cfg.rollback("a" * 64, "on").outcome, "uncertain")
        cfg._restore = lambda d, v: False
        self.assertEqual(cfg.rollback("a" * 64, "on").outcome, "uncertain")
        cfg._restore = lambda d, v: object()
        self.assertEqual(cfg.rollback("a" * 64, "on").outcome, "invalid_response")
        self.assertTrue(cfg.verify_restored({"property": "feature.flag", "value": "off"}, cstate))
        cfg._read = lambda: {"property": "other", "value": "off"}
        with self.assertRaisesRegex(ValueError, "invalid_before_state"):
            cfg.before_state()

    def test_validate_independent_evidence_matrix(self):
        dispatch = "a" * 64
        base = _evidence("systemd:u.service", "start", dispatch, observed_state={"ActiveState": "active"})
        ok, reason = contracts.validate_independent_evidence(
            base,
            resource="systemd:u.service",
            operation="start",
            dispatch=dispatch,
            incident="INC-1",
            generation=1,
            expected_state={"ActiveState": "active"},
        )
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")
        cases = [
            (None, "missing_verifier_evidence"),
            ("x", "invalid_evidence_type"),
            ({**base, "observed": time.time() - 120}, "stale_observation"),
            ({k: v for k, v in base.items() if k != "observed"}, "missing_observation_timestamp"),
            ({**base, "source": "untrusted"}, "invalid_verification_source"),
            ({**base, "resource": "other"}, "wrong_resource"),
            ({**base, "operation": "stop"}, "wrong_operation"),
            ({**base, "dispatch": "b" * 64}, "wrong_dispatch"),
            ({**base, "incident": "INC-9"}, "wrong_incident"),
            ({**base, "generation": 9}, "wrong_generation"),
            ({**base, "observed_state": "x"}, "missing_observed_state"),
            ({**base, "observed_state": {"ActiveState": "inactive"}}, "observed_state_mismatch"),
        ]
        for evidence, expected in cases:
            ok, reason = contracts.validate_independent_evidence(
                evidence,
                resource="systemd:u.service",
                operation="start",
                dispatch=dispatch,
                incident="INC-1",
                generation=1,
                expected_state={"ActiveState": "active"},
            )
            self.assertFalse(ok)
            self.assertEqual(reason, expected)

    def _fresh_systemd(self, seed: str):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        transport = SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=lambda d: TypedMutationResult("confirmed_applied"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = hashlib_hex(seed)
        fence = _fence(self.tmp.name, 1, dispatch, transport.resource_id())
        ledger = str((Path(self.tmp.name) / ("ledger-%s.db" % seed)).resolve())
        return transport, dispatch, fence, ledger

    def test_execute_fail_closed_paths(self):
        transport, dispatch, fence, ledger = self._fresh_systemd("fc-base")
        blocked = contracts.execute_software_contract(
            transport=transport,
            dispatch=dispatch,
            stop_clear=lambda: False,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=ledger,
            fence_database=fence,
            incident="INC-1",
            generation=1,
            independent_verifier=_verifier(lambda: {"ActiveState": "inactive"}),
        )
        self.assertEqual(blocked["reason"], "emergency_stop")
        cases = [
            ("fc-fence", lambda t, d: dict(fence_token=99, independent_verifier=_verifier(lambda: {"ActiveState": "inactive"})), "blocked", None),
            ("fc-missing", lambda t, d: dict(independent_verifier=None), "blocked", "missing_verifier"),
            ("fc-type", lambda t, d: dict(independent_verifier="nope"), "blocked", "invalid_verifier"),
            (
                "fc-incomplete",
                lambda t, d: dict(independent_evidence={"resource": t.resource_id()}, independent_verifier=None),
                "blocked",
                "caller_evidence_without_verifier",
            ),
        ]
        for seed, overrides_fn, status, reason in cases:
            transport, dispatch, fence, ledger = self._fresh_systemd(seed)
            kwargs = dict(
                transport=transport,
                dispatch=dispatch,
                stop_clear=lambda: True,
                journal=lambda **k: None,
                fence_token=1,
                ledger_database=ledger,
                fence_database=fence,
                incident="INC-1",
                generation=1,
            )
            kwargs.update(overrides_fn(transport, dispatch))
            result = contracts.execute_software_contract(**kwargs)
            self.assertEqual(result["status"], status, seed)
            if reason:
                self.assertEqual(result["reason"], reason, seed)

    def test_mutation_outcome_branches(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        outcomes = [
            ("rejected_before_dispatch", "blocked"),
            ("no_op", "failed"),
            ("replay_detected", "blocked"),
            ("uncertain", "uncertain"),
            ("invalid_response", "uncertain"),
            ("confirmed_not_applied", "failed"),
            ("verification_failed", "failed"),
        ]
        for outcome, status in outcomes:
            transport = SystemdStartTransport(
                "infraops-agent.service",
                read_state=lambda: dict(state),
                start=lambda d, o=outcome: TypedMutationResult(o),
                stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
            )
            dispatch = hashlib_hex(outcome)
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
                independent_verifier=_verifier(lambda: dict(state)),
            )
            self.assertEqual(result["status"], status, outcome)

        # confirmed_applied but state unchanged → conflict
        transport = SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state),
            start=lambda d: TypedMutationResult("confirmed_applied"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "1" * 64
        fence = _fence(self.tmp.name, 1, dispatch, transport.resource_id())
        conflict = contracts.execute_software_contract(
            transport=transport,
            dispatch=dispatch,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=self.ledger,
            fence_database=fence,
            incident="INC-1",
            generation=1,
            independent_verifier=_verifier(lambda: {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit", "State": "exited", "property": "feature.flag", "value": "off"}),
        )
        self.assertEqual(conflict["status"], "conflict")

        # applied but verify fails
        flips = {"n": 0}

        def read():
            flips["n"] += 1
            if flips["n"] == 1:
                return {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
            return {"ActiveState": "failed", "InvocationID": "inv-1", "Id": "unit"}

        transport = SystemdStartTransport(
            "infraops-agent.service",
            read_state=read,
            start=lambda d: TypedMutationResult("confirmed_applied"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "2" * 64
        fence = _fence(self.tmp.name, 1, dispatch, transport.resource_id())
        failed = contracts.execute_software_contract(
            transport=transport,
            dispatch=dispatch,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=self.ledger,
            fence_database=fence,
            incident="INC-1",
            generation=1,
            independent_verifier=_verifier(lambda: {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit", "State": "exited", "property": "feature.flag", "value": "off"}),
        )
        self.assertEqual(failed["reason"], "post_state")

    def test_config_requires_new_value(self):
        cstate = {"property": "feature.flag", "value": "off"}
        cfg = ConfigPropertyTransport(
            "feature.flag",
            read_state=lambda: dict(cstate),
            apply=lambda d, v: TypedMutationResult("confirmed_applied"),
            restore=lambda d, v: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "3" * 64
        fence = _fence(self.tmp.name, 1, dispatch, cfg.resource_id(), operation="apply")
        with self.assertRaisesRegex(ValueError, "new_value_required"):
            contracts.execute_software_contract(
                transport=cfg,
                dispatch=dispatch,
                stop_clear=lambda: True,
                journal=lambda **k: None,
                fence_token=1,
                ledger_database=self.ledger,
                fence_database=fence,
                incident="INC-1",
                generation=1,
                independent_verifier=_verifier(lambda: dict(cstate)),
                mode="recovery",
            )

    def test_emergency_stop_blocks(self):
        transport = SystemdStartTransport(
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
            independent_verifier=_verifier(lambda: {"ActiveState": "inactive", "InvocationID": "x", "Id": "u"}),
            mode="recovery",
        )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["reason"], "emergency_stop")

    def test_multi_step_healthy_and_failures(self):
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
            fence_database=self.ledger,
        )
        self.assertEqual(result.get("reason"), "synthetic_multi_step_fence_rejected")
        self.assertNotEqual(result["status"], "verified")

        self.assertEqual(
            contracts.execute_software_multi_step(
                plan_name="missing-plan",
                steps=[],
                stop_clear=lambda: True,
                ledger_database=self.ledger,
                plan_id="c" * 64,
                incident="INC-1",
                generation=1,
            )["status"],
            "not_enrolled",
        )
        self.assertEqual(
            contracts.execute_software_multi_step(
                plan_name="dns-then-app-start-v1",
                steps=steps,
                stop_clear=lambda: False,
                ledger_database=self.ledger,
                plan_id="c" * 64,
                incident="INC-1",
                generation=1,
            )["reason"],
            "emergency_stop",
        )
        with self.assertRaisesRegex(ValueError, "invalid_plan_id"):
            contracts.execute_software_multi_step(
                plan_name="dns-then-app-start-v1",
                steps=steps,
                stop_clear=lambda: True,
                ledger_database=self.ledger,
                plan_id="short",
                incident="INC-1",
                generation=1,
            )
        with self.assertRaisesRegex(ValueError, "multi_step_arity"):
            contracts.execute_software_multi_step(
                plan_name="dns-then-app-start-v1",
                steps=[],
                stop_clear=lambda: True,
                ledger_database=self.ledger,
                plan_id="c" * 64,
                incident="INC-1",
                generation=1,
            )

        bad_steps = list(steps)
        bad_steps[0] = lambda: {"status": "ok", "outcome": "not-typed"}
        bad = contracts.execute_software_multi_step(
            plan_name="dns-then-app-start-v1",
            steps=bad_steps,
            stop_clear=lambda: True,
            ledger_database=self.ledger,
            plan_id="d" * 64,
            incident="INC-1",
            generation=1,
            fence_database=self.ledger,
        )
        self.assertEqual(bad.get("reason"), "synthetic_multi_step_fence_rejected")

        fail_steps = list(steps)
        fail_steps[-1] = lambda: {"status": "failed", "outcome": "failed"}
        failed = contracts.execute_software_multi_step(
            plan_name="dns-then-app-start-v1",
            steps=fail_steps,
            stop_clear=lambda: True,
            ledger_database=self.ledger,
            plan_id="e" * 64,
            incident="INC-1",
            generation=1,
            fence_database=self.ledger,
        )
        self.assertEqual(failed.get("reason"), "synthetic_multi_step_fence_rejected")

        # Mid-plan emergency stop
        calls = {"n": 0}

        def stop_after_first():
            calls["n"] += 1
            return calls["n"] <= 1

        mid = contracts.execute_software_multi_step(
            plan_name="dns-then-app-start-v1",
            steps=steps,
            stop_clear=stop_after_first,
            ledger_database=self.ledger,
            plan_id="f" * 64,
            incident="INC-1",
            generation=1,
            fence_database=self.ledger,
        )
        # With mutation-capable plans, missing admitted step fences fail closed first.
        self.assertIn(mid["reason"], ("emergency_stop", "synthetic_multi_step_fence_rejected"))

    def test_rollback_reconciliation_and_uncertain_rollback(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        applied = {"ActiveState": "active", "InvocationID": "inv-1", "Id": "unit"}
        phase = {"n": 0}

        def read():
            phase["n"] += 1
            # before, after (post-apply), then concurrent change before rollback
            if phase["n"] == 1:
                return dict(state)
            if phase["n"] == 2:
                return dict(applied)
            return {"ActiveState": "active", "InvocationID": "inv-OTHER", "Id": "unit"}

        transport = SystemdStartTransport(
            "infraops-agent.service",
            read_state=read,
            start=lambda d: TypedMutationResult("confirmed_applied"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        dispatch = "7" * 64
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
            independent_verifier=_verifier(lambda: dict(read())),
            mode="rollback_exercise",
        )
        self.assertIn(result["outcome"], ("reconciliation_required", "uncertain", "failed"))

        # Uncertain rollback after successful apply
        state2 = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}

        def start2(dispatch):
            state2.update({"ActiveState": "active", "InvocationID": "inv-1"})
            return TypedMutationResult("confirmed_applied")

        transport2 = SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: dict(state2),
            start=start2,
            stop_if_ours=lambda d: TypedMutationResult("uncertain", detail="lost"),
        )
        dispatch2 = "8" * 64
        fence2 = _fence(self.tmp.name, 1, dispatch2, transport2.resource_id())
        uncertain = contracts.execute_software_contract(
            transport=transport2,
            dispatch=dispatch2,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=self.ledger,
            fence_database=fence2,
            incident="INC-1",
            generation=1,
            independent_verifier=_verifier(lambda: dict(state2)),
            mode="rollback_exercise",
        )
        self.assertEqual(uncertain["outcome"], "uncertain")

    def test_rejected_rollback_preserves_quarantine_after_restart(self):
        from resolver import software_recovery_ledger as ledger

        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        dispatch = "9" * 64
        calls = []

        def start(d):
            state.update(ActiveState="active", InvocationID="inv-1")
            return TypedMutationResult("confirmed_applied")

        def stop(d):
            calls.append(d)
            return TypedMutationResult("rejected_before_dispatch", detail="ownership_lost")

        transport = SystemdStartTransport(
            "infraops-agent.service", read_state=lambda: dict(state),
            start=start, stop_if_ours=stop,
        )
        fence = _fence(self.tmp.name, 1, dispatch, transport.resource_id())
        result = contracts.execute_software_contract(
            transport=transport, dispatch=dispatch, stop_clear=lambda: True,
            journal=lambda **k: None, fence_token=1, ledger_database=self.ledger,
            fence_database=fence, incident="INC-1", generation=1,
            independent_verifier=_verifier(lambda: dict(state)), mode="rollback_exercise",
        )
        self.assertEqual(result["outcome"], "failed", result)
        self.assertEqual(calls, [dispatch])
        self.assertEqual(state["ActiveState"], "active")
        self.assertTrue(ledger.is_quarantined(self.ledger, dispatch, fence_database=fence))
        recovered = ledger.reconcile_incomplete(self.ledger, dispatch, fence_database=fence)
        self.assertEqual(recovered["action"], "preserve_quarantine")
        self.assertFalse(recovered["replay_safe"])

    def test_observation_helpers_and_no_op_classification(self):
        transport = SystemdStartTransport(
            "infraops-agent.service",
            read_state=lambda: {"ActiveState": "inactive", "InvocationID": "x"},
            start=lambda d: TypedMutationResult("confirmed_applied"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        self.assertEqual(
            contracts.expected_healthy_state(transport),
            {"ActiveState": "active"},
        )
        cid = "a" * 64
        docker = DockerStartTransport(
            "web",
            read_state=lambda: {"Id": cid, "State": "exited"},
            start=lambda d: TypedMutationResult("confirmed_applied"),
            stop_if_ours=lambda d: TypedMutationResult("confirmed_applied"),
        )
        self.assertEqual(
            contracts.expected_healthy_state(docker, {"Id": cid, "State": "running"}),
            {"State": "running", "Id": cid},
        )
        cfg = ConfigPropertyTransport(
            "feature.flag",
            read_state=lambda: {"property": "feature.flag", "value": "on"},
            apply=lambda d, v: TypedMutationResult("confirmed_applied"),
            restore=lambda d, v: TypedMutationResult("confirmed_applied"),
        )
        self.assertEqual(
            contracts.expected_healthy_state(cfg, {"property": "feature.flag", "value": "on"}),
            {"property": "feature.flag", "value": "on"},
        )
        self.assertEqual(
            contracts.classify_no_op(
                before={"ActiveState": "active"},
                observed={"ActiveState": "active"},
                transport=transport,
            ),
            "already_healthy",
        )
        self.assertEqual(
            contracts.classify_no_op(
                before={"ActiveState": "inactive"},
                observed={"ActiveState": "active"},
                transport=transport,
            ),
            "spontaneously_recovered",
        )
        self.assertEqual(
            contracts.classify_no_op(
                before={"ActiveState": "inactive"},
                observed={"ActiveState": "failed"},
                transport=transport,
            ),
            "uncertain_execution",
        )

        dispatch = "9" * 64
        merged, reason = contracts.run_independent_observation(
            lambda phase: {
                "source": "local_reader",
                "observed": time.time(),
                "observed_state": {"ActiveState": "active"},
            },
            phase="post",
            resource="systemd:infraops-agent.service",
            operation="start",
            dispatch=dispatch,
            incident="INC-1",
            generation=1,
            expected_state={"ActiveState": "active"},
        )
        self.assertEqual(reason, "ok")
        self.assertEqual(merged["resource"], "systemd:infraops-agent.service")
        self.assertIsNone(
            contracts.run_independent_observation(
                "not-callable",
                phase="post",
                resource="systemd:infraops-agent.service",
                operation="start",
                dispatch=dispatch,
                incident="INC-1",
                generation=1,
                expected_state={"ActiveState": "active"},
            )[0]
        )
        self.assertEqual(
            contracts.run_independent_observation(
                lambda phase: (_ for _ in ()).throw(RuntimeError("boom")),
                phase="post",
                resource="systemd:infraops-agent.service",
                operation="start",
                dispatch=dispatch,
                incident="INC-1",
                generation=1,
                expected_state={"ActiveState": "active"},
            )[1],
            "verifier_exception:RuntimeError",
        )
        self.assertEqual(
            contracts.run_independent_observation(
                lambda phase: "bad",
                phase="post",
                resource="systemd:infraops-agent.service",
                operation="start",
                dispatch=dispatch,
                incident="INC-1",
                generation=1,
                expected_state={"ActiveState": "active"},
            )[1],
            "invalid_verifier_result",
        )
        self.assertEqual(
            contracts.run_independent_observation(
                lambda phase: {
                    "source": "local_reader",
                    "observed": time.time(),
                    "observed_state": {"ActiveState": "active"},
                    "resource": "other",
                },
                phase="post",
                resource="systemd:infraops-agent.service",
                operation="start",
                dispatch=dispatch,
                incident="INC-1",
                generation=1,
                expected_state={"ActiveState": "active"},
            )[1],
            "verifier_identity_mismatch:resource",
        )
        self.assertEqual(
            contracts.run_independent_observation(
                lambda phase: {"source": "local_reader", "observed_state": {"ActiveState": "active"}},
                phase="post",
                resource="systemd:infraops-agent.service",
                operation="start",
                dispatch=dispatch,
                incident="INC-1",
                generation=1,
                expected_state={"ActiveState": "active"},
            )[1],
            "missing_observation_timestamp",
        )
        forbidden = dict(_evidence("systemd:infraops-agent.service", "start", dispatch))
        forbidden["from_transport"] = True
        forbidden["observed_state"] = {"ActiveState": "active"}
        self.assertEqual(
            contracts.validate_independent_evidence(
                forbidden,
                resource="systemd:infraops-agent.service",
                operation="start",
                dispatch=dispatch,
                incident="INC-1",
                generation=1,
                expected_state={"ActiveState": "active"},
            )[1],
            "transport_observation_forbidden",
        )

    def test_production_transports_with_injected_runners(self):
        def systemd_runner(argv, mutate=False):
            if mutate:
                return True
            return {
                "Id": "infraops-agent.service",
                "ActiveState": "inactive" if not mutate else "active",
                "InvocationID": "inv-0",
                "UnitFileState": "enabled",
                "FragmentPath": "/lib/systemd/system/infraops-agent.service",
            }

        state = {"ActiveState": "inactive", "InvocationID": "inv-0"}

        def runner(argv, mutate=False):
            if not mutate:
                return {
                    "Id": "infraops-agent.service",
                    "ActiveState": state["ActiveState"],
                    "InvocationID": state["InvocationID"],
                    "UnitFileState": "enabled",
                    "FragmentPath": "/x",
                }
            state["ActiveState"] = "active" if argv[1] == "start" else "inactive"
            state["InvocationID"] = "inv-1" if argv[1] == "start" else "inv-0"
            return True

        prod = contracts.ProductionSystemdTransport("infraops-agent.service", runner=runner)
        self.assertEqual(prod.discover_state()["ActiveState"], "inactive")
        self.assertEqual(prod.apply("a" * 64).outcome, "confirmed_applied")
        self.assertEqual(prod.discover_state()["ActiveState"], "active")
        self.assertEqual(prod.rollback("a" * 64).outcome, "confirmed_applied")
        with self.assertRaisesRegex(ValueError, "invalid_unit"):
            contracts.ProductionSystemdTransport("bad")

        cid = "b" * 64
        dstate = {"Id": cid, "State": "exited"}

        def docker_runner(argv, mutate=False):
            if not mutate:
                return dict(dstate)
            if argv[1] == "start":
                dstate["State"] = "running"
                dstate["StartedAt"] = "new"
            else:
                dstate["State"] = "exited"
            return True

        pd = contracts.ProductionDockerTransport("app1", runner=docker_runner)
        self.assertEqual(pd.discover_state()["State"], "exited")
        self.assertEqual(pd.apply("a" * 64).outcome, "confirmed_applied")
        self.assertEqual(pd.rollback("a" * 64).outcome, "confirmed_applied")
        with self.assertRaisesRegex(ValueError, "invalid_name"):
            contracts.ProductionDockerTransport("!!!")

        # Runner argv guards
        with self.assertRaisesRegex(ValueError, "invalid_argv"):
            contracts._systemctl_runner("bad")
        with self.assertRaisesRegex(ValueError, "systemd_runner_restricted"):
            contracts._systemctl_runner(["notctl", "show"])
        with self.assertRaisesRegex(ValueError, "invalid_argv"):
            contracts._docker_runner([])
        with self.assertRaisesRegex(ValueError, "docker_runner_restricted"):
            contracts._docker_runner(["podman", "inspect", "x"])

        # Mutation outcome edges on production transports
        def fail_runner(argv, mutate=False):
            if mutate:
                return False
            return {
                "Id": "infraops-agent.service",
                "ActiveState": "inactive",
                "InvocationID": "inv",
                "UnitFileState": "enabled",
                "FragmentPath": "/x",
            }

        failed = contracts.ProductionSystemdTransport("infraops-agent.service", runner=fail_runner)
        self.assertEqual(failed.apply("a" * 64).outcome, "uncertain")

        for identity in (None, "", "wrong.service"):
            with self.subTest(identity=identity):
                calls = []
                def missing_identity_runner(argv, mutate=False):
                    calls.append(mutate)
                    return {"Id": identity, "ActiveState": "inactive"}
                invalid = contracts.ProductionSystemdTransport(
                    "infraops-agent.service", runner=missing_identity_runner
                )
                with self.assertRaisesRegex(ValueError, "systemd_identity_unverified"):
                    invalid.discover_state()
                self.assertEqual(calls, [False])

        def lost_after_runner(argv, mutate=False):
            if mutate:
                return True
            if lost_after_runner.reads:
                raise TimeoutError("post-dispatch observation lost")
            lost_after_runner.reads += 1
            return {"Id": "infraops-agent.service", "ActiveState": "inactive"}
        lost_after_runner.reads = 0
        lost = contracts.ProductionSystemdTransport(
            "infraops-agent.service", runner=lost_after_runner
        )
        self.assertEqual(lost.apply("a" * 64).outcome, "uncertain")

        def boom_runner(argv, mutate=False):
            if mutate:
                raise OSError("x")
            return {
                "Id": "infraops-agent.service",
                "ActiveState": "inactive",
                "InvocationID": "inv",
                "UnitFileState": "enabled",
                "FragmentPath": "/x",
            }

        boom = contracts.ProductionSystemdTransport("infraops-agent.service", runner=boom_runner)
        self.assertEqual(boom.apply("a" * 64).outcome, "uncertain")

    def test_production_rollback_rejects_changed_start_instance(self):
        dispatch = "a" * 64
        state = {"Id": "test.service", "ActiveState": "inactive", "InvocationID": "old"}
        writes = []
        def systemd_runner(argv, mutate=False):
            if not mutate:
                return dict(state)
            writes.append(argv)
            state.update(ActiveState="active", InvocationID="new")
            return True
        transport = contracts.ProductionSystemdTransport("test.service", runner=systemd_runner)
        self.assertEqual(transport.rollback(dispatch).outcome, "rejected_before_dispatch")
        self.assertEqual(transport.apply(dispatch).outcome, "confirmed_applied")
        self.assertEqual(transport.rollback("b" * 64).outcome, "rejected_before_dispatch")
        state["InvocationID"] = "external"
        self.assertEqual(transport.rollback(dispatch).outcome, "rejected_before_dispatch")
        self.assertEqual(len(writes), 1)

        for conflict in ("Id", "StartedAt"):
            with self.subTest(conflict=conflict):
                state = {"Id": "c" * 64, "State": "exited", "StartedAt": "old"}
                writes = []
                def docker_runner(argv, mutate=False):
                    if not mutate:
                        return dict(state)
                    writes.append(argv)
                    state.update(State="running", StartedAt="new")
                    return True
                transport = contracts.ProductionDockerTransport("app1", runner=docker_runner)
                self.assertEqual(transport.apply(dispatch).outcome, "confirmed_applied")
                self.assertEqual(writes[0][-1], "c" * 64)
                state[conflict] = "d" * 64 if conflict == "Id" else "external"
                self.assertEqual(transport.rollback(dispatch).outcome, "rejected_before_dispatch")
                self.assertEqual(len(writes), 1)

    def test_docker_failed_command_is_uncertain(self):
        transport = contracts.ProductionDockerTransport(
            "app1", runner=lambda argv, mutate=False: False if mutate else {
                "Id": "c" * 64, "State": "exited", "StartedAt": "old"}
        )
        self.assertEqual(transport.apply("a" * 64).outcome, "uncertain")

    def test_multi_step_requires_real_fencing(self):
        plan = contracts.SOFTWARE_MULTI_STEP_SPECS["dns-then-app-start-v1"]
        steps = [lambda: {"status": "verified", "outcome": "verified"} for _ in plan["steps"]]
        blocked = contracts.execute_software_multi_step(
            plan_name="dns-then-app-start-v1",
            steps=steps,
            stop_clear=lambda: True,
            ledger_database=self.ledger,
            plan_id="c" * 64,
            incident="INC-1",
            generation=1,
            fence_database=None,
        )
        self.assertEqual(blocked["reason"], "fence_database_required")
        fence = _fence(self.tmp.name, 1, "d" * 64, "plan:dns-then-app-start-v1:app_start", operation="service_start")
        synthetic = contracts.execute_software_multi_step(
            plan_name="dns-then-app-start-v1",
            steps=steps,
            stop_clear=lambda: True,
            ledger_database=self.ledger,
            plan_id="d" * 64,
            incident="INC-1",
            generation=1,
            fence_database=fence,
        )
        self.assertEqual(synthetic["reason"], "synthetic_multi_step_fence_rejected")


def hashlib_hex(seed: str) -> str:
    import hashlib

    return hashlib.sha256(seed.encode()).hexdigest()


if __name__ == "__main__":
    unittest.main()
