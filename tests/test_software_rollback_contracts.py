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
        self.tmp = tempfile.TemporaryDirectory()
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
        dstate = {"Id": cid, "State": "exited"}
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
            ({**base, "observed": time.time() - 120}, "stale_or_missing_observation"),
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

    def test_validate_authoritative_fence_matrix(self):
        dispatch = "a" * 64
        target = "systemd:infraops-agent.service"
        good = _fence(self.tmp.name, 1, dispatch, target)
        row, reason = contracts.validate_authoritative_fence(
            database=good,
            fence_token=1,
            dispatch=dispatch,
            target=target,
            incident="INC-1",
            generation=1,
            operation="start",
            contract_version="v1",
        )
        self.assertIsNotNone(row)
        self.assertEqual(reason, "ok")

        self.assertEqual(
            contracts.validate_authoritative_fence(
                database=good,
                fence_token="1",
                dispatch=dispatch,
                target=target,
                incident="INC-1",
                generation=1,
                operation="start",
                contract_version="v1",
            )[1],
            "fence_token_not_int",
        )
        self.assertEqual(
            contracts.validate_authoritative_fence(
                database=good,
                fence_token=1,
                dispatch="short",
                target=target,
                incident="INC-1",
                generation=1,
                operation="start",
                contract_version="v1",
            )[1],
            "invalid_dispatch",
        )
        self.assertEqual(
            contracts.validate_authoritative_fence(
                database=good,
                fence_token=1,
                dispatch=dispatch,
                target=target,
                incident="INC-1",
                generation=1,
                operation="",
                contract_version="v1",
            )[1],
            "operation_required",
        )
        self.assertEqual(
            contracts.validate_authoritative_fence(
                database=good,
                fence_token=1,
                dispatch=dispatch,
                target=target,
                incident="INC-1",
                generation=1,
                operation="start",
                contract_version="",
            )[1],
            "contract_version_required",
        )
        self.assertEqual(
            contracts.validate_authoritative_fence(
                database="relative.db",
                fence_token=1,
                dispatch=dispatch,
                target=target,
                incident="INC-1",
                generation=1,
                operation="start",
                contract_version="v1",
            )[1],
            "fence_database_missing",
        )
        inactive = _fence(self.tmp.name, 2, dispatch, target, state="released")
        self.assertEqual(
            contracts.validate_authoritative_fence(
                database=inactive,
                fence_token=2,
                dispatch=dispatch,
                target=target,
                incident="INC-1",
                generation=1,
                operation="start",
                contract_version="v1",
            )[1],
            "fence_not_active",
        )
        mismatch = _fence(self.tmp.name, 3, dispatch, target, incident="INC-OTHER")
        self.assertEqual(
            contracts.validate_authoritative_fence(
                database=mismatch,
                fence_token=3,
                dispatch=dispatch,
                target=target,
                incident="INC-1",
                generation=1,
                operation="start",
                contract_version="v1",
            )[1],
            "fence_incident_mismatch",
        )
        op_bad = _fence(self.tmp.name, 4, dispatch, target, operation="stop")
        self.assertEqual(
            contracts.validate_authoritative_fence(
                database=op_bad,
                fence_token=4,
                dispatch=dispatch,
                target=target,
                incident="INC-1",
                generation=1,
                operation="start",
                contract_version="v1",
            )[1],
            "fence_operation_mismatch",
        )
        ver_bad = _fence(self.tmp.name, 5, dispatch, target, version="v9")
        self.assertEqual(
            contracts.validate_authoritative_fence(
                database=ver_bad,
                fence_token=5,
                dispatch=dispatch,
                target=target,
                incident="INC-1",
                generation=1,
                operation="start",
                contract_version="v1",
            )[1],
            "fence_version_mismatch",
        )
        no_owner = _fence(self.tmp.name, 6, dispatch, target, owner="")
        self.assertEqual(
            contracts.validate_authoritative_fence(
                database=no_owner,
                fence_token=6,
                dispatch=dispatch,
                target=target,
                incident="INC-1",
                generation=1,
                operation="start",
                contract_version="v1",
            )[1],
            "fence_owner_missing",
        )
        stale = _fence(self.tmp.name, 7, dispatch, target, extra_token=99)
        self.assertEqual(
            contracts.validate_authoritative_fence(
                database=stale,
                fence_token=7,
                dispatch=dispatch,
                target=target,
                incident="INC-1",
                generation=1,
                operation="start",
                contract_version="v1",
            )[1],
            "fence_stale",
        )
        inactive_res = _fence(self.tmp.name, 8, dispatch, target, reservation="released")
        self.assertEqual(
            contracts.validate_authoritative_fence(
                database=inactive_res,
                fence_token=8,
                dispatch=dispatch,
                target=target,
                incident="INC-1",
                generation=1,
                operation="start",
                contract_version="v1",
            )[1],
            "reservation_inactive",
        )
        missing = _fence(self.tmp.name, 9, "b" * 64, target)
        self.assertEqual(
            contracts.validate_authoritative_fence(
                database=missing,
                fence_token=9,
                dispatch=dispatch,
                target=target,
                incident="INC-1",
                generation=1,
                operation="start",
                contract_version="v1",
            )[1],
            "fence_not_found",
        )

    def test_systemd_recovery_remains_applied(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}

        def start(dispatch):
            state.update({"ActiveState": "active", "InvocationID": "inv-1"})
            return TypedMutationResult("confirmed_applied")

        transport = SystemdStartTransport(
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

    def test_docker_recovery_and_config_rollback_exercise(self):
        cid = "d" * 64
        dstate = {"Id": cid, "State": "exited"}

        def dstart(dispatch):
            dstate["State"] = "running"
            return TypedMutationResult("confirmed_applied")

        def dstop(dispatch):
            dstate["State"] = "exited"
            return TypedMutationResult("confirmed_applied")

        docker = DockerStartTransport(
            "web",
            read_state=lambda: dict(dstate),
            start=dstart,
            stop_if_ours=dstop,
        )
        dispatch = "b" * 64
        fence = _fence(self.tmp.name, 1, dispatch, docker.resource_id())
        recovered = contracts.execute_software_contract(
            transport=docker,
            dispatch=dispatch,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=self.ledger,
            fence_database=fence,
            incident="INC-1",
            generation=1,
            independent_evidence=_evidence(docker.resource_id(), "start", dispatch),
            mode="recovery",
        )
        self.assertEqual(recovered["outcome"], "verified")
        self.assertEqual(dstate["State"], "running")

        cstate = {"property": "feature.flag", "value": "off"}

        def apply(dispatch, new_value):
            cstate["value"] = new_value
            return TypedMutationResult("confirmed_applied")

        def restore(dispatch, expected_current):
            cstate["value"] = "off"
            return TypedMutationResult("confirmed_applied")

        cfg = ConfigPropertyTransport(
            "feature.flag",
            read_state=lambda: dict(cstate),
            apply=apply,
            restore=restore,
        )
        cdispatch = "c" * 64
        cfence = _fence(self.tmp.name, 1, cdispatch, cfg.resource_id(), operation="apply")
        rolled = contracts.execute_software_contract(
            transport=cfg,
            dispatch=cdispatch,
            stop_clear=lambda: True,
            journal=lambda **k: None,
            fence_token=1,
            ledger_database=self.ledger,
            fence_database=cfence,
            incident="INC-1",
            generation=1,
            independent_evidence=_evidence(cfg.resource_id(), "apply", cdispatch),
            mode="rollback_exercise",
            new_value="on",
        )
        self.assertEqual(rolled["outcome"], "rolled_back")
        self.assertEqual(cstate["value"], "off")

    def test_rollback_exercise(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}

        def start(dispatch):
            state.update({"ActiveState": "active", "InvocationID": "inv-1"})
            return TypedMutationResult("confirmed_applied")

        def stop(dispatch):
            state.update({"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"})
            return TypedMutationResult("confirmed_applied")

        transport = SystemdStartTransport(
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
        with self.assertRaisesRegex(ValueError, "invalid_dispatch"):
            contracts.execute_software_contract(
                transport=transport,
                dispatch="short",
                stop_clear=lambda: True,
                journal=lambda **k: None,
                fence_token=1,
                ledger_database=ledger,
                fence_database=fence,
                incident="INC-1",
                generation=1,
                independent_evidence=_evidence(transport.resource_id(), "start", dispatch),
            )
        with self.assertRaisesRegex(ValueError, "invalid_mode"):
            contracts.execute_software_contract(
                transport=transport,
                dispatch=dispatch,
                stop_clear=lambda: True,
                journal=lambda **k: None,
                fence_token=1,
                ledger_database=ledger,
                fence_database=fence,
                incident="INC-1",
                generation=1,
                independent_evidence=_evidence(transport.resource_id(), "start", dispatch),
                mode="live_prod",
            )
        with self.assertRaisesRegex(ValueError, "incident_required"):
            contracts.execute_software_contract(
                transport=transport,
                dispatch=dispatch,
                stop_clear=lambda: True,
                journal=lambda **k: None,
                fence_token=1,
                ledger_database=ledger,
                fence_database=fence,
                incident="",
                generation=1,
                independent_evidence=_evidence(transport.resource_id(), "start", dispatch),
            )
        with self.assertRaisesRegex(ValueError, "generation_required"):
            contracts.execute_software_contract(
                transport=transport,
                dispatch=dispatch,
                stop_clear=lambda: True,
                journal=lambda **k: None,
                fence_token=1,
                ledger_database=ledger,
                fence_database=fence,
                incident="INC-1",
                generation=0,
                independent_evidence=_evidence(transport.resource_id(), "start", dispatch),
            )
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
            independent_evidence=_evidence(transport.resource_id(), "start", dispatch),
        )
        self.assertEqual(blocked["reason"], "emergency_stop")

        cases = [
            ("fc-fence", lambda t, d: dict(fence_token=99, independent_evidence=_evidence(t.resource_id(), "start", d)), "blocked", None),
            ("fc-missing", lambda t, d: dict(independent_evidence=None), "blocked", "missing_verifier"),
            ("fc-type", lambda t, d: dict(independent_evidence="nope"), "blocked", "invalid_verifier"),
            ("fc-incomplete", lambda t, d: dict(independent_evidence={"resource": t.resource_id()}), "blocked", "verifier_missing_"),
            ("fc-res", lambda t, d: dict(independent_evidence=_evidence("docker:x", "start", d)), "blocked", "verifier_wrong_resource"),
            ("fc-disp", lambda t, d: dict(independent_evidence=_evidence(t.resource_id(), "start", "f" * 64)), "blocked", "verifier_wrong_dispatch"),
            ("fc-inc", lambda t, d: dict(independent_evidence=_evidence(t.resource_id(), "start", d, incident="OTHER")), "blocked", "verifier_wrong_incident"),
            ("fc-gen", lambda t, d: dict(independent_evidence=_evidence(t.resource_id(), "start", d, generation=9)), "blocked", "verifier_wrong_generation"),
            ("fc-src", lambda t, d: dict(independent_evidence=_evidence(t.resource_id(), "start", d, source="attacker")), "blocked", "invalid_verification_source"),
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
            if reason and reason.endswith("_"):
                self.assertTrue(result["reason"].startswith(reason), seed)
            elif reason:
                self.assertEqual(result["reason"], reason, seed)

    def test_mutation_outcome_branches(self):
        state = {"ActiveState": "inactive", "InvocationID": "inv-0", "Id": "unit"}
        outcomes = [
            ("rejected_before_dispatch", "blocked"),
            ("no_op", "verified"),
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
                independent_evidence=_evidence(transport.resource_id(), "start", dispatch),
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
            independent_evidence=_evidence(transport.resource_id(), "start", dispatch),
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
            independent_evidence=_evidence(transport.resource_id(), "start", dispatch),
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
                independent_evidence=_evidence(cfg.resource_id(), "apply", dispatch),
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
            independent_evidence=_evidence(transport.resource_id(), "start", "e" * 64),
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
        )
        self.assertEqual(result["status"], "verified")
        self.assertTrue(result["healthy"])
        self.assertFalse(result["production_enrolled"])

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
        )
        self.assertEqual(bad["status"], "uncertain")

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
        )
        self.assertEqual(failed["reason"], "step_failed")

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
        )
        self.assertEqual(mid["reason"], "emergency_stop")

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
            independent_evidence=_evidence(transport.resource_id(), "start", dispatch),
            mode="rollback_exercise",
        )
        self.assertEqual(result["outcome"], "reconciliation_required")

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
            independent_evidence=_evidence(transport2.resource_id(), "start", dispatch2),
            mode="rollback_exercise",
        )
        self.assertEqual(uncertain["outcome"], "uncertain")


def hashlib_hex(seed: str) -> str:
    import hashlib

    return hashlib.sha256(seed.encode()).hexdigest()


if __name__ == "__main__":
    unittest.main()
