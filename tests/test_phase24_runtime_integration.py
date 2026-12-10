"""Phase XXIV: integrate Phase XXIII into production runtime machinery."""
from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver import enrollment_lifecycle as enroll
from resolver import execution_admission as admission
from resolver import phase23_acceptance as p23
from resolver import phase24_runtime_integration as p24
from resolver import readiness_observability as ready
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver.software_rollback_contracts import SystemdStartTransport, TypedMutationResult


ROOT = Path(__file__).resolve().parents[1]


def _fence_db(path, *, token, dispatch, target, incident, generation, operation="start", owner="exec"):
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
            (token, dispatch, target, owner, "single_target", "active", incident, generation, operation, "v1"),
        )
        db.execute(
            "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
            (target, incident, generation, dispatch, "claimed"),
        )
    os.chmod(path, 0o600)
    return str(path.resolve())


class Phase24RuntimeIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p24-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def _agent_db(self):
        db = self.base / "agent.sqlite"
        db.touch()
        os.chmod(db, 0o600)
        with sqlite3.connect(db) as conn:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.execute(
                "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
            )
            conn.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
            )
        admission.ensure_execution_schema(db)
        return db

    def test_upgrade_chain_artifact_enrollment_not_synthetic(self):
        tests_dir = str(ROOT / "tests")
        import sys

        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        import test_v237_production_artifact_acceptance as artifact

        agent_src, executor_src = artifact._chain_v237_artifacts()
        self.assertGreater(len(agent_src), 500)
        self.assertGreater(len(executor_src), 500)
        hashes = p24.hash_upgrade_chain_artifacts(agent_src=agent_src, executor_src=executor_src)
        self.assertNotEqual(hashes["agent_sha256"], hashes["executor_sha256"])
        self.assertEqual(hashes["bound_artifact_sha256"], hashes["executor_sha256"])

        enroll_db = self.base / "enroll.sqlite"
        enroll_db.touch()
        os.chmod(enroll_db, 0o600)
        target = "systemd-enrolled-start"
        version = "v1"
        digest = enroll.computed_contract_digest(target, version)
        release = "a" * 40
        now = time.time()
        template = {
            "accepted": True,
            "target": target,
            "contract_version": version,
            "operator": "ops@example.com",
            "accepted_at": now - 5,
            "expires_at": now + 3600,
            "test_evidence": {
                "verified": True,
                "suite": "phase24-upgrade-chain",
                "observed_at": now - 1,
                "operator": "ops@example.com",
            },
            "contract_sha256": digest,
        }
        bound = p24.enroll_generated_runtime_operation(
            enrollment_database=enroll_db,
            acceptance_path=self.base / "accept.json",
            agent_src=agent_src,
            executor_src=executor_src,
            expected_release_commit_sha=release,
            expected_device_id="app1",
            expected_resource_id="systemd:app.service",
            expected_operation="start",
            expected_contract_version=version,
            acceptance_template=template,
        )
        self.assertEqual(bound.get("status"), "enrolled", bound)
        self.assertEqual(bound["executor_sha256"], hashes["executor_sha256"])

    def test_dns_fail_recover_udp_tcp_then_app_via_claims(self):
        agent_db = self._agent_db()
        dispatch = "d" * 64
        with patch.object(admission, "unified_executor_stop_active", return_value=False), patch.object(
            admission, "trusted_agent_database", return_value=True
        ), patch.object(p24, "unified_executor_stop_active", return_value=False):
            result = p24.multi_step_dns_fail_recover_then_app(
                dns_name="canary.phase24.test.",
                dns_answer="10.24.0.1",
                wrong_answer="10.24.0.9",
                dispatch=dispatch,
                claim_database=agent_db,
                incident="INC-P24",
                generation=1,
                fence_token=5,
                executor_id="phase24-dns:1",
                emergency_stop_active=False,
            )
        self.assertEqual(result["status"], "ok", result)
        self.assertFalse(result["dns_before"]["peer_healthy"])
        self.assertTrue(result["dns_after"]["udp_ok"])
        self.assertTrue(result["dns_after"]["tcp_ok"])
        self.assertEqual(result["mutations"], 1)
        self.assertTrue(result["duplicate_blocked"])
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})

    def test_mode1_automatic_rollback_executes_inverse(self):
        enroll_db = self.base / "enroll.sqlite"
        enroll_db.touch()
        os.chmod(enroll_db, 0o600)
        target = "systemd-enrolled-start"
        version = "v1"
        digest = enroll.computed_contract_digest(target, version)
        release = "b" * 40
        device = "app1"
        unit = "app.service"
        resource = f"systemd:{unit}"
        now = time.time()
        for operation in ("start", "stop_if_started_by_recovery"):
            path = self.base / f"accept-{operation}.json"
            path.write_text(
                json.dumps(
                    {
                        "accepted": True,
                        "target": target,
                        "contract_version": version,
                        "release_commit_sha": release,
                        "artifact_sha256": "c" * 64,
                        "device_id": device,
                        "resource_id": resource,
                        "operation": operation,
                        "operator": "ops@example.com",
                        "accepted_at": now - 5,
                        "expires_at": now + 3600,
                        "test_evidence": {
                            "verified": True,
                            "suite": "phase24-mode1",
                            "observed_at": now - 1,
                            "operator": "ops@example.com",
                        },
                        "contract_sha256": digest,
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(path, 0o600)
            from resolver import mode1_runtime_registration as mode1

            self.assertEqual(
                mode1.register_isolated_software_operation(
                    enrollment_database=enroll_db,
                    acceptance_path=path,
                    expected_release_commit_sha=release,
                    expected_artifact_sha256="c" * 64,
                    expected_device_id=device,
                    expected_resource_id=resource,
                    expected_operation=operation,
                    expected_contract_version=version,
                ).get("status"),
                "enrolled",
            )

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
            unit, read_state=lambda: dict(state), start=start, stop_if_ours=stop_if_ours
        )
        dispatch = "e" * 64
        fence = _fence_db(
            self.base / "fence.sqlite",
            token=2,
            dispatch=dispatch,
            target=transport.resource_id(),
            incident="INC-P24-M1",
            generation=1,
        )
        ledger = str((self.base / "ledger.sqlite").resolve())

        def verifier(phase):
            return {"source": "local_reader", "observed": time.time(), "observed_state": dict(state)}

        with patch.object(p24, "unified_executor_stop_active", return_value=False):
            result = p24.execute_mode1_automatic_rollback(
                enrollment_database=enroll_db,
                transport=transport,
                dispatch=dispatch,
                fence_token=2,
                fence_database=fence,
                ledger_database=ledger,
                incident="INC-P24-M1",
                generation=1,
                device_id=device,
                release_commit_sha=release,
                independent_verifier=verifier,
                stop_clear=lambda: True,
            )
        self.assertTrue(
            result.get("automatic_rollback") is True or result.get("status") == "rolled_back",
            result,
        )
        self.assertEqual(len(rollbacks), 1)
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})

    def test_authoritative_fence_binds_dispatch_incident_owner(self):
        enroll_db = self.base / "enroll.sqlite"
        enroll_db.touch()
        os.chmod(enroll_db, 0o600)
        dispatch = "f" * 64
        fence = _fence_db(
            self.base / "fence2.sqlite",
            token=9,
            dispatch=dispatch,
            target="systemd:app.service",
            incident="INC-BIND",
            generation=2,
            owner="phase24-exec",
        )
        with patch.object(p24, "unified_executor_stop_active", return_value=False):
            bad_owner = p24.authoritative_mode1_preflight(
                enrollment_database=enroll_db,
                target="systemd-enrolled-start",
                version="v1",
                device_id="app1",
                resource_id="systemd:app.service",
                release_commit_sha="a" * 40,
                fence_database=fence,
                fence_token=9,
                dispatch=dispatch,
                incident="INC-BIND",
                generation=2,
                operation="start",
                contract_version="v1",
                expected_owner="wrong-owner",
                stop_probe=lambda: False,
            )
        self.assertEqual(bad_owner["reason"], "fence_owner_mismatch")
        mismatch = p24.authoritative_mode1_preflight(
            enrollment_database=enroll_db,
            target="systemd-enrolled-start",
            version="v1",
            device_id="app1",
            resource_id="systemd:app.service",
            release_commit_sha="a" * 40,
            fence_database=fence,
            fence_token=9,
            dispatch="0" * 64,
            incident="INC-BIND",
            generation=2,
            operation="start",
            contract_version="v1",
            expected_owner="phase24-exec",
            stop_probe=lambda: False,
        )
        self.assertTrue(str(mismatch["reason"]).startswith("fence:"))

    def test_memory_revalidates_recurring_unhealthy(self):
        db = self.base / "mem.sqlite"
        db.touch()
        os.chmod(db, 0o600)
        p23.record_incident_memory(
            database=db,
            memory_id="m24",
            incident="INC-MEM",
            fingerprint="fp-24",
            runbook="dns-then-app-start-v1",
            evidence={"verified": True},
        )
        healthy = p24.memory_assisted_plan_selection(
            database=db,
            fingerprint="fp-24",
            preferred_runbook="dns-then-app-start-v1",
            current_resource_healthy=True,
            operation_enrolled=True,
        )
        self.assertTrue(healthy["suppress_recovery"])
        self.assertFalse(healthy["authorize_mutation"])
        recurring = p24.memory_assisted_plan_selection(
            database=db,
            fingerprint="fp-24",
            preferred_runbook="dns-then-app-start-v1",
            current_resource_healthy=False,
            operation_enrolled=True,
        )
        self.assertTrue(recurring["authorize_mutation"])
        self.assertFalse(recurring.get("suppress_recovery"))
        self.assertEqual(recurring["reason"], "recurring_unhealthy_revalidated")

    def test_jira_create_resolve_reopen_recurrence(self):
        with p23.IsolatedJiraLifecycle() as jira:
            out = p24.jira_lifecycle_against_isolated_service(
                base_url=jira.base_url,
                summary="Phase24 recurrence",
                labels=["fp-24", "device:app1"],
                reopen=True,
            )
        self.assertEqual(out["status"], "ok", out)
        self.assertTrue(out["recurrence_handled"])
        self.assertFalse(out["production_jira"])

    def test_http_adapter_via_software_contract_no_parallel_ledger(self):
        enroll_db = self.base / "enroll-http.sqlite"
        enroll_db.touch()
        os.chmod(enroll_db, 0o600)
        target = "http-external-app-start"
        version = "v1"
        digest = enroll.computed_contract_digest(target, version)
        release = "d" * 40
        resource = "http:external-app"
        now = time.time()
        for operation in ("start", "stop_if_started_by_recovery"):
            path = self.base / f"http-{operation}.json"
            path.write_text(
                json.dumps(
                    {
                        "accepted": True,
                        "target": target,
                        "contract_version": version,
                        "release_commit_sha": release,
                        "artifact_sha256": "e" * 64,
                        "device_id": "app1",
                        "resource_id": resource,
                        "operation": operation,
                        "operator": "ops@example.com",
                        "accepted_at": now - 5,
                        "expires_at": now + 3600,
                        "test_evidence": {
                            "verified": True,
                            "suite": "phase24-http",
                            "observed_at": now - 1,
                            "operator": "ops@example.com",
                        },
                        "contract_sha256": digest,
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(path, 0o600)
            from resolver import mode1_runtime_registration as mode1

            self.assertEqual(
                mode1.register_isolated_software_operation(
                    enrollment_database=enroll_db,
                    acceptance_path=path,
                    expected_release_commit_sha=release,
                    expected_artifact_sha256="e" * 64,
                    expected_device_id="app1",
                    expected_resource_id=resource,
                    expected_operation=operation,
                    expected_contract_version=version,
                ).get("status"),
                "enrolled",
            )

        with p23.IsolatedExternalApp() as app:
            transport = p24.HttpAppStartTransport(app, resource_id=resource)
            dispatch = "1" * 64
            fence = _fence_db(
                self.base / "fence-http.sqlite",
                token=4,
                dispatch=dispatch,
                target=resource,
                incident="INC-HTTP",
                generation=1,
            )
            ledger = str((self.base / "ledger-http.sqlite").resolve())

            def verifier(phase):
                return {
                    "source": "local_reader",
                    "observed": time.time(),
                    "observed_state": transport.read_state(),
                }

            result = p24.execute_supported_software_adapter(
                adapter_id="http_external",
                transport=transport,
                dispatch=dispatch,
                fence_token=4,
                fence_database=fence,
                ledger_database=ledger,
                incident="INC-HTTP",
                generation=1,
                enrollment_database=enroll_db,
                device_id="app1",
                release_commit_sha=release,
                independent_verifier=verifier,
                stop_clear=lambda: True,
            )
            self.assertEqual(result.get("outcome"), "verified", result)
            self.assertEqual(app.mutation_count, 1)
            self.assertTrue(app.health_ok())
        self.assertFalse(hasattr(p24, "MutationJournal"))
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})

    def test_physical_adapters_remain_blocked(self):
        out = p24.execute_supported_software_adapter(
            adapter_id="mikrotik",
            transport=None,
            dispatch="2" * 64,
            fence_token=1,
            fence_database=self.base / "missing.sqlite",
            ledger_database=str(self.base / "l.sqlite"),
            incident="INC",
            generation=1,
        )
        self.assertEqual(out["status"], "blocked")
        self.assertEqual(out["physical_writes"], "NO-GO")

    def test_readiness_missing_evidence_not_healthy(self):
        snap = ready.build_ready_snapshot(
            database=self.base / "absent.sqlite",
            stop_active=False,
            trusted_database=False,
        )
        checked = p24.readiness_evidence_or_unknown(snap)
        self.assertFalse(checked["ready"])
        self.assertFalse(checked["auto_recovery_available"])
        self.assertFalse(checked.get("evidence_complete", True) and snap.get("trusted_database"))


if __name__ == "__main__":
    unittest.main()
