"""Phase XXIV/XXV runtime integration tests (fixtures seed authority; production never does)."""
from __future__ import annotations

from contextlib import closing
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_TESTS = Path(__file__).resolve().parent
if str(_TESTS) not in sys.path:
    sys.path.insert(0, str(_TESTS))
from phase25_test_fixtures import (  # noqa: E402
    lab_enrollment_revalidate,
    real_clear_emergency_stop,
    seed_isolated_claim_prerequisites,
)
from resolver import enrollment_lifecycle as enroll  # noqa: E402
from resolver import execution_admission as admission  # noqa: E402
from resolver import runtime_acceptance as p23  # noqa: E402
from resolver import runtime_integration as p24  # noqa: E402
from resolver import readiness_observability as ready  # noqa: E402
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS  # noqa: E402
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS  # noqa: E402
from resolver.software_rollback_contracts import SystemdStartTransport, TypedMutationResult  # noqa: E402


def _private_db(folder: Path, name: str = "agent.sqlite") -> Path:
    path = (folder / name).resolve()
    path.touch()
    os.chmod(path, 0o600)
    return path


def _fence_db(path, *, token, dispatch, target, incident, generation, operation="start", owner="exec"):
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
        db = _private_db(self.base)
        with closing(sqlite3.connect(db)) as conn, conn:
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

    def test_claim_fixture_closes_connection_and_rejects_duplicate(self):
        db = self.base / "fixture.sqlite"
        args = dict(database=db, dispatch="a" * 64, incident="INC", generation=1,
                    target="service:app", fence_token=3, owner="fixture")
        seed_isolated_claim_prerequisites(**args)
        with self.assertRaisesRegex(RuntimeError, "fixture_reservation_already_present"):
            seed_isolated_claim_prerequisites(**args)
        with closing(sqlite3.connect(db)) as conn:
            self.assertEqual(conn.execute("SELECT count(*) FROM recovery_reservations").fetchone()[0], 1)
            self.assertEqual(conn.execute("SELECT count(*) FROM platform_fences").fetchone()[0], 1)
        db.unlink()
        self.assertFalse(db.exists())

    def test_upgrade_chain_artifact_enrollment_not_synthetic(self):
        tests_dir = str(ROOT / "tests")
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        import test_v237_production_artifact_acceptance as artifact

        agent_src, executor_src = artifact._chain_v237_artifacts()
        hashes = p24.hash_upgrade_chain_artifacts(agent_src=agent_src, executor_src=executor_src)
        self.assertNotEqual(hashes["agent_sha256"], hashes["executor_sha256"])
        enroll_db = _private_db(self.base, "enroll.sqlite")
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

    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_dns_fail_recover_udp_tcp_then_app_via_claims(self):
        agent_db = self._agent_db()
        dns_dispatch = "d" * 64
        app_dispatch = "e" * 64
        seed_isolated_claim_prerequisites(
            database=agent_db,
            dispatch=dns_dispatch,
            incident="INC-P24.dns",
            generation=1,
            target="dns:isolated-peer",
            fence_token=5,
            owner="phase24-exec",
            operation="dns_restore",
        )
        seed_isolated_claim_prerequisites(
            database=agent_db,
            dispatch=app_dispatch,
            incident="INC-P24.app",
            generation=1,
            target="http:external-app",
            fence_token=6,
            owner="phase24-exec",
            operation="start",
        )
        with real_clear_emergency_stop(stop_database=agent_db, workdir=self.base):
            result = p24.multi_step_dns_fail_recover_then_app(
                dns_name="canary.phase24.test.",
                dns_answer="10.24.0.1",
                claim_database=agent_db,
                incident="INC-P24",
                generation=1,
                dns_dispatch=dns_dispatch,
                dns_fence_token=5,
                app_dispatch=app_dispatch,
                app_fence_token=6,
                executor_id="phase24-dns:1",
                enrollment_revalidate=lab_enrollment_revalidate,
            )
        self.assertEqual(result["status"], "ok", result)
        self.assertFalse(result["dns_before"]["peer_healthy"])
        self.assertTrue(result["dns_after"]["udp_ok"])
        self.assertTrue(result["dns_after"]["tcp_ok"])
        self.assertEqual(result["mutations"], 1)
        self.assertTrue(result["duplicate_blocked"])
        self.assertEqual(result["claim_state"], "resolved")
        self.assertEqual(result["claim_states"]["dns"], "resolved")

    def test_mode1_automatic_rollback_executes_inverse(self):
        enroll_db = _private_db(self.base, "enroll.sqlite")
        target = "systemd-enrolled-start"
        version = "v1"
        digest = enroll.computed_contract_digest(target, version)
        release = "b" * 40
        device = "app1"
        unit = "app.service"
        resource = f"systemd:{unit}"
        now = time.time()
        from resolver import mode1_runtime_registration as mode1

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
            owner="mode1-owner",
        )
        ledger = str((self.base / "ledger.sqlite").resolve())

        def verifier(phase):
            return {"source": "local_reader", "observed": time.time(), "observed_state": dict(state)}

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
            expected_owner="mode1-owner",
            test_stop_probe=lambda: False,
        )
        self.assertTrue(
            result.get("automatic_rollback") is True or result.get("status") == "rolled_back",
            result,
        )
        self.assertEqual(len(rollbacks), 1)

    def test_authoritative_fence_binds_dispatch_incident_owner(self):
        enroll_db = _private_db(self.base, "enroll2.sqlite")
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
            test_stop_probe=lambda: False,
        )
        self.assertEqual(bad_owner["reason"], "fence_owner_mismatch")

    def test_memory_never_authorizes(self):
        db = _private_db(self.base, "memory.sqlite")
        p23.record_incident_memory(
            database=db,
            memory_id="mem-1",
            incident="INC-24",
            fingerprint="fp-24",
            runbook="dns-then-app-start-v1",
            evidence={"mutations": 1, "verified": True},
        )
        hit = p24.memory_assisted_plan_selection(
            database=db,
            fingerprint="fp-24",
            preferred_runbook="dns-then-app-start-v1",
        )
        self.assertTrue(hit["reuse"])
        self.assertFalse(hit["authorize_mutation"])
        self.assertTrue(hit["requires_authoritative_recovery_engine"])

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

    @unittest.skipIf(os.name == "nt", "requires POSIX UID and mode-bit trust; mandatory on Linux")
    def test_http_adapter_via_software_contract(self):
        enroll_db = _private_db(self.base, "enroll-http.sqlite")
        target = "http-external-app-start"
        version = "v1"
        digest = enroll.computed_contract_digest(target, version)
        release = "d" * 40
        resource = "http:external-app"
        now = time.time()
        from resolver import mode1_runtime_registration as mode1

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
                owner="http-owner",
            )
            ledger = str((self.base / "ledger-http.sqlite").resolve())

            def verifier(phase):
                evidence = p24.http_independent_health_evidence(
                    app,
                    dispatch=dispatch,
                    incident="INC-HTTP",
                    generation=1,
                    resource=resource,
                    operation="start",
                    executor_id="http-owner",
                    fence_token=4,
                )
                return evidence

            stop_db = _private_db(self.base, "stop-http.sqlite")
            with closing(sqlite3.connect(stop_db)) as conn, conn:
                conn.execute(
                    "CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL)"
                )
                conn.execute(
                    "INSERT INTO resolver_settings VALUES (1,?)",
                    (json.dumps({"emergency_stop": False, "auto_mode": "full"}),),
                )
            with real_clear_emergency_stop(stop_database=stop_db, workdir=self.base):
                result = p24.execute_supported_software_adapter(
                    adapter_id="http_external",
                    transport=transport,
                    dispatch=dispatch,
                    fence_token=4,
                    fence_database=fence,
                    ledger_database=ledger,
                    incident="INC-HTTP",
                    generation=1,
                    expected_owner="http-owner",
                    enrollment_database=enroll_db,
                    device_id="app1",
                    release_commit_sha=release,
                    independent_verifier=verifier,
                )
            self.assertEqual(result.get("outcome"), "verified", result)
            self.assertEqual(app.mutation_count, 1)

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
            expected_owner="x",
            enrollment_database=self.base / "en.sqlite",
            device_id="app1",
            release_commit_sha="a" * 40,
            independent_verifier=lambda phase: {},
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


if __name__ == "__main__":
    unittest.main()
