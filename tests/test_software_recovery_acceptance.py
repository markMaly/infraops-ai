"""Hermetic software recovery acceptance with empty production registries."""
from __future__ import annotations

from contextlib import closing
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver import enrollment_lifecycle as enroll
from resolver import runtime_acceptance as p23
from resolver import dns_transport as dns_tx
from resolver import readiness_observability as ready
from resolver.adapter_priority import ADAPTER_PRIORITY, adapter_priority_snapshot
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


REQUIRED_ADAPTERS = {
    "systemd",
    "docker",
    "technitium",
    "mikrotik",
    "qnap",
    "plex",
    "cloudflare_tunnel",
    "zyxel",
    "starlink",
    "teltonika",
    "homebridge",
    "raspberry_pi",
    "fibaro",
    "malachov",
}


class SoftwareRecoveryAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-acceptance-")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.journal = p23.MutationJournal(self.base / "mutations.sqlite")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

    def test_external_http_app_recovery_exactly_one_mutation(self):
        with p23.IsolatedExternalApp() as app:
            self.assertFalse(app.health_ok())
            first = p23.recover_external_app_once(
                app=app,
                journal=self.journal,
                dispatch="a" * 64,
                emergency_stop_active=False,
            )
            self.assertEqual(first["status"], "ok", first)
            self.assertEqual(first["mutations"], 1)
            self.assertTrue(app.health_ok())
            # Crash/replay: same dispatch must not mutate again.
            second = p23.recover_external_app_once(
                app=app,
                journal=self.journal,
                dispatch="a" * 64,
                emergency_stop_active=False,
            )
            self.assertEqual(second["status"], "blocked")
            self.assertTrue(second.get("duplicate_blocked"))
            self.assertEqual(app.mutation_count, 1)
            self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})

    def test_emergency_stop_blocks_external_recovery(self):
        with p23.IsolatedExternalApp() as app:
            blocked = p23.recover_external_app_once(
                app=app,
                journal=self.journal,
                dispatch="b" * 64,
                emergency_stop_active=True,
            )
            self.assertEqual(blocked["status"], "blocked")
            self.assertEqual(blocked["reason"], "emergency_stop_active")
            self.assertEqual(app.mutation_count, 0)

    def test_real_udp_and_tcp_dns_then_app(self):
        result = p23.multi_step_dns_then_external_app(
            dns_name="canary.phase23.test.",
            dns_answer="10.23.0.1",
            dispatch="c" * 64,
            journal=self.journal,
        )
        self.assertEqual(result["status"], "ok", result)
        self.assertTrue(result["dns"]["udp_ok"])
        self.assertTrue(result["dns"]["tcp_ok"])
        self.assertGreaterEqual(result["dns_query_counts"]["udp"], 1)
        self.assertGreaterEqual(result["dns_query_counts"]["tcp"], 1)
        self.assertEqual(result["mutations"], 1)
        self.assertFalse(result["dns"]["production_dns_mutated"])

    def test_dns_transport_rejects_wrong_answer(self):
        with dns_tx.IsolatedDnsResponder(name="bad.phase23.test.", answer="10.0.0.1") as dns:
            peer = dns_tx.verify_dns_peer_udp_and_tcp(
                address=dns.host,
                name="bad.phase23.test.",
                expected_a="10.0.0.2",
                port=int(dns.port),
            )
            self.assertFalse(peer["peer_healthy"])

    def test_enrollment_bound_to_generated_artifact_hashes(self):
        enroll_db = self.base / "enroll.sqlite"
        enroll_db.touch()
        os.chmod(enroll_db, 0o600)
        agent_src = "#!/usr/bin/env python3\nprint('phase23-agent')\n"
        executor_src = "#!/usr/bin/env python3\nprint('phase23-executor')\n"
        agent_hash = p23.hash_generated_artifact(agent_src)
        executor_hash = p23.hash_generated_artifact(executor_src)
        self.assertNotEqual(agent_hash, executor_hash)
        target = "systemd-enrolled-start"
        version = "v1"
        digest = enroll.computed_contract_digest(target, version)
        release = "d" * 40
        device = "app1"
        resource = "systemd:infraops-agent.service"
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
                "suite": "phase23-artifact-bind",
                "observed_at": now - 1,
                "operator": "ops@example.com",
            },
            "contract_sha256": digest,
        }
        accept = self.base / "accept.json"
        bound = p23.bind_enrollment_to_generated_artifacts(
            enrollment_database=enroll_db,
            acceptance_template=template,
            agent_src=agent_src,
            executor_src=executor_src,
            expected_release_commit_sha=release,
            expected_device_id=device,
            expected_resource_id=resource,
            expected_operation="start",
            expected_contract_version=version,
            acceptance_path=accept,
        )
        self.assertEqual(bound.get("status"), "enrolled", bound)
        self.assertEqual(bound["agent_sha256"], agent_hash)
        self.assertEqual(bound["executor_sha256"], executor_hash)
        self.assertEqual(bound["bound_artifact_sha256"], executor_hash)
        # Mismatch: fake artifact must not enroll against generated hash.
        bad = dict(template)
        bad["artifact_sha256"] = "e" * 64
        bad["release_commit_sha"] = release
        bad["device_id"] = device
        bad["resource_id"] = resource
        bad["operation"] = "start"
        bad_path = self.base / "accept-bad.json"
        bad_path.write_text(json.dumps(bad), encoding="utf-8")
        os.chmod(bad_path, 0o600)
        from resolver import mode1_runtime_registration as mode1

        rejected = mode1.register_isolated_software_operation(
            enrollment_database=enroll_db,
            acceptance_path=bad_path,
            expected_release_commit_sha=release,
            expected_artifact_sha256=executor_hash,
            expected_device_id=device,
            expected_resource_id=resource,
            expected_operation="start",
            expected_contract_version=version,
        )
        self.assertNotEqual(rejected.get("status"), "enrolled")

    def test_mode1_gate_requires_stop_clear_and_active_fence(self):
        enroll_db = self.base / "enroll-m1.sqlite"
        enroll_db.touch()
        os.chmod(enroll_db, 0o600)
        fence_db = self.base / "fence.sqlite"
        with closing(sqlite3.connect(fence_db)) as db, db:
            db.execute(
                """CREATE TABLE platform_fences (
                    token INTEGER PRIMARY KEY, dispatch TEXT, target TEXT, owner TEXT, scope TEXT,
                    state TEXT, incident TEXT, generation INTEGER, operation TEXT, contract_version TEXT)"""
            )
            db.execute(
                "INSERT INTO platform_fences VALUES (?,?,?,?,?,?,?,?,?,?)",
                (7, "f" * 64, "systemd:u", "exec", "single_target", "active", "INC", 1, "start", "v1"),
            )
        os.chmod(fence_db, 0o600)
        stopped = p23.mode1_emergency_stop_and_fence_gate(
            enrollment_database=enroll_db,
            target="systemd-enrolled-start",
            version="v1",
            device_id="app1",
            resource_id="systemd:u",
            emergency_stop_active=True,
            fence_token=7,
            fence_database=fence_db,
            dispatch="f" * 64,
            incident="INC",
            generation=1,
            operation="start",
            contract_version="v1",
            expected_owner="exec",
        )
        self.assertFalse(stopped["allowed"])
        self.assertEqual(stopped["reason"], "emergency_stop_active")
        # Fence table needs matching reservation for active path; stop path above is enough.
        no_fence = p23.mode1_emergency_stop_and_fence_gate(
            enrollment_database=enroll_db,
            target="systemd-enrolled-start",
            version="v1",
            device_id="app1",
            resource_id="systemd:u",
            emergency_stop_active=False,
            fence_token=None,
            fence_database=fence_db,
        )
        self.assertEqual(no_fence["reason"], "fence_token_required")

    def test_jira_generated_runtime_stateful_http(self):
        result = p23.generated_runtime_jira_acceptance(
            agent_src="agent-body-phase23",
            executor_src="executor-body-phase23",
            summary="Phase23 recovery",
            labels=["fp-phase23", "device:app1"],
        )
        self.assertTrue(result["resolved"])
        self.assertEqual(result["status"], "done")
        self.assertTrue(result["artifacts_bound"])
        self.assertNotEqual(result["agent_sha256"], result["executor_sha256"])
        self.assertFalse(result["production_jira"])

    def test_incident_memory_reuse_blocks_new_mutation(self):
        db = self.base / "memory.sqlite"
        db.touch()
        os.chmod(db, 0o600)
        miss = p23.incident_memory_reuse_decision(
            database=db,
            fingerprint="fp-23",
            preferred_runbook="dns-then-app-start-v1",
        )
        self.assertFalse(miss["reuse"])
        p23.record_incident_memory(
            database=db,
            memory_id="mem-1",
            incident="INC-23",
            fingerprint="fp-23",
            runbook="dns-then-app-start-v1",
            evidence={"mutations": 1, "verified": True},
        )
        hit = p23.incident_memory_reuse_decision(
            database=db,
            fingerprint="fp-23",
            preferred_runbook="dns-then-app-start-v1",
        )
        self.assertTrue(hit["reuse"])
        self.assertFalse(hit["authorize_new_mutation"])

    def test_adapter_inventory_covers_operator_assets(self):
        snap = adapter_priority_snapshot()
        ids = {row["id"] for row in snap["adapters"]}
        self.assertTrue(REQUIRED_ADAPTERS.issubset(ids), ids)
        self.assertEqual(list(ADAPTER_PRIORITY), snap["priority"])
        self.assertTrue(snap["production_rollback_adapters_empty"])
        self.assertTrue(snap["production_multi_step_plans_empty"])
        self.assertFalse(snap["physical_writes_authorized"])
        for row in snap["adapters"]:
            self.assertFalse(row["invented_endpoints"])

    def test_readiness_metrics_include_rollback_multistep_enrollment_jira(self):
        db = self.base / "ready.sqlite"
        db.touch()
        os.chmod(db, 0o600)
        with closing(sqlite3.connect(db)) as conn, conn:
            conn.executescript(
                """
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT);
                CREATE TABLE contract_enrollments(
                    id INTEGER PRIMARY KEY, operation TEXT, revoked_at REAL);
                CREATE TABLE jira_outbox(
                    id INTEGER PRIMARY KEY, status TEXT);
                CREATE TABLE lab_multi_step_plans(dispatch TEXT);
                CREATE TABLE lab_rollback_markers(id INTEGER PRIMARY KEY);
                CREATE TABLE resolver_heartbeat(
                    worker TEXT PRIMARY KEY, status TEXT, updated REAL, errors INTEGER);
                """
            )
            conn.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"auto_mode": "full"}),),
            )
            conn.execute("INSERT INTO contract_enrollments VALUES (1,'start',NULL)")
            conn.execute(
                "INSERT INTO contract_enrollments VALUES (2,'stop_if_started_by_recovery',NULL)"
            )
            conn.execute("INSERT INTO jira_outbox VALUES (1,'pending')")
            conn.execute("INSERT INTO lab_multi_step_plans VALUES (?)", ("d" * 64,))
            conn.execute("INSERT INTO lab_rollback_markers VALUES (1)")
            conn.execute("INSERT INTO resolver_heartbeat VALUES ('w','ok',1.0,0)")
        snap = ready.build_ready_snapshot(
            database=db, stop_active=False, trusted_database=True
        )
        self.assertEqual(snap["enrollment_active"], 2)
        self.assertEqual(snap["mode1_enrolled"], 2)
        self.assertEqual(snap["jira_backlog"], 1)
        self.assertEqual(snap["multi_step_plans"], 1)
        self.assertEqual(snap["rollback_exercises"], 1)
        self.assertTrue(snap["production_registries_empty"])
        text = ready.render_prometheus_metrics(snap)
        for metric in (
            "infraops_enrollment_active",
            "infraops_mode1_enrolled",
            "infraops_jira_backlog",
            "infraops_rollback_exercises",
            "infraops_multi_step_plans",
            "infraops_production_registries_empty",
        ):
            self.assertIn(metric, text)

    def test_crash_mid_mutation_journal_blocks_duplicate(self):
        # Simulate crash after begin() before complete(): replay must not re-mutate.
        gate = self.journal.begin("crash" + "0" * 59)
        self.assertTrue(gate["allowed"])
        with p23.IsolatedExternalApp() as app:
            replay = p23.recover_external_app_once(
                app=app,
                journal=self.journal,
                dispatch="crash" + "0" * 59,
                emergency_stop_active=False,
            )
            self.assertEqual(replay["status"], "blocked")
            self.assertEqual(app.mutation_count, 0)


if __name__ == "__main__":
    unittest.main()
