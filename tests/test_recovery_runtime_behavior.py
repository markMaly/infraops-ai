"""Behavioral recovery and dependency runtime checks. No source-string assertions."""
import hashlib
import json
import os
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

import test_upgrade_v232 as legacy
from resolver.adaptive_recovery import (
    adaptive_apply_runtime_decision,
    adaptive_cooldown_get,
    adaptive_cooldown_start,
    adaptive_dependency_reevaluation,
    adaptive_identity_from_case,
    adaptive_learning_stats,
    adaptive_memory_finalize,
    adaptive_memory_lookup,
    adaptive_pre_dispatch_guard,
    adaptive_recovery_identity,
    adaptive_recovery_migrate,
    adaptive_recovery_open_episode,
    adaptive_stability_due,
    adaptive_stability_observe,
    adaptive_stability_project,
)
from resolver.dependency_intelligence import (
    dependency_graph_load,
    dependency_graph_persist,
    dependency_health_project,
    dependency_health_snapshot,
    dependency_learn_from_history,
    dependency_nl_answer,
    dependency_refresh,
)
from resolver.docker_recovery import docker_operation_matches
from resolver.infrastructure_knowledge import repair_runbook_classification
from resolver.service_recovery import (
    service_operation_identity,
    service_recovery_observe,
    service_recovery_proposal,
    service_recovery_restart_indicated,
)

NOW = 1_700_200_000


class RecoveryRuntimeBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "agent.db")
        adaptive_recovery_migrate(self.db, NOW)
        self.env = os.environ.copy()
        self.addCleanup(lambda: os.environ.clear() or os.environ.update(self.env))
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "ENFORCED"
        os.environ.pop("INFRAOPS_ADAPTIVE_RECOVERY_SITES", None)
        os.environ["INFRAOPS_ADAPTIVE_CHECKPOINT_M5_SECONDS"] = "30"
        os.environ["INFRAOPS_ADAPTIVE_CHECKPOINT_M30_SECONDS"] = "60"

    def bind_runtime(self):
        fixture = legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        for fn in (
            service_operation_identity,
            service_recovery_observe,
            service_recovery_proposal,
            service_recovery_restart_indicated,
            docker_operation_matches,
            repair_runbook_classification,
            adaptive_recovery_open_episode,
            adaptive_identity_from_case,
            adaptive_stability_due,
            adaptive_stability_observe,
            adaptive_stability_project,
            adaptive_memory_finalize,
            adaptive_cooldown_start,
        ):
            fixture.env[fn.__name__] = fn
        from resolver.application.services.recovery_settings import adaptive_recovery_config, adaptive_recovery_mode
        fixture.env["adaptive_recovery_config"] = adaptive_recovery_config
        fixture.env["adaptive_recovery_mode"] = adaptive_recovery_mode
        fixture.event(labels={"alertname": "DNS stopped", "site": "malachov", "infraops_action": "start_service"})
        return fixture

    def test_verified_recovery_creates_memory_before_stability_finalization(self):
        fixture = self.bind_runtime()
        target = {"device": "dns1", "kind": "technitium", "unit": "dns.service", "dns_server": "dns1", "probe_domain": "test.example", "expected_address": "192.168.7.36"}
        dispatch = hashlib.sha256(b"alert-1:service:1").hexdigest()
        fixture.phase("verifying", operation=dispatch, attempts=1, attempt_at=time.time() - 20)
        audit = {"id": dispatch, "kind": "automatic_service_start", "status": "executed", "approval_source": "full_auto", "request": {"selector": "dns1", "unit": "dns.service", "operation": "Start stopped systemd service"}, "results": {"process_verified": True, "transaction_status": "process_verified"}}
        fixture.rpc.side_effect = lambda q: [audit] if q["_ui"] == "list" else {"device": "dns1", "unit": "dns.service", "exit_code": 0, "service": {"LoadState": "loaded", "ActiveState": "active"}}
        fixture.env["dns_probe"] = Mock(return_value={"server": "dns1", "rcode": 0, "truncated": False, "answers": ["192.168.7.36"]})
        settings = dict(fixture.env["RESOLVER_DEFAULTS"])
        fixture.env["resolver_service_tick"](fixture.case(), target, settings)
        self.assertEqual(fixture.case()["phase"], "verification_review")
        with sqlite3.connect(fixture.db) as conn:
            memory = conn.execute("SELECT outcome_state,site,device,service,action_id,dispatch_id,enrollment_digest FROM adaptive_incident_memory").fetchall()
            scheduled = conn.execute("SELECT checkpoint,target_kind,enrollment_digest,fingerprint FROM adaptive_stability").fetchall()
        self.assertEqual(len(memory), 1)
        self.assertEqual(memory[0][0], "UNVERIFIED")
        self.assertEqual(memory[0][2], "dns1")
        self.assertEqual(memory[0][4], "technitium_service_start")
        self.assertTrue(memory[0][6])
        self.assertEqual({row[0] for row in scheduled}, {"immediate", "m5", "m30"})
        self.assertEqual(scheduled[0][1], "technitium")
        verified_at = time.time()
        case = fixture.case()
        identity = adaptive_identity_from_case(case, target)
        def sample(item):
            return {"status": "healthy", "sample_time": time.time(), "source": "dns_probe"}
        fixture.env["resolver_adaptive_stability_sample"] = sample
        time.sleep(31)
        fixture.env["resolver_tick"]()
        time.sleep(31)
        fixture.env["resolver_tick"]()
        projected = adaptive_stability_project(fixture.db, case["id"], case["generation"])
        self.assertEqual(projected["state"], "VERIFIED_SUCCESS")
        self.assertGreaterEqual(projected["stability_seconds"], 60)
        lookup = adaptive_memory_lookup(fixture.db, site=identity["site"], device=identity["device"], fingerprint=case["fingerprint"], enrollment_digest=identity["enrollment_digest"], service=identity["service"])
        self.assertEqual(lookup["exact"][0]["outcome_state"], "VERIFIED_SUCCESS")
        stats = adaptive_learning_stats(fixture.db)
        self.assertGreaterEqual(stats["verified_recoveries"], 1)
        later = adaptive_apply_runtime_decision(
            fixture.db,
            {"id": "alert-2", "generation": 1, "fingerprint": case["fingerprint"], "event": case["event"], "sample_time": time.time()},
            target,
            {"emergency_stop": False, "auto_mode": "full"},
            [],
            False,
        )
        self.assertTrue(later["decision"]["previous_incidents"])

    def test_missing_memory_finalization_is_an_inconsistency(self):
        result = adaptive_memory_finalize(self.db, "missing", 1, "VERIFIED_SUCCESS", 1800, NOW)
        self.assertFalse(result["updated"])
        self.assertTrue(result["inconsistency"])
        self.assertFalse(result["learning_applied"])
        with sqlite3.connect(self.db) as conn:
            gap = conn.execute("SELECT reason FROM adaptive_learning_gaps WHERE incident='missing'").fetchone()
        self.assertEqual(gap[0], "record_absent")

    def test_cooldown_uses_persisted_technitium_identity(self):
        identity = adaptive_recovery_identity("malachov", "technitium", "dns1", "dns.service", "start")
        wrong = adaptive_recovery_identity("malachov", "ubuntu", "dns1", "dns1", "start")
        adaptive_cooldown_start(self.db, identity["site"], identity["device"], "fp-dns", identity["action_id"], identity["enrollment_digest"], "relapse", NOW)
        matched = adaptive_cooldown_get(self.db, identity["site"], identity["device"], "fp-dns", identity["action_id"], identity["enrollment_digest"], NOW + 10)
        unrelated = adaptive_cooldown_get(self.db, wrong["site"], wrong["device"], "fp-dns", wrong["action_id"], wrong["enrollment_digest"], NOW + 10)
        again = adaptive_cooldown_start(self.db, identity["site"], identity["device"], "fp-dns", identity["action_id"], identity["enrollment_digest"], "relapse", NOW + 20)
        self.assertTrue(matched["active"])
        self.assertFalse(unrelated["active"])
        self.assertFalse(again["extended"])
        expired = adaptive_cooldown_get(self.db, identity["site"], identity["device"], "fp-dns", identity["action_id"], identity["enrollment_digest"], NOW + 90000)
        self.assertFalse(expired["active"])

    def test_identity_matrix_keeps_sites_devices_and_operations_apart(self):
        rows = [
            adaptive_recovery_identity("malachov", "ubuntu", "nuc", "plex", "start"),
            adaptive_recovery_identity("malachov", "ubuntu", "nuc", "plex", "restart"),
            adaptive_recovery_identity("malachov", "technitium", "dns1", "dns.service", "start"),
            adaptive_recovery_identity("malachov", "technitium", "dns1", "dns.service", "restart"),
            adaptive_recovery_identity("malachov", "docker", "plex", "plex", "start"),
            adaptive_recovery_identity("malachov", "alloy", "alloy", "alloy", "start"),
            adaptive_recovery_identity("malachov", "ubuntu", "nuc2", "plex", "start"),
            adaptive_recovery_identity("bernolakovo", "ubuntu", "nuc", "plex", "start"),
            adaptive_recovery_identity("malachov", "ubuntu", "nuc", "plex", "start", {"unit": "plex.service", "revision": "2"}),
        ]
        digests = [row["enrollment_digest"] for row in rows]
        self.assertEqual(len(digests), len(set(digests)))

    def test_package_reevaluation_uses_persisted_graph_and_health(self):
        dependency_graph_persist(self.db, {
            "nodes": [
                {"id": "nas", "node_type": "STORAGE", "site": "malachov", "label": "nas"},
                {"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "plex"},
            ],
            "edges": [{
                "id": "plex-nas", "source": "plex", "target": "nas", "rel_type": "DEPENDS_ON", "direction": "forward",
                "site": "malachov", "evidence_source": "operator", "discovered": NOW, "last_verified": NOW,
                "confidence": "CONFIRMED", "verification_status": "confirmed", "conditions": "{}", "criticality": "mandatory",
            }],
        }, NOW)
        dependency_health_project(self.db, [{
            "asset": "nas", "site": "malachov", "status": "HEALTHY", "source": "nas_health",
            "sample_time": NOW, "last_success": NOW, "enrollment": "pool", "confidence": "OBSERVED", "freshness": "FRESH",
        }], NOW)
        case = {"id": "inc-plex", "generation": 1, "fingerprint": "fp-plex", "event": json.dumps({"labels": {"site": "malachov"}})}
        healthy = adaptive_dependency_reevaluation(self.db, case, {"kind": "docker", "device": "plex", "service": "plex"}, NOW)
        self.assertNotEqual(healthy.get("reason"), "dependency_graph_unavailable")
        self.assertEqual(healthy["state"], "SATISFIED")
        dependency_health_project(self.db, [{
            "asset": "nas", "site": "malachov", "status": "FAILED", "source": "nas_health",
            "sample_time": NOW + 1, "enrollment": "pool", "confidence": "OBSERVED", "freshness": "FRESH", "reason": "health_warning",
        }], NOW + 1)
        failed = adaptive_dependency_reevaluation(self.db, case, {"kind": "docker", "device": "plex", "service": "plex"}, NOW + 1)
        self.assertTrue(failed["upstream_unhealthy"])
        self.assertEqual(failed["state"], "UNSATISFIED")
        applied = adaptive_apply_runtime_decision(self.db, case, {"kind": "docker", "device": "plex", "service": "plex"}, {"emergency_stop": False, "auto_mode": "full"}, [], False, NOW + 1)
        self.assertEqual(applied["decision"]["decision"], "INVESTIGATE_UPSTREAM")
        self.assertIsNotNone(applied["decision"]["unified"])
        self.assertNotEqual(applied["decision"]["unified"].get("reason"), "unified_decision_unavailable")
        self.assertTrue(applied["decision"]["participants"]["dependency"])

    def test_missing_health_is_not_treated_as_healthy(self):
        dependency_graph_persist(self.db, {
            "nodes": [
                {"id": "nas", "node_type": "STORAGE", "site": "malachov", "label": "nas"},
                {"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "plex"},
                {"id": "other", "node_type": "HOST", "site": "malachov", "label": "other"},
            ],
            "edges": [{
                "id": "plex-nas", "source": "plex", "target": "nas", "rel_type": "DEPENDS_ON", "direction": "forward",
                "site": "malachov", "evidence_source": "operator", "discovered": NOW, "last_verified": NOW,
                "confidence": "CONFIRMED", "verification_status": "confirmed", "conditions": "{}", "criticality": "mandatory",
            }],
        }, NOW)
        dependency_health_project(self.db, [{
            "asset": "other", "site": "malachov", "status": "HEALTHY", "source": "nas_health",
            "sample_time": NOW, "freshness": "FRESH", "confidence": "OBSERVED",
        }], NOW)
        case = {"id": "inc-plex", "generation": 1, "fingerprint": "fp-plex", "event": json.dumps({"labels": {"site": "malachov"}})}
        result = adaptive_dependency_reevaluation(self.db, case, {"kind": "docker", "device": "plex", "service": "plex"}, NOW)
        self.assertEqual(result["state"], "UNKNOWN")
        self.assertEqual(result["reason"], "required_health_missing")
        snapshot = dependency_health_snapshot(self.db, NOW)
        self.assertNotIn("nas", snapshot["health"])
        self.assertTrue(snapshot["missing_is_not_healthy"])

    def test_refresh_reuses_fresh_snapshot_and_reports_missing_sources(self):
        first = dependency_refresh(self.db, {"dependencies": {"plex": ["nas"]}}, NOW)
        second = dependency_refresh(self.db, None, NOW + 5)
        self.assertFalse(first["reused_snapshot"])
        self.assertTrue(second["reused_snapshot"])
        self.assertTrue(first.get("missing_sources"))

    def test_candidate_learning_requires_five_independent_recoveries(self):
        from resolver.adaptive_recovery import adaptive_memory_record
        for index in range(5):
            adaptive_memory_record(self.db, {
                "incident": "qnap-%s" % index, "generation": 1, "site": "malachov", "device": "qnap", "service": "qnap",
                "fingerprint": "fp-qnap", "enrollment_digest": hashlib.sha256(b"qnap").hexdigest(),
                "outcome_state": "VERIFIED_SUCCESS", "verification_result": "independent", "evidence_ts": NOW + index,
            }, NOW + 10)
            adaptive_memory_record(self.db, {
                "incident": "plex-%s" % index, "generation": 1, "site": "malachov", "device": "plex", "service": "plex",
                "fingerprint": "fp-plex", "enrollment_digest": hashlib.sha256(b"plex").hexdigest(),
                "outcome_state": "VERIFIED_SUCCESS", "verification_result": "independent", "evidence_ts": NOW + index + 0.5,
            }, NOW + 10)
        learned = dependency_learn_from_history(self.db, NOW + 10)
        match = [row for row in learned["candidates"] if row["source"] == "plex" and row["target"] == "qnap"]
        self.assertEqual(len(match), 1)
        self.assertFalse(match[0]["confirmed"])
        self.assertIn("kandidát", match[0]["proposal_sk"])

    def test_follow_up_question_uses_prior_asset(self):
        graph = dependency_graph_load(self.db, NOW)
        dependency_graph_persist(self.db, {
            "nodes": [
                {"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "Plex"},
                {"id": "tv", "node_type": "APPLICATION", "site": "malachov", "label": "TV"},
            ],
            "edges": [{
                "id": "tv-plex", "source": "tv", "target": "plex", "rel_type": "DEPENDS_ON", "direction": "forward",
                "site": "malachov", "evidence_source": "operator", "discovered": NOW, "last_verified": NOW,
                "confidence": "CONFIRMED", "verification_status": "confirmed", "conditions": "{}", "criticality": "mandatory",
            }],
        }, NOW)
        graph = dependency_graph_load(self.db, NOW)
        answer = dependency_nl_answer("Čo ešte od neho závisí?", graph, None, NOW, context={"asset_id": "plex"})
        self.assertIn("tv", answer["answer_sk"])
        self.assertFalse(answer["invented"])

    def test_site_mode_does_not_cross_enable(self):
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "DISABLED"
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_SITES"] = json.dumps({"malachov": "ENFORCED"})
        from resolver.adaptive_recovery import adaptive_recovery_mode
        self.assertEqual(adaptive_recovery_mode("malachov"), "ENFORCED")
        self.assertEqual(adaptive_recovery_mode("bernolakovo"), "DISABLED")
        guard = adaptive_pre_dispatch_guard(self.db, {"id": "inc", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "bernolakovo"}})}, {"kind": "ubuntu", "device": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, NOW)
        self.assertTrue(guard["allow"])
        self.assertEqual(guard["reason"], "mode_does_not_change_dispatch")

    def test_generated_runtime_exposes_recovery_and_dependency_ports(self):
        database = str(Path(self.tmp.name) / "generated.db")
        Path(database).touch()
        os.environ["INFRAOPS_AGENT_DATABASE"] = database
        os.environ.setdefault("OPENAI_MODEL", "gpt-4.1-mini")
        os.environ.setdefault("OPENAI_API_KEY", "test-key")
        from resolver.bootstrap.runtime_loader import ensure_runtime_materialized, load_agent_runtime, reset_runtime_caches
        runtime = Path(__file__).resolve().parents[1] / "build" / "v2381-runtime"
        if runtime.exists():
            for child in runtime.iterdir():
                if child.name in ("app.py", "executor.py"):
                    child.unlink()
        ensure_runtime_materialized(runtime)
        reset_runtime_caches()
        module = load_agent_runtime()
        self.assertTrue(callable(module.adaptive_recovery_open_episode))
        self.assertTrue(callable(module.dependency_port_impact))
        self.assertTrue(module.dependency_ports_ready()["ready"])
        module.DB = database
        module.dependency_graph_persist(database, {
            "nodes": [
                {"id": "nas", "node_type": "STORAGE", "site": "malachov", "label": "nas"},
                {"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "plex"},
            ],
            "edges": [{
                "id": "plex-nas", "source": "plex", "target": "nas", "rel_type": "DEPENDS_ON", "direction": "forward",
                "site": "malachov", "evidence_source": "operator", "discovered": NOW, "last_verified": NOW,
                "confidence": "CONFIRMED", "verification_status": "confirmed", "conditions": "{}", "criticality": "mandatory",
            }],
        }, NOW)
        module.dependency_health_project(database, [{
            "asset": "nas", "site": "malachov", "status": "FAILED", "source": "nas_health",
            "sample_time": NOW, "freshness": "FRESH", "confidence": "OBSERVED", "reason": "health_warning",
        }], NOW)
        result = module.adaptive_dependency_reevaluation(database, {"id": "inc", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})}, {"kind": "docker", "device": "plex", "service": "plex"}, NOW)
        self.assertTrue(result["upstream_unhealthy"])


if __name__ == "__main__":
    unittest.main()
