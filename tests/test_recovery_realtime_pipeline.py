"""Real-time recovery episodes through the incident worker. No patched clocks."""
import json
import os
import sqlite3
import tempfile
import time
import unittest

import test_upgrade_v232 as legacy
from resolver.adaptive_recovery import (
    adaptive_apply_runtime_decision,
    adaptive_enforced_hold,
    adaptive_identity_from_case,
    adaptive_learning_stats,
    adaptive_memory_lookup,
    adaptive_pre_dispatch_guard,
    adaptive_process_stability_due,
    adaptive_recovery_migrate,
    adaptive_recovery_open_episode,
    adaptive_runtime_diagnosis_gate,
    adaptive_runtime_maintenance_tick,
    adaptive_runtime_open_verified_episode,
    adaptive_runtime_record_escalation,
    adaptive_runtime_select_strategy,
    adaptive_stability_project,
)
from resolver.application.services.recovery_settings import adaptive_recovery_config, adaptive_recovery_mode
from resolver.dependency_intelligence import dependency_graph_persist, dependency_health_project, dependency_refresh
from resolver.infrastructure.monitoring import recovery_observations
from resolver.domain.recovery.identity import adaptive_recovery_identity
from resolver.infrastructure_knowledge import repair_runbook_classification
from resolver.learning_quality import failed_attempt_record, failed_attempt_record_on
from resolver.recovery_strategy import recovery_strategy, recovery_strategy_fast_path, recovery_strategy_with_negatives
from resolver.service_recovery import (
    match_service_recovery,
    service_operation_identity,
    service_recovery_enrollment,
    service_recovery_observe,
    service_recovery_proposal,
    service_recovery_restart_indicated,
)

TARGET = {
    "instance": "dns1:9100",
    "device": "dns1",
    "kind": "technitium",
    "unit": "dns.service",
    "dns_server": "dns1",
    "probe_domain": "test.example",
    "expected_address": "192.168.7.36",
}
LABELS = {
    "alertname": "InfraOps Technitium stopped",
    "site": "malachov",
    "infraops_action": "recover_technitium",
    "instance": "dns1:9100",
}


class RecoveryRealtimePipelineTests(unittest.TestCase):
    def setUp(self):
        self.env = os.environ.copy()
        self.addCleanup(lambda: os.environ.clear() or os.environ.update(self.env))
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "ENFORCED"
        os.environ["INFRAOPS_DEPLOYMENT"] = "test"
        os.environ["INFRAOPS_SERVICE_RECOVERY_ENABLED"] = "1"
        os.environ["INFRAOPS_SERVICE_FULL_AUTO_ENABLED"] = "1"
        os.environ["INFRAOPS_SERVICE_RECOVERY_ENROLLMENT"] = json.dumps([TARGET])
        os.environ.pop("INFRAOPS_ADAPTIVE_CHECKPOINT_M5_SECONDS", None)
        os.environ.pop("INFRAOPS_ADAPTIVE_CHECKPOINT_M30_SECONDS", None)
        cfg = adaptive_recovery_config()
        self.assertEqual(cfg["checkpoint_m5"], 300)
        self.assertEqual(cfg["checkpoint_m30"], 1800)

    def bind(self, healthy_after_start=True, start_succeeds=True, repair_sticks=True):
        fixture = legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        adaptive_recovery_migrate(fixture.db, time.time())
        for fn in (
            service_operation_identity, service_recovery_observe, service_recovery_proposal,
            service_recovery_restart_indicated, repair_runbook_classification, adaptive_recovery_open_episode,
            adaptive_identity_from_case, match_service_recovery, service_recovery_enrollment,
            adaptive_apply_runtime_decision, adaptive_enforced_hold, adaptive_runtime_diagnosis_gate,
            adaptive_runtime_select_strategy, adaptive_runtime_maintenance_tick, adaptive_runtime_open_verified_episode,
            adaptive_runtime_record_escalation, adaptive_process_stability_due,
            adaptive_recovery_mode, adaptive_recovery_config, dependency_refresh, recovery_strategy_fast_path,
            recovery_strategy, recovery_strategy_with_negatives, adaptive_pre_dispatch_guard,
            adaptive_recovery_identity, failed_attempt_record, failed_attempt_record_on,
        ):
            fixture.env[fn.__name__] = fn
        state = {"active": False, "audits": [], "starts": 0}

        def rpc(request):
            if request.get("_ui") == "repair_application_ack":
                return {"status": "application_verified", "target": request.get("target"), "dispatch_id": request.get("dispatch_id")}
            if request.get("_ui") == "list":
                return list(state["audits"])
            if request.get("_ui") == "full_auto_service_start":
                state["starts"] += 1
                if not start_succeeds:
                    return {"id": request.get("dispatch_id"), "status": "failed"}
                state["active"] = bool(healthy_after_start and repair_sticks)
                audit = {
                    "id": request["dispatch_id"], "kind": "automatic_service_start", "status": "executed",
                    "approval_source": "full_auto",
                    "request": {"selector": request["device"], "unit": request["expected_unit"], "operation": "Start stopped systemd service"},
                    "results": {"process_verified": True, "transaction_status": "process_verified"},
                }
                state["audits"].append(audit)
                return audit
            return {
                "device": "dns1", "unit": "dns.service", "exit_code": 0,
                "service": {"LoadState": "loaded", "ActiveState": "active" if state["active"] else "inactive"},
            }

        fixture.rpc.side_effect = rpc
        fixture.env["device_rpc"] = fixture.rpc
        fixture.env["dns_probe"] = lambda q: (
            {"server": "dns1", "rcode": 0, "truncated": False, "answers": ["192.168.7.36"]}
            if state["active"] else {"server": "dns1", "error": "TimeoutError"}
        )
        recovery_observations.resolver_case = fixture.env["resolver_case"]
        recovery_observations.resolver_service_target = fixture.env["resolver_service_target"]
        recovery_observations.service_recovery_observe = service_recovery_observe
        recovery_observations.device_rpc = fixture.rpc
        recovery_observations.dns_probe = fixture.env["dns_probe"]
        fixture.env["resolver_adaptive_stability_sample"] = recovery_observations.resolver_adaptive_stability_sample
        fixture.state = state
        fixture.repair_sticks = repair_sticks
        return fixture

    def drive_until(self, fixture, ident, phases, limit=12):
        case = None
        for _ in range(limit):
            fixture.due()
            fixture.tick()
            case = fixture.env["resolver_case"](ident)
            if case and case["phase"] in phases:
                return case
        return case

    def publish(self, fixture, ident, fingerprint):
        fixture.event(ident=ident, fingerprint=fingerprint, labels=LABELS)
        return fixture.env["resolver_case"](ident)

    def wait_until(self, deadline):
        time.sleep(max(0, deadline - time.time()))

    def require_realtime_checkpoints(self):
        if os.environ.get("INFRAOPS_REALTIME_RECOVERY") != "1":
            self.skipTest("set INFRAOPS_REALTIME_RECOVERY=1 to run real 300s and 1800s checkpoints")

    def test_stable_success_then_repeated_success_use_real_checkpoints(self):
        self.require_realtime_checkpoints()
        fixture = self.bind()
        self.publish(fixture, "rt-a", "fp-rt-a")
        verified = self.drive_until(fixture, "rt-a", {"verification_review", "escalated"})
        self.assertEqual(verified["phase"], "verification_review", verified)
        self.assertEqual(fixture.state["starts"], 1)
        with sqlite3.connect(fixture.db) as conn:
            memory = conn.execute(
                "SELECT outcome_state, dispatch_id, verification_result FROM adaptive_incident_memory WHERE incident='rt-a'"
            ).fetchone()
            windows = dict(conn.execute(
                "SELECT checkpoint, due_at - verified_at FROM adaptive_stability WHERE incident='rt-a'"
            ).fetchall())
            verified_at = conn.execute(
                "SELECT verified_at FROM adaptive_stability WHERE incident='rt-a' AND checkpoint='m5'"
            ).fetchone()[0]
        self.assertEqual(memory[0], "UNVERIFIED")
        self.assertEqual(memory[2], "independent")
        self.assertAlmostEqual(windows["m5"], 300, delta=1)
        self.assertAlmostEqual(windows["m30"], 1800, delta=1)
        self.wait_until(verified_at + 305)
        fixture.due()
        fixture.tick()
        self.assertEqual(adaptive_learning_stats(fixture.db, time.time())["verified_recoveries"], 0)
        self.wait_until(verified_at + 1805)
        fixture.due()
        fixture.tick()
        projected = adaptive_stability_project(fixture.db, "rt-a", 1)
        self.assertEqual(projected["state"], "VERIFIED_SUCCESS")
        self.assertGreaterEqual(projected["stability_seconds"], 1800)
        identity = adaptive_identity_from_case(fixture.env["resolver_case"]("rt-a"), TARGET)
        lookup = adaptive_memory_lookup(
            fixture.db, site=identity["site"], device=identity["device"], fingerprint="fp-rt-a",
            enrollment_digest=identity["enrollment_digest"], service=identity["service"],
        )
        self.assertEqual(lookup["exact"][0]["outcome_state"], "VERIFIED_SUCCESS")

        fixture.state["active"] = False
        stamp = time.time() + 2
        fixture.event(status="resolved", ident="rt-a-resolved", fingerprint="fp-rt-a", received=stamp, labels=LABELS)
        fixture.event(ident="rt-b", fingerprint="fp-rt-a", received=stamp + 0.5, labels=LABELS)
        second = fixture.env["resolver_case"]("rt-a")
        self.assertIsNotNone(second)
        self.assertEqual(second["generation"], 2)
        second = self.drive_until(fixture, "rt-a", {"verification_review", "escalated"}, limit=16)
        self.assertEqual(second["phase"], "verification_review", second)
        self.assertGreaterEqual(fixture.state["starts"], 2)
        later = adaptive_apply_runtime_decision(
            fixture.db,
            {"id": "rt-a", "generation": second["generation"], "fingerprint": "fp-rt-a", "event": second["event"]},
            TARGET, {"emergency_stop": False, "auto_mode": "full"}, [], False,
        )
        self.assertTrue(later["decision"]["previous_incidents"])
        with sqlite3.connect(fixture.db) as conn:
            verified_b = conn.execute(
                "SELECT verified_at FROM adaptive_stability WHERE incident='rt-a' AND generation=? AND checkpoint='m5'",
                (second["generation"],),
            ).fetchone()[0]
        self.wait_until(verified_b + 305)
        fixture.due()
        fixture.tick()
        self.wait_until(verified_b + 1805)
        fixture.due()
        fixture.tick()
        projected_b = adaptive_stability_project(fixture.db, "rt-a", second["generation"])
        self.assertEqual(projected_b["state"], "VERIFIED_SUCCESS")
        self.assertGreaterEqual(projected_b["stability_seconds"], 1800)

    def test_relapse_is_not_learned_as_success(self):
        self.require_realtime_checkpoints()
        fixture = self.bind()
        self.publish(fixture, "rt-c", "fp-rt-c")
        verified = self.drive_until(fixture, "rt-c", {"verification_review", "escalated"})
        self.assertEqual(verified["phase"], "verification_review", verified)
        with sqlite3.connect(fixture.db) as conn:
            verified_at = conn.execute(
                "SELECT verified_at FROM adaptive_stability WHERE incident='rt-c' AND checkpoint='m5'"
            ).fetchone()[0]
        self.wait_until(verified_at + 305)
        fixture.state["active"] = False
        fixture.due()
        fixture.tick()
        projected = adaptive_stability_project(fixture.db, "rt-c", 1)
        self.assertEqual(projected["state"], "RELAPSED")
        with sqlite3.connect(fixture.db) as conn:
            outcome = conn.execute(
                "SELECT outcome_state FROM adaptive_incident_memory WHERE incident='rt-c'"
            ).fetchone()[0]
        self.assertEqual(outcome, "RELAPSED")
        self.assertEqual(adaptive_learning_stats(fixture.db, time.time())["verified_recoveries"], 0)
        self.wait_until(verified_at + 1805)
        fixture.state["active"] = False
        fixture.due()
        fixture.tick()
        still = adaptive_stability_project(fixture.db, "rt-c", 1)
        self.assertEqual(still["state"], "RELAPSED")
        self.assertEqual(adaptive_learning_stats(fixture.db, time.time())["verified_recoveries"], 0)

    def test_failed_recovery_is_remembered_and_not_marked_success(self):
        fixture = self.bind(repair_sticks=False)
        self.publish(fixture, "rt-d", "fp-rt-d")
        verifying = self.drive_until(fixture, "rt-d", {"verifying", "escalated"})
        self.assertEqual(verifying["phase"], "verifying", verifying)
        self.wait_until((verifying["attempt_at"] or verifying["started"]) + 185)
        ended = self.drive_until(fixture, "rt-d", {"escalated", "verification_review", "resolved"}, limit=4)
        self.assertEqual(ended["phase"], "escalated", ended)
        self.assertEqual(fixture.state["starts"], 1)
        with sqlite3.connect(fixture.db) as conn:
            success = conn.execute(
                "SELECT count(*) FROM adaptive_incident_memory WHERE incident='rt-d' AND outcome_state='VERIFIED_SUCCESS'"
            ).fetchone()[0]
            remembered = conn.execute(
                "SELECT operation, reason FROM failed_attempt_memory WHERE fingerprint='fp-rt-d'"
            ).fetchall()
            journal = [row[0] for row in conn.execute(
                "SELECT phase FROM resolver_journal WHERE incident='rt-d'"
            )]
        self.assertEqual(success, 0)
        self.assertNotIn("failed_attempt_unbound", journal)
        self.assertNotIn("failed_attempt_record_error", journal)
        self.assertTrue(remembered, remembered)
        self.assertEqual(remembered[0][0], "technitium_service_start")
        self.assertEqual(remembered[0][1], "escalated")
        stamp = time.time() + 2
        fixture.event(status="resolved", ident="rt-d-resolved", fingerprint="fp-rt-d", received=stamp, labels=LABELS)
        fixture.event(ident="rt-d-again", fingerprint="fp-rt-d", received=stamp + 0.5, labels=LABELS)
        again = fixture.env["resolver_case"]("rt-d")
        self.assertEqual(again["generation"], 2)
        driven = self.drive_until(fixture, "rt-d", {"escalated", "verification_review", "resolved"}, limit=8)
        self.assertEqual(driven["phase"], "escalated", driven)
        self.assertEqual(fixture.state["starts"], 1)
        decision = adaptive_apply_runtime_decision(
            fixture.db,
            {"id": "rt-d", "generation": driven["generation"], "fingerprint": "fp-rt-d", "event": driven["event"]},
            TARGET, {"emergency_stop": False, "auto_mode": "full"}, [], False,
        )
        self.assertIn(decision["decision"]["decision"], {"SUPPRESS_REPEATED_REPAIR", "INVESTIGATE_UPSTREAM", "ESCALATE_TO_OPERATOR"})
        self.assertFalse(decision.get("allow_fast_path"))

    def test_upstream_restore_allows_later_recovery_and_unknown_health_does_not_succeed(self):
        self.require_realtime_checkpoints()
        fixture = self.bind()
        now = time.time()
        dependency_graph_persist(fixture.db, {
            "nodes": [
                {"id": "dns1", "node_type": "DNS_SERVER", "site": "malachov", "label": "dns1"},
                {"id": "qnap", "node_type": "STORAGE", "site": "malachov", "label": "qnap"},
            ],
            "edges": [{
                "id": "dns-qnap", "source": "dns1", "target": "qnap", "rel_type": "DEPENDS_ON", "direction": "forward",
                "site": "malachov", "evidence_source": "operator", "discovered": now, "last_verified": now,
                "confidence": "CONFIRMED", "verification_status": "confirmed", "conditions": "{}", "criticality": "mandatory",
            }],
        }, now)
        dependency_health_project(fixture.db, [{
            "asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health",
            "sample_time": now, "freshness": "FRESH",
        }], now)
        self.publish(fixture, "rt-e", "fp-rt-e")
        held = self.drive_until(fixture, "rt-e", {"escalated", "verification_review", "resolving"})
        self.assertEqual(held["phase"], "escalated", held)
        self.assertEqual(fixture.state["starts"], 0)
        dependency_health_project(fixture.db, [{
            "asset": "qnap", "site": "malachov", "status": "HEALTHY", "source": "nas_health",
            "sample_time": time.time(), "freshness": "FRESH",
        }], time.time())
        stamp = time.time() + 2
        fixture.event(status="resolved", ident="rt-e-resolved", fingerprint="fp-rt-e", received=stamp, labels=LABELS)
        fixture.event(ident="rt-e-again", fingerprint="fp-rt-e", received=stamp + 0.5, labels=LABELS)
        restored = self.drive_until(fixture, "rt-e", {"verification_review", "escalated"}, limit=16)
        self.assertEqual(restored["phase"], "verification_review", restored)
        self.assertGreaterEqual(fixture.state["starts"], 1)
        with sqlite3.connect(fixture.db) as conn:
            outcome = conn.execute(
                "SELECT outcome_state FROM adaptive_incident_memory WHERE incident='rt-e' ORDER BY generation DESC"
            ).fetchone()
            verified_e = conn.execute(
                "SELECT verified_at FROM adaptive_stability WHERE incident='rt-e' AND checkpoint='m5' ORDER BY generation DESC"
            ).fetchone()
        self.assertNotEqual(None if outcome is None else outcome[0], "VERIFIED_SUCCESS")
        self.assertIsNotNone(verified_e)
        self.wait_until(verified_e[0] + 305)
        fixture.due()
        fixture.tick()
        self.wait_until(verified_e[0] + 1805)
        fixture.due()
        fixture.tick()
        projected = adaptive_stability_project(fixture.db, "rt-e", restored["generation"])
        self.assertEqual(projected["state"], "VERIFIED_SUCCESS")
        self.assertGreaterEqual(projected["stability_seconds"], 1800)

    def test_unknown_monitoring_cannot_produce_success(self):
        fixture = self.bind()
        now = time.time()
        dependency_graph_persist(fixture.db, {
            "nodes": [
                {"id": "dns1", "node_type": "DNS_SERVER", "site": "malachov", "label": "dns1"},
                {"id": "qnap", "node_type": "STORAGE", "site": "malachov", "label": "qnap"},
            ],
            "edges": [{
                "id": "dns-qnap", "source": "dns1", "target": "qnap", "rel_type": "DEPENDS_ON", "direction": "forward",
                "site": "malachov", "evidence_source": "operator", "discovered": now, "last_verified": now,
                "confidence": "CONFIRMED", "verification_status": "confirmed", "conditions": "{}", "criticality": "mandatory",
            }],
        }, now)
        self.publish(fixture, "rt-h", "fp-rt-h")
        held = self.drive_until(fixture, "rt-h", {"escalated", "verification_review", "resolving"})
        self.assertEqual(held["phase"], "escalated", held)
        self.assertEqual(fixture.state["starts"], 0)
        with sqlite3.connect(fixture.db) as conn:
            success = conn.execute(
                "SELECT count(*) FROM adaptive_incident_memory WHERE incident='rt-h' AND outcome_state='VERIFIED_SUCCESS'"
            ).fetchone()[0]
        self.assertEqual(success, 0)
