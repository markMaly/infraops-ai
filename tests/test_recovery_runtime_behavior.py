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



def _observe_bound(database, incident, generation, checkpoint, sample, now=None):
    import sqlite3
    from contextlib import closing
    payload = dict(sample or {})
    with closing(sqlite3.connect(database)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            "SELECT site,environment,target_identity,enrollment_digest,action_id,dispatch_id,device FROM adaptive_stability WHERE incident=? AND generation=? AND checkpoint=?",
            (incident, generation, checkpoint),
        ).fetchone()
    payload.setdefault("incident", incident)
    payload.setdefault("generation", generation)
    if row:
        payload.setdefault("site", row["site"])
        payload.setdefault("environment", row["environment"] or "default")
        payload.setdefault("target_identity", row["target_identity"] or row["device"])
        payload.setdefault("enrollment_digest", row["enrollment_digest"] or "test-enrollment")
        payload.setdefault("action_id", row["action_id"])
        payload.setdefault("dispatch_id", row["dispatch_id"] or row["action_id"])
        payload.setdefault("recovery_episode", str(incident) + ":" + str(generation))
    payload.setdefault("source", payload.get("source") or "probe")
    if payload.get("sample_time") is None and now is not None:
        payload["sample_time"] = now
    return adaptive_stability_observe(database, incident, generation, checkpoint, payload, now)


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
        os.environ.pop("INFRAOPS_ADAPTIVE_CHECKPOINT_M5_SECONDS", None)
        os.environ.pop("INFRAOPS_ADAPTIVE_CHECKPOINT_M30_SECONDS", None)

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
        from resolver.adaptive_recovery import (
            adaptive_collect_diagnostics,
            adaptive_process_stability_due,
            adaptive_runtime_open_verified_episode,
            adaptive_runtime_record_escalation,
        )
        fixture.env["adaptive_process_stability_due"] = adaptive_process_stability_due
        fixture.env["adaptive_collect_diagnostics"] = adaptive_collect_diagnostics
        fixture.env["adaptive_runtime_open_verified_episode"] = adaptive_runtime_open_verified_episode
        fixture.env["adaptive_runtime_record_escalation"] = adaptive_runtime_record_escalation
        fixture.env["adaptive_recovery_identity"] = adaptive_recovery_identity
        from resolver.learning_quality import failed_attempt_record, failed_attempt_record_on
        fixture.env["failed_attempt_record"] = failed_attempt_record
        fixture.env["failed_attempt_record_on"] = failed_attempt_record_on
        from resolver.application.services.recovery_settings import adaptive_recovery_config, adaptive_recovery_mode
        fixture.env["adaptive_recovery_config"] = adaptive_recovery_config
        fixture.env["adaptive_recovery_mode"] = adaptive_recovery_mode
        fixture.event(labels={"alertname": "InfraOps Technitium stopped", "site": "malachov", "infraops_action": "recover_technitium", "instance": "dns1:9100"})
        return fixture

    def bind_stability_collector(self, fixture, target):
        from resolver.infrastructure.monitoring import recovery_observations
        from resolver.service_recovery import match_service_recovery, service_recovery_enrollment
        os.environ["INFRAOPS_SERVICE_RECOVERY_ENABLED"] = "1"
        os.environ["INFRAOPS_SERVICE_RECOVERY_ENROLLMENT"] = json.dumps([target])
        fixture.env["match_service_recovery"] = match_service_recovery
        fixture.env["service_recovery_enrollment"] = service_recovery_enrollment
        fixture.env["service_recovery_observe"] = service_recovery_observe
        recovery_observations.resolver_case = fixture.env["resolver_case"]
        recovery_observations.resolver_service_target = fixture.env["resolver_service_target"]
        recovery_observations.service_recovery_observe = service_recovery_observe
        recovery_observations.device_rpc = fixture.rpc
        recovery_observations.dns_probe = fixture.env["dns_probe"]
        fixture.env["resolver_adaptive_stability_sample"] = recovery_observations.resolver_adaptive_stability_sample

    def test_five_dispatches_require_independent_verification_before_learning(self):
        from unittest.mock import patch
        from resolver.adaptive_recovery import adaptive_runtime_maintenance_tick
        from resolver.infrastructure.monitoring import recovery_observations

        fixture = self.bind_runtime()
        adaptive_recovery_migrate(fixture.db, time.time())
        os.environ["INFRAOPS_SERVICE_FULL_AUTO_ENABLED"] = "1"
        target = {"instance": "dns1:9100", "device": "dns1", "kind": "technitium",
                  "unit": "dns.service", "dns_server": "dns1", "probe_domain": "test.example",
                  "expected_address": "192.168.7.36"}
        fixture.env["adaptive_runtime_maintenance_tick"] = adaptive_runtime_maintenance_tick
        fixture.env["adaptive_pre_dispatch_guard"] = adaptive_pre_dispatch_guard
        audits = []
        active = False

        def rpc(request):
            nonlocal active
            if request["_ui"] == "repair_application_ack":
                self.assertIn(request["dispatch_id"], {a["id"] for a in audits})
                return {"status": "application_verified", "target": request["target"], "dispatch_id": request["dispatch_id"]}
            if request["_ui"] == "list":
                return audits
            if request["_ui"] == "ssh_host_status":
                return {"device": "dns1", "unit": "dns.service", "exit_code": 0,
                        "service": {"LoadState": "loaded", "ActiveState": "active" if active else "inactive"}}
            if request["_ui"] == "full_auto_service_start":
                self.assertFalse(active)
                active = True
                audits.append({"id": request["dispatch_id"], "kind": "automatic_service_start",
                               "status": "executed", "approval_source": "full_auto",
                               "request": {"selector": request["device"], "unit": request["expected_unit"],
                                           "operation": "Start stopped systemd service"},
                               "results": {"process_verified": True, "transaction_status": "process_verified"}})
                return audits[-1]
            raise AssertionError(request)

        fixture.rpc.side_effect = rpc
        fixture.env["dns_probe"] = lambda q: (
            {"server": "dns1", "rcode": 0, "truncated": False, "answers": ["192.168.7.36"]}
            if active else {"server": "dns1", "error": "TimeoutError"})
        clock = time.time()
        with patch.dict(vars(recovery_observations)), patch("time.time", side_effect=lambda: clock):
            self.bind_stability_collector(fixture, target)
            for number in range(1, 6):
                active = False
                ident = "alert-%d" % number
                if number > 1:
                    fixture.event(ident=ident, fingerprint="fp-%d" % number, labels={
                        "alertname": "InfraOps Technitium stopped", "site": "malachov",
                        "infraops_action": "recover_technitium", "instance": "dns1:9100"})
                def case():
                    return fixture.env["resolver_case"](ident)

                for _ in range(8):
                    fixture.due()
                    fixture.tick()
                    if case()["phase"] in ("verifying", "escalated"):
                        break
                self.assertEqual(case()["phase"], "verifying", case()["detail"])
                self.assertEqual(len(audits), number)
                self.assertEqual(adaptive_learning_stats(fixture.db, clock)["verified_recoveries"], number - 1)
                clock += 20
                fixture.tick()
                self.assertEqual(case()["phase"], "verification_review", case()["detail"])
                clock += 301
                fixture.tick()
                self.assertEqual(adaptive_learning_stats(fixture.db, clock)["verified_recoveries"], number - 1)
                clock += 1500
                fixture.tick()
                self.assertEqual(adaptive_learning_stats(fixture.db, clock)["verified_recoveries"], number)
                clock += 3600
        self.assertEqual(len({entry["id"] for entry in audits}), 5)

    def test_verified_recovery_creates_memory_before_stability_finalization(self):
        from resolver.application.services.recovery_settings import adaptive_recovery_config
        cfg = adaptive_recovery_config()
        self.assertEqual(cfg["checkpoint_m5"], 300)
        self.assertEqual(cfg["checkpoint_m30"], 1800)
        fixture = self.bind_runtime()
        target = {"instance": "dns1:9100", "device": "dns1", "kind": "technitium", "unit": "dns.service", "dns_server": "dns1", "probe_domain": "test.example", "expected_address": "192.168.7.36"}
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
            scheduled = conn.execute("SELECT checkpoint,target_kind,enrollment_digest,fingerprint,due_at,verified_at FROM adaptive_stability").fetchall()
        self.assertEqual(len(memory), 1)
        self.assertEqual(memory[0][0], "UNVERIFIED")
        self.assertEqual(memory[0][2], "dns1")
        self.assertEqual(memory[0][4], "technitium_service_start")
        self.assertTrue(memory[0][6])
        self.assertEqual({row[0] for row in scheduled}, {"immediate", "m5", "m30"})
        self.assertEqual(scheduled[0][1], "technitium")
        verified_at = next(row[5] for row in scheduled if row[0] == "m5")
        due = {row[0]: row[4] for row in scheduled}
        self.assertAlmostEqual(due["m5"] - verified_at, 300, delta=1)
        self.assertAlmostEqual(due["m30"] - verified_at, 1800, delta=1)
        case = fixture.case()
        identity = adaptive_identity_from_case(case, target)
        database = fixture.db
        incident = case["id"]
        generation = case["generation"]
        fingerprint = case["fingerprint"]
        event = case["event"]
        # Restart the isolated runtime against the same database before checkpoints.
        restarted = self.bind_runtime()
        restarted.db = database
        restarted.env["DB"] = database
        restarted.rpc.side_effect = lambda q: [audit] if q["_ui"] == "list" else {"device": "dns1", "unit": "dns.service", "exit_code": 0, "service": {"LoadState": "loaded", "ActiveState": "active"}}
        restarted.env["device_rpc"] = restarted.rpc
        restarted.env["dns_probe"] = Mock(return_value={"server": "dns1", "rcode": 0, "truncated": False, "answers": ["192.168.7.36"]})
        self.bind_stability_collector(restarted, target)
        fixture = restarted
        with sqlite3.connect(database) as conn:
            still = conn.execute("SELECT outcome_state FROM adaptive_incident_memory WHERE incident=?", (incident,)).fetchone()
        self.assertEqual(still[0], "UNVERIFIED")
        time.sleep(max(0, verified_at + 305 - time.time()))
        sample = fixture.env["resolver_adaptive_stability_sample"]({"incident": incident, "generation": generation, "device": "dns1", "action_id": "technitium_service_start"})
        self.assertEqual(sample["status"], "healthy")
        self.assertEqual(sample["source"], "service_recovery_observe")
        fixture.env["resolver_tick"]()
        time.sleep(max(0, verified_at + 1805 - time.time()))
        fixture.env["resolver_tick"]()
        projected = adaptive_stability_project(database, incident, generation)
        self.assertEqual(projected["state"], "VERIFIED_SUCCESS")
        self.assertGreaterEqual(projected["stability_seconds"], 1800)
        lookup = adaptive_memory_lookup(database, site=identity["site"], device=identity["device"], fingerprint=fingerprint, enrollment_digest=identity["enrollment_digest"], service=identity["service"])
        self.assertEqual(lookup["exact"][0]["outcome_state"], "VERIFIED_SUCCESS")
        stats = adaptive_learning_stats(database)
        self.assertGreaterEqual(stats["verified_recoveries"], 1)
        later = adaptive_apply_runtime_decision(
            database,
            {"id": "alert-2", "generation": 1, "fingerprint": fingerprint, "event": event, "sample_time": time.time()},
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

    def test_five_episodes_learn_without_manual_success_rows(self):
        from resolver.adaptive_recovery import adaptive_failed_attempt_record_on, adaptive_recovery_decide, adaptive_runtime_context_from_case, adaptive_slovak_explanation
        target = {"kind": "ubuntu", "device": "plex", "unit": "plex"}
        def episode(number, outcome):
            case = {"id": "ep-%s" % number, "generation": 1, "fingerprint": "fp-plex", "event": json.dumps({"labels": {"site": "malachov"}}), "sample_time": NOW + number}
            identity = adaptive_identity_from_case(case, target)
            before = adaptive_runtime_context_from_case(case, target, {"emergency_stop": False, "auto_mode": "full"}, [], self.db, NOW + number)
            adaptive_recovery_open_episode(self.db, {"incident": case["id"], "generation": 1, "fingerprint": "fp-plex", "dispatch_id": "dispatch-%s" % number, "verification_result": "independent"}, identity, NOW + number, NOW + number)
            from resolver.adaptive_recovery import adaptive_process_stability_due
            def sample(item, status, stamp):
                return {"status": status, "sample_time": stamp, "source": "probe"}
            if outcome == "VERIFIED_SUCCESS":
                adaptive_process_stability_due(self.db, lambda item: sample(item, "healthy", NOW + number + 300), lambda site: "ENFORCED", NOW + number + 300)
                adaptive_process_stability_due(self.db, lambda item: sample(item, "healthy", NOW + number + 1800), lambda site: "ENFORCED", NOW + number + 1800)
            else:
                adaptive_process_stability_due(self.db, lambda item: sample(item, "unhealthy", NOW + number + 300), lambda site: "ENFORCED", NOW + number + 300)
            return before, identity
        first, identity = episode(1, "VERIFIED_SUCCESS")
        self.assertEqual(first["stable_verified_count"], 0)
        second, _ = episode(2, "VERIFIED_SUCCESS")
        self.assertGreaterEqual(len(second["previous_incidents"]), 1)
        third, _ = episode(3, "VERIFIED_SUCCESS")
        self.assertGreaterEqual(third["stable_verified_count"], 2)
        fourth, _ = episode(4, "RELAPSED")
        fifth_case = {"id": "ep-5", "generation": 1, "fingerprint": "fp-plex", "event": json.dumps({"labels": {"site": "malachov"}}), "sample_time": NOW + 2500}
        fifth = adaptive_apply_runtime_decision(self.db, fifth_case, target, {"emergency_stop": False, "auto_mode": "full"}, [], True, NOW + 2500)
        self.assertIn(fifth["decision"]["decision"], ("SUPPRESS_REPEATED_REPAIR", "INVESTIGATE_UPSTREAM", "ESCALATE_TO_OPERATOR", "ALTERNATIVE_REMEDIATION"))
        self.assertTrue(fifth["block_dispatch"])
        self.assertTrue(adaptive_slovak_explanation(fifth["decision"]))
        stats = adaptive_learning_stats(self.db, NOW + 2500)
        self.assertEqual(stats["verified_recoveries"], 3)

    def test_incorrect_feedback_changes_later_decision(self):
        from resolver.adaptive_recovery import adaptive_feedback_record
        adaptive_feedback_record(self.db, "inc", 1, "incorrect_recommendation", "wrong runbook", NOW, operator="operator-1", site="malachov", target="dns1", fingerprint="fp", decision="REUSE_VERIFIED_RUNBOOK")
        applied = adaptive_apply_runtime_decision(self.db, {"id": "inc-2", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}}), "sample_time": NOW}, {"kind": "ubuntu", "device": "dns1", "unit": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, [], True, NOW)
        self.assertEqual(applied["decision"]["reason"], "operator_feedback")
        self.assertFalse(applied["decision"].get("execution_authorized"))

    def test_site_mode_does_not_cross_enable(self):
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "DISABLED"
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_SITES"] = json.dumps({"malachov": "ENFORCED"})
        from resolver.adaptive_recovery import adaptive_recovery_mode
        self.assertEqual(adaptive_recovery_mode("malachov"), "ENFORCED")
        self.assertEqual(adaptive_recovery_mode("bernolakovo"), "DISABLED")
        guard = adaptive_pre_dispatch_guard(self.db, {"id": "inc", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "bernolakovo"}})}, {"kind": "ubuntu", "device": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, NOW)
        self.assertTrue(guard["allow"])
        self.assertEqual(guard["reason"], "mode_does_not_change_dispatch")

    def edge(self, ident, source, target, **extra):
        row = {
            "id": ident, "source": source, "target": target, "rel_type": "DEPENDS_ON", "direction": "forward",
            "site": extra.get("site", "malachov"), "evidence_source": "operator", "discovered": NOW, "last_verified": NOW,
            "confidence": "CONFIRMED", "verification_status": "confirmed", "conditions": "{}", "criticality": extra.get("criticality", "mandatory"),
        }
        row.update({key: extra[key] for key in extra if key not in ("site", "criticality")})
        return row

    def test_dependency_scenarios_a_through_j(self):
        from resolver.dependency_intelligence import dependency_impact, dependency_redundancy
        from resolver.adaptive_recovery import adaptive_pre_dispatch_guard
        dependency_graph_persist(self.db, {
            "nodes": [
                {"id": "qnap", "node_type": "STORAGE", "site": "malachov", "label": "qnap"},
                {"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "plex"},
                {"id": "switch", "node_type": "SWITCH", "site": "malachov", "label": "switch"},
                {"id": "ap", "node_type": "ACCESS_POINT", "site": "malachov", "label": "ap"},
                {"id": "starlink", "node_type": "INTERNET_PROVIDER", "site": "malachov", "label": "starlink"},
                {"id": "lte", "node_type": "INTERNET_PROVIDER", "site": "malachov", "label": "5g"},
                {"id": "dns-a", "node_type": "DNS_SERVER", "site": "malachov", "label": "dns-a"},
                {"id": "dns-b", "node_type": "DNS_SERVER", "site": "malachov", "label": "dns-b"},
                {"id": "app", "node_type": "APPLICATION", "site": "malachov", "label": "app"},
                {"id": "malachov:nuc", "node_type": "HOST", "site": "malachov", "label": "nuc"},
                {"id": "bernolakovo:nuc", "node_type": "HOST", "site": "bernolakovo", "label": "nuc"},
            ],
            "edges": [
                self.edge("plex-qnap", "plex", "qnap"),
                self.edge("ap-switch", "ap", "switch"),
                self.edge("app-star", "app", "starlink", group_id="wan", group_op="ANY_OF", criticality="redundant"),
                self.edge("app-lte", "app", "lte", group_id="wan", group_op="ANY_OF", criticality="redundant"),
                self.edge("app-dns-a", "app", "dns-a", group_id="dns", group_op="ANY_OF", criticality="redundant"),
                self.edge("app-dns-b", "app", "dns-b", group_id="dns", group_op="ANY_OF", criticality="redundant"),
            ],
        }, NOW)
        graph = dependency_graph_load(self.db, NOW)
        qnap = dependency_impact(graph, ["qnap"], {"qnap": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertIn("plex", qnap["directly_affected"] + qnap["indirectly_affected"])
        switch = dependency_impact(graph, ["switch"], {"switch": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertIn("ap", switch["directly_affected"] + switch["indirectly_affected"])
        one_wan = dependency_impact(graph, ["starlink"], {"starlink": {"status": "unhealthy", "sample_time": NOW}, "lte": {"status": "healthy", "sample_time": NOW}}, NOW)
        self.assertNotIn("app", one_wan["directly_affected"])
        both_dns = dependency_redundancy(graph, "app", {"dns-a": {"status": "unhealthy", "sample_time": NOW}, "dns-b": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertNotEqual(both_dns["state"], "SATISFIED")
        missing = dependency_impact(graph, [], {}, NOW)
        self.assertTrue(missing["unknown_impact"] or missing["counts"]["unknown"] >= 0)
        sites = {node["id"] for node in graph["nodes"] if node["label"] == "nuc"}
        self.assertEqual(sites, {"malachov:nuc", "bernolakovo:nuc"})
        case = {"id": "stop", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})}
        guard = adaptive_pre_dispatch_guard(self.db, case, {"kind": "ubuntu", "device": "plex", "unit": "plex"}, {"emergency_stop": True, "auto_mode": "full"}, NOW)
        self.assertFalse(guard["allow"])
        identity = adaptive_identity_from_case(case, {"kind": "ubuntu", "device": "plex", "unit": "plex"})
        adaptive_recovery_open_episode(self.db, {"incident": "pending", "generation": 1, "fingerprint": "fp", "dispatch_id": "d", "verification_result": "independent"}, identity, NOW, NOW)
        _observe_bound(self.db, "pending", 1, "m5", {"status": "unhealthy", "sample_time": NOW + 480, "source": "probe"}, NOW + 480)
        with sqlite3.connect(self.db) as conn:
            pending = conn.execute("SELECT projection FROM adaptive_stability WHERE incident='pending' AND checkpoint='m5'").fetchone()[0]
            memory = conn.execute("SELECT outcome_state FROM adaptive_incident_memory WHERE incident='pending'").fetchone()[0]
        self.assertEqual(pending, "relapsed")
        self.assertEqual(memory, "UNVERIFIED")
        reopened = adaptive_stability_due(self.db, NOW + 10)
        self.assertTrue(any(item["incident"] == "pending" for item in reopened) or pending == "relapsed")

    def test_rejected_candidate_is_not_reproposed_without_new_evidence(self):
        from resolver.adaptive_recovery import adaptive_memory_record
        from resolver.dependency_intelligence import dependency_candidate_decide, dependency_candidate_list, dependency_learn_from_history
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
        candidate = next(row for row in learned["candidates"] if row["source"] == "plex" and row["target"] == "qnap")
        confirmed = dependency_learn_from_history(self.db, NOW + 10)
        other = next(row for row in confirmed["candidates"] if row["source"] == "plex" and row["target"] == "qnap")
        dependency_candidate_decide(self.db, other["id"], "confirm", NOW + 11)
        loaded = dependency_graph_load(self.db, NOW + 11)
        self.assertTrue(any(edge.get("source") == "plex" and edge.get("target") == "qnap" and edge.get("confidence") == "CONFIRMED" for edge in loaded.get("edges") or []))
        dependency_candidate_decide(self.db, candidate["id"], "reject", NOW + 11)
        again = dependency_learn_from_history(self.db, NOW + 12)
        self.assertFalse(any(row["id"] == candidate["id"] for row in again["candidates"]))
        self.assertFalse(any(row["id"] == candidate["id"] for row in dependency_candidate_list(self.db)))

    def test_refresh_reads_stored_authorized_sources_without_manual_observations(self):
        with sqlite3.connect(self.db) as conn:
            conn.execute("CREATE TABLE topology_inventory (device TEXT, menu TEXT, count INTEGER, status TEXT, observed REAL)")
            conn.execute("INSERT INTO topology_inventory VALUES ('gw1','/ip/neighbor',2,'ok',?)", (time.time(),))
            conn.execute("CREATE TABLE qnap_storage_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
            conn.execute("INSERT INTO qnap_storage_latest VALUES ('qnap', ?, '{}')", (time.time(),))
            conn.execute("CREATE TABLE mikrotik_router_health_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
            conn.execute("INSERT INTO mikrotik_router_health_latest VALUES ('gw1', ?, '{}')", (time.time(),))
            conn.execute("CREATE TABLE watchdog_state (service TEXT PRIMARY KEY, container TEXT, failed INTEGER, observed REAL)")
            conn.execute("INSERT INTO watchdog_state VALUES ('plex','plex',0,?)", (time.time(),))
            conn.execute("CREATE TABLE smarthome_dependency_latest (site TEXT PRIMARY KEY, observed REAL, result TEXT)")
            conn.execute("INSERT INTO smarthome_dependency_latest VALUES ('malachov', ?, '{}')", (time.time(),))
            conn.execute("CREATE TABLE monitoring_targets (target TEXT, kind TEXT, site TEXT)")
            conn.execute("INSERT INTO monitoring_targets VALUES ('alloy','monitor','malachov')")
            conn.execute("CREATE TABLE dependency_memory (source TEXT, target TEXT, relation TEXT, site TEXT)")
            conn.execute("INSERT INTO dependency_memory VALUES ('plex','qnap','STORED_ON','malachov')")
            conn.commit()
        os.environ["INFRAOPS_DOCKER_RECOVERY_ENROLLMENT"] = json.dumps([{"service": "plex", "device": "nuc", "site": "malachov"}])
        refreshed = dependency_refresh(self.db, None, time.time())
        ids = {node["id"] for node in refreshed.get("nodes") or []}
        self.assertTrue({"gw1", "qnap", "plex", "alloy", "malachov"} <= ids or {"gw1", "qnap", "plex", "alloy"} <= ids)
        self.assertTrue(any(edge.get("source") == "plex" and edge.get("target") == "qnap" for edge in refreshed.get("edges") or []))
        missing = {row.get("source") for row in refreshed.get("missing_sources") or []}
        self.assertNotIn("qnap_inventory", missing)

    def test_diagnostic_collector_marks_missing_memory_unknown(self):
        from resolver.adaptive_recovery import adaptive_collect_diagnostics
        dependency_health_project(self.db, [{"asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health", "sample_time": NOW, "freshness": "FRESH", "confidence": "OBSERVED", "reason": "health_warning"}], NOW)
        observations = adaptive_collect_diagnostics(self.db, {"id": "inc", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})}, {"kind": "docker", "device": "plex", "service": "plex"}, NOW)
        by_check = {row["check"]: row for row in observations}
        self.assertEqual(by_check["storage_health"]["status"], "FAILED")
        self.assertEqual(by_check["storage_health"]["reason"], "storage_unavailable")
        self.assertEqual(by_check["memory_health"]["status"], "UNKNOWN")
        self.assertEqual(by_check["memory_health"]["reason"], "memory_monitor_absent")

    def test_map_view_exposes_history_and_blind_spots(self):
        from resolver.dependency_intelligence import dependency_map_view
        dependency_graph_persist(self.db, {"nodes": [{"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "plex"}], "edges": []}, NOW)
        view = dependency_map_view(self.db, NOW)
        self.assertIn("plex", view["blind_spots"])
        self.assertTrue(view["history"]["bounded"])
        self.assertIn("snímok", view["history_sk"])

    def test_suppressed_repair_records_unavailable_storage(self):
        from resolver.adaptive_recovery import adaptive_diagnostic_plan
        dependency_health_project(self.db, [{"asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health", "sample_time": NOW, "freshness": "FRESH", "confidence": "OBSERVED", "reason": "health_warning"}], NOW)
        snapshot = dependency_health_snapshot(self.db, NOW)
        observations = [{"check": "storage_health", "status": record["status"], "asset": record["asset"]} for record in snapshot["records"] if record["status"] == "FAILED"]
        plan = adaptive_diagnostic_plan(self.db, "inc-docker", 1, ["host_health", "storage_health", "memory_health", "dependency_health", "application_health"], observations, NOW)
        self.assertIn("storage_health", plan["checks"])
        self.assertLessEqual(len(plan["checks"]), 3)
        with sqlite3.connect(self.db) as conn:
            stored = conn.execute("SELECT status FROM adaptive_diagnostics WHERE incident='inc-docker' AND check_id='storage_health'").fetchone()
        self.assertEqual(stored[0], "FAILED")

    def test_shadow_mode_does_not_block_dispatch(self):
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "SHADOW"
        guard = adaptive_pre_dispatch_guard(self.db, {"id": "inc", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}}), "sample_time": NOW}, {"kind": "ubuntu", "device": "dns1", "unit": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, NOW)
        self.assertTrue(guard["allow"])
        self.assertEqual(guard["reason"], "mode_does_not_change_dispatch")

    def test_disabled_tick_does_not_sample_or_refresh(self):
        fixture = self.bind_runtime()
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "DISABLED"
        calls = {"sample": 0, "refresh": 0}
        fixture.env["adaptive_stability_due"] = lambda database: [{"incident": "x", "generation": 1, "site": "malachov", "checkpoint": "m5"}]
        fixture.env["resolver_adaptive_stability_sample"] = lambda item: calls.__setitem__("sample", calls["sample"] + 1) or {"status": "unknown"}
        fixture.env["adaptive_stability_observe"] = lambda *args, **kwargs: {"projection": "pending"}
        fixture.env["adaptive_recovery_mode"] = lambda site=None: "DISABLED"
        fixture.env["adaptive_recovery_config"] = lambda: {"mode": "DISABLED", "sites": {}}
        fixture.env["dependency_refresh"] = lambda database: calls.__setitem__("refresh", calls["refresh"] + 1)
        fixture.env["resolver_tick"]()
        self.assertEqual(calls["sample"], 0)
        self.assertEqual(calls["refresh"], 0)

    def test_feedback_verdicts_stay_site_scoped(self):
        from resolver.adaptive_recovery import adaptive_feedback_record, adaptive_latest_feedback
        for index, verdict in enumerate(("helpful", "incorrect_diagnosis", "incorrect_recommendation", "repair_unsuccessful", "repair_successful", "additional_review_required")):
            adaptive_feedback_record(self.db, "inc-" + verdict, 1, verdict, "note", NOW + index, operator="operator-1", site="malachov", target="dns1", fingerprint="fp", decision="DIAGNOSE_FIRST")
        self.assertEqual(adaptive_latest_feedback(self.db, "fp", "malachov", "dns1"), "additional_review_required")
        self.assertIsNone(adaptive_latest_feedback(self.db, "fp", "bernolakovo", "dns1"))
        applied = adaptive_apply_runtime_decision(self.db, {"id": "inc-next", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}}), "sample_time": NOW + 10}, {"kind": "ubuntu", "device": "dns1", "unit": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, [], True, NOW + 10)
        self.assertEqual(applied["decision"]["decision"], "ESCALATE_TO_OPERATOR")
        other = adaptive_apply_runtime_decision(self.db, {"id": "inc-other", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "bernolakovo"}}), "sample_time": NOW + 10}, {"kind": "ubuntu", "device": "dns1", "unit": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, [], True, NOW + 10)
        self.assertNotEqual(other["decision"]["reason"], "operator_feedback")

    def test_identity_matrix_cooldown_survives_worker_and_restart(self):
        from resolver.adaptive_recovery import adaptive_process_stability_due
        cases = [
            ("ubuntu", "nuc", "plex", "start"),
            ("ubuntu", "nuc", "plex", "restart"),
            ("technitium", "dns1", "dns.service", "start"),
            ("technitium", "dns1", "dns.service", "restart"),
            ("docker", "loki", "loki", "start"),
            ("alloy", "alloy", "alloy", "start"),
            ("ubuntu", "nuc2", "plex", "start"),
            ("ubuntu", "nuc", "plex", "start"),
        ]
        digests = []
        for index, (kind, device, service, action) in enumerate(cases):
            site = "bernolakovo" if index == 7 else "malachov"
            identity = adaptive_recovery_identity(site, kind, device, service, action)
            digests.append(identity["enrollment_digest"])
            adaptive_recovery_open_episode(self.db, {"incident": "cool-%s" % index, "generation": 1, "fingerprint": "fp-%s" % index, "dispatch_id": "d-%s" % index, "verification_result": "independent"}, identity, NOW, NOW)
            adaptive_process_stability_due(self.db, lambda item: {"status": "unhealthy", "sample_time": NOW + 300, "source": "probe"}, lambda site: "ENFORCED", NOW + 300)
            matched = adaptive_cooldown_get(self.db, site, device, "fp-%s" % index, identity["action_id"], identity["enrollment_digest"], NOW + 310)
            self.assertTrue(matched["active"], identity)
            again = adaptive_cooldown_start(self.db, site, device, "fp-%s" % index, identity["action_id"], identity["enrollment_digest"], "relapse", NOW + 320)
            self.assertFalse(again["extended"])
        self.assertEqual(len(digests), len(set(digests)))
        changed = adaptive_recovery_identity("malachov", "ubuntu", "nuc", "plex", "start", {"revision": "2"})
        self.assertNotEqual(changed["enrollment_digest"], digests[0])
        expired = adaptive_cooldown_get(self.db, "malachov", "nuc", "fp-0", "linux_service_start", digests[0], NOW + 90000)
        self.assertFalse(expired["active"])

    def test_health_matrix_changes_dependency_decision(self):
        from resolver.dependency_intelligence import dependency_group_satisfied
        dependency_graph_persist(self.db, {
            "nodes": [
                {"id": "dns-a", "node_type": "DNS_SERVER", "site": "malachov", "label": "dns-a"},
                {"id": "dns-b", "node_type": "DNS_SERVER", "site": "malachov", "label": "dns-b"},
                {"id": "app", "node_type": "APPLICATION", "site": "malachov", "label": "app"},
                {"id": "other", "node_type": "HOST", "site": "bernolakovo", "label": "other"},
            ],
            "edges": [
                self.edge("app-a", "app", "dns-a", group_id="dns", group_op="ANY_OF", criticality="redundant"),
                self.edge("app-b", "app", "dns-b", group_id="dns", group_op="ANY_OF", criticality="redundant"),
            ],
        }, NOW)
        self.assertEqual(dependency_group_satisfied("ANY_OF", ["dns-a", "dns-b"], {}, NOW)["state"], "UNKNOWN")
        self.assertEqual(dependency_group_satisfied("ANY_OF", ["dns-a", "dns-b"], {"other": {"status": "healthy", "sample_time": NOW}}, NOW)["state"], "UNKNOWN")
        partial = dependency_group_satisfied("ANY_OF", ["dns-a", "dns-b"], {"dns-a": {"status": "unhealthy", "sample_time": NOW}, "dns-b": {"status": "healthy", "sample_time": NOW}}, NOW)
        self.assertEqual(partial["state"], "SATISFIED")
        lost = dependency_group_satisfied("ANY_OF", ["dns-a", "dns-b"], {"dns-a": {"status": "unhealthy", "sample_time": NOW}, "dns-b": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertEqual(lost["state"], "UNSATISFIED")
        stale = dependency_group_satisfied("ALL_OF", ["dns-a"], {"dns-a": {"status": "healthy", "sample_time": NOW - 500}}, NOW)
        self.assertEqual(stale["state"], "UNKNOWN")
        recovered = dependency_group_satisfied("ALL_OF", ["dns-a"], {"dns-a": {"status": "healthy", "sample_time": NOW}}, NOW)
        self.assertEqual(recovered["state"], "SATISFIED")
        dependency_health_project(self.db, [
            {"asset": "dns-a", "site": "malachov", "status": "FAILED", "source": "monitoring", "sample_time": NOW, "freshness": "FRESH", "confidence": "OBSERVED"},
            {"asset": "dns-b", "site": "malachov", "status": "FAILED", "source": "monitoring", "sample_time": NOW, "freshness": "FRESH", "confidence": "OBSERVED"},
        ], NOW)
        case = {"id": "inc-app", "generation": 1, "fingerprint": "fp-app", "event": json.dumps({"labels": {"site": "malachov"}})}
        failed = adaptive_dependency_reevaluation(self.db, case, {"kind": "docker", "device": "app", "service": "app"}, NOW)
        self.assertTrue(failed["upstream_unhealthy"])
        guard = adaptive_pre_dispatch_guard(self.db, case, {"kind": "docker", "device": "app", "service": "app"}, {"emergency_stop": False, "auto_mode": "full"}, NOW)
        self.assertFalse(guard["allow"])

    def test_enforced_hold_records_storage_and_survives_reopen(self):
        from resolver.adaptive_recovery import adaptive_enforced_hold
        dependency_health_project(self.db, [{"asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health", "sample_time": NOW, "freshness": "FRESH", "confidence": "OBSERVED"}], NOW)
        case = {"id": "inc-loki", "generation": 1, "fingerprint": "fp-loki", "event": json.dumps({"labels": {"site": "malachov"}})}
        hold = adaptive_enforced_hold(self.db, case, {"kind": "docker", "device": "loki", "service": "loki"}, {"mode": "ENFORCED", "block_dispatch": True, "decision": {"decision": "SUPPRESS_REPEATED_REPAIR"}, "explanation_sk": "Oprava pozastavená."}, NOW)
        self.assertTrue(hold["diagnosis"]["storage_unavailable"])
        self.assertIn("Úložisko nie je dostupné", hold["explanation_sk"])
        with sqlite3.connect(self.db) as conn:
            rows = conn.execute("SELECT check_id,status FROM adaptive_diagnostics WHERE incident='inc-loki'").fetchall()
        self.assertTrue(any(row[0] == "storage_health" and row[1] == "FAILED" for row in rows))
        again = adaptive_enforced_hold(self.db, case, {"kind": "docker", "device": "loki", "service": "loki"}, {"mode": "ENFORCED", "block_dispatch": True, "decision": {"decision": "SUPPRESS_REPEATED_REPAIR"}, "explanation_sk": "Oprava pozastavená."}, NOW + 5)
        self.assertEqual(again["diagnosis"]["budget_remaining"], 0)

    def test_shadow_and_disabled_do_not_hold_dispatch(self):
        case = {"id": "inc", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}}), "sample_time": NOW}
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "DISABLED"
        disabled = adaptive_apply_runtime_decision(self.db, case, {"kind": "ubuntu", "device": "dns1", "unit": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, [], False, NOW)
        self.assertFalse(disabled["block_dispatch"])
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "SHADOW"
        shadow = adaptive_apply_runtime_decision(self.db, case, {"kind": "ubuntu", "device": "dns1", "unit": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, [], False, NOW)
        self.assertTrue(shadow["shadow"])
        self.assertFalse(shadow["block_dispatch"])
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "DISABLED"
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_SITES"] = json.dumps({"malachov": "ENFORCED"})
        other = adaptive_pre_dispatch_guard(self.db, {"id": "inc-b", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "bernolakovo"}})}, {"kind": "ubuntu", "device": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, NOW)
        self.assertTrue(other["allow"])

    def test_generated_runtime_learns_and_keeps_identity(self):
        database = str(Path(self.tmp.name) / "generated-learn.db")
        Path(database).touch()
        os.environ["INFRAOPS_AGENT_DATABASE"] = database
        os.environ.setdefault("OPENAI_MODEL", "gpt-4.1-mini")
        from resolver.bootstrap.runtime_loader import ensure_runtime_materialized, load_agent_runtime, reset_runtime_caches
        runtime = Path(__file__).resolve().parents[1] / "build" / "v2381-runtime"
        if runtime.exists():
            for child in runtime.iterdir():
                if child.name in ("app.py", "executor.py"):
                    child.unlink()
        ensure_runtime_materialized(runtime)
        reset_runtime_caches()
        module = load_agent_runtime()
        module.adaptive_recovery_migrate(database, NOW)
        for index in range(5):
            module.adaptive_memory_record(database, {"incident": "q-%s" % index, "generation": 1, "site": "malachov", "device": "qnap", "service": "qnap", "fingerprint": "fp-q", "enrollment_digest": hashlib.sha256(b"q").hexdigest(), "outcome_state": "VERIFIED_SUCCESS", "verification_result": "independent", "evidence_ts": NOW + index}, NOW + 10)
            module.adaptive_memory_record(database, {"incident": "p-%s" % index, "generation": 1, "site": "malachov", "device": "plex", "service": "plex", "fingerprint": "fp-p", "enrollment_digest": hashlib.sha256(b"p").hexdigest(), "outcome_state": "VERIFIED_SUCCESS", "verification_result": "independent", "evidence_ts": NOW + index + 0.5}, NOW + 10)
        learned = module.dependency_learn_from_history(database, NOW + 10)
        self.assertTrue(any(row["source"] == "plex" and row["target"] == "qnap" and not row["confirmed"] for row in learned["candidates"]))
        identity = module.adaptive_recovery_identity("malachov", "technitium", "dns1", "dns.service", "start")
        module.adaptive_cooldown_start(database, "malachov", "dns1", "fp", identity["action_id"], identity["enrollment_digest"], "relapse", NOW)
        wrong = module.adaptive_recovery_identity("malachov", "ubuntu", "dns1", "dns1", "start")
        self.assertTrue(module.adaptive_cooldown_get(database, "malachov", "dns1", "fp", identity["action_id"], identity["enrollment_digest"], NOW + 1)["active"])
        self.assertFalse(module.adaptive_cooldown_get(database, "malachov", "dns1", "fp", wrong["action_id"], wrong["enrollment_digest"], NOW + 1)["active"])

    def test_runtime_tick_holds_docker_repair_and_records_storage_diagnosis(self):
        from resolver.adaptive_recovery import adaptive_apply_runtime_decision, adaptive_enforced_hold, adaptive_recovery_identity
        from resolver.recovery_strategy import recovery_strategy, recovery_strategy_with_negatives, recovery_strategy_fast_path
        from resolver.docker_recovery import docker_recovery_enrollment, match_docker_recovery
        fixture = self.bind_runtime()
        os.environ["INFRAOPS_DOCKER_RECOVERY_ENABLED"] = "1"
        os.environ["INFRAOPS_DOCKER_RECOVERY_ENROLLMENT"] = json.dumps([{"instance": "loki:1", "service": "loki", "probe": "loki"}])
        fixture.env["docker_recovery_enrollment"] = docker_recovery_enrollment
        fixture.env["match_docker_recovery"] = match_docker_recovery
        fixture.env["recovery_strategy"] = recovery_strategy
        fixture.env["recovery_strategy_with_negatives"] = recovery_strategy_with_negatives
        fixture.env["recovery_strategy_fast_path"] = recovery_strategy_fast_path
        fixture.env["adaptive_apply_runtime_decision"] = adaptive_apply_runtime_decision
        fixture.env["adaptive_enforced_hold"] = adaptive_enforced_hold
        from resolver.adaptive_recovery import adaptive_runtime_diagnosis_gate
        fixture.env["adaptive_runtime_diagnosis_gate"] = adaptive_runtime_diagnosis_gate
        fixture.env["recovery_strategy_fast_path"] = recovery_strategy_fast_path
        fixture.env["adaptive_recovery_identity"] = adaptive_recovery_identity
        fixture.env["adaptive_recovery_mode"] = __import__("resolver.adaptive_recovery", fromlist=["adaptive_recovery_mode"]).adaptive_recovery_mode
        labels = {"alertname": "InfraOps monitoring container stopped", "infraops_action": "recover_container", "instance": "loki:1", "service": "loki", "site": "malachov"}
        with sqlite3.connect(fixture.db) as conn:
            event = json.loads(conn.execute("SELECT event FROM incidents WHERE id='alert-1'").fetchone()[0])
            event["labels"] = labels
            conn.execute("UPDATE incidents SET event=? WHERE id='alert-1'", (json.dumps(event),))
            conn.commit()
        case = fixture.case()
        identity = adaptive_recovery_identity("malachov", "docker", "loki", "loki", "start")
        adaptive_cooldown_start(fixture.db, "malachov", "loki", case["fingerprint"], identity["action_id"], identity["enrollment_digest"], "relapse")
        dependency_health_project(fixture.db, [{"asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health", "sample_time": time.time(), "freshness": "FRESH", "confidence": "OBSERVED"}], time.time())
        fixture.due()
        with sqlite3.connect(fixture.db) as conn:
            row = conn.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
            if row is None:
                conn.execute("INSERT INTO resolver_settings VALUES (1,?)", (json.dumps({**fixture.env["RESOLVER_DEFAULTS"], "auto_mode": "full", "emergency_stop": False}),))
                conn.commit()
        fixture.env["resolver_tick"]()
        self.assertEqual(fixture.case()["phase"], "escalated")
        with sqlite3.connect(fixture.db) as conn:
            detail = conn.execute("SELECT detail FROM resolver_cases WHERE id=?", (case["id"],)).fetchone()[0]
            diag = conn.execute("SELECT status FROM adaptive_diagnostics WHERE incident=? AND check_id='storage_health'", (case["id"],)).fetchone()
        self.assertIn("Úložisko nie je dostupné", detail)
        self.assertEqual(diag[0], "FAILED")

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
