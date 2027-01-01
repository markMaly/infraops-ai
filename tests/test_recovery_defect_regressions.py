"""JARVIS 3.1 audit remediation round 1 regressions."""
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from resolver.adaptive_recovery import (
    adaptive_failed_attempt_record_on,
    adaptive_identity_from_case,
    adaptive_pre_dispatch_guard,
    adaptive_recovery_identity,
    adaptive_recovery_migrate,
    adaptive_runtime_context_from_case,
    adaptive_stability_observe,
    adaptive_stability_project,
    adaptive_stability_schedule,
)
from resolver.dependency_intelligence import (
    dependency_discover,
    dependency_group_satisfied,
    dependency_impact,
    dependency_nl_answer,
)
from resolver.learning_quality import failed_attempt_lookup, failed_attempt_record

NOW = 1_700_100_000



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


class AuditRemediationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "agent.db")
        adaptive_recovery_migrate(self.db, NOW)
        self.env = os.environ.copy()
        self.addCleanup(lambda: os.environ.clear() or os.environ.update(self.env))
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "ENFORCED"

    def test_private_helpers_are_namespaced(self):
        import importlib.util

        import resolver.domain.dependencies.model as dependency_model
        import resolver.infrastructure.persistence.recovery_memory as recovery_memory
        import resolver.learning_quality as learning_quality

        self.assertFalse(hasattr(recovery_memory, "failed_attempt_lookup"))
        self.assertFalse(hasattr(recovery_memory, "failed_attempt_record_on"))
        self.assertTrue(callable(learning_quality.failed_attempt_lookup))
        self.assertTrue(callable(learning_quality.failed_attempt_record_on))
        empty = learning_quality.failed_attempt_lookup(self.db, "fp-plex", "linux_service_start", "a" * 64, "b" * 64, NOW)
        self.assertEqual(empty["state"], "EMPTY")
        self.assertFalse(empty["blocked"])
        missing = learning_quality.failed_attempt_lookup(str(Path(self.tmp.name) / "missing.db"), "fp-plex", "linux_service_start", "a" * 64, "b" * 64, NOW)
        self.assertEqual(missing["state"], "MEMORY_UNAVAILABLE")
        self.assertTrue(missing["blocked"])
        self.assertFalse(hasattr(dependency_model, "CRITICALITY"))
        self.assertIn("mandatory", dependency_model.CRITICALITY_KINDS)
        upgrade_path = Path(__file__).resolve().parents[1] / "upgrades" / "upgrade-infraops-v238.py"
        spec = importlib.util.spec_from_file_location("upgrade_v238_namespace", upgrade_path)
        upgrade = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(upgrade)
        block = upgrade._intelligent_infrastructure_modules()
        self.assertNotIn("\ndef learning_quality(", block)

    def test_failed_docker_repair_blocks_after_reopen(self):
        case = {"id": "inc-plex", "generation": 1, "fingerprint": "fp-plex", "event": json.dumps({"labels": {"site": "malachov"}})}
        target = {"kind": "docker", "device": "plex", "service": "plex"}
        identity = adaptive_identity_from_case(case, target)
        with sqlite3.connect(self.db) as conn:
            adaptive_failed_attempt_record_on(conn, "fp-plex", identity["action_id"], identity["target_hash"], identity["enrollment_digest"], "escalated", NOW)
            conn.commit()
        direct = failed_attempt_lookup(self.db, "fp-plex", identity["action_id"], identity["target_hash"], identity["enrollment_digest"], NOW)
        self.assertEqual(direct["state"], "VERIFIED_FAILURE")
        self.assertTrue(direct["blocked"])
        later = {"id": "inc-plex-2", "generation": 2, "fingerprint": "fp-plex", "event": case["event"]}
        context = adaptive_runtime_context_from_case(later, target, {"emergency_stop": False, "auto_mode": "full"}, [], self.db, NOW + 5)
        self.assertTrue(context["failed_attempt_blocked"])
        self.assertEqual(context["enrollment_digest"], identity["enrollment_digest"])
        guard = adaptive_pre_dispatch_guard(self.db, later, target, {"emergency_stop": False, "auto_mode": "full"}, NOW + 5)
        self.assertFalse(guard["allow"])

    def test_recovery_identity_matrix(self):
        base = adaptive_recovery_identity("malachov", "ubuntu", "nuc", "plex", "start")
        changed = adaptive_recovery_identity("malachov", "ubuntu", "nuc", "plex", "start", {"unit": "plex.service", "revision": "2"})
        other_site = adaptive_recovery_identity("bernolakovo", "ubuntu", "nuc", "plex", "start")
        other_action = adaptive_recovery_identity("malachov", "ubuntu", "nuc", "plex", "restart")
        self.assertNotEqual(base["enrollment_digest"], changed["enrollment_digest"])
        self.assertNotEqual(base["target_hash"], other_site["target_hash"])
        self.assertNotEqual(base["action_id"], other_action["action_id"])
        for kind, device, service in (("technitium", "dns1", "dns1"), ("docker", "plex", "plex"), ("alloy", "alloy", "alloy")):
            ident = adaptive_recovery_identity("malachov", kind, device, service, "start")
            self.assertEqual(len(ident["enrollment_digest"]), 64)
            self.assertNotIn("dispatch", ident["target_identity"])

    def test_premature_stability_is_deferred(self):
        adaptive_stability_schedule(self.db, "inc", 1, "malachov", "dns1", "linux_service_start", NOW, NOW)
        early = _observe_bound(self.db, "inc", 1, "m5", {"status": "healthy", "sample_time": NOW + 1}, NOW + 1)
        self.assertTrue(early.get("deferred"))
        projected = adaptive_stability_project(self.db, "inc", 1, NOW + 1)
        self.assertNotEqual(projected["state"], "VERIFIED_SUCCESS")
        _observe_bound(self.db, "inc", 1, "m30", {"status": "healthy", "sample_time": NOW + 1}, NOW + 1)
        projected = adaptive_stability_project(self.db, "inc", 1, NOW + 1)
        self.assertNotEqual(projected.get("stability_seconds"), 1)
        self.assertNotEqual(projected["state"], "VERIFIED_SUCCESS")

    def test_stability_checkpoint_boundaries(self):
        adaptive_stability_schedule(self.db, "inc", 1, "malachov", "dns1", "linux_service_start", NOW, NOW)
        for offset in (299,):
            result = _observe_bound(self.db, "inc", 1, "m5", {"status": "healthy", "sample_time": NOW + offset}, NOW + offset)
            self.assertTrue(result.get("deferred"))
        ok = _observe_bound(self.db, "inc", 1, "m5", {"status": "healthy", "sample_time": NOW + 300}, NOW + 300)
        self.assertEqual(ok["projection"], "verified")
        _observe_bound(self.db, "inc", 1, "m30", {"status": "healthy", "sample_time": NOW + 1800}, NOW + 1800)
        projected = adaptive_stability_project(self.db, "inc", 1, NOW + 1800)
        self.assertEqual(projected["state"], "VERIFIED_SUCCESS")
        self.assertGreaterEqual(projected["stability_seconds"], 1800)

    def test_relapse_is_not_overwritten_by_later_success(self):
        adaptive_stability_schedule(self.db, "inc", 1, "malachov", "dns1", "op", NOW, NOW)
        _observe_bound(self.db, "inc", 1, "m5", {"status": "unhealthy", "sample_time": NOW + 480}, NOW + 480)
        later = _observe_bound(self.db, "inc", 1, "m30", {"status": "healthy", "sample_time": NOW + 1800}, NOW + 1800)
        self.assertEqual(later["projection"], "relapsed")
        self.assertEqual(adaptive_stability_project(self.db, "inc", 1, NOW + 1800)["state"], "RELAPSED")

    def test_future_and_reused_samples_are_rejected(self):
        adaptive_stability_schedule(self.db, "inc", 1, "malachov", "dns1", "op", NOW, NOW)
        future = _observe_bound(self.db, "inc", 1, "m5", {"status": "healthy", "sample_time": NOW + 400}, NOW + 300)
        self.assertEqual(future["projection"], "unknown")
        _observe_bound(self.db, "inc", 1, "m5", {"status": "healthy", "sample_time": NOW + 1800}, NOW + 1800)
        reused = _observe_bound(self.db, "inc", 1, "m30", {"status": "healthy", "sample_time": NOW + 1800}, NOW + 1800)
        self.assertEqual(reused["reason"], "sample_reused")

    def test_runtime_stability_sample_is_not_placeholder(self):
        from resolver.infrastructure.monitoring import recovery_observations

        previous = {
            "resolver_case": getattr(recovery_observations, "resolver_case", None),
            "resolver_service_target": getattr(recovery_observations, "resolver_service_target", None),
            "service_recovery_observe": getattr(recovery_observations, "service_recovery_observe", None),
            "device_rpc": getattr(recovery_observations, "device_rpc", None),
            "resolver_service_application": getattr(recovery_observations, "resolver_service_application", None),
        }
        self.addCleanup(lambda: [setattr(recovery_observations, key, value) for key, value in previous.items()])
        recovery_observations.resolver_case = lambda incident: {"event": "{}", "started": NOW - 10}
        recovery_observations.resolver_service_target = lambda labels: {"kind": "ubuntu", "device": "nuc", "unit": "plex.service"}
        recovery_observations.service_recovery_observe = lambda target, rpc: {
            "status": "healthy",
            "sample_time": NOW,
            "device": "nuc",
        }
        recovery_observations.device_rpc = lambda request: {"device": "nuc"}
        recovery_observations.resolver_service_application = lambda service, started: {"status": "unknown", "sample_time": NOW}
        sample = recovery_observations.resolver_adaptive_stability_sample(
            {"incident": "inc", "device": "nuc", "action_id": "linux_service_start"}
        )
        self.assertEqual(sample["status"], "unknown")
        self.assertNotEqual(sample.get("source"), "placeholder")

    def test_stability_sample_requires_independent_application_health(self):
        import runpy
        from resolver.service_recovery import service_recovery_observe

        upgrade = Path(__file__).resolve().parents[1] / "upgrades" / "upgrade-infraops-v238.py"
        load = runpy.run_path(str(upgrade))["_load"]
        target = {"kind": "ubuntu", "device": "nuc", "unit": "plex.service"}
        reply = {"device": "nuc", "unit": "plex.service", "exit_code": 0,
                 "service": {"LoadState": "loaded", "ActiveState": "active"}}
        app = {"status": "unknown", "sample_time": NOW}
        runtime = {
            "resolver_case": lambda incident: {"event": "{}", "started": NOW - 10},
            "resolver_service_target": lambda labels: target,
            "service_recovery_observe": service_recovery_observe,
            "device_rpc": lambda request: reply,
            "resolver_service_application": lambda service, started: app,
        }
        exec(load("infrastructure/monitoring/recovery_observations"), runtime)
        observe = runtime["resolver_adaptive_stability_sample"]
        item = {"incident": "inc", "device": "nuc", "action_id": "linux_service_start"}
        self.assertEqual(observe(item)["status"], "unknown")
        app["status"] = "healthy"
        sample = observe(item)
        self.assertEqual((sample["status"], sample["sample_time"]), ("healthy", NOW))
        reply["service"]["ActiveState"] = "inactive"
        self.assertEqual(observe(item)["status"], "unhealthy")
        reply["device"] = "different-host"
        self.assertEqual(observe(item)["status"], "unknown")

    def test_diagnosis_gate_requires_policy_and_respects_explicit_block(self):
        from resolver.adaptive_recovery import adaptive_runtime_diagnosis_gate

        for blocked, policy in ((False, None), (True, lambda *args: True)):
            with self.subTest(blocked=blocked):
                gate = adaptive_runtime_diagnosis_gate(
                    self.db, {}, {}, {}, [], {"eligible_fast_path": True}, None, "ENFORCED",
                    apply_fn=lambda *args: {"mode": "ENFORCED", "allow_fast_path": True,
                                            "block_dispatch": blocked},
                    fast_path_fn=policy,
                )
                self.assertFalse(gate["allow_fast"])
                self.assertEqual(gate["blocked"], blocked)

    def test_dispatch_guard_preserves_explicit_hold_and_observation(self):
        from unittest.mock import patch
        from resolver.application.use_cases import adaptive_recovery as recovery

        case = {"id": "hold", "generation": 1, "fingerprint": "fp", "event": "{}"}
        target = {"kind": "ubuntu", "device": "dns1"}
        for verdict, blocked in (("DIAGNOSE_FIRST", True), ("OBSERVE_RECOVERY", True),
                                 ("ALTERNATIVE_REMEDIATION", False)):
            with self.subTest(verdict=verdict):
                applied = {"mode": "ENFORCED", "block_dispatch": blocked,
                           "decision": {"decision": verdict, "reason": "hold_requested"}}
                with patch.object(recovery, "adaptive_apply_runtime_decision", return_value=applied):
                    result = adaptive_pre_dispatch_guard(
                        self.db, case, target, {"emergency_stop": False, "auto_mode": "full"}, NOW)
                self.assertFalse(result["allow"])
                self.assertEqual(result["reason"], "hold_requested")

    def test_dependency_group_satisfaction_matrix(self):
        health = {
            "p1": {"status": "unhealthy", "sample_time": NOW},
            "p2": {"status": "healthy", "sample_time": NOW},
            "p3": {"status": "healthy", "sample_time": NOW},
        }
        any_of = dependency_group_satisfied("ANY_OF", ["p1", "p2"], health, NOW)
        all_of = dependency_group_satisfied("ALL_OF", ["p1", "p2"], health, NOW)
        quorum = dependency_group_satisfied("N_OF_M", ["p1", "p2", "p3"], health, NOW, 2)
        self.assertEqual(any_of["state"], "SATISFIED")
        self.assertEqual(all_of["state"], "UNSATISFIED")
        self.assertEqual(quorum["state"], "SATISFIED")
        graph = {
            "nodes": [{"id": "app", "site": "a"}, {"id": "p1", "site": "a"}, {"id": "p2", "site": "a"}],
            "edges": [
                {"source": "app", "target": "p1", "rel_type": "DEPENDS_ON", "group_id": "g", "group_op": "ALL_OF", "criticality": "redundant", "confidence": "CONFIRMED"},
                {"source": "app", "target": "p2", "rel_type": "DEPENDS_ON", "group_id": "g", "group_op": "ALL_OF", "criticality": "redundant", "confidence": "CONFIRMED"},
            ],
        }
        impact = dependency_impact(graph, ["p1"], health, NOW)
        self.assertNotIn("app", impact["unaffected"])
        self.assertIn("app", impact["directly_affected"] + impact["indirectly_affected"])

    def test_discovery_preserves_all_of_groups(self):
        graph = dependency_discover(self.db, {"redundant": {"app": [{"members": ["p1", "p2"], "op": "ALL_OF"}]}, "sites": {"app": "a", "p1": "a", "p2": "a"}}, NOW)
        ops = {edge.get("group_op") for edge in graph["edges"] if edge.get("group_id")}
        self.assertEqual(ops, {"ALL_OF"})

    def test_lldp_does_not_overwrite_enrolled_storage(self):
        graph = dependency_discover(
            self.db,
            {
                "nodes": [{"id": "nas", "node_type": "STORAGE", "site": "BB", "label": "NAS"}],
                "topology_observations": [{"device": "nas", "relation": "lldp", "peer": "crs", "source": "lldp", "observed": NOW}],
            },
            NOW,
        )
        nas = next(node for node in graph["nodes"] if node["label"] == "NAS" or node["id"] == "nas")
        self.assertEqual(nas["site"], "BB")
        self.assertEqual(nas["node_type"], "STORAGE")

    def test_same_name_at_two_sites_stays_distinct(self):
        graph = dependency_discover(
            self.db,
            {"nodes": [
                {"id": "NAS-01", "node_type": "STORAGE", "site": "bernolakovo"},
                {"id": "NAS-01", "node_type": "STORAGE", "site": "malachov"},
                {"id": "DNS-01", "node_type": "DNS_SERVER", "site": "bernolakovo"},
                {"id": "DNS-01", "node_type": "DNS_SERVER", "site": "malachov"},
                {"id": "SWITCH-01", "node_type": "SWITCH", "site": "bernolakovo"},
                {"id": "SWITCH-01", "node_type": "SWITCH", "site": "malachov"},
            ]},
            NOW,
        )
        self.assertEqual(len(graph["nodes"]), 6)
        self.assertEqual(len({node["id"] for node in graph["nodes"]}), 6)

    def test_missing_evidence_is_not_fresh(self):
        case = {"id": "inc", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})}
        context = adaptive_runtime_context_from_case(case, {"kind": "ubuntu", "device": "dns1", "unit": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, [], self.db, NOW)
        self.assertFalse(context["evidence_fresh"])
        self.assertEqual(context["evidence_state"], "UNKNOWN")

    def test_ambiguous_asset_name_asks_for_site(self):
        graph = {"nodes": [
            {"id": "bernolakovo:NAS-01", "label": "NAS-01", "site": "bernolakovo", "aliases": ["NAS-01"]},
            {"id": "malachov:NAS-01", "label": "NAS-01", "site": "malachov", "aliases": ["NAS-01"]},
        ], "edges": []}
        answer = dependency_nl_answer("Čo sa stane, keď vypnem NAS-01?", graph, {}, NOW)
        self.assertTrue(answer["clarification_required"])
        self.assertFalse(answer["invented"])

    def test_generated_resolver_tick_refresh_resolves_ports(self):
        import os
        os.environ.setdefault("OPENAI_MODEL", "gpt-test")
        database = str(Path(self.tmp.name) / "generated.db")
        Path(database).touch()
        os.environ["INFRAOPS_AGENT_DATABASE"] = database
        from resolver.bootstrap.runtime_loader import ensure_runtime_materialized, load_agent_runtime, reset_runtime_caches
        runtime = Path(__file__).resolve().parents[1] / "build" / "v2381-runtime"
        if runtime.exists():
            for child in runtime.iterdir():
                if child.name in ("app.py", "executor.py"):
                    child.unlink()
        ensure_runtime_materialized(runtime)
        reset_runtime_caches()
        module = load_agent_runtime()
        self.assertTrue(callable(module.dependency_port_open_database))
        module.resolver_tick()

    def test_runtime_decision_uses_health_and_graph(self):
        from resolver.adaptive_recovery import adaptive_apply_runtime_decision, adaptive_recovery_migrate
        from resolver.dependency_intelligence import dependency_graph_persist, dependency_health_project
        adaptive_recovery_migrate(self.db, NOW)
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
        dependency_health_project(self.db, [{"asset": "nas", "site": "malachov", "status": "FAILED", "source": "nas_health", "sample_time": NOW, "freshness": "FRESH", "confidence": "OBSERVED"}], NOW)
        applied = adaptive_apply_runtime_decision(
            self.db,
            {"id": "inc", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})},
            {"kind": "docker", "device": "plex", "service": "plex"},
            {"emergency_stop": False, "auto_mode": "full"},
            [],
            False,
            NOW,
        )
        self.assertEqual(applied["decision"]["decision"], "INVESTIGATE_UPSTREAM")
        self.assertTrue(applied["block_dispatch"])
        self.assertEqual(applied["decision"]["participants"]["unified"], applied["decision"]["unified"]["recommended_action"])


if __name__ == "__main__":
    unittest.main()
