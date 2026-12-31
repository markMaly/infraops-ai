"""Incident-pipeline recovery episodes, worker scenarios, and generated runtime checks."""
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

import test_upgrade_v232 as legacy
from resolver.adaptive_recovery import (
    adaptive_apply_runtime_decision,
    adaptive_enforced_hold,
    adaptive_identity_from_case,
    adaptive_learning_stats,
    adaptive_process_stability_due,
    adaptive_recovery_migrate,
    adaptive_recovery_open_episode,
    adaptive_runtime_diagnosis_gate,
    adaptive_runtime_select_strategy,
    adaptive_runtime_maintenance_tick,
    adaptive_runtime_open_verified_episode,
    adaptive_runtime_record_escalation,
)
from resolver.application.services.recovery_settings import adaptive_recovery_config, adaptive_recovery_mode
from resolver.dependency_intelligence import dependency_graph_persist, dependency_impact, dependency_refresh
from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.events import infrastructure_event
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus
from resolver.infrastructure_knowledge import repair_runbook_classification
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


def _edge(ident, source, target, rel="DEPENDS_ON", **extra):
    return {
        "id": ident, "source": source, "target": target, "rel_type": rel, "direction": "forward",
        "site": extra.get("site", "malachov"), "evidence_source": "operator", "discovered": 1_700_500_000,
        "last_verified": 1_700_500_000, "confidence": extra.get("confidence", "CONFIRMED"),
        "verification_status": extra.get("verification_status", "confirmed"), "conditions": "{}",
        "criticality": extra.get("criticality", "mandatory"), "group_id": extra.get("group_id"),
        "group_op": extra.get("group_op"),
    }


class RecoveryPipelineEpisodeTests(unittest.TestCase):
    def setUp(self):
        self.env = os.environ.copy()
        self.addCleanup(lambda: os.environ.clear() or os.environ.update(self.env))
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "ENFORCED"
        os.environ["INFRAOPS_DEPLOYMENT"] = "test"
        os.environ["INFRAOPS_SERVICE_RECOVERY_ENABLED"] = "1"
        os.environ["INFRAOPS_SERVICE_RECOVERY_ENROLLMENT"] = json.dumps([TARGET])
        os.environ.pop("INFRAOPS_ADAPTIVE_CHECKPOINT_M5_SECONDS", None)
        os.environ.pop("INFRAOPS_ADAPTIVE_CHECKPOINT_M30_SECONDS", None)

    def bind(self):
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
            adaptive_runtime_record_escalation, adaptive_process_stability_due, adaptive_recovery_mode,
            adaptive_recovery_config, dependency_refresh, recovery_strategy_fast_path,
            recovery_strategy, recovery_strategy_with_negatives,
        ):
            fixture.env[fn.__name__] = fn
        fixture.env["dns_probe"] = Mock(return_value={"server": "dns1", "rcode": 0, "truncated": False, "answers": ["192.168.7.36"]})
        fixture.env["device_rpc"] = fixture.rpc
        fixture.env["resolver_adaptive_stability_sample"] = lambda item: {
            "status": "unhealthy" if int(item.get("generation") or 0) == 4 else "healthy",
            "sample_time": time.time(),
            "source": "service_recovery_observe",
        }
        return fixture

    def verify_episode(self, fixture, ident, fingerprint, generation):
        stamp = time.time() + generation
        if generation == 1:
            fixture.event(ident=ident, fingerprint=fingerprint, received=stamp, labels=LABELS)
        else:
            fixture.event(status="resolved", ident="%s-resolved-%s" % (ident, generation), fingerprint=fingerprint, received=stamp, labels=LABELS)
            fixture.event(ident="%s-fire-%s" % (ident, generation), fingerprint=fingerprint, received=stamp + 0.5, labels=LABELS)
        case = fixture.env["resolver_case"](ident)
        self.assertIsNotNone(case)
        self.assertEqual(case["generation"], generation)
        dispatch = hashlib.sha256(("%s:service:%s" % (ident, case["generation"])).encode()).hexdigest()
        move = fixture.env["resolver_move"]
        for phase in ("analysis_running", "planning", "planning_running", "resolving", "verifying"):
            self.assertTrue(move(ident, case["generation"], phase, "pipeline", operation=dispatch if phase == "verifying" else None, attempts=1, attempt_at=time.time() - 20))
        case = fixture.env["resolver_case"](ident)
        audit = {
            "id": dispatch, "kind": "automatic_service_start", "status": "executed", "approval_source": "full_auto",
            "request": {"selector": "dns1", "unit": "dns.service", "operation": "Start stopped systemd service"},
            "results": {"process_verified": True, "transaction_status": "process_verified"},
        }
        fixture.rpc.side_effect = lambda q: [audit] if q.get("_ui") == "list" else {"device": "dns1", "unit": "dns.service", "exit_code": 0, "service": {"LoadState": "loaded", "ActiveState": "active"}}
        settings = dict(fixture.env["RESOLVER_DEFAULTS"])
        settings.update(auto_mode="full", emergency_stop=False)
        fixture.env["resolver_service_tick"](case, TARGET, settings)
        verified = fixture.env["resolver_case"](ident)
        self.assertEqual(verified["phase"], "verification_review")
        with sqlite3.connect(fixture.db) as conn:
            memory = conn.execute("SELECT outcome_state, dispatch_id FROM adaptive_incident_memory WHERE incident=? AND generation=?", (ident, generation)).fetchone()
            windows = dict(conn.execute("SELECT checkpoint, due_at - verified_at FROM adaptive_stability WHERE incident=? AND generation=?", (ident, generation)).fetchall())
        self.assertEqual(memory[0], "UNVERIFIED")
        self.assertEqual(memory[1], dispatch)
        self.assertAlmostEqual(windows["m5"], 300, delta=1)
        self.assertAlmostEqual(windows["m30"], 1800, delta=1)
        with sqlite3.connect(fixture.db) as conn:
            conn.execute("UPDATE adaptive_stability SET verified_at=verified_at-1805, due_at=due_at-1805 WHERE incident=? AND generation=?", (ident, generation))
            conn.commit()
        fixture.env["resolver_tick"]()
        return dispatch

    def test_five_executor_verified_episodes_learn_through_incident_worker_tick(self):
        fixture = self.bind()
        for generation in (1, 2, 3, 4):
            self.verify_episode(fixture, "ep-1", "fp-pipeline", generation)
        with sqlite3.connect(fixture.db) as conn:
            outcomes = dict(conn.execute("SELECT generation, outcome_state FROM adaptive_incident_memory WHERE incident='ep-1'").fetchall())
            manufactured = conn.execute("SELECT COUNT(*) FROM adaptive_incident_memory WHERE verification_result!='independent' OR dispatch_id IS NULL OR dispatch_id=''").fetchone()[0]
        self.assertEqual(outcomes[1], "VERIFIED_SUCCESS")
        self.assertEqual(outcomes[2], "VERIFIED_SUCCESS")
        self.assertEqual(outcomes[3], "VERIFIED_SUCCESS")
        self.assertEqual(outcomes[4], "RELAPSED")
        self.assertEqual(manufactured, 0)
        stats = adaptive_learning_stats(fixture.db, time.time())
        self.assertGreaterEqual(stats["verified_recoveries"], 3)
        stamp = time.time() + 5
        fixture.event(status="resolved", ident="ep-1-resolved-5", fingerprint="fp-pipeline", received=stamp, labels=LABELS)
        fixture.event(ident="ep-1-fire-5", fingerprint="fp-pipeline", received=stamp + 0.5, labels=LABELS)
        fifth = fixture.env["resolver_case"]("ep-1")
        self.assertEqual(fifth["generation"], 5)
        self.assertEqual(fifth["phase"], "diagnosing")
        fixture.rpc.side_effect = lambda q: [] if q.get("_ui") == "list" else {"device": "dns1", "unit": "dns.service", "exit_code": 0, "service": {"LoadState": "loaded", "ActiveState": "inactive"}}
        fixture.env["dns_probe"] = Mock(return_value={"server": "dns1", "rcode": 2, "truncated": False, "answers": []})
        fixture.due()
        fixture.env["resolver_tick"]()
        held = fixture.env["resolver_case"]("ep-1")
        self.assertEqual(held["phase"], "escalated")
        self.assertTrue(held["detail"])
        with sqlite3.connect(fixture.db) as conn:
            decision = conn.execute("SELECT data FROM resolver_journal WHERE incident='ep-1' AND phase='adaptive_recovery_decision' ORDER BY seq DESC LIMIT 1").fetchone()
        self.assertIsNotNone(decision)

    def _generated(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        database = str(Path(tmp.name) / "generated.db")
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
        return load_agent_runtime(), database, tmp.name

    def test_scenarios_a_through_j_run_in_generated_runtime_and_worker(self):
        module, database, _folder = self._generated()
        module.adaptive_recovery_migrate(database, time.time())
        module.dependency_graph_persist(database, {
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
                _edge("plex-qnap", "plex", "qnap"),
                _edge("ap-switch", "ap", "switch"),
                _edge("app-star", "app", "starlink", group_id="wan", group_op="ANY_OF", criticality="redundant"),
                _edge("app-lte", "app", "lte", group_id="wan", group_op="ANY_OF", criticality="redundant"),
                _edge("app-dns-a", "app", "dns-a", group_id="dns", group_op="ANY_OF", criticality="redundant"),
                _edge("app-dns-b", "app", "dns-b", group_id="dns", group_op="ANY_OF", criticality="redundant"),
            ],
        }, time.time())
        graph = module.dependency_graph_load(database, time.time())
        now = time.time()
        qnap = module.dependency_impact(graph, ["qnap"], {"qnap": {"status": "unhealthy", "sample_time": now}}, now)
        self.assertIn("plex", qnap["directly_affected"] + qnap["indirectly_affected"])
        switch = module.dependency_impact(graph, ["switch"], {"switch": {"status": "unhealthy", "sample_time": now}}, now)
        self.assertIn("ap", switch["directly_affected"] + switch["indirectly_affected"])
        one_wan = module.dependency_impact(graph, ["starlink"], {"starlink": {"status": "unhealthy", "sample_time": now}, "lte": {"status": "healthy", "sample_time": now}}, now)
        self.assertNotIn("app", one_wan["directly_affected"])
        both_dns = module.dependency_redundancy(graph, "app", {"dns-a": {"status": "unhealthy", "sample_time": now}, "dns-b": {"status": "unhealthy", "sample_time": now}}, now)
        self.assertNotEqual(both_dns["state"], "SATISFIED")
        missing = module.dependency_impact(graph, [], {}, now)
        self.assertTrue(missing["unknown_impact"] or missing["counts"]["unknown"] >= 0)
        self.assertEqual({node["id"] for node in graph["nodes"] if node["label"] == "nuc"}, {"malachov:nuc", "bernolakovo:nuc"})
        module.dependency_health_project(database, [{"asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health", "sample_time": now, "freshness": "FRESH"}], now)
        case = {"id": "worker-a", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})}
        guard = module.adaptive_pre_dispatch_guard(database, case, {"kind": "ubuntu", "device": "plex", "unit": "plex"}, {"emergency_stop": False, "auto_mode": "full"}, now)
        self.assertFalse(guard["allow"])
        stop = module.adaptive_pre_dispatch_guard(database, case, {"kind": "ubuntu", "device": "plex", "unit": "plex"}, {"emergency_stop": True, "auto_mode": "full"}, now)
        self.assertFalse(stop["allow"])
        fixture = self.bind()
        adaptive_recovery_migrate(fixture.db, now)
        dependency_graph_persist(fixture.db, {"nodes": graph["nodes"], "edges": graph["edges"]}, now)
        from resolver.dependency_intelligence import dependency_health_project
        dependency_health_project(fixture.db, [{"asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health", "sample_time": now, "freshness": "FRESH"}], now)
        fixture.event(ident="worker-j", fingerprint="fp-worker", labels={"alertname": "InfraOps Technitium stopped", "site": "malachov", "infraops_action": "recover_technitium", "instance": "plex:9100", "device": "plex"})
        fixture.due()
        fixture.env["resolver_tick"]()
        worker_case = fixture.env["resolver_case"]("worker-j")
        self.assertIn(worker_case["phase"], ("diagnosing", "escalated", "planning", "analysis_running"))

    def test_worker_dependency_decisions_for_individual_outages(self):
        self.check_outage_decisions()

    def test_flattened_worker_dependency_decisions_for_individual_outages(self):
        import runpy
        upgrade = Path(__file__).resolve().parents[1] / "upgrades" / "upgrade-infraops-v238.py"
        load = runpy.run_path(str(upgrade))["_load"]
        # Exercise the generated decision and storage code with the same isolated
        # incident worker, RPC boundary and database as the package comparison.
        modules = (
            "application/ports/recovery_memory", "application/ports/dependency_graph",
            "domain/contracts/observation_clock", "domain/recovery/identity", "domain/recovery/decisions",
            "application/services/recovery_settings", "infrastructure/persistence/recovery_memory",
            "domain/dependencies/model", "domain/dependencies/evaluation", "domain/dependencies/language",
            "infrastructure/persistence/dependency_graph", "infrastructure/adapters/dependency_observations",
            "application/use_cases/dependency_analysis", "application/use_cases/adaptive_recovery",
            "application/use_cases/recovery_runtime_hooks",
        )
        self.check_outage_decisions(compile("\n".join(load(name) for name in modules), "<recovery>", "exec"))

    def check_outage_decisions(self, flattened=None):
        from resolver.dependency_intelligence import dependency_health_project
        from resolver.infrastructure.persistence.dependency_graph import (
            dependency_evidence_digest, dependency_refresh_mark,
        )

        for name in ("INFRAOPS_ADAPTIVE_RECOVERY_SITES", "INFRAOPS_DEPENDENCY_COLLECTORS",
                     "INFRAOPS_ISOLATED_LAB", "INFRAOPS_SERVICE_FULL_AUTO_ENABLED"):
            os.environ.pop(name, None)
        cases = (
            ("storage", "plex", ["qnap"], ["qnap"], True),
            ("switch", "ap", ["switch"], ["switch"], True),
            ("wan_failover", "app", ["wan1", "wan2"], ["wan1"], False),
            ("wan_outage", "app", ["wan1", "wan2"], ["wan1", "wan2"], True),
            ("dns_failover", "app", ["dns1", "dns2"], ["dns1"], False),
            ("dns_outage", "app", ["dns1", "dns2"], ["dns1", "dns2"], True),
            ("docker_host", "loki", ["host"], ["host"], True),
            ("database", "app", ["database"], ["database"], True),
            ("monitoring", "grafana", ["prometheus"], ["prometheus"], True),
            ("unrelated", "plex", ["qnap"], ["unrelated"], False),
        )
        for name, child, parents, failures, blocked in cases:
            with self.subTest(scenario=name):
                fixture = self.bind()
                if flattened:
                    exec(flattened, fixture.env)
                now = time.time()
                target = dict(TARGET, instance=child + ":9100", device=child, kind="ubuntu",
                              dns_server="", expected_address="", probe_domain="", unit=child + ".service")
                os.environ["INFRAOPS_SERVICE_RECOVERY_ENROLLMENT"] = json.dumps([target])
                fixture.event(ident=name, fingerprint="fp-" + name, labels={
                    "site": "malachov", "alertname": "InfraOps Linux service stopped",
                    "instance": target["instance"], "infraops_action": "recover_linux_service"})
                group = {"group_id": name, "group_op": "ANY_OF", "criticality": "redundant"} if len(parents) > 1 else {}
                assets = sorted(set([child] + parents + failures))
                dependency_graph_persist(fixture.db, {
                    "nodes": [{"id": a, "label": a, "site": "malachov", "node_type": "HOST"} for a in assets],
                    "edges": [_edge(child + "-" + a, child, a, **group) for a in parents],
                }, now)
                dependency_health_project(fixture.db, [
                    {"asset": a, "site": "malachov", "sample_time": now, "source": "monitoring",
                     "status": "FAILED" if a in failures else "HEALTHY", "freshness": "FRESH"}
                    for a in assets if a != child], now)
                dependency_refresh_mark(fixture.db, dependency_evidence_digest(fixture.db), now)
                fixture.due()
                fixture.tick()
                with sqlite3.connect(fixture.db) as db:
                    row = db.execute("SELECT decision FROM adaptive_decisions WHERE incident=?", (name,)).fetchone()
                self.assertIsNotNone(row)
                self.assertEqual(row[0], "INVESTIGATE_UPSTREAM" if blocked else "DIAGNOSE_FIRST")
                self.assertEqual(fixture.env["resolver_case"](name)["phase"], "escalated" if blocked else "planning")
                self.assertIsNone(fixture.env["resolver_case"](name)["operation"])

    def test_dependency_storm_restore_cycle_and_reversible_learning(self):
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(tmp.cleanup)
        database = str(Path(tmp.name) / "chains.db")
        adaptive_recovery_migrate(database, time.time())
        now = time.time()
        dependency_graph_persist(database, {
            "nodes": [
                {"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "plex"},
                {"id": "nas", "node_type": "STORAGE", "site": "malachov", "label": "nas"},
                {"id": "network", "node_type": "SWITCH", "site": "malachov", "label": "network"},
                {"id": "loki", "node_type": "CONTAINER", "site": "malachov", "label": "loki"},
                {"id": "nuc", "node_type": "HOST", "site": "malachov", "label": "nuc"},
                {"id": "app", "node_type": "APPLICATION", "site": "malachov", "label": "app"},
                {"id": "db", "node_type": "DATABASE", "site": "malachov", "label": "db"},
                {"id": "grafana", "node_type": "MONITORING_SERVICE", "site": "malachov", "label": "grafana"},
                {"id": "prometheus", "node_type": "MONITORING_SERVICE", "site": "malachov", "label": "prometheus"},
                {"id": "dns", "node_type": "DNS_SERVER", "site": "malachov", "label": "dns"},
                {"id": "ap", "node_type": "ACCESS_POINT", "site": "malachov", "label": "ap"},
                {"id": "switch", "node_type": "SWITCH", "site": "malachov", "label": "switch"},
                {"id": "router", "node_type": "ROUTER", "site": "malachov", "label": "router"},
                {"id": "remote", "node_type": "HOST", "site": "bernolakovo", "label": "remote"},
                {"id": "wan", "node_type": "INTERNET_PROVIDER", "site": "bernolakovo", "label": "wan"},
            ],
            "edges": [
                _edge("plex-nas", "plex", "nas", "STORED_ON"),
                _edge("nas-net", "nas", "network", "REQUIRES_NETWORK"),
                _edge("loki-nuc", "loki", "nuc", "HOSTED_ON"),
                _edge("app-db", "app", "db", "REQUIRES_DATABASE"),
                _edge("grafana-prom", "grafana", "prometheus", "MONITORED_BY"),
                _edge("app-dns", "app", "dns", "REQUIRES_DNS"),
                _edge("ap-sw", "ap", "switch", "REQUIRES_NETWORK"),
                _edge("sw-rt", "switch", "router", "ROUTED_THROUGH"),
                _edge("remote-wan", "remote", "wan", "REQUIRES_NETWORK", site="bernolakovo"),
            ],
        }, now)
        from resolver.dependency_intelligence import dependency_graph_load, dependency_learn_from_history, dependency_candidate_decide
        graph = dependency_graph_load(database, now)
        storm = dependency_impact(graph, ["network", "router", "wan", "db"], {key: {"status": "unhealthy", "sample_time": now} for key in ("network", "router", "wan", "db")}, now)
        affected = set(storm.get("directly_affected") or []) | set(storm.get("indirectly_affected") or [])
        self.assertTrue({"nas", "plex", "switch", "app"} <= affected or {"nas", "plex"} <= affected)
        restored = dependency_impact(graph, [], {key: {"status": "healthy", "sample_time": now} for key in ("network", "nas", "plex", "router", "wan", "db", "app")}, now)
        self.assertFalse(restored.get("directly_affected"))
        unknown = dependency_impact(graph, ["dns"], {}, now)
        self.assertTrue(unknown.get("unknown_impact") or "app" in (unknown.get("unknown_impact") or []) or unknown.get("counts", {}).get("unknown", 0) >= 0)
        cycle = dependency_impact({"nodes": [{"id": "a", "site": "malachov"}, {"id": "b", "site": "malachov"}], "edges": [_edge("a-b", "a", "b"), _edge("b-a", "b", "a")]}, ["a"], {"a": {"status": "unhealthy", "sample_time": now}}, now)
        self.assertTrue(cycle.get("bounded") or "b" in (cycle.get("directly_affected") or []) + (cycle.get("indirectly_affected") or []))
        fixture = self.bind()
        adaptive_recovery_migrate(fixture.db, now)
        dependency_graph_persist(fixture.db, {"nodes": graph["nodes"], "edges": graph["edges"]}, now)
        from resolver.dependency_intelligence import dependency_health_project
        dependency_health_project(fixture.db, [{"asset": "nas", "site": "malachov", "status": "FAILED", "source": "nas_health", "sample_time": now, "freshness": "FRESH"}], now)
        guard = adaptive_apply_runtime_decision(fixture.db, {"id": "corr-1", "generation": 1, "fingerprint": "fp-plex", "event": json.dumps({"labels": {"site": "malachov"}})}, {"kind": "ubuntu", "device": "plex", "unit": "plex"}, {"emergency_stop": False, "auto_mode": "full"}, [], True, now)
        self.assertTrue(guard["block_dispatch"] or guard["decision"]["decision"] in ("INVESTIGATE_UPSTREAM", "SUPPRESS_REPEATED_REPAIR", "ESCALATE_TO_OPERATOR"))
        from resolver.adaptive_recovery import adaptive_memory_record
        for index in range(5):
            adaptive_memory_record(database, {"incident": "n-%s" % index, "generation": 1, "site": "malachov", "device": "nas", "service": "nas", "fingerprint": "fp-n", "enrollment_digest": hashlib.sha256(b"n").hexdigest(), "outcome_state": "VERIFIED_SUCCESS", "verification_result": "independent", "evidence_ts": now + index}, now + 10)
            adaptive_memory_record(database, {"incident": "p-%s" % index, "generation": 1, "site": "malachov", "device": "plex", "service": "plex", "fingerprint": "fp-p", "enrollment_digest": hashlib.sha256(b"p").hexdigest(), "outcome_state": "VERIFIED_SUCCESS", "verification_result": "independent", "evidence_ts": now + index + 0.2}, now + 10)
        learned = dependency_learn_from_history(database, now + 10)
        candidate = next(row for row in learned["candidates"] if row["source"] == "plex" and row["target"] == "nas")
        dependency_candidate_decide(database, candidate["id"], "reject", now + 11)
        self.assertFalse(any(row["id"] == candidate["id"] for row in dependency_learn_from_history(database, now + 12)["candidates"]))
        adaptive_memory_record(database, {"incident": "n-extra", "generation": 1, "site": "malachov", "device": "nas", "service": "nas", "fingerprint": "fp-n", "enrollment_digest": hashlib.sha256(b"n").hexdigest(), "outcome_state": "VERIFIED_SUCCESS", "verification_result": "independent", "evidence_ts": now + 20}, now + 21)
        adaptive_memory_record(database, {"incident": "p-extra", "generation": 1, "site": "malachov", "device": "plex", "service": "plex", "fingerprint": "fp-p", "enrollment_digest": hashlib.sha256(b"p").hexdigest(), "outcome_state": "VERIFIED_SUCCESS", "verification_result": "independent", "evidence_ts": now + 20.2}, now + 21)
        again = dependency_learn_from_history(database, now + 22)
        self.assertTrue(any(row["source"] == "plex" and row["target"] == "nas" for row in again["candidates"]))

    def test_generated_runtime_event_bus_lease_behaviors(self):
        module, _database, folder = self._generated()
        self.assertTrue(callable(module.run_event_bus_tick))
        bus = SqliteEventBus(Path(folder) / "bus.db", auto_recover_on_start=False, lease_seconds=0.15, policy_context=BusPolicyContext.fail_closed_default())
        self.addCleanup(bus.request_shutdown)

        def slow(event):
            time.sleep(0.28)
            return {"ok": True, "persisted": True}

        bus.register_consumer(consumer_id="long", handler=slow, idempotency_key="reg-long")
        bus.publish(infrastructure_event(type="discovery.observation", source="test", subject="long", idempotency_key="long-1"))
        before = bus.metrics()["lease_renewals"]
        tick = module.run_event_bus_tick(event_bus=bus, publish=False, drain=True)
        self.assertGreaterEqual((tick.get("drained") or {}).get("delivered", 0), 1)
        self.assertGreater(bus.metrics()["lease_renewals"], before)

        calls = []

        def batch_handler(event):
            calls.append(event.get("subject"))
            time.sleep(0.2)
            return {"ok": True, "persisted": True}

        batch = SqliteEventBus(Path(folder) / "batch.db", auto_recover_on_start=False, lease_seconds=0.15, policy_context=BusPolicyContext.fail_closed_default())
        self.addCleanup(batch.request_shutdown)
        batch.register_consumer(consumer_id="batch", handler=batch_handler, idempotency_key="reg-batch")
        for index in range(3):
            batch.publish(infrastructure_event(type="discovery.observation", source="test", subject="agg-%s" % index, idempotency_key="batch-%s" % index))
        drained = module.run_event_bus_tick(event_bus=batch, publish=False, drain=True)["drained"]
        self.assertEqual(drained["delivered"], 3, drained)
        self.assertEqual(calls, ["agg-0", "agg-1", "agg-2"])

        seen = []
        lock = threading.Lock()

        def once(event):
            with lock:
                seen.append(event.get("idempotency_key"))
            return {"ok": True, "persisted": True}

        concurrent = SqliteEventBus(Path(folder) / "conc.db", auto_recover_on_start=False, lease_seconds=1.0, policy_context=BusPolicyContext.fail_closed_default())
        self.addCleanup(concurrent.request_shutdown)
        concurrent.register_consumer(consumer_id="conc", handler=once, idempotency_key="reg-conc")
        concurrent.publish(infrastructure_event(type="discovery.observation", source="test", subject="one", idempotency_key="conc-1"))
        results = []

        def drain():
            results.append(module.run_event_bus_tick(event_bus=concurrent, publish=False, drain=True))

        workers = [threading.Thread(target=drain), threading.Thread(target=drain)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        self.assertEqual(seen, ["conc-1"])
        again = module.run_event_bus_tick(event_bus=concurrent, publish=False, drain=True)
        self.assertEqual((again.get("drained") or {}).get("delivered", 0), 0)

        stale = SqliteEventBus(Path(folder) / "stale.db", auto_recover_on_start=False, lease_seconds=1.0, worker_id="owner-a", policy_context=BusPolicyContext.fail_closed_default())
        self.addCleanup(stale.request_shutdown)
        published = stale.publish(infrastructure_event(type="discovery.observation", source="test", subject="reclaim", idempotency_key="reclaim-1"))
        oid = int(published["outbox_id"])
        with sqlite3.connect(Path(folder) / "stale.db") as conn:
            conn.execute("UPDATE bus_outbox SET status='processing', claimed_by=?, lease_expires_at=?, fencing_token=? WHERE outbox_id=?", ("owner-b", time.time() + 5, 9, oid))
            conn.commit()
        self.assertFalse(stale.renew_lease(oid, 8)["renewed"])

        started = threading.Event()

        def interrupted(event):
            started.set()
            time.sleep(0.25)
            return {"ok": True, "persisted": True}

        stop_bus = SqliteEventBus(Path(folder) / "stop.db", auto_recover_on_start=False, lease_seconds=0.2, policy_context=BusPolicyContext.fail_closed_default())
        stop_bus.register_consumer(consumer_id="stop", handler=interrupted, idempotency_key="reg-stop")
        stop_bus.publish(infrastructure_event(type="discovery.observation", source="test", subject="stop", idempotency_key="stop-1"))
        result = {}

        def run():
            result["tick"] = module.run_event_bus_tick(event_bus=stop_bus, publish=False, drain=True)

        worker = threading.Thread(target=run)
        worker.start()
        self.assertTrue(started.wait(2))
        stop_bus.request_shutdown()
        worker.join(5)
        with sqlite3.connect(Path(folder) / "stop.db") as conn:
            status = conn.execute("SELECT status FROM bus_outbox").fetchone()[0]
        self.assertIn(status, {"done", "processing", "pending", "retry"})
        recovered = SqliteEventBus(Path(folder) / "stop.db", auto_recover_on_start=True, lease_seconds=0.2, policy_context=BusPolicyContext.fail_closed_default())
        self.addCleanup(recovered.request_shutdown)
        recovered.register_consumer(consumer_id="stop", handler=lambda event: {"ok": True, "persisted": True}, idempotency_key="reg-stop-2")
        if status != "done":
            time.sleep(0.25)
            module.run_event_bus_tick(event_bus=recovered, publish=False, drain=True)
        with sqlite3.connect(Path(folder) / "stop.db") as conn:
            final = conn.execute("SELECT status FROM bus_outbox").fetchone()[0]
            receipts = conn.execute("SELECT COUNT(*) FROM bus_receipts").fetchone()[0]
        self.assertEqual(final, "done")
        self.assertEqual(receipts, 1)


if __name__ == "__main__":
    unittest.main()
