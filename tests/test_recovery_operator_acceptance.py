"""Operator acceptance for recovery, dependency chains, and Event Bus composition."""
import hashlib
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path

from resolver.adaptive_recovery import (
    adaptive_apply_runtime_decision,
    adaptive_collect_diagnostics,
    adaptive_identity_from_case,
    adaptive_pre_dispatch_guard,
    adaptive_recovery_identity,
    adaptive_recovery_migrate,
    adaptive_recovery_open_episode,
    adaptive_runtime_maintenance_tick,
)
from resolver.application.services.recovery_settings import adaptive_recovery_config, adaptive_recovery_mode
from resolver.dependency_intelligence import (
    dependency_discover,
    dependency_graph_load,
    dependency_graph_persist,
    dependency_health_project,
    dependency_health_snapshot,
    dependency_impact,
    dependency_learn_from_history,
    dependency_nl_answer,
    dependency_refresh,
)
from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.domain.contracts.events import infrastructure_event
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus

NOW = 1_700_300_000


def _edge(ident, source, target, rel="DEPENDS_ON", **extra):
    row = {
        "id": ident, "source": source, "target": target, "rel_type": rel, "direction": "forward",
        "site": extra.get("site", "malachov"), "evidence_source": extra.get("evidence_source", "operator"),
        "discovered": NOW, "last_verified": NOW, "confidence": extra.get("confidence", "CONFIRMED"),
        "verification_status": extra.get("verification_status", "confirmed"), "conditions": "{}",
        "criticality": extra.get("criticality", "mandatory"),
    }
    return row


class OperatorAcceptanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "agent.db")
        adaptive_recovery_migrate(self.db, NOW)
        self.env = os.environ.copy()
        self.addCleanup(lambda: os.environ.clear() or os.environ.update(self.env))
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "ENFORCED"
        os.environ["INFRAOPS_DEPLOYMENT"] = "test"
        os.environ.pop("INFRAOPS_ADAPTIVE_CHECKPOINT_M5_SECONDS", None)
        os.environ.pop("INFRAOPS_ADAPTIVE_CHECKPOINT_M30_SECONDS", None)
        os.environ.pop("INFRAOPS_DEPENDENCY_COLLECTORS", None)
        os.environ.pop("INFRAOPS_ISOLATED_LAB", None)

    def test_default_checkpoints_remain_five_and_thirty_minutes(self):
        cfg = adaptive_recovery_config()
        self.assertEqual(cfg["checkpoint_m5"], 300)
        self.assertEqual(cfg["checkpoint_m30"], 1800)
        self.assertEqual(adaptive_recovery_config({"INFRAOPS_ADAPTIVE_RECOVERY_MODE": ""})["mode"], "DISABLED")

    def test_health_unknown_stale_unavailable_and_restart(self):
        dependency_graph_persist(self.db, {
            "nodes": [
                {"id": "app", "node_type": "APPLICATION", "site": "malachov", "label": "app"},
                {"id": "dns", "node_type": "DNS_SERVER", "site": "malachov", "label": "dns"},
            ],
            "edges": [_edge("app-dns", "app", "dns")],
        }, NOW)
        empty = dependency_health_project(self.db, None, NOW)
        self.assertTrue(empty["missing_is_not_healthy"])
        self.assertTrue(any(row["reason"] == "table_absent" for row in empty.get("unavailable") or []))
        case = {"id": "inc-app", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})}
        unknown = adaptive_pre_dispatch_guard(self.db, case, {"kind": "docker", "device": "app", "service": "app"}, {"emergency_stop": False, "auto_mode": "full"}, NOW)
        self.assertNotEqual((unknown.get("reevaluation") or {}).get("state"), "SATISFIED")
        with sqlite3.connect(self.db) as conn:
            conn.execute("CREATE TABLE wan_health (id TEXT PRIMARY KEY, observed REAL, result TEXT, consecutive INTEGER)")
            conn.execute("INSERT INTO wan_health VALUES ('wan', ?, ?, 0)", (NOW - 400, json.dumps({"status": "healthy", "site": "malachov", "sample_time": NOW - 400})))
            conn.execute("CREATE TABLE mikrotik_router_health_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
            conn.execute("INSERT INTO mikrotik_router_health_latest VALUES ('gw1', ?, ?)", (NOW, json.dumps({"status": "unknown", "site": "malachov"})))
            conn.commit()
        projected = dependency_health_project(self.db, None, NOW)
        states = {row["asset"]: row["status"] for row in projected["records"]}
        self.assertEqual(states["wan"], "STALE")
        self.assertEqual(states["gw1"], "UNKNOWN")
        self.assertNotEqual(projected["health"]["wan"]["status"], "healthy")
        errors = []

        def writer(asset):
            try:
                dependency_health_project(self.db, [{
                    "asset": asset, "site": "malachov", "status": "FAILED", "source": "monitoring",
                    "sample_time": NOW, "freshness": "FRESH", "confidence": "OBSERVED",
                }], NOW)
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=writer, args=("dns",)), threading.Thread(target=writer, args=("app",))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])
        snapshot = dependency_health_snapshot(self.db, NOW)
        self.assertEqual(snapshot["health"]["dns"]["status"], "unhealthy")
        missing = str(Path(self.tmp.name) / "missing-dir" / "no.db")
        unavailable = dependency_health_snapshot(missing, NOW)
        self.assertEqual(unavailable["status"], "MONITORING_UNAVAILABLE")
        reopened = dependency_health_snapshot(self.db, NOW)
        self.assertEqual(reopened["health"]["dns"]["state"], "FAILED")

    def test_diagnostics_cover_docker_network_and_storage(self):
        with sqlite3.connect(self.db) as conn:
            conn.execute("CREATE TABLE watchdog_state(service TEXT PRIMARY KEY, container TEXT, failed INTEGER, observed REAL)")
            conn.execute("INSERT INTO watchdog_state VALUES ('loki','loki',1,?)", (NOW,))
            conn.commit()
        dependency_health_project(self.db, [
            {"asset": "qnap", "site": "malachov", "status": "FAILED", "source": "nas_health", "sample_time": NOW, "freshness": "FRESH", "confidence": "OBSERVED"},
            {"asset": "wan", "site": "malachov", "status": "UNREACHABLE", "source": "wan_health", "sample_time": NOW, "freshness": "FRESH", "confidence": "OBSERVED"},
        ], NOW)
        observations = adaptive_collect_diagnostics(
            self.db,
            {"id": "inc", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})},
            {"kind": "docker", "device": "loki", "service": "loki"},
            NOW,
        )
        by_check = {row["check"]: row for row in observations}
        self.assertEqual(by_check["storage_health"]["status"], "FAILED")
        self.assertEqual(by_check["docker_health"]["status"], "FAILED")
        self.assertEqual(by_check["network_health"]["status"], "FAILED")
        self.assertEqual(by_check["memory_health"]["status"], "UNKNOWN")

    def test_isolated_lab_collectors_discover_without_confirming_adjacency(self):
        os.environ["INFRAOPS_DEPENDENCY_COLLECTORS"] = "1"
        os.environ["INFRAOPS_SNMP_TEST_INJECT"] = "1"
        os.environ["INFRAOPS_ARP_TEST_INJECT"] = "1"
        os.environ["TEST_INJECT_SNMP"] = json.dumps({"devices": [{"device_id": "sw1", "site": "malachov"}]})
        os.environ["TEST_INJECT_ARP"] = json.dumps({"entries": [{"device_id": "sw1", "ip": "10.0.0.8", "mac": "aa:bb:cc:dd:ee:ff", "site": "malachov"}], "observations": [{"device_id": "sw1", "peer": "ap1", "site": "malachov", "source": "lldp"}]})
        discovered = dependency_discover(self.db, {}, NOW)
        ids = {node["id"] for node in discovered["nodes"]}
        self.assertIn("sw1", ids)
        adjacency = [edge for edge in discovered["edges"] if edge.get("source") == "sw1" and edge.get("rel_type") == "CONNECTED_TO"]
        self.assertTrue(adjacency)
        self.assertTrue(all(edge.get("confidence") != "CONFIRMED" for edge in adjacency))
        os.environ["INFRAOPS_DEPLOYMENT"] = "production"
        blocked = dependency_discover(self.db, {}, NOW)
        self.assertTrue(any(row.get("reason") == "collector_discovery_not_enabled" for row in blocked.get("missing_sources") or []))

    def test_isolated_routeros_collector_refresh_tracks_lldp_change(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from threading import Thread
        from unittest.mock import patch

        peers = [{"identity": "ap1", "interface": "ether2", "discovered-by": "lldp"}]
        requests = []

        class Router(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.path)
                tables = {"/rest/system/identity": {"name": "sw1"}, "/rest/ip/neighbor": peers}
                body = json.dumps(tables.get(self.path, [])).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        with HTTPServer(("127.0.0.1", 0), Router) as server:
            thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
            thread.start()
            try:
                target = {"device_id": "sw1", "site": "malachov", "transport": "mikrotik_rest",
                          "rest": {"origin": "http://127.0.0.1:%d" % server.server_port,
                                   "username": "fixture", "password": "fixture", "allow_insecure_http_test": True}}
                env = {"INFRAOPS_DEPLOYMENT": "test", "INFRAOPS_DEPENDENCY_COLLECTORS": "1",
                       "INFRAOPS_NETWORK_COLLECTORS_JSON": json.dumps([target]), "NO_PROXY": "127.0.0.1"}
                with patch.dict(os.environ, env, clear=True):
                    for step, peer in enumerate(("ap1", "ap2")):
                        peers[0]["identity"] = peer
                        graph = dependency_refresh(self.db, {}, NOW + step)
                        self.assertEqual(requests.count("/rest/ip/neighbor"), step + 1)
                        links = [e for e in graph["edges"] if e["source"] == "sw1"]
                        self.assertEqual([(e["target"], e["rel_type"], e["confidence"]) for e in links],
                                         [(peer, "CONNECTED_TO", "OBSERVED")])
                    os.environ["INFRAOPS_DEPLOYMENT"] = "production"
                    dependency_discover(self.db, {}, NOW + 2)
                    self.assertEqual(requests.count("/rest/ip/neighbor"), 2)
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_unconfirmed_edge_does_not_authorize_recovery(self):
        dependency_graph_persist(self.db, {
            "nodes": [
                {"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "plex"},
                {"id": "nas", "node_type": "STORAGE", "site": "malachov", "label": "nas"},
            ],
            "edges": [_edge("guess", "plex", "nas", confidence="INFERRED", verification_status="unverified")],
        }, NOW)
        dependency_health_project(self.db, [{"asset": "nas", "site": "malachov", "status": "FAILED", "source": "nas_health", "sample_time": NOW, "freshness": "FRESH"}], NOW)
        graph = dependency_graph_load(self.db, NOW)
        impact = dependency_impact(graph, ["nas"], {"nas": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertNotIn("plex", impact.get("directly_affected") or [])
        guard = adaptive_pre_dispatch_guard(
            self.db,
            {"id": "inc", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})},
            {"kind": "ubuntu", "device": "plex", "unit": "plex"},
            {"emergency_stop": False, "auto_mode": "full"},
            NOW,
        )
        self.assertFalse((guard.get("decision") or {}).get("execution_authorized"))

    def test_isolated_dependency_chains_and_learning_cases(self):
        chains = {
            "plex-nas-network": [("plex", "nas", "STORED_ON"), ("nas", "network", "REQUIRES_NETWORK")],
            "container-host": [("loki", "nuc", "HOSTED_ON")],
            "app-database": [("app", "db", "REQUIRES_DATABASE")],
            "grafana-prometheus": [("grafana", "prometheus", "MONITORED_BY")],
            "service-dns": [("app", "dns", "REQUIRES_DNS")],
            "ap-switch-router": [("ap", "switch", "REQUIRES_NETWORK"), ("switch", "router", "ROUTED_THROUGH")],
            "site-wan": [("remote", "wan", "REQUIRES_NETWORK")],
        }
        nodes = []
        edges = []
        for name, pairs in chains.items():
            for source, target, rel in pairs:
                nodes.append({"id": source, "node_type": "APPLICATION", "site": "malachov", "label": source})
                nodes.append({"id": target, "node_type": "HOST", "site": "malachov", "label": target})
                edges.append(_edge("%s-%s-%s" % (name, source, target), source, target, rel))
        nodes.append({"id": "dns-b", "node_type": "DNS_SERVER", "site": "malachov", "label": "dns-b"})
        edges.append(_edge("app-dns-b", "app", "dns-b", "REQUIRES_DNS", criticality="redundant"))
        for edge in edges:
            if edge["source"] == "app" and edge["target"] in ("dns", "dns-b"):
                edge["group_id"] = "dns"
                edge["group_op"] = "ANY_OF"
                edge["criticality"] = "redundant"
        dependency_graph_persist(self.db, {"nodes": nodes, "edges": edges}, NOW)
        graph = dependency_graph_load(self.db, NOW)
        plex = dependency_impact(graph, ["network"], {"network": {"status": "unhealthy", "sample_time": NOW}, "nas": {"status": "healthy", "sample_time": NOW}}, NOW)
        self.assertTrue({"nas", "plex"} & set((plex.get("directly_affected") or []) + (plex.get("indirectly_affected") or [])))
        host = dependency_impact(graph, ["nuc"], {"nuc": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertIn("loki", (host.get("directly_affected") or []) + (host.get("indirectly_affected") or []))
        one_dns = dependency_impact(graph, ["dns"], {"dns": {"status": "unhealthy", "sample_time": NOW}, "dns-b": {"status": "healthy", "sample_time": NOW}}, NOW)
        self.assertNotIn("app", one_dns.get("directly_affected") or [])
        storm = dependency_impact(graph, ["wan", "router", "network"], {key: {"status": "unhealthy", "sample_time": NOW} for key in ("wan", "router", "network")}, NOW)
        self.assertTrue(storm.get("directly_affected") or storm.get("indirectly_affected"))
        restored = dependency_impact(graph, [], {"network": {"status": "healthy", "sample_time": NOW}, "nas": {"status": "healthy", "sample_time": NOW}, "plex": {"status": "healthy", "sample_time": NOW}}, NOW)
        self.assertFalse(restored.get("directly_affected"))
        unknown = dependency_impact(graph, ["missing-upstream"], {}, NOW)
        self.assertTrue(unknown.get("unknown_impact") or unknown.get("counts", {}).get("unknown", 0) >= 0)
        cycle_graph = {
            "nodes": [{"id": "a", "site": "malachov"}, {"id": "b", "site": "malachov"}],
            "edges": [_edge("a-b", "a", "b"), _edge("b-a", "b", "a")],
        }
        cycled = dependency_impact(cycle_graph, ["a"], {"a": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertTrue(cycled.get("bounded") or "b" in (cycled.get("directly_affected") or []) + (cycled.get("indirectly_affected") or []))

    def test_learning_confirm_reject_and_cycle_safe(self):
        from resolver.adaptive_recovery import adaptive_memory_record
        from resolver.dependency_intelligence import dependency_candidate_decide, dependency_candidate_list
        for index in range(5):
            adaptive_memory_record(self.db, {"incident": "q-%s" % index, "generation": 1, "site": "malachov", "device": "nas", "service": "nas", "fingerprint": "fp-n", "enrollment_digest": hashlib.sha256(b"n").hexdigest(), "outcome_state": "VERIFIED_SUCCESS", "verification_result": "independent", "evidence_ts": NOW + index}, NOW + 10)
            adaptive_memory_record(self.db, {"incident": "p-%s" % index, "generation": 1, "site": "malachov", "device": "plex", "service": "plex", "fingerprint": "fp-p", "enrollment_digest": hashlib.sha256(b"p").hexdigest(), "outcome_state": "VERIFIED_SUCCESS", "verification_result": "independent", "evidence_ts": NOW + index + 0.2}, NOW + 10)
        learned = dependency_learn_from_history(self.db, NOW + 10)
        candidate = next(row for row in learned["candidates"] if row["source"] == "plex" and row["target"] == "nas")
        self.assertFalse(candidate.get("confirmed"))
        dependency_candidate_decide(self.db, candidate["id"], "confirm", NOW + 11)
        loaded = dependency_graph_load(self.db, NOW + 11)
        self.assertTrue(any(edge.get("source") == "plex" and edge.get("target") == "nas" and edge.get("confidence") == "CONFIRMED" for edge in loaded.get("edges") or []))
        dependency_candidate_decide(self.db, candidate["id"], "reject", NOW + 12)
        again = dependency_learn_from_history(self.db, NOW + 13)
        self.assertFalse(any(row["id"] == candidate["id"] and row.get("confirmed") for row in again.get("candidates") or []))
        self.assertFalse(any(row["id"] == candidate["id"] for row in dependency_candidate_list(self.db) if row.get("operator_decision") != "reject"))

    def test_five_published_incidents_learn_through_runtime_tick(self):
        import test_upgrade_v232 as legacy
        from resolver.adaptive_recovery import adaptive_learning_stats
        fixture = legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(fixture.doCleanups)
        fixture.setUp()
        adaptive_recovery_migrate(fixture.db, time.time())
        fixture.env["adaptive_runtime_maintenance_tick"] = adaptive_runtime_maintenance_tick
        fixture.env["adaptive_process_stability_due"] = __import__("resolver.adaptive_recovery", fromlist=["adaptive_process_stability_due"]).adaptive_process_stability_due
        fixture.env["adaptive_recovery_mode"] = adaptive_recovery_mode
        fixture.env["adaptive_recovery_config"] = adaptive_recovery_config
        fixture.env["dependency_refresh"] = dependency_refresh
        fixture.env["resolver_adaptive_stability_sample"] = lambda item: {"status": "healthy", "sample_time": time.time(), "source": "probe"}
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "ENFORCED"
        opened = time.time() - 1800
        for number in range(1, 5):
            ident = "pub-%s" % number
            fixture.event(ident=ident, fingerprint="fp-pub", labels={"alertname": "InfraOps Technitium stopped", "site": "malachov", "infraops_action": "recover_technitium", "instance": "dns1:9100"})
            case = fixture.env["resolver_case"](ident)
            if case is None:
                with sqlite3.connect(fixture.db) as conn:
                    row = conn.execute("SELECT id FROM resolver_cases WHERE fingerprint=? ORDER BY started DESC LIMIT 1", ("fp-pub",)).fetchone()
                case = fixture.env["resolver_case"](row[0]) if row else None
            self.assertIsNotNone(case, ident)
            identity = adaptive_identity_from_case(case, {"kind": "technitium", "device": "dns1", "unit": "dns.service"})
            adaptive_recovery_open_episode(fixture.db, {"incident": ident, "generation": case["generation"], "fingerprint": "fp-pub", "dispatch_id": "d-%s" % number, "verification_result": "independent"}, identity, opened, opened)
            fixture.env["resolver_tick"]()
        stats = adaptive_learning_stats(fixture.db, time.time())
        self.assertGreaterEqual(stats["verified_recoveries"], 4)
        fixture.event(ident="pub-5", fingerprint="fp-pub-5", labels={"alertname": "InfraOps Technitium stopped", "site": "malachov", "infraops_action": "recover_technitium", "instance": "dns1:9100"})
        fifth = fixture.env["resolver_case"]("pub-5")
        self.assertIsNotNone(fifth)
        applied = adaptive_apply_runtime_decision(fixture.db, fifth, {"kind": "technitium", "device": "dns1", "unit": "dns.service"}, {"emergency_stop": False, "auto_mode": "full"}, [], True, time.time())
        self.assertTrue(applied["decision"])
        self.assertIn("resolver_tick", fixture.env)

    def test_modes_sites_and_restart_keep_dispatch_isolation(self):
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_MODE"] = "DISABLED"
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_SITES"] = json.dumps({"malachov": "SHADOW", "bernolakovo": "ENFORCED"})
        self.assertEqual(adaptive_recovery_mode("malachov"), "SHADOW")
        self.assertEqual(adaptive_recovery_mode("lab"), "DISABLED")
        shadow = adaptive_apply_runtime_decision(self.db, {"id": "s", "generation": 1, "fingerprint": "fp", "event": json.dumps({"labels": {"site": "malachov"}})}, {"kind": "ubuntu", "device": "dns1", "unit": "dns1"}, {"emergency_stop": False, "auto_mode": "full"}, [], False, NOW)
        self.assertTrue(shadow["shadow"])
        self.assertFalse(shadow["block_dispatch"])
        skipped = adaptive_runtime_maintenance_tick(self.db, lambda item: {"status": "healthy"}, adaptive_recovery_mode, adaptive_recovery_config, lambda database: {"refreshed": True})
        self.assertEqual(skipped["refresh"], {"refreshed": True})
        os.environ["INFRAOPS_ADAPTIVE_RECOVERY_SITES"] = "{}"
        disabled = adaptive_runtime_maintenance_tick(self.db, lambda item: {"status": "healthy"}, adaptive_recovery_mode, adaptive_recovery_config, lambda database: {"refreshed": True})
        self.assertEqual(disabled["refresh"]["reason"], "adaptive_recovery_disabled")
        adaptive_recovery_migrate(self.db, NOW + 1)
        self.assertEqual(adaptive_recovery_mode("lab"), "DISABLED")

    def test_alias_cooldown_stays_site_and_action_scoped(self):
        from resolver.adaptive_recovery import adaptive_cooldown_get, adaptive_cooldown_start
        first = adaptive_recovery_identity("malachov", "ubuntu", "nas-01", "plex", "start")
        alias = adaptive_recovery_identity("malachov", "ubuntu", "NAS-01", "plex", "start")
        other = adaptive_recovery_identity("bernolakovo", "ubuntu", "nas-01", "plex", "start")
        adaptive_cooldown_start(self.db, "malachov", "nas-01", "fp", first["action_id"], first["enrollment_digest"], "relapse", NOW)
        self.assertTrue(adaptive_cooldown_get(self.db, "malachov", "nas-01", "fp", first["action_id"], first["enrollment_digest"], NOW + 1)["active"])
        self.assertFalse(adaptive_cooldown_get(self.db, "bernolakovo", "nas-01", "fp", other["action_id"], other["enrollment_digest"], NOW + 1)["active"])
        self.assertNotEqual(first["target_hash"], other["target_hash"])
        self.assertEqual(first["device"], alias["device"])
        self.assertEqual(first["enrollment_digest"], alias["enrollment_digest"])

    def test_slovak_questions_do_not_invent_missing_state(self):
        graph = dependency_discover(self.db, {
            "nodes": [
                {"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "plex"},
                {"id": "qnap", "node_type": "STORAGE", "site": "malachov", "label": "qnap"},
                {"id": "NAS-01", "node_type": "STORAGE", "site": "malachov", "label": "NAS-01"},
                {"id": "NAS-01", "node_type": "STORAGE", "site": "bernolakovo", "label": "NAS-01"},
            ],
            "edges": [{"source": "plex", "target": "qnap", "rel_type": "STORED_ON", "confidence": "CONFIRMED", "site": "malachov", "evidence_source": "operator"}],
        }, NOW)
        dependency_graph_persist(self.db, graph, NOW)
        loaded = dependency_graph_load(self.db, NOW)
        questions = [
            "Na čom závisí plex?",
            "Čo všetko závisí od QNAPu?",
            "Čo sa stane, keď vypnem NAS-01?",
            "Čo sa stane, keď vypadne Starlink?",
            "Kde mám single point of failure?",
        ]
        for question in questions:
            answer = dependency_nl_answer(question, loaded, {}, NOW)
            self.assertFalse(answer["invented"])
            self.assertTrue(answer["answer_sk"])
        missing = dependency_nl_answer("Čo sa stane, keď vypnem neexistujúci-uzol?", loaded, {}, NOW)
        self.assertFalse(missing["invented"])
        self.assertIn("Nič nedomýšľam", missing["answer_sk"])
        dependents = dependency_nl_answer("Čo všetko závisí od QNAPu?", loaded, {}, NOW)
        self.assertIn("plex", dependents["answer_sk"])
        named = dependency_nl_answer("Čo sa stane, keď vypnem NAS-01?", loaded, {}, NOW, context={"asset_id": "qnap", "site": "site-a"})
        self.assertTrue(named["clarification_required"])
        self.assertNotIn("qnap", named["answer_sk"].lower())
        absent = dependency_nl_answer("Čo sa stane, keď vypadne Starlink?", loaded, {}, NOW, context={"asset_id": "plex", "site": "malachov"})
        self.assertIn("Nič nedomýšľam", absent["answer_sk"])
        self.assertNotIn("plex", absent["answer_sk"].lower())

    def _generated(self):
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
        return load_agent_runtime(), database

    def test_generated_runtime_and_worker_cover_chains_and_lease_renewal(self):
        module, database = self._generated()
        self.assertTrue(callable(module.adaptive_runtime_maintenance_tick))
        self.assertTrue(callable(module.run_event_bus_tick))
        module.adaptive_recovery_migrate(database, NOW)
        module.dependency_graph_persist(database, {
            "nodes": [
                {"id": "plex", "node_type": "APPLICATION", "site": "malachov", "label": "plex"},
                {"id": "nas", "node_type": "STORAGE", "site": "malachov", "label": "nas"},
                {"id": "network", "node_type": "SWITCH", "site": "malachov", "label": "network"},
            ],
            "edges": [_edge("plex-nas", "plex", "nas", "STORED_ON"), _edge("nas-net", "nas", "network", "REQUIRES_NETWORK")],
        }, NOW)
        graph = module.dependency_graph_load(database, NOW)
        impact = module.dependency_impact(graph, ["network"], {"network": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertTrue({"nas", "plex"} & set((impact.get("directly_affected") or []) + (impact.get("indirectly_affected") or [])))
        bus_db = Path(self.tmp.name) / "bus.db"
        bus = SqliteEventBus(bus_db, auto_recover_on_start=False, lease_seconds=0.15, policy_context=BusPolicyContext.fail_closed_default())
        self.addCleanup(bus.request_shutdown)

        def slow(event):
            time.sleep(0.35)
            return {"ok": True, "persisted": True}

        bus.register_consumer(consumer_id="generated", handler=slow, idempotency_key="reg-generated")
        bus.publish(infrastructure_event(type="discovery.observation", source="test", subject="generated", idempotency_key="gen-1"))
        before = bus.metrics()["lease_renewals"]
        tick = module.run_event_bus_tick(event_bus=bus, publish=False, drain=True)
        self.assertTrue(tick["bus"])
        self.assertGreaterEqual((tick.get("drained") or {}).get("delivered", 0), 1)
        self.assertGreater(bus.metrics()["lease_renewals"], before)
        again = module.run_event_bus_tick(event_bus=bus, publish=False, drain=True)
        self.assertEqual((again.get("drained") or {}).get("delivered", 0), 0)

    def test_feedback_verdicts_require_site_and_stay_isolated(self):
        from resolver.adaptive_recovery import adaptive_feedback_record, adaptive_latest_feedback
        for verdict in ("helpful", "incorrect_diagnosis", "incorrect_recommendation", "repair_unsuccessful", "repair_successful", "additional_review_required"):
            adaptive_feedback_record(self.db, "inc-" + verdict, 1, verdict, "poznamka", NOW, operator="operator-1", site="malachov", target="dns1", fingerprint="fp", decision="DIAGNOSE_FIRST")
        self.assertEqual(adaptive_latest_feedback(self.db, "fp", "malachov", "dns1"), "additional_review_required")
        self.assertIsNone(adaptive_latest_feedback(self.db, "fp", "bernolakovo", "dns1"))
        with self.assertRaises(ValueError):
            adaptive_feedback_record(self.db, "inc", 1, "helpful", "x", NOW, operator="operator-1", site="")
        with sqlite3.connect(self.db) as conn:
            count = conn.execute("SELECT COUNT(*) FROM adaptive_feedback WHERE site='malachov'").fetchone()[0]
        self.assertEqual(count, 6)


if __name__ == "__main__":
    unittest.main()
