"""Full dependency-intelligence scenarios. Fixtures only; no live devices."""
import json
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path

from resolver.dependency_intelligence import (
    canonical_confidence,
    dependency_benchmark,
    dependency_blast_paths,
    dependency_cascade,
    dependency_correct,
    dependency_discover,
    dependency_graph_load,
    dependency_graph_persist,
    dependency_group_satisfied,
    dependency_history_compare,
    dependency_impact,
    dependency_learn_candidate,
    dependency_map_view,
    dependency_nl_answer,
    dependency_recovery_plan,
    dependency_refresh,
    dependency_resilience_report,
    dependency_scenario,
    dependency_simulate_isolated,
    dependency_spof,
    dependency_unified_decision,
)
from resolver.topology_graph import build_topology_graph

NOW = 1_700_000_200


def fixture():
    return {
        "nodes": [
            {"id": "crs328", "node_type": "SWITCH", "site": "site-a"},
            {"id": "nuc", "node_type": "HOST", "site": "site-a"},
            {"id": "qnap", "node_type": "STORAGE", "site": "site-a"},
            {"id": "dns", "node_type": "DNS_SERVER", "site": "site-a"},
            {"id": "dns2", "node_type": "DNS_SERVER", "site": "site-a"},
            {"id": "plex", "node_type": "APPLICATION", "site": "site-a"},
            {"id": "grafana", "node_type": "MONITORING_SERVICE", "site": "site-a"},
            {"id": "hue", "node_type": "SMART_HOME_BRIDGE", "site": "site-a"},
            {"id": "starlink", "node_type": "INTERNET_PROVIDER", "site": "site-b"},
            {"id": "lte", "node_type": "INTERNET_PROVIDER", "site": "site-b"},
            {"id": "router", "node_type": "ROUTER", "site": "site-b"},
            {"id": "dns-b", "node_type": "DNS_SERVER", "site": "site-b"},
        ],
        "edges": [
            {"source": "nuc", "target": "crs328", "rel_type": "CONNECTED_TO", "confidence": "OBSERVED", "site": "site-a"},
            {"source": "qnap", "target": "crs328", "rel_type": "CONNECTED_TO", "confidence": "OBSERVED", "site": "site-a"},
            {"source": "nuc", "target": "crs328", "rel_type": "DEPENDS_ON", "confidence": "CONFIRMED", "site": "site-a", "criticality": "mandatory"},
            {"source": "qnap", "target": "crs328", "rel_type": "DEPENDS_ON", "confidence": "CONFIRMED", "site": "site-a", "criticality": "mandatory"},
            {"source": "dns", "target": "nuc", "rel_type": "HOSTED_ON", "confidence": "CONFIRMED", "site": "site-a"},
            {"source": "dns2", "target": "nuc", "rel_type": "HOSTED_ON", "confidence": "CONFIRMED", "site": "site-a"},
            {"source": "plex", "target": "qnap", "rel_type": "STORED_ON", "confidence": "CONFIRMED", "site": "site-a"},
            {"source": "plex", "target": "nuc", "rel_type": "HOSTED_ON", "confidence": "CONFIRMED", "site": "site-a"},
            {"source": "grafana", "target": "nuc", "rel_type": "HOSTED_ON", "confidence": "CONFIRMED", "site": "site-a"},
            {"source": "hue", "target": "crs328", "rel_type": "DEPENDS_ON", "confidence": "CONFIRMED", "site": "site-a"},
            {"source": "starlink", "target": "router", "rel_type": "CONNECTED_TO", "confidence": "OBSERVED", "site": "site-b"},
            {"source": "lte", "target": "router", "rel_type": "CONNECTED_TO", "confidence": "OBSERVED", "site": "site-b"},
            {"source": "plex", "target": "dns2", "rel_type": "RESOLVES_VIA", "confidence": "INFERRED", "site": "site-a"},
            {"source": "dns-b", "target": "dns", "rel_type": "DEPENDS_ON", "confidence": "CONFIRMED", "site": "site-b"},
        ],
        "redundant": {"dns-ha": [{"members": ["dns", "dns2"], "minimum": 1}]},
        "sites": {},
        "node_types": {},
    }


class DependencySpecTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "g.db")
        graph = dependency_discover(self.db, fixture(), NOW)
        dependency_graph_persist(self.db, graph, NOW)
        self.graph = dependency_graph_load(self.db, NOW)

    def test_graph_reload_sees_same_second_operator_changes_across_runtimes(self):
        import runpy
        upgrade = Path(__file__).resolve().parents[1] / "upgrades" / "upgrade-infraops-v238.py"
        load = runpy.run_path(str(upgrade))["_load"]
        runtime = {}
        for module in ("application/ports/dependency_graph", "domain/contracts/observation_clock", "domain/dependencies/model",
                       "infrastructure/persistence/dependency_graph"):
            exec(load(module), runtime)
        edge = next(e for e in self.graph["edges"] if e["rel_type"] == "STORED_ON")
        runtime["dependency_correct"](self.db, edge["id"], "reject", now=NOW)
        self.assertNotIn(edge["id"], {e["id"] for e in dependency_graph_load(self.db, NOW)["edges"]})
        runtime["dependency_graph_persist"](self.db, {"nodes": [], "edges": []}, NOW)
        self.assertEqual(dependency_graph_load(self.db, NOW), runtime["dependency_graph_load"](self.db, NOW))

    def test_bulk_graph_writes_preserve_history_and_rollback(self):
        from contextlib import closing
        from unittest.mock import patch
        from resolver.infrastructure.persistence import dependency_graph as storage

        nodes = [dict(self.graph["nodes"][0], id="asset-%s" % i, label="O'Brien") for i in range(205)]
        edges = [dict(self.graph["edges"][0], id=str(i), source=nodes[i]["id"],
                      target=nodes[i + 1]["id"]) for i in range(204)]
        statements = []
        connect = storage._dependency_sqlite

        def traced(database):
            db = connect(database)
            db.set_trace_callback(statements.append)
            return db

        with patch.object(storage, "_dependency_sqlite", traced):
            dependency_graph_persist(self.db, {"nodes": nodes, "edges": edges}, NOW)
        saved = dependency_graph_load(self.db, NOW)
        self.assertEqual(len(saved["edges"]), len(edges))
        self.assertEqual({n["label"] for n in saved["nodes"]}, {"O'Brien"})
        with closing(connect(self.db)) as db:
            count = db.execute("SELECT COUNT(*) FROM di_changes WHERE subject LIKE 'asset-%'").fetchone()[0]
            self.assertEqual(count, len(nodes))
        edges[-1]["source"] = object()
        with self.assertRaises(sqlite3.Error):
            dependency_graph_persist(self.db, {"nodes": nodes[:-1], "edges": edges}, NOW)
        self.assertEqual(dependency_graph_load(self.db, NOW), saved)
        self.assertLess(sum(s.lstrip().startswith("INSERT") for s in statements), 30)

    def test_reversing_confirmation_retracts_only_the_learned_dependency(self):
        from resolver.dependency_intelligence import dependency_candidate_decide
        from resolver.adaptive_recovery import adaptive_memory_record, adaptive_recovery_migrate

        adaptive_recovery_migrate(self.db, NOW)
        for site in ("site-a", "site-b"):
            for i, device in enumerate(["storage"] + ["player"] * 5):
                adaptive_memory_record(self.db, {
                    "incident": "%s-%d" % (site, i), "generation": 1, "site": site,
                    "device": device, "service": device, "fingerprint": device,
                    "enrollment_digest": "a" * 64, "outcome_state": "VERIFIED_SUCCESS",
                    "verification_result": "independent", "evidence_ts": NOW + i,
                }, NOW + 10)
        from resolver.dependency_intelligence import dependency_learn_from_history
        candidates = dependency_learn_from_history(self.db, NOW + 10)["candidates"]
        ids = {c["site"]: c["id"] for c in candidates if c["source"] == "player"}
        self.assertEqual(set(ids), {"site-a", "site-b"})
        for ident in ids.values():
            dependency_candidate_decide(self.db, ident, "confirm", NOW + 11)

        def learned_sites():
            graph = dependency_graph_load(self.db, NOW + 12)
            return {e["site"] for e in graph["edges"] if e["source"] == "player"}

        self.assertEqual(learned_sites(), {"site-a", "site-b"})
        dependency_candidate_decide(self.db, ids["site-a"], "reject", NOW + 12)
        self.assertEqual(learned_sites(), {"site-b"})
        dependency_graph_persist(self.db, self.graph, NOW + 12)
        self.assertEqual(learned_sites(), {"site-b"})
        dependency_candidate_decide(self.db, ids["site-b"], "correct", NOW + 13)
        self.assertEqual(learned_sites(), set())

    def test_discovery_alias_index_survives_site_rekey(self):
        graph = dependency_discover(self.db, {"nodes": [
            {"id": "nuc", "site": "site-a", "label": "media"},
            {"id": "nuc", "site": "site-b", "label": "backup"},
            {"id": "media", "site": "site-a"},
            {"id": "backup", "site": "site-b"},
        ]}, NOW)
        self.assertEqual({row["id"]: row["label"] for row in graph["nodes"] if row["label"] in ("media", "backup")},
                         {"site-a:nuc": "media", "site-b:nuc": "backup"})

    def test_unresolved_site_keeps_candidate_available_for_review(self):
        from resolver.dependency_intelligence import dependency_candidate_decide
        with sqlite3.connect(self.db) as db:
            db.execute("""INSERT INTO di_candidates
                (id,source,target,supporting,contradictory,sample_size,first_seen,last_seen,
                 confidence,operator_decision,site)
                VALUES ('ambiguous','player','storage','[]','[]',5,1,1,'INFERRED','unreviewed','')""")
        result = dependency_candidate_decide(self.db, "ambiguous", "confirm", NOW)
        self.assertFalse(result["updated"])
        self.assertEqual(result["reason"], "candidate_site_unknown")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute(
                "SELECT operator_decision,last_seen FROM di_candidates WHERE id='ambiguous'"
            ).fetchone(), ("unreviewed", 1))

    def test_missing_candidate_site_confirms_the_recovery_site(self):
        from resolver.dependency_intelligence import dependency_candidate_decide, dependency_learn_from_history
        from resolver.adaptive_recovery import adaptive_memory_record, adaptive_recovery_migrate

        adaptive_recovery_migrate(self.db, NOW)
        for i, device in enumerate(["storage"] + ["player"] * 5):
            adaptive_memory_record(self.db, {
                "incident": "site-miss-%d" % i, "generation": 1, "site": "malachov",
                "device": device, "service": device, "fingerprint": device,
                "enrollment_digest": "a" * 64, "outcome_state": "VERIFIED_SUCCESS",
                "verification_result": "independent", "evidence_ts": NOW + i,
            }, NOW + 10)
        candidate = next(row for row in dependency_learn_from_history(self.db, NOW + 10)["candidates"] if row["source"] == "player")
        with sqlite3.connect(self.db) as conn:
            conn.execute("UPDATE di_candidates SET site='' WHERE id=?", (candidate["id"],))
            conn.commit()
        dependency_candidate_decide(self.db, candidate["id"], "confirm", NOW + 11)
        edges = [edge for edge in dependency_graph_load(self.db, NOW + 11)["edges"] if edge["source"] == "player" and edge["target"] == "storage"]
        self.assertEqual({edge["site"] for edge in edges}, {"malachov"})
        self.assertFalse(any(edge["site"] == "legacy" for edge in edges))

    def test_physical_neighbor_is_not_logical_dependency(self):
        physical = build_topology_graph([("crs328", "neighbor", "nuc", "lldp", NOW)], NOW)
        self.assertFalse(physical["dependency_inference"])
        impact = dependency_impact({"nodes": self.graph["nodes"], "edges": [e for e in self.graph["edges"] if e["rel_type"] == "CONNECTED_TO"]}, ["crs328"], {}, NOW)
        self.assertEqual(impact["directly_affected"], [])

    def test_confirmed_logical_dependency(self):
        impact = dependency_impact(self.graph, ["crs328"], {}, NOW)
        self.assertIn("nuc", impact["directly_affected"] + impact["indirectly_affected"] + impact["failed"])

    def test_inferred_relationship_is_not_confirmed(self):
        inferred = [e for e in self.graph["edges"] if e["confidence"] == "INFERRED"]
        self.assertTrue(inferred)
        self.assertTrue(all(e["verification_status"] != "confirmed" for e in inferred))

    def test_conflicting_confidence(self):
        self.assertEqual(canonical_confidence("CONFLICTING"), "CONFLICTING")

    def test_stale_relationship(self):
        graph = dependency_discover(self.db, {"topology_observations": [("sw1", "neighbor", "host1", "lldp", NOW)], "nodes": [], "edges": []}, NOW)
        dependency_graph_persist(self.db, graph, NOW)
        loaded = dependency_graph_load(self.db, NOW + 2000, max_age=60)
        self.assertTrue(any(e["confidence"] == "STALE" for e in loaded["edges"] if e["rel_type"] == "CONNECTED_TO"))

    def test_changed_enrollment(self):
        refreshed = dependency_refresh(self.db, {"nodes": [{"id": "only", "node_type": "HOST", "site": "site-a"}], "edges": []}, NOW + 5)
        self.assertTrue(any(row["change_type"] == "device_removed" for row in refreshed["changes"]))

    def test_duplicate_names_across_sites(self):
        ids = {(n["id"], n["site"]) for n in self.graph["nodes"]}
        self.assertIn(("dns", "site-a"), ids)
        self.assertIn(("dns-b", "site-b"), ids)

    def test_shared_switch_failure(self):
        health = {"nuc": {"status": "unhealthy", "sample_time": NOW}, "qnap": {"status": "unhealthy", "sample_time": NOW}}
        result = dependency_scenario("switch", self.graph, health, NOW, {"target": "crs328"})
        self.assertTrue(result["suppress_downstream_remediation"])
        self.assertFalse(result["cascade"]["power_failure_claimed"])
        self.assertGreaterEqual(len(result["confirmed_unavailable"]), 1)
        self.assertIn("potenciálne ovplyvnených", result["message_sk"])
        self.assertIn("napájania", result["message_sk"])

    def test_shared_host_failure(self):
        result = dependency_scenario("host", self.graph, {}, NOW, {"target": "nuc"})
        self.assertTrue(result["suppress_downstream_remediation"])
        self.assertIn("dns", result["cascade"]["impact"]["directly_affected"] + result["cascade"]["impact"]["indirectly_affected"])

    def test_nas_storage_failure(self):
        result = dependency_scenario("nas", self.graph, {}, NOW, {"target": "qnap"})
        self.assertFalse(result["data_mutation"])
        self.assertIn("plex", result["cascade"]["impact"]["directly_affected"] + result["cascade"]["impact"]["indirectly_affected"])

    def test_dns_redundancy_loss(self):
        group = dependency_group_satisfied("ANY_OF", ["dns", "dns2"], {"dns": {"status": "unhealthy", "sample_time": NOW}, "dns2": {"status": "healthy", "sample_time": NOW}}, NOW)
        self.assertTrue(group["satisfied"])
        self.assertEqual(group["state"], "SATISFIED")
        self.assertEqual(group["failed"], ["dns"])

    def test_complete_dns_failure(self):
        group = dependency_group_satisfied("ANY_OF", ["dns", "dns2"], {"dns": {"status": "unhealthy", "sample_time": NOW}, "dns2": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertFalse(group["satisfied"])
        scenario = dependency_scenario("dns", self.graph, {}, NOW, {"failed": ["dns", "dns2"]})
        self.assertIn("internetu", scenario["message_sk"])

    def test_successful_wan_failover(self):
        group = dependency_group_satisfied("ANY_OF", ["starlink", "lte"], {"starlink": {"status": "unhealthy", "sample_time": NOW}, "lte": {"status": "healthy", "sample_time": NOW}}, NOW)
        self.assertTrue(group["satisfied"])

    def test_failed_wan_failover(self):
        group = dependency_group_satisfied("ANY_OF", ["starlink", "lte"], {"starlink": {"status": "unhealthy", "sample_time": NOW}, "lte": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertFalse(group["satisfied"])

    def test_shared_wan_router_failure(self):
        impact = dependency_impact(self.graph, ["router"], {}, NOW)
        self.assertEqual(impact["failed"], ["router"])

    def test_smart_home_bridge_failure(self):
        result = dependency_scenario("smarthome", self.graph, {}, NOW, {"target": "hue"})
        self.assertFalse(result["physical_writes"])

    def test_monitoring_host_failure(self):
        result = dependency_scenario("monitoring", self.graph, {}, NOW, {"target": "nuc", "monitoring": {"grafana": {"status": "unavailable"}}})
        self.assertIn("grafana", result["cascade"]["monitoring_blind_spots"])

    def test_circular_dependency(self):
        graph = json.loads(json.dumps(self.graph))
        graph["edges"].append({"id": "c1", "source": "crs328", "target": "plex", "rel_type": "DEPENDS_ON", "confidence": "CONFIRMED", "criticality": "mandatory", "verification_status": "confirmed", "site": "site-a"})
        plan = dependency_recovery_plan(graph, ["crs328", "plex", "nuc"])
        self.assertFalse(plan["automatic_progression"])
        self.assertTrue(plan["operator_required"])

    def test_multiple_simultaneous_failures(self):
        impact = dependency_impact(self.graph, ["crs328", "starlink"], {}, NOW)
        self.assertEqual(impact["counts"]["failed"], 2)

    def test_dependency_recovery(self):
        plan = dependency_recovery_plan(self.graph, ["plex", "qnap", "crs328"])
        self.assertTrue(plan["revalidate_between_steps"])

    def test_independent_downstream_failure(self):
        cascade = dependency_cascade(self.graph, ["dns-b"], {}, NOW)
        self.assertEqual(cascade["states"].get("starlink"), "UNAFFECTED")

    def test_all_of_group(self):
        result = dependency_group_satisfied("ALL_OF", ["router", "starlink"], {"router": {"status": "healthy", "sample_time": NOW}}, NOW)
        self.assertFalse(result["satisfied"])

    def test_any_of_group(self):
        result = dependency_group_satisfied("ANY_OF", ["starlink", "lte"], {"lte": {"status": "healthy", "sample_time": NOW}, "starlink": {"status": "unhealthy", "sample_time": NOW}}, NOW)
        self.assertTrue(result["satisfied"])

    def test_n_of_m_group(self):
        result = dependency_group_satisfied("N_OF_M", ["dns", "dns2"], {"dns": {"status": "healthy", "sample_time": NOW}, "dns2": {"status": "unhealthy", "sample_time": NOW}}, NOW, minimum=1)
        self.assertTrue(result["satisfied"])

    def test_incorrect_inferred_relationship(self):
        learned = dependency_learn_candidate([{"b_recovered_after_a": True}])
        self.assertFalse(learned["confirmed"])
        self.assertTrue(learned["correlation_is_not_dependency"])

    def test_operator_confirmed_relationship(self):
        edge = next(e for e in self.graph["edges"] if e["rel_type"] == "DEPENDS_ON")
        dependency_correct(self.db, edge["id"], "confirm", {}, NOW)
        loaded = dependency_graph_load(self.db, NOW)
        self.assertEqual(next(e for e in loaded["edges"] if e["id"] == edge["id"])["confidence"], "CONFIRMED")

    def test_operator_rejected_relationship(self):
        edge = next(e for e in self.graph["edges"] if e["confidence"] == "INFERRED")
        dependency_correct(self.db, edge["id"], "reject", {}, NOW)
        graph = dependency_discover(self.db, fixture(), NOW + 1)
        dependency_graph_persist(self.db, graph, NOW + 1)
        loaded = dependency_graph_load(self.db, NOW + 1)
        self.assertFalse(any(e["id"] == edge["id"] for e in loaded["edges"]))

    def test_historical_comparison(self):
        hist = dependency_history_compare(self.db, NOW - 1, NOW + 1)
        self.assertTrue(hist["snapshots"])

    def test_graph_revision_changed_during_planning(self):
        decision = dependency_unified_decision({"incident_id": "i", "generation": 1, "site_id": "site-a", "asset_id": "crs328", "evidence_revision": "e1"}, {**self.graph, "digest": "rev1"}, {}, {"emergency_stop": False, "authorized": False}, NOW)
        self.assertEqual(decision["graph_revision"], "rev1")
        self.assertFalse(decision["execution_authorized"])

    def test_stale_execution_prerequisites(self):
        decision = dependency_unified_decision({"incident_id": "i", "generation": 1, "asset_id": "nuc"}, self.graph, {}, {"emergency_stop": True, "authorized": True}, NOW)
        self.assertEqual(decision["authorization_result"], "denied")

    def test_twin_simulation_isolation(self):
        before = json.dumps(self.graph, sort_keys=True, default=str)
        result = dependency_simulate_isolated(self.graph, ["crs328"], {}, NOW)
        self.assertTrue(result["simulation_only"])
        self.assertFalse(result["live_state_mutated"])
        self.assertEqual(json.dumps(self.graph, sort_keys=True, default=str), before)

    def test_recovery_order(self):
        plan = dependency_recovery_plan(self.graph, ["plex", "qnap", "crs328"])
        self.assertFalse(plan["hardcoded_global_sequence"])

    def test_single_point_of_failure(self):
        findings = dependency_spof(self.graph)["findings"]
        self.assertTrue(any(row.get("hidden_shared_dependency") and row["component"] == "nuc" for row in findings))

    def test_false_redundancy(self):
        group = dependency_group_satisfied("ANY_OF", ["dns", "dns2"], {}, NOW)
        self.assertEqual(group["state"], "UNKNOWN")
        self.assertTrue(group["configured_is_not_healthy"])

    def test_unknown_monitoring_coverage(self):
        cascade = dependency_cascade(self.graph, ["nuc"], {}, NOW, {"grafana": {"status": "unknown"}})
        self.assertIn("grafana", cascade["monitoring_blind_spots"])

    def test_concurrent_graph_updates(self):
        errors = []
        def worker():
            try:
                dependency_refresh(self.db, fixture(), NOW + 2)
            except Exception as exc:
                errors.append(exc)
        threads = [threading.Thread(target=worker) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(errors, [])

    def test_database_restart_persistence(self):
        loaded = dependency_graph_load(self.db, NOW)
        self.assertTrue(loaded["nodes"])

    def test_ui_graph_rendering_uses_persisted_edges(self):
        view = dependency_map_view(self.db, NOW)
        self.assertTrue(view["nodes"])
        self.assertTrue(any(edge["rel_type"] == "CONNECTED_TO" for edge in view["edges"]))
        self.assertTrue(any(edge["confidence"] == "CONFIRMED" for edge in view["edges"]))
        self.assertEqual(view["legend"]["RED"], "confirmed failure")

    def test_mobile_map_payload_is_filterable(self):
        view = dependency_map_view(self.db, NOW)
        sites = {node["site"] for node in view["nodes"]}
        self.assertIn("site-a", sites)
        self.assertIn("site-b", sites)
        filtered = [node for node in view["nodes"] if node["site"] == "site-b"]
        self.assertTrue(filtered)
        self.assertTrue(all(node["site"] == "site-b" for node in filtered))

    def test_generated_runtime_decision_parity(self):
        import importlib.util
        upgrade = Path(__file__).resolve().parents[1] / "upgrades" / "upgrade-infraops-v238.py"
        spec = importlib.util.spec_from_file_location("upgrade_v238_jarvis31", upgrade)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        ns = {}
        for name in (
            "domain/contracts/observation_clock",
            "domain/dependencies/model",
            "domain/dependencies/evaluation",
        ):
            exec(module._load(name), ns)
        package = dependency_cascade(self.graph, ["crs328"], {}, NOW)
        generated = ns["dependency_cascade"](self.graph, ["crs328"], {}, NOW)
        self.assertEqual(package["states"].get("nuc"), generated["states"].get("nuc"))
        self.assertEqual(generated["authority"], "none")

    def test_slovak_incident_questions_in_generated_chat(self):
        import runpy
        upgrade = Path(__file__).resolve().parents[1] / "upgrades" / "upgrade-infraops-v238.py"
        load = runpy.run_path(str(upgrade))["_load"]
        runtime = {"DB": self.db, "dependency_graph_load": dependency_graph_load,
                   "chat": lambda *args: self.fail("unexpected provider fallback")}
        for name in ("domain/contracts/observation_clock", "domain/dependencies/model",
                     "domain/dependencies/evaluation", "domain/dependencies/language",
                     "application/use_cases/dependency_conversation"):
            exec(load(name), runtime)
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE history(role TEXT,content TEXT,session TEXT)")
        ask = runtime["dependency_chat_answer"]
        for question, expected in (
            ("Prečo mi nefunguje Plex?", "qnap"),
            ("Od čoho závisí Plex?", "qnap"),
            ("Čo sa stane, keď vypnem NAS?", "plex"),
            ("Ktoré služby ovplyvní výpadok internetu?", "lokalitu"),
            ("Prečo si nereštartoval kontajner?", "kontajner"),
            ("Čo si sa naučil z posledného incidentu?", "ID"),
            ("A čo ostatné služby?", "zariadenie"),
            ("Ako si dospel k tomuto rozhodnutiu?", "ID"),
        ):
            with self.subTest(question=question):
                self.assertIn(expected, ask(question, "operator"))
        ask("Na čom závisí qnap?", "operator")
        self.assertIn("plex", ask("A čo ostatné služby?", "operator"))
        self.assertNotIn("plex", ask("A čo ostatné služby?", "separate"))
        self.assertNotIn("plex", ask("Čo závisí od neexistujúceho uzla?", "operator"))

    def test_natural_language_dependency_explanation(self):
        answer = dependency_nl_answer("Na čom závisí plex?", self.graph, {}, NOW)
        self.assertFalse(answer["invented"])
        self.assertIn("plex", answer["answer_sk"])

    def test_ai_provider_unavailable(self):
        answer = dependency_nl_answer("Kde mám single point of failure?", self.graph, {}, NOW, provider_available=False)
        self.assertFalse(answer["provider_available"])
        self.assertFalse(answer["invented"])

    def test_emergency_stop_during_recovery_planning(self):
        decision = dependency_unified_decision({"incident_id": "i", "generation": 1, "asset_id": "crs328"}, self.graph, {}, {"emergency_stop": True}, NOW)
        self.assertEqual(decision["policy_result"], "deny")

    def test_existing_topology_regression_flag(self):
        graph = build_topology_graph([
            ("nuc", "neighbor", "crs328", "lldp", NOW),
            ("qnap", "neighbor", "crs328", "lldp", NOW),
        ], NOW)
        self.assertIs(graph["dependency_inference"], False)
        self.assertTrue(graph["edges"])
        self.assertTrue(all(edge["kind"] == "neighbor" for edge in graph["edges"]))
        self.assertFalse(any(edge.get("rel_type") == "DEPENDS_ON" for edge in graph["edges"]))

    def test_end_to_end_cascading_incident(self):
        decision = dependency_unified_decision(
            {"incident_id": "cascade", "generation": 1, "site_id": "site-a", "asset_id": "crs328", "health": {}, "evidence_revision": "e"},
            self.graph,
            {"exact": []},
            {"emergency_stop": False, "authorized": False},
            NOW,
        )
        self.assertIn("nuc", decision["affected_assets"] + ["crs328"])
        self.assertEqual(decision["recommended_action"], "DIAGNOSE_FIRST")
        paths = dependency_blast_paths(self.graph, "crs328")
        self.assertTrue(paths["paths"] or paths["bounded"])
        report = dependency_resilience_report(self.graph, {}, NOW)
        self.assertFalse(report["high_resilience_claimed"])
        view = dependency_map_view(self.db, NOW)
        self.assertIn("legend", view)

    def test_performance_benchmarks(self):
        results = [dependency_benchmark(n, 5000 if n == 1000 else n * 5, NOW) for n in (100, 500, 1000)]
        self.assertEqual([row["assets"] for row in results], [100, 500, 1000])
        Path(self.tmp.name, "perf.json").write_text(json.dumps(results), encoding="utf-8")
        self.perf = results


if __name__ == "__main__":
    unittest.main()
