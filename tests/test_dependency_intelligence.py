"""Dependency intelligence over enrolled evidence. No unrestricted discovery."""
import tempfile
import unittest
from pathlib import Path

from resolver.dependency_intelligence import (
    dependency_correct,
    dependency_criticality,
    dependency_discover,
    dependency_graph_load,
    dependency_graph_persist,
    dependency_impact,
    dependency_map_view,
    dependency_pre_change,
    dependency_recovery_order,
    dependency_redundancy,
    dependency_refresh,
    dependency_shared_upstream,
    dependency_spof,
    dependency_what_if,
)


NOW = 1_700_000_100


class DependencyIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "graph.db")

    def graph(self):
        observations = {
            "dependencies": {
                "plex": ["nuc", "qnap", "dns"],
                "dns": ["nuc"],
                "nuc": ["switch"],
                "qnap": ["switch"],
            },
            "redundant": {"internet": [{"members": ["starlink", "lte"], "minimum": 1}]},
            "nodes": [
                {"id": "starlink", "node_type": "INTERNET_PROVIDER", "site": "bernolakovo"},
                {"id": "lte", "node_type": "INTERNET_PROVIDER", "site": "bernolakovo"},
                {"id": "internet", "node_type": "EXTERNAL_SERVICE", "site": "bernolakovo"},
                {"id": "switch", "node_type": "SWITCH", "site": "malachov"},
                {"id": "nuc", "node_type": "HOST", "site": "malachov"},
                {"id": "qnap", "node_type": "STORAGE", "site": "malachov"},
                {"id": "dns", "node_type": "DNS_SERVER", "site": "malachov"},
                {"id": "plex", "node_type": "APPLICATION", "site": "malachov"},
                {"id": "dns2", "node_type": "DNS_SERVER", "site": "malachov"},
            ],
            "edges": [
                {"source": "dns", "target": "nuc", "rel_type": "HOSTED_ON", "confidence": "OBSERVED", "site": "malachov"},
                {"source": "dns2", "target": "nuc", "rel_type": "HOSTED_ON", "confidence": "OBSERVED", "site": "malachov"},
                {"source": "plex", "target": "ghost", "rel_type": "DEPENDS_ON", "confidence": "INFERRED", "site": "malachov"},
            ],
            "sites": {"switch": "malachov", "nuc": "malachov", "qnap": "malachov", "dns": "malachov", "plex": "malachov"},
            "node_types": {"switch": "SWITCH", "nuc": "HOST", "qnap": "STORAGE", "dns": "DNS_SERVER", "plex": "APPLICATION"},
        }
        discovered = dependency_discover(self.db, observations, NOW)
        dependency_graph_persist(self.db, discovered, NOW)
        return dependency_graph_load(self.db, NOW)

    def test_unrestricted_discovery_refused(self):
        with self.assertRaises(ValueError):
            dependency_discover(self.db, {}, NOW, allow_network=True)

    def test_graph_persistence_and_confidence(self):
        graph = self.graph()
        self.assertTrue(graph["nodes"])
        inferred = [edge for edge in graph["edges"] if edge["confidence"] == "INFERRED"]
        self.assertTrue(inferred)
        self.assertTrue(all(edge["verification_status"] != "confirmed" for edge in inferred))

    def test_manual_correction_survives_rediscovery(self):
        graph = self.graph()
        edge = next(item for item in graph["edges"] if item["rel_type"] == "DEPENDS_ON")
        dependency_correct(self.db, edge["id"], "confirm", {}, NOW)
        self.graph()
        loaded = dependency_graph_load(self.db, NOW)
        confirmed = next(item for item in loaded["edges"] if item["id"] == edge["id"])
        self.assertEqual(confirmed["confidence"], "CONFIRMED")

    def test_impact_counts_from_evidence_and_handles_cycles(self):
        graph = self.graph()
        graph["edges"].append({"id": "cycle", "source": "switch", "target": "plex", "rel_type": "DEPENDS_ON", "confidence": "CONFIGURATION_VERIFIED", "criticality": "optional", "site": "malachov", "verification_status": "observed"})
        impact = dependency_impact(graph, ["switch"], {"nuc": {"status": "healthy", "sample_time": NOW}}, NOW)
        self.assertGreaterEqual(impact["counts"]["direct"] + impact["counts"]["indirect"], 1)
        self.assertTrue(impact["cycles_handled"])
        self.assertEqual(impact["counts"]["failed"], 1)

    def test_shared_upstream_requires_independent_evidence(self):
        graph = self.graph()
        shared = dependency_shared_upstream(graph, ["plex", "dns"])
        self.assertEqual(shared["primary"], "nuc")
        self.assertTrue(shared["do_not_recover_downstream_independently"])
        weak = dependency_shared_upstream({"nodes": [], "edges": [{"source": "a", "target": "x", "rel_type": "DEPENDS_ON", "confidence": "INFERRED"}]}, ["a", "b"])
        self.assertIsNone(weak["primary"])

    def test_redundancy_requires_current_health(self):
        graph = self.graph()
        unknown = dependency_redundancy(graph, "internet", {}, NOW)
        self.assertEqual(unknown["state"], "UNKNOWN_IMPACT")
        degraded = dependency_redundancy(
            graph,
            "internet",
            {"starlink": {"status": "unhealthy", "sample_time": NOW}, "lte": {"status": "healthy", "sample_time": NOW}},
            NOW,
        )
        self.assertEqual(degraded["state"], "REDUNDANCY_LOST")

    def test_hidden_shared_host_spof(self):
        graph = self.graph()
        findings = dependency_spof(graph)["findings"]
        hidden = [row for row in findings if row.get("hidden_shared_dependency")]
        self.assertTrue(any(row["component"] == "nuc" for row in hidden))

    def test_pre_change_blocks_when_evidence_missing(self):
        graph = self.graph()
        result = dependency_pre_change(graph, "switch", {}, NOW)
        self.assertFalse(result["physical_changes"])
        self.assertIn("execute_allowed", result)

    def test_what_if_is_read_only(self):
        graph = self.graph()
        result = dependency_what_if(graph, "Čo sa stane, keď vypnem tento switch?", ["switch"], {}, NOW)
        self.assertTrue(result["simulation_only"])
        self.assertFalse(result["physical_changes"])
        multi = dependency_what_if(graph, "Čo sa stane, ak vypnem oba DNS servery?", ["dns", "dns2"], {}, NOW)
        self.assertFalse(multi["physical_changes"])

    def test_recovery_order_is_not_hardcoded(self):
        graph = self.graph()
        order = dependency_recovery_order(graph, ["plex", "dns", "nuc", "switch"])
        self.assertFalse(order["hardcoded_global_sequence"])
        self.assertLess(order["order"].index("switch"), order["order"].index("plex"))

    def test_topology_change_history(self):
        self.graph()
        refreshed = dependency_refresh(
            self.db,
            {"nodes": [{"id": "new-ap", "node_type": "ACCESS_POINT", "site": "malachov"}], "edges": []},
            NOW + 10,
        )
        self.assertTrue(any(row["change_type"] == "device_enrolled" for row in refreshed["changes"]))

    def test_map_view_and_missing_topology_criticality(self):
        self.graph()
        view = dependency_map_view(self.db, NOW)
        self.assertIn("what_if_questions", view)
        unknown = dependency_criticality({"nodes": [{"id": "lonely", "node_type": "HOST", "site": "x"}], "edges": []}, "lonely")
        self.assertEqual(unknown["level"], "UNKNOWN")
        html = (Path(__file__).resolve().parents[1] / "ui" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Mapa závislostí", html)
        self.assertIn("Čo sa stane, keď vypadne Starlink?", html)


if __name__ == "__main__":
    unittest.main()
