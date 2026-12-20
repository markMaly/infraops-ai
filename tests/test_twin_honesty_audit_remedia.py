"""Adversarial honesty remedia — DT-H1/H2/H3 and IH-03/04.

Incomplete / stale / fabricated topology evidence must not be upgraded.
Enrollment must not invent healthy. Healthy requires observed confidence.
"""
from __future__ import annotations

import time
import unittest
from typing import Any, Mapping

from resolver.application.use_cases.digital_twin_platform import DigitalTwinPlatform
from resolver.application.use_cases.twin_predictive_adapters import (
    TwinPredictiveAdapter,
    assert_no_fabricated_twin_forecast,
)
from resolver.domain.contracts.twin import TwinAssetState
from resolver.domain.twin.graph import build_live_dependency_graph
from resolver.domain.twin.reconciliation import physical_link_from_neighbor
from resolver.domain.twin.registry import UnifiedAssetRegistry
from resolver.infrastructure.twin.discovery_bridge import DiscoveryBridge


class _EdgeTopology:
    def __init__(
        self, edges: list[Mapping[str, Any]], nodes: list[Any] | None = None
    ) -> None:
        self._edges = edges
        self._nodes = nodes or ["crs328-core", "ccr2004-edge"]

    def snapshot(self, *, now: float | None = None) -> Mapping[str, Any]:
        return {"nodes": list(self._nodes), "edges": list(self._edges)}


class _EnrolledDiscovery:
    def discover(self, *, now: float | None = None) -> list[Mapping[str, Any]]:
        stamp = now or time.time()
        return [
            {
                "id": "enrolled_dev",
                "adapter_id": "enrolled_dev",
                "hostname": "enrolled-dev",
                "device_class": "unknown",
                "status": "enrolled",
                "confidence_class": "observed",
                "observed": stamp,
            }
        ]


class TwinHonestyAuditRemediaTests(unittest.TestCase):
    def test_h1_zero_cascade_must_not_be_available(self):
        twin = DigitalTwinPlatform()
        adapter = TwinPredictiveAdapter(twin=twin)
        result = adapter.topology_cascade_forecast("starlink", scope="connectivity", now=10.0)
        self.assertEqual(result.status, "unavailable")
        self.assertIsNone(result.forecast)
        self.assertIsNone(result.confidence)
        self.assertIn("cascade evidence missing", result.reason)
        assert_no_fabricated_twin_forecast(result)

    def test_h1_enrolled_cascade_with_dependents_still_available(self):
        twin = DigitalTwinPlatform(
            enrolled_dependencies={
                "plex": ["qnap_ts673a"],
                "qnap_ts673a": ["mikrotik_crs328"],
                "mikrotik_crs328": ["mikrotik_ccr2004"],
            }
        )
        adapter = TwinPredictiveAdapter(twin=twin)
        result = adapter.topology_cascade_forecast("mikrotik_ccr2004", now=11.0)
        self.assertEqual(result.status, "available")
        assert result.forecast is not None
        self.assertGreaterEqual(result.forecast["cascading_depth"], 1)
        self.assertGreaterEqual(len(result.forecast["dependent_asset_ids"]), 1)
        assert_no_fabricated_twin_forecast(result)

    def test_h2_missing_edge_confidence_is_unknown(self):
        now = time.time()
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [
                    {
                        "kind": "neighbor",
                        "source": "crs328-core",
                        "target": "ccr2004-edge",
                        "protocols": ["lldp"],
                        "last_seen": now,
                    }
                ]
            )
        )
        platform.ingest_topology(now=now)
        links = platform.registry.links()
        self.assertTrue(links)
        self.assertEqual(links[0].confidence, "unknown")
        self.assertFalse(links[0].physical_attachment_verified)

    def test_h3_stale_last_seen_is_age_downgraded(self):
        now = 1_000_000_000.0
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [
                    {
                        "kind": "neighbor",
                        "source": "crs328-core",
                        "target": "ccr2004-edge",
                        "confidence": "reciprocal",
                        "protocols": ["lldp"],
                        "last_seen": 1.0,
                    }
                ]
            )
        )
        platform.ingest_topology(now=now)
        links = platform.registry.links()
        self.assertTrue(links)
        self.assertIn(links[0].confidence, ("stale", "unknown"))
        self.assertNotEqual(links[0].confidence, "observed")

        link = physical_link_from_neighbor(
            source_asset_id="a",
            target_asset_id="b",
            protocol="lldp",
            confidence="observed",
            observed_at=1.0,
            now=now,
        )
        self.assertEqual(link.confidence, "unknown")

    def test_ih03_discover_enrolled_does_not_invent_healthy(self):
        platform = DigitalTwinPlatform(discovery=_EnrolledDiscovery())
        platform.discover(now=time.time())
        state = platform.registry.get_by_adapter("enrolled_dev") or platform.registry.get_by_name(
            "enrolled-dev"
        )
        self.assertIsNotNone(state)
        assert state is not None
        self.assertNotEqual(state.health, "healthy")
        self.assertEqual(state.health, "unknown")

    def test_ih04_healthy_refused_unless_observed_confidence(self):
        reg = UnifiedAssetRegistry()
        created = reg.ensure_from_catalog(
            kind="compute",
            name="host-a",
            adapter_id="host_a",
            health="healthy",
            confidence="unknown",
            observed_at=time.time(),
        )
        self.assertNotEqual(created.health, "healthy")
        self.assertFalse(created.health == "healthy" and created.confidence == "unknown")

        now = 1_000_000.0
        skewed = reg.ensure_from_catalog(
            kind="compute",
            name="host-b",
            adapter_id="host_b",
            health="healthy",
            confidence="observed",
            observed_at=now + 10_000.0,
            now=now,
        )
        self.assertEqual(skewed.confidence, "unknown")
        self.assertNotEqual(skewed.health, "healthy")

        observed = reg.ensure_from_catalog(
            kind="compute",
            name="host-c",
            adapter_id="host_c",
            health="healthy",
            confidence="observed",
            observed_at=now,
            now=now,
        )
        self.assertEqual(observed.confidence, "observed")
        self.assertEqual(observed.health, "healthy")

    def test_h4_enrolled_edges_are_not_observed(self):
        platform = DigitalTwinPlatform(
            enrolled_dependencies={"technitium_dns": ["mikrotik_crs328"]}
        )
        graph = build_live_dependency_graph(
            platform.registry, enrolled_dependencies=platform.enrolled_dependencies
        )
        self.assertTrue(graph.edge_meta)
        for conf in graph.edge_meta.values():
            self.assertNotEqual(conf, "observed")
            self.assertEqual(conf, "inferred")

    def test_h5_discovery_bridge_missing_confidence_is_unknown(self):
        bridge = DiscoveryBridge(
            inventory_fn=lambda: [{"id": "inv-a", "hostname": "inv-a", "status": "enrolled"}]
        )
        rows = bridge.discover(now=1.0)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].get("confidence_class"), "unknown")

        from pathlib import Path

        src = Path(__file__).resolve().parents[1].joinpath(
            "resolver/infrastructure/twin/discovery_bridge.py"
        ).read_text()
        self.assertNotIn('setdefault("confidence_class", "observed")', src)
        self.assertIn('setdefault("confidence_class", "unknown")', src)

    def test_h6_topology_nodes_not_hardcoded_observed(self):
        now = time.time()
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology([], nodes=["crs328-core", "ccr2004-edge"])
        )
        platform.ingest_topology(now=now)
        for name in ("crs328-core", "ccr2004-edge"):
            state = platform.registry.get_by_name(name)
            self.assertIsNotNone(state)
            assert state is not None
            self.assertNotEqual(state.confidence, "observed")
            self.assertEqual(state.confidence, "unknown")
            self.assertEqual(state.health, "unknown")
            self.assertIsNone(state.last_observed_at)

    def test_h6_mapping_observed_requires_fresh_last_seen(self):
        now = 1_000_000.0
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [],
                nodes=[
                    {"id": "node-fresh", "confidence": "observed", "last_seen": now - 10},
                    {"id": "node-stale", "confidence": "observed", "last_seen": 1.0},
                    {"id": "node-missing", "confidence": "observed"},
                ],
            )
        )
        platform.ingest_topology(now=now)
        fresh = platform.registry.get_by_name("node-fresh")
        stale = platform.registry.get_by_name("node-stale")
        missing = platform.registry.get_by_name("node-missing")
        assert fresh and stale and missing
        self.assertEqual(fresh.confidence, "observed")
        self.assertEqual(fresh.last_observed_at, now - 10)
        self.assertNotEqual(stale.confidence, "observed")
        self.assertIn(stale.confidence, ("stale", "unknown"))
        self.assertEqual(missing.confidence, "unknown")
        self.assertIsNone(missing.last_observed_at)

    def test_ih04b_upsert_refuses_healthy_unknown(self):
        reg = UnifiedAssetRegistry()
        created = reg.ensure_from_catalog(
            kind="compute",
            name="host-d",
            adapter_id="host_d",
            health="unknown",
            confidence="unknown",
        )
        bad = TwinAssetState(
            asset=created.asset,
            adapter_id=created.adapter_id,
            health="healthy",
            confidence="unknown",
            last_observed_at=time.time(),
        )
        with self.assertRaises(ValueError) as ctx:
            reg.upsert_asset(bad)
        self.assertIn("healthy_requires_observed_confidence", str(ctx.exception))
        kept = reg.get(created.asset.id)
        assert kept is not None
        self.assertNotEqual(kept.health, "healthy")


if __name__ == "__main__":
    unittest.main()

