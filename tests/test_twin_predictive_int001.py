"""INT-001 — TwinPredictiveAdapter evidence-based forecasts (hermetic).

Honesty: available only with twin/memory evidence; otherwise unavailable.
Authority none; physical_writes false; no fabricated confidence.
"""
from __future__ import annotations

import time
import unittest
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from resolver.application.use_cases.digital_twin_platform import DigitalTwinPlatform
from resolver.application.use_cases.twin_predictive_adapters import (
    TwinPredictiveAdapter,
    assert_no_fabricated_twin_forecast,
    twin_predictive_adapter_honesty,
)
from resolver.domain.contracts.catalog import new_asset
from resolver.domain.contracts.twin import TwinAssetState
from resolver.domain.contracts.twin_predictive import TWIN_PREDICTIVE_SURFACES


@dataclass
class _Incident:
    id: str
    incident_id: str
    fingerprint: str
    status: str = "open"
    opened_at: float = 0.0
    summary: str = ""


@dataclass
class _Correlation:
    id: str
    left_key: str
    right_key: str
    relation: str
    support_count: int
    evidence_ids: tuple[str, ...]
    confidence: float | None = None


@dataclass
class _Capacity:
    id: str
    asset_id: str
    metric: str
    threshold: float
    status: str
    sample_count: int
    evidence_ids: tuple[str, ...]
    current: float | None = 80.0
    slope_percent_per_hour: float | None = 1.0
    eta_hours: float | None = 12.0
    fit_r2: float | None = 0.9


@dataclass
class _FakeMemory:
    incidents: dict[str, list[_Incident]] = field(default_factory=dict)
    correlations: dict[str, list[_Correlation]] = field(default_factory=dict)
    capacity: dict[tuple[str, str], _Capacity] = field(default_factory=dict)

    def list_by_fingerprint(self, fingerprint: str, *, limit: int = 20) -> Sequence[_Incident]:
        return list(self.incidents.get(fingerprint, [])[:limit])

    def list_correlations(self, key: str, *, limit: int = 50) -> Sequence[_Correlation]:
        return list(self.correlations.get(key, [])[:limit])

    def get_capacity_forecast(self, asset_id: str, metric: str) -> _Capacity | None:
        return self.capacity.get((asset_id, metric))


def _platform_with_graph() -> DigitalTwinPlatform:
    platform = DigitalTwinPlatform(
        enrolled_dependencies={
            "plex": ["qnap_ts673a"],
            "qnap_ts673a": ["mikrotik_crs328"],
            "technitium_dns": ["mikrotik_ccr2004"],
            "mikrotik_crs328": ["mikrotik_ccr2004"],
        },
        critical_devices=["mikrotik_ccr2004", "technitium_dns"],
    )
    # Tag sites for cross-site blast.
    for adapter, site in (
        ("mikrotik_ccr2004", "bernolakovo"),
        ("mikrotik_crs328", "bernolakovo"),
        ("qnap_ts673a", "bernolakovo"),
        ("plex", "malachov"),
        ("technitium_dns", "malachov"),
        ("starlink", "bernolakovo"),
        ("ubuntu_nuc", "malachov"),
    ):
        existing = platform.registry.get_by_adapter(adapter)
        assert existing is not None
        asset = new_asset(kind=existing.asset.kind, name=existing.asset.name, site_id=site)
        # Preserve id stability by copying fields onto a TwinAssetState with new asset.
        # new_asset creates a new id — re-key via upsert after clearing old indexes carefully.
        platform.registry.upsert_asset(
            TwinAssetState(
                asset=AssetWithId(existing.asset.id, existing.asset.kind, existing.asset.name, site),
                adapter_id=existing.adapter_id,
                health="healthy",
                confidence="observed",
                last_observed_at=time.time(),
                attributes=dict(existing.attributes),
            )
        )
    return platform


@dataclass(frozen=True)
class AssetWithId:
    id: str
    kind: str
    name: str
    site_id: str | None = None
    lifecycle: str = "observed"
    observed_at: float = field(default_factory=time.time)
    schema_version: str = "jarvis-domain-v1"
    attributes: Mapping[str, Any] = field(default_factory=dict)
    failure: Any = None


class TwinPredictiveInt001Tests(unittest.TestCase):
    def test_surfaces_unavailable_without_deps(self):
        adapter = TwinPredictiveAdapter()
        for surface in TWIN_PREDICTIVE_SURFACES:
            result = adapter.invoke(surface, now=1.0)
            self.assertEqual(result.status, "unavailable")
            self.assertIsNone(result.forecast)
            self.assertIsNone(result.confidence)
            self.assertFalse(result.authorizes_physical_execution)
            assert_no_fabricated_twin_forecast(result)

    def test_topology_cascade_forecast_from_enrolled_graph(self):
        twin = _platform_with_graph()
        adapter = TwinPredictiveAdapter(twin=twin)
        result = adapter.topology_cascade_forecast("mikrotik_ccr2004", now=10.0)
        self.assertEqual(result.status, "available")
        self.assertIsNotNone(result.forecast)
        assert result.forecast is not None
        self.assertGreaterEqual(len(result.forecast["cascade_asset_ids"]), 2)
        self.assertTrue(result.forecast["simulation_only"])
        self.assertFalse(result.forecast["physical_writes"])
        self.assertGreater(result.confidence or 0, 0)
        self.assertTrue(result.evidence_ids)
        assert_no_fabricated_twin_forecast(result)

    def test_recurrence_unavailable_with_single_incident(self):
        twin = _platform_with_graph()
        memory = _FakeMemory(
            incidents={
                "fp-wan": [
                    _Incident("im1", "inc1", "fp-wan", opened_at=100.0, summary="starlink"),
                ]
            }
        )
        adapter = TwinPredictiveAdapter(twin=twin, memory=memory)
        result = adapter.live_twin_recurrence_prediction("fp-wan", now=200.0)
        self.assertEqual(result.status, "unavailable")
        self.assertIn("insufficient", result.reason)

    def test_recurrence_with_twin_impact(self):
        twin = _platform_with_graph()
        memory = _FakeMemory(
            incidents={
                "fp-wan": [
                    _Incident("im1", "inc1", "fp-wan", opened_at=100.0, summary="starlink down"),
                    _Incident("im2", "inc2", "fp-wan", opened_at=10_000.0, summary="starlink down"),
                    _Incident("im3", "inc3", "fp-wan", opened_at=20_000.0, summary="starlink down"),
                ]
            }
        )
        adapter = TwinPredictiveAdapter(twin=twin, memory=memory)
        result = adapter.live_twin_recurrence_prediction(
            "fp-wan", origin_assets=["starlink"], now=30_000.0
        )
        self.assertEqual(result.status, "available")
        assert result.forecast is not None
        self.assertEqual(result.forecast["occurrence_count"], 3)
        self.assertFalse(result.forecast["invented_probability"])
        self.assertIsNotNone(result.forecast.get("twin_impact"))
        assert_no_fabricated_twin_forecast(result)

    def test_capacity_impact_via_graph(self):
        twin = _platform_with_graph()
        qnap = twin.registry.get_by_adapter("qnap_ts673a")
        assert qnap is not None
        memory = _FakeMemory(
            capacity={
                (qnap.asset.id, "disk_used_percent"): _Capacity(
                    id="cap1",
                    asset_id=qnap.asset.id,
                    metric="disk_used_percent",
                    threshold=90.0,
                    status="trending",
                    sample_count=24,
                    evidence_ids=("ev-cap-1", "ev-cap-2"),
                )
            }
        )
        adapter = TwinPredictiveAdapter(twin=twin, memory=memory)
        result = adapter.capacity_impact_via_twin_graph(
            qnap.asset.id, "disk_used_percent", now=50.0
        )
        self.assertEqual(result.status, "available")
        assert result.forecast is not None
        self.assertIn("plex", [twin.registry.get(a).asset.name for a in result.forecast["dependent_asset_ids"] if twin.registry.get(a)])
        self.assertEqual(result.forecast["capacity"]["status"], "trending")
        assert_no_fabricated_twin_forecast(result)

    def test_capacity_unavailable_without_memory_row(self):
        twin = _platform_with_graph()
        adapter = TwinPredictiveAdapter(twin=twin, memory=_FakeMemory())
        result = adapter.capacity_impact_via_twin_graph("qnap_ts673a", "disk_used_percent")
        self.assertEqual(result.status, "unavailable")

    def test_cross_site_blast_radius(self):
        twin = _platform_with_graph()
        adapter = TwinPredictiveAdapter(twin=twin)
        result = adapter.cross_site_blast_radius_forecast("mikrotik_ccr2004", now=60.0)
        self.assertEqual(result.status, "available")
        assert result.forecast is not None
        self.assertEqual(result.forecast["target_site_id"], "bernolakovo")
        self.assertTrue(result.forecast["cross_site_asset_ids"])
        sites = set(result.forecast["sites"])
        self.assertIn("bernolakovo", sites)
        self.assertIn("malachov", sites)
        assert_no_fabricated_twin_forecast(result)

    def test_cross_site_unavailable_without_site_tags(self):
        twin = DigitalTwinPlatform(
            enrolled_dependencies={"plex": ["qnap_ts673a"]},
        )
        adapter = TwinPredictiveAdapter(twin=twin)
        result = adapter.cross_site_blast_radius_forecast("qnap_ts673a")
        self.assertEqual(result.status, "unavailable")
        self.assertIn("site_id", result.reason)

    def test_historical_correlation_with_twin_overlap(self):
        twin = _platform_with_graph()
        ccr = twin.registry.get_by_adapter("mikrotik_ccr2004")
        dns = twin.registry.get_by_adapter("technitium_dns")
        assert ccr is not None and dns is not None
        memory = _FakeMemory(
            correlations={
                ccr.asset.name: [
                    _Correlation(
                        id="corr1",
                        left_key=ccr.asset.name,
                        right_key=dns.asset.name,
                        relation="cascades_to",
                        support_count=3,
                        evidence_ids=("ev-c1", "ev-c2"),
                        confidence=0.7,
                    )
                ]
            }
        )
        adapter = TwinPredictiveAdapter(twin=twin, memory=memory)
        result = adapter.historical_incident_correlation(ccr.asset.name, now=70.0)
        self.assertEqual(result.status, "available")
        assert result.forecast is not None
        self.assertEqual(result.forecast["correlation_count"], 1)
        self.assertAlmostEqual(result.confidence or 0, 0.7)
        assert_no_fabricated_twin_forecast(result)

    def test_honesty_map_when_wired(self):
        twin = _platform_with_graph()
        memory = _FakeMemory()
        adapter = TwinPredictiveAdapter(twin=twin, memory=memory)
        honesty = twin_predictive_adapter_honesty(adapter)
        self.assertEqual(honesty["topology_cascade_forecast"], "IMPLEMENTED (evidence-gated)")
        self.assertEqual(honesty["live_twin_recurrence_prediction"], "IMPLEMENTED (evidence-gated)")


if __name__ == "__main__":
    unittest.main()
