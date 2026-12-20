"""INT-001 TwinPredictiveAdapter — evidence-based Twin ↔ Memory forecasts.

When DigitalTwinPlatform (+ optional Memory ports) are wired, returns forecasts
backed by twin topology and/or memory evidence. When evidence is missing,
returns honest ``unavailable`` — never fabricated confidence or physical auth.
"""
from __future__ import annotations

import statistics
import time
from typing import Any, Mapping, Sequence

from resolver.application.ports.twin_predictive_memory import (
    TwinPredictiveIntelligencePort,
    TwinPredictiveMemoryPort,
)
from resolver.domain.contracts.twin_predictive import (
    TWIN_PREDICTIVE_SURFACES,
    UNAVAILABLE_BOTH,
    UNAVAILABLE_MEMORY,
    UNAVAILABLE_SITE,
    UNAVAILABLE_TWIN,
    TwinPredictiveResult,
    available_result,
    unavailable_result,
)
# Blast radius is Twin-owned (#31). #30 must not import or dynamically load
# missing Twin modules. Pair-fold restores #31 eager blast imports.
# Until then, blast is used only when the injected Twin object exposes it.


# Backward-compatible aliases for Phase 4 refusal callers.
TwinPredictiveRefusal = TwinPredictiveResult


class TwinDependencyBlocked(RuntimeError):
    """Raised only when raise_on_block=True and evidence is unavailable."""

    def __init__(self, surface: str, *, reason: str):
        self.surface = surface
        self.reason = reason
        super().__init__(f"{surface}: {reason}")


def _attr_get(obj: Any, *names: str, default: Any = None) -> Any:
    if obj is None:
        return default
    if isinstance(obj, Mapping):
        for name in names:
            if name in obj:
                return obj[name]
        return default
    for name in names:
        if hasattr(obj, name):
            return getattr(obj, name)
    return default


def _confidence_from_twin(label: str | None, *, base: float = 0.55) -> float:
    mapping = {
        "observed": 0.85,
        "inferred": 0.65,
        "stale": 0.4,
        "unknown": 0.25,
    }
    return float(mapping.get(str(label or "unknown"), base))


def _site_of(state: Any) -> str | None:
    asset = getattr(state, "asset", None)
    site = getattr(asset, "site_id", None) if asset is not None else None
    if site:
        return str(site)
    attrs = getattr(state, "attributes", None) or {}
    if isinstance(attrs, Mapping):
        for key in ("site_id", "site", "location_site"):
            if attrs.get(key):
                return str(attrs[key])
    return None


class TwinPredictiveAdapter:
    """Evidence-based façade for twin-dependent predictive APIs (INT-001)."""

    def __init__(
        self,
        *,
        twin: Any | None = None,
        memory: TwinPredictiveMemoryPort | None = None,
        intelligence: TwinPredictiveIntelligencePort | None = None,
    ) -> None:
        self.twin = twin
        self.memory = memory
        self.intelligence = intelligence

    def readiness(self, now: float | None = None) -> tuple[dict[str, Any], ...]:
        stamp = time.time() if now is None else float(now)
        twin_ok = self.twin is not None
        mem_ok = self.memory is not None or self.intelligence is not None
        rows: list[dict[str, Any]] = []
        for surface in TWIN_PREDICTIVE_SURFACES:
            needs_memory = surface in (
                "live_twin_recurrence_prediction",
                "capacity_impact_via_twin_graph",
                "historical_incident_correlation",
            )
            needs_twin = surface in (
                "topology_cascade_forecast",
                "live_twin_recurrence_prediction",
                "capacity_impact_via_twin_graph",
                "cross_site_blast_radius_forecast",
                "historical_incident_correlation",
            )
            if needs_twin and not twin_ok:
                readiness = "blocked"
                reason = UNAVAILABLE_TWIN
            elif needs_memory and not mem_ok:
                readiness = "unavailable"
                reason = UNAVAILABLE_MEMORY
            elif twin_ok and (not needs_memory or mem_ok):
                readiness = "ready" if (twin_ok and (not needs_memory or mem_ok)) else "partial"
                reason = "twin_contracts_available; evidence evaluated per invoke"
            else:
                readiness = "unavailable"
                reason = UNAVAILABLE_BOTH
            rows.append(
                {
                    "surface": surface,
                    "readiness": readiness,
                    "reason": reason,
                    "observed_at": stamp,
                    "authority": "none",
                }
            )
        return tuple(rows)

    def topology_cascade_forecast(
        self,
        target: str | None = None,
        *,
        scope: str = "connectivity",
        now: float | None = None,
        raise_on_block: bool = False,
        **_kwargs: Any,
    ) -> TwinPredictiveResult:
        surface = "topology_cascade_forecast"
        if self.twin is None:
            return self._blocked(surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block)
        token = str(target or _kwargs.get("target_asset_id") or "").strip()
        if not token:
            return self._blocked(
                surface,
                "unavailable: target asset required",
                now=now,
                raise_on_block=raise_on_block,
            )
        if not self._twin_contract_ok():
            return self._blocked(
                surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block
            )
        resolved = self._resolve_asset_id(token)
        graph = self._twin_graph()
        registry = self._twin_registry()
        if graph is None or registry is None:
            return self._blocked(
                surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block
            )
        if resolved not in graph.nodes and registry.get(resolved) is None:
            return self._blocked(
                surface,
                UNAVAILABLE_TWIN,
                now=now,
                raise_on_block=raise_on_block,
            )
        blast_ops = self._blast_ops()
        if blast_ops is None:
            return self._blocked(
                surface,
                UNAVAILABLE_TWIN,
                now=now,
                raise_on_block=raise_on_block,
            )
        compute_blast_radius, serialize_blast = blast_ops
        blast = compute_blast_radius(
            graph,
            registry,
            target_asset_id=resolved,
            scope=scope,
            critical_names=getattr(self.twin, "critical_devices", None),
        )
        if blast.confidence == "unknown" and len(blast.affected_asset_ids) <= 1:
            return self._blocked(
                surface,
                "unavailable: enrolled cascade evidence missing",
                now=now,
                raise_on_block=raise_on_block,
                evidence_ids=(f"twin:{resolved}",),
            )
        evidence = (f"twin:{resolved}", f"blast:{resolved}:{scope}")
        conf = _confidence_from_twin(blast.confidence)
        forecast = {
            "target_asset_id": resolved,
            "scope": scope,
            "blast": dict(serialize_blast(blast)),
            "cascade_asset_ids": list(blast.affected_asset_ids),
            "cascading_depth": blast.cascading_depth,
            "simulation_only": True,
            "physical_writes": False,
        }
        return available_result(
            surface,
            forecast=forecast,
            confidence=conf,
            evidence_ids=evidence,
            evidence_class="enrolled" if blast.confidence != "unknown" else "hermetic",
            reason="topology_cascade_from_twin_graph",
            now=now,
            twin_confidence=blast.confidence,
        )

    def live_twin_recurrence_prediction(
        self,
        fingerprint: str | None = None,
        *,
        origin_assets: Sequence[str] | None = None,
        now: float | None = None,
        raise_on_block: bool = False,
        **_kwargs: Any,
    ) -> TwinPredictiveResult:
        surface = "live_twin_recurrence_prediction"
        if self.twin is None and self.memory is None and self.intelligence is None:
            return self._blocked(surface, UNAVAILABLE_BOTH, now=now, raise_on_block=raise_on_block)
        if self.memory is None and self.intelligence is None:
            return self._blocked(surface, UNAVAILABLE_MEMORY, now=now, raise_on_block=raise_on_block)
        if self.twin is None:
            return self._blocked(surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block)
        if not self._twin_contract_ok():
            return self._blocked(surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block)

        fp = str(fingerprint or _kwargs.get("fingerprint") or "").strip()
        if not fp:
            return self._blocked(
                surface,
                "unavailable: fingerprint required",
                now=now,
                raise_on_block=raise_on_block,
            )

        recurrence = self._fingerprint_recurrence(fp, now=now)
        occurrence = int(_attr_get(recurrence, "occurrence_count", default=0) or 0)
        status = str(_attr_get(recurrence, "status", default="insufficient") or "insufficient")
        evidence = tuple(
            str(x) for x in (_attr_get(recurrence, "evidence_ids", default=()) or ()) if str(x)
        )
        if occurrence < 2 or status == "insufficient" or not evidence:
            return self._blocked(
                surface,
                "unavailable: insufficient incident recurrence evidence",
                now=now,
                raise_on_block=raise_on_block,
                evidence_ids=evidence,
                evidence_class="observed" if evidence else "unavailable",
            )

        origins = list(origin_assets or _kwargs.get("origin_assets") or ())
        if not origins:
            # Infer origins from incident summaries when present on memory rows.
            rows = list(self.memory.list_by_fingerprint(fp, limit=20)) if self.memory else []
            for row in rows:
                summary = str(_attr_get(row, "summary", default="") or "")
                for token in summary.replace(",", " ").split():
                    registry = self._twin_registry()
                    enrolled = False
                    if registry is not None:
                        try:
                            enrolled = registry.get(token) is not None
                        except (AttributeError, TypeError):
                            enrolled = False
                    if self._resolve_asset_id(token) != token or enrolled:
                        origins.append(token)
            origins = list(dict.fromkeys(origins))

        impact = None
        twin_conf = None
        if origins:
            analyze = getattr(self.twin, "incident_impact_analysis", None)
            if callable(analyze):
                try:
                    impact = analyze(f"recur:{fp}", origins[:8], scope="service")
                    twin_conf = impact.get("confidence") if isinstance(impact, Mapping) else None
                except (AttributeError, TypeError):
                    impact = None
                    twin_conf = None

        median = _attr_get(recurrence, "median_interval_seconds")
        # Evidence-backed recurrence score from occurrence count only (no invented probability curve).
        conf = min(0.95, 0.4 + 0.1 * min(occurrence, 5))
        if twin_conf:
            conf = round(min(conf, _confidence_from_twin(str(twin_conf)) + 0.1), 4)

        forecast = {
            "fingerprint": fp,
            "occurrence_count": occurrence,
            "median_interval_seconds": median,
            "recurrence_status": status,
            "twin_impact": impact,
            "simulation_only": True,
            "physical_writes": False,
            "invented_probability": False,
        }
        return available_result(
            surface,
            forecast=forecast,
            confidence=float(conf),
            evidence_ids=evidence,
            evidence_class="observed",
            reason="fingerprint_recurrence_with_twin_impact",
            now=now,
            twin_confidence=twin_conf if twin_conf in ("observed", "inferred", "stale", "unknown") else "inferred",
        )

    def capacity_impact_via_twin_graph(
        self,
        asset_id: str | None = None,
        metric: str | None = None,
        *,
        now: float | None = None,
        raise_on_block: bool = False,
        **_kwargs: Any,
    ) -> TwinPredictiveResult:
        surface = "capacity_impact_via_twin_graph"
        if self.twin is None:
            return self._blocked(surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block)
        if not self._twin_contract_ok():
            return self._blocked(surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block)
        if self.memory is None:
            return self._blocked(surface, UNAVAILABLE_MEMORY, now=now, raise_on_block=raise_on_block)

        token = str(asset_id or _kwargs.get("asset_id") or "").strip()
        metric_name = str(metric or _kwargs.get("metric") or "").strip()
        if not token or not metric_name:
            return self._blocked(
                surface,
                "unavailable: asset_id and metric required",
                now=now,
                raise_on_block=raise_on_block,
            )
        resolved = self._resolve_asset_id(token)
        cap = self.memory.get_capacity_forecast(resolved, metric_name)
        if cap is None:
            # Also try original token (memory may key by name).
            cap = self.memory.get_capacity_forecast(token, metric_name)
        if cap is None:
            return self._blocked(
                surface,
                "unavailable: capacity forecast memory missing",
                now=now,
                raise_on_block=raise_on_block,
            )
        evidence = tuple(
            str(x) for x in (_attr_get(cap, "evidence_ids", default=()) or ()) if str(x)
        )
        cap_status = str(_attr_get(cap, "status", default="") or "")
        if not evidence or cap_status in ("", "insufficient_evidence", "unavailable"):
            return self._blocked(
                surface,
                "unavailable: capacity evidence insufficient",
                now=now,
                raise_on_block=raise_on_block,
                evidence_ids=evidence,
            )

        if not self._twin_contract_ok():
            return self._blocked(
                surface,
                UNAVAILABLE_TWIN,
                now=now,
                raise_on_block=raise_on_block,
                evidence_ids=evidence,
            )
        blast_ops = self._blast_ops()
        if blast_ops is None:
            return self._blocked(
                surface,
                UNAVAILABLE_TWIN,
                now=now,
                raise_on_block=raise_on_block,
                evidence_ids=evidence,
            )
        compute_blast_radius, serialize_blast = blast_ops
        blast = compute_blast_radius(
            self._twin_graph(),
            self._twin_registry(),
            target_asset_id=resolved,
            scope="service",
            critical_names=getattr(self.twin, "critical_devices", None),
        )
        dependents = [a for a in blast.affected_asset_ids if a != resolved]
        evidence = evidence + (f"twin:{resolved}",)
        conf = min(
            0.9,
            0.5
            + (0.2 if _attr_get(cap, "eta_hours") is not None else 0.0)
            + (0.15 if dependents else 0.0),
        )
        if _attr_get(cap, "fit_r2") is not None:
            try:
                conf = min(0.95, conf + 0.1 * float(_attr_get(cap, "fit_r2")))
            except (TypeError, ValueError):
                pass

        forecast = {
            "asset_id": resolved,
            "metric": metric_name,
            "capacity": {
                "status": cap_status,
                "current": _attr_get(cap, "current"),
                "threshold": _attr_get(cap, "threshold"),
                "eta_hours": _attr_get(cap, "eta_hours"),
                "slope_percent_per_hour": _attr_get(cap, "slope_percent_per_hour"),
                "fit_r2": _attr_get(cap, "fit_r2"),
                "sample_count": _attr_get(cap, "sample_count"),
            },
            "dependent_asset_ids": dependents,
            "blast": dict(serialize_blast(blast)),
            "simulation_only": True,
            "physical_writes": False,
        }
        return available_result(
            surface,
            forecast=forecast,
            confidence=round(float(conf), 4),
            evidence_ids=evidence,
            evidence_class="observed",
            reason="capacity_memory_projected_on_twin_graph",
            now=now,
            twin_confidence=blast.confidence,
        )

    def cross_site_blast_radius_forecast(
        self,
        target: str | None = None,
        *,
        scope: str = "connectivity",
        now: float | None = None,
        raise_on_block: bool = False,
        **_kwargs: Any,
    ) -> TwinPredictiveResult:
        surface = "cross_site_blast_radius_forecast"
        if self.twin is None:
            return self._blocked(surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block)
        if not self._twin_contract_ok():
            return self._blocked(surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block)
        token = str(target or _kwargs.get("target_asset_id") or "").strip()
        if not token:
            return self._blocked(
                surface,
                "unavailable: target asset required",
                now=now,
                raise_on_block=raise_on_block,
            )
        if not self._twin_contract_ok():
            return self._blocked(
                surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block
            )
        resolved = self._resolve_asset_id(token)
        registry = self._twin_registry()
        if registry is None or not callable(getattr(registry, "assets", None)):
            return self._blocked(
                surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block
            )
        site_map: dict[str, str] = {}
        try:
            states = registry.assets()
        except (AttributeError, TypeError):
            return self._blocked(
                surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block
            )
        for state in states:
            site = _site_of(state)
            asset = getattr(state, "asset", None)
            asset_id = getattr(asset, "id", None) if asset is not None else None
            if site and asset_id:
                site_map[str(asset_id)] = site
        if len(set(site_map.values())) < 2:
            return self._blocked(
                surface,
                UNAVAILABLE_SITE,
                now=now,
                raise_on_block=raise_on_block,
                evidence_ids=(f"twin:{resolved}",),
            )
        target_site = site_map.get(resolved)
        if not target_site:
            return self._blocked(
                surface,
                "unavailable: target asset has no site_id",
                now=now,
                raise_on_block=raise_on_block,
                evidence_ids=(f"twin:{resolved}",),
            )
        blast_ops = self._blast_ops()
        graph = self._twin_graph()
        if blast_ops is None or graph is None or registry is None:
            return self._blocked(
                surface,
                UNAVAILABLE_TWIN,
                now=now,
                raise_on_block=raise_on_block,
                evidence_ids=(f"twin:{resolved}",),
            )
        compute_blast_radius, serialize_blast = blast_ops
        blast = compute_blast_radius(
            graph,
            registry,
            target_asset_id=resolved,
            scope=scope,
            critical_names=getattr(self.twin, "critical_devices", None),
        )
        by_site: dict[str, list[str]] = {}
        cross_site: list[str] = []
        for aid in blast.affected_asset_ids:
            site = site_map.get(aid)
            if not site:
                continue
            by_site.setdefault(site, []).append(aid)
            if site != target_site:
                cross_site.append(aid)
        if not cross_site:
            return self._blocked(
                surface,
                "unavailable: no cross-site dependents in enrolled graph",
                now=now,
                raise_on_block=raise_on_block,
                evidence_ids=(f"twin:{resolved}", f"site:{target_site}"),
                evidence_class="enrolled",
            )
        evidence = (f"twin:{resolved}", f"site:{target_site}", *(f"site:{s}" for s in sorted(by_site)))
        conf = min(0.9, _confidence_from_twin(blast.confidence) + 0.05 * min(len(by_site), 3))
        forecast = {
            "target_asset_id": resolved,
            "target_site_id": target_site,
            "scope": scope,
            "sites": {k: sorted(v) for k, v in sorted(by_site.items())},
            "cross_site_asset_ids": sorted(cross_site),
            "blast": dict(serialize_blast(blast)),
            "simulation_only": True,
            "physical_writes": False,
        }
        return available_result(
            surface,
            forecast=forecast,
            confidence=round(float(conf), 4),
            evidence_ids=evidence,
            evidence_class="enrolled",
            reason="cross_site_blast_from_twin_site_tags",
            now=now,
            twin_confidence=blast.confidence,
        )

    def historical_incident_correlation(
        self,
        key: str | None = None,
        *,
        now: float | None = None,
        raise_on_block: bool = False,
        **_kwargs: Any,
    ) -> TwinPredictiveResult:
        surface = "historical_incident_correlation"
        if self.memory is None:
            return self._blocked(surface, UNAVAILABLE_MEMORY, now=now, raise_on_block=raise_on_block)
        if self.twin is None:
            return self._blocked(surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block)
        if not self._twin_contract_ok():
            return self._blocked(surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block)

        token = str(key or _kwargs.get("key") or _kwargs.get("asset_id") or "").strip()
        if not token:
            return self._blocked(
                surface,
                "unavailable: correlation key required",
                now=now,
                raise_on_block=raise_on_block,
            )
        resolved = self._resolve_asset_id(token)
        facts = list(self.memory.list_correlations(token, limit=50))
        if not facts and resolved != token:
            facts = list(self.memory.list_correlations(resolved, limit=50))
        usable: list[dict[str, Any]] = []
        evidence: list[str] = []
        for fact in facts:
            fact_evidence = tuple(
                str(x) for x in (_attr_get(fact, "evidence_ids", default=()) or ()) if str(x)
            )
            support = int(_attr_get(fact, "support_count", default=0) or 0)
            if not fact_evidence or support < 1:
                continue
            left = str(_attr_get(fact, "left_key", default="") or "")
            right = str(_attr_get(fact, "right_key", default="") or "")
            # Twin overlap: at least one side resolves in the twin registry/graph.
            left_id = self._resolve_asset_id(left)
            right_id = self._resolve_asset_id(right)
            graph = self._twin_graph()
            registry = self._twin_registry()
            if graph is None or registry is None:
                return self._blocked(
                    surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block
                )
            try:
                left_enrolled = left_id in graph.nodes or registry.get(left_id) is not None
                right_enrolled = right_id in graph.nodes or registry.get(right_id) is not None
            except (AttributeError, TypeError):
                return self._blocked(
                    surface, UNAVAILABLE_TWIN, now=now, raise_on_block=raise_on_block
                )
            if not (left_enrolled or right_enrolled):
                continue
            conf = _attr_get(fact, "confidence")
            usable.append(
                {
                    "id": _attr_get(fact, "id"),
                    "left_key": left,
                    "right_key": right,
                    "relation": _attr_get(fact, "relation"),
                    "support_count": support,
                    "confidence": conf,
                    "left_asset_id": left_id if left_enrolled else None,
                    "right_asset_id": right_id if right_enrolled else None,
                    "evidence_ids": list(fact_evidence),
                }
            )
            evidence.extend(fact_evidence)

        if not usable:
            return self._blocked(
                surface,
                "unavailable: no twin-overlapping historical correlations",
                now=now,
                raise_on_block=raise_on_block,
            )

        evidence = list(dict.fromkeys(evidence + [f"twin:{resolved}"]))
        # Aggregate confidence only from facts that carry evidence-backed scores.
        scored = [float(u["confidence"]) for u in usable if u.get("confidence") is not None]
        if scored:
            conf = float(statistics.median(scored))
        else:
            # Support-count based floor — still evidence-gated via evidence_ids.
            conf = min(0.8, 0.35 + 0.1 * min(sum(int(u["support_count"]) for u in usable), 4))

        blast = None
        graph = self._twin_graph()
        registry = self._twin_registry()
        blast_ops = self._blast_ops()
        enrolled = False
        if graph is not None and registry is not None:
            try:
                enrolled = bool(registry.get(resolved) or resolved in graph.nodes)
            except (AttributeError, TypeError):
                enrolled = False
        if enrolled and blast_ops is not None and graph is not None and registry is not None:
            compute_blast_radius, serialize_blast = blast_ops
            try:
                blast = dict(
                    serialize_blast(
                        compute_blast_radius(
                            graph,
                            registry,
                            target_asset_id=resolved,
                            scope="service",
                            critical_names=getattr(self.twin, "critical_devices", None),
                        )
                    )
                )
            except (AttributeError, TypeError):
                blast = None

        forecast = {
            "key": token,
            "resolved_asset_id": resolved,
            "correlations": usable,
            "correlation_count": len(usable),
            "twin_blast": blast,
            "simulation_only": True,
            "physical_writes": False,
        }
        return available_result(
            surface,
            forecast=forecast,
            confidence=round(float(conf), 4),
            evidence_ids=evidence,
            evidence_class="observed",
            reason="historical_correlation_with_twin_overlap",
            now=now,
            twin_confidence="inferred",
        )

    def invoke(
        self,
        surface: str,
        *,
        now: float | None = None,
        raise_on_block: bool = False,
        **kwargs: Any,
    ) -> TwinPredictiveResult:
        dispatch = {
            "topology_cascade_forecast": self.topology_cascade_forecast,
            "live_twin_recurrence_prediction": self.live_twin_recurrence_prediction,
            "capacity_impact_via_twin_graph": self.capacity_impact_via_twin_graph,
            "cross_site_blast_radius_forecast": self.cross_site_blast_radius_forecast,
            "historical_incident_correlation": self.historical_incident_correlation,
        }
        if surface not in dispatch:
            raise ValueError(f"unknown_twin_predictive_surface:{surface}")
        return dispatch[surface](now=now, raise_on_block=raise_on_block, **kwargs)

    def _fingerprint_recurrence(self, fingerprint: str, *, now: float | None) -> Any:
        if self.intelligence is not None and hasattr(self.intelligence, "fingerprint_recurrence"):
            return self.intelligence.fingerprint_recurrence(fingerprint, now=now)
        assert self.memory is not None
        rows = sorted(
            self.memory.list_by_fingerprint(fingerprint, limit=100),
            key=lambda r: float(_attr_get(r, "opened_at", default=0) or 0),
        )
        evidence = tuple(str(_attr_get(r, "id", default="") or "") for r in rows if _attr_get(r, "id"))
        stamp = time.time() if now is None else float(now)
        if len(rows) < 2:
            return {
                "fingerprint": fingerprint,
                "occurrence_count": len(rows),
                "evidence_ids": evidence,
                "status": "insufficient",
                "observed_at": stamp,
            }
        intervals = [
            float(_attr_get(rows[i], "opened_at") - _attr_get(rows[i - 1], "opened_at"))
            for i in range(1, len(rows))
        ]
        return {
            "fingerprint": fingerprint,
            "occurrence_count": len(rows),
            "evidence_ids": evidence,
            "interval_seconds": tuple(intervals),
            "median_interval_seconds": float(statistics.median(intervals)),
            "status": "observed",
            "observed_at": stamp,
        }

    def _twin_registry(self):
        if self.twin is None:
            return None
        registry = getattr(self.twin, "registry", None)
        if registry is None:
            return None
        for name in ("get", "get_by_name", "get_by_adapter"):
            if not callable(getattr(registry, name, None)):
                return None
        return registry

    def _twin_graph(self):
        if self.twin is None or not callable(getattr(self.twin, "graph", None)):
            return None
        try:
            graph = self.twin.graph()
        except (AttributeError, TypeError):
            return None
        if graph is None or not hasattr(graph, "nodes"):
            return None
        return graph

    def _twin_contract_ok(self) -> bool:
        return self._twin_registry() is not None and self._twin_graph() is not None

    def _blast_ops(self):
        twin = self.twin
        if twin is None:
            return None
        compute = getattr(twin, "compute_blast_radius", None)
        serialize = getattr(twin, "serialize_blast", None)
        if callable(compute) and callable(serialize):
            return compute, serialize
        return None

    def _resolve_asset_id(self, token: str) -> str:
        registry = self._twin_registry()
        if registry is None:
            return token
        try:
            state = (
                registry.get(token)
                or registry.get_by_name(token)
                or registry.get_by_adapter(token)
            )
        except (AttributeError, TypeError):
            return token
        asset = getattr(state, "asset", None) if state is not None else None
        asset_id = getattr(asset, "id", None) if asset is not None else None
        return str(asset_id) if asset_id else token

    def _blocked(
        self,
        surface: str,
        reason: str,
        *,
        now: float | None,
        raise_on_block: bool,
        evidence_ids: Sequence[str] = (),
        evidence_class: str = "unavailable",
    ) -> TwinPredictiveResult:
        if raise_on_block:
            raise TwinDependencyBlocked(surface, reason=reason)
        return unavailable_result(
            surface,
            reason,
            now=now,
            evidence_ids=evidence_ids,
            evidence_class=evidence_class,  # type: ignore[arg-type]
        )


def twin_predictive_adapter_honesty(
    adapter: TwinPredictiveAdapter | None = None,
) -> Mapping[str, str]:
    """Honesty map for matrix / Integration — not Production GO."""
    if adapter is None:
        return {surface: "unavailable_without_deps" for surface in TWIN_PREDICTIVE_SURFACES}
    rows = adapter.readiness()
    out: dict[str, str] = {}
    for row in rows:
        readiness = row["readiness"]
        if readiness == "ready":
            out[row["surface"]] = "IMPLEMENTED (evidence-gated)"
        elif readiness == "blocked":
            out[row["surface"]] = "DEPENDENCY_BLOCKED"
        else:
            out[row["surface"]] = "unavailable"
    return out


def assert_no_fabricated_twin_forecast(payload: Mapping[str, Any] | TwinPredictiveResult) -> None:
    """Guard — refuse invented confidence / physical authorization."""
    if isinstance(payload, TwinPredictiveResult):
        if payload.invented_data or payload.authorizes_physical_execution:
            raise ValueError("twin_adapter_physical_or_invented_forbidden")
        if payload.authority != "none":
            raise ValueError("twin_authority_must_be_none")
        if payload.status == "available":
            if payload.forecast is None or payload.confidence is None or not payload.evidence_ids:
                raise ValueError("available_forecast_missing_evidence")
            return
        if payload.forecast is not None or payload.confidence is not None:
            raise ValueError("unavailable_must_omit_forecast")
        return
    if isinstance(payload, Mapping):
        if payload.get("invented_data") or payload.get("authorizes_physical_execution"):
            raise ValueError("twin_adapter_physical_or_invented_forbidden")
        if payload.get("authority", "none") != "none":
            raise ValueError("twin_authority_must_be_none")
        status = payload.get("status")
        if status == "available":
            if not payload.get("forecast") or payload.get("confidence") is None:
                raise ValueError("available_forecast_missing_evidence")
            if not payload.get("evidence_ids"):
                raise ValueError("available_forecast_missing_evidence")
            return
        if payload.get("forecast") is not None or payload.get("confidence") is not None:
            raise ValueError("unavailable_must_omit_forecast")
        return
    raise ValueError("twin_forecast_payload_invalid")

# ---------------------------------------------------------------------------
# Phase 4 Memory wiring (INT-001) — keep on fold conflict with #31 body.
# ---------------------------------------------------------------------------


def wire_twin_predictive_adapter(
    *,
    twin: Any | None = None,
    store: TwinPredictiveMemoryPort | None = None,
    intelligence: TwinPredictiveIntelligencePort | None = None,
) -> TwinPredictiveAdapter:
    """DI helper: bind SqliteMemoryStore + MemoryIntelligenceService into Twin adapter.

    ``store`` is typically ``SqliteMemoryStore`` (satisfies TwinPredictiveMemoryPort).
    When ``intelligence`` is omitted and ``store`` is set, builds ``MemoryIntelligenceService``.
    """
    intel = intelligence
    if intel is None and store is not None:
        from resolver.application.use_cases.memory_intelligence import (
            MemoryIntelligenceService,
        )

        intel = MemoryIntelligenceService(store)  # type: ignore[arg-type]
    return TwinPredictiveAdapter(twin=twin, memory=store, intelligence=intel)

